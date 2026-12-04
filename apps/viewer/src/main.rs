//! M1 viewer runner: loopback only, verifies pinned TLS and view-only consent.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::Parser;
use munnavnc_identity::{client_config, require_session_alpn};
use munnavnc_protocol::{
    Capabilities, ClientMessage, EXPORTER_LABEL, FrameKind, RectangleEncoding, ServerMessage,
};
use munnavnc_session::transport::{read_frame, viewer_handshake, write_frame};
use munnavnc_testkit::demo_peers;
use munnavnc_viewer_core::Framebuffer;
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Debug, Parser)]
#[command(about = "MunnaVNC M1 loopback viewer (view-only test pattern)")]
struct Args {
    /// hostd address, for example 127.0.0.1:43210.
    #[arg(long)]
    connect: String,
    /// Shared demo seed. Must match hostd.
    #[arg(long, default_value = "munnavnc-m1-demo")]
    seed: String,
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

fn exporter(connection: &rustls::ClientConnection) -> Result<[u8; 32]> {
    let mut out = [0_u8; 32];
    connection
        .export_keying_material(&mut out, EXPORTER_LABEL, None)
        .context("TLS exporter failed")?;
    Ok(out)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_target(false).init();
    let args = Args::parse();
    let peers = demo_peers(&args.seed);

    let connector = TlsConnector::from(Arc::new(client_config(
        &peers.viewer_tls,
        &peers.host_tls.cert_der,
    )?));

    let tcp = TcpStream::connect(&args.connect)
        .await
        .with_context(|| format!("connecting to {}", args.connect))?;
    let server_name = ServerName::try_from("localhost").context("building server name")?;
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .context("pinned TLS handshake")?;
    require_session_alpn(tls.get_ref().1.alpn_protocol()).context("ALPN check")?;
    let channel_binding = exporter(tls.get_ref().1)?;

    let session = viewer_handshake(
        &mut tls,
        Capabilities::VIEW | Capabilities::INPUT,
        Capabilities::VIEW,
        &channel_binding,
        &peers.host_device.public_key(),
        &peers.viewer_device.public_key(),
        now()?,
    )
    .await
    .context("session handshake")?;

    if session.capabilities.intersects(Capabilities::INPUT) {
        bail!("host granted input in Phase 1; refusing the session");
    }
    println!(
        "viewer: connected, capabilities={:#010x}, transcript={}",
        session.capabilities.bits(),
        hex(&session.transcript)
    );
    println!("viewer: host fingerprint {}", peers.host_tls.fingerprint);

    let set_encodings = ClientMessage::SetEncodings {
        encodings: vec![
            munnavnc_protocol::rfb::ENCODING_RAW,
            munnavnc_protocol::rfb::ENCODING_ZRLE,
            munnavnc_protocol::rfb::ENCODING_COPY_RECT,
            munnavnc_protocol::rfb::ENCODING_DESKTOP_SIZE,
        ],
    };
    write_frame(&mut tls, FrameKind::Rfb, &set_encodings.encode()?)
        .await
        .context("sending SetEncodings")?;

    let mut framebuffer: Option<Framebuffer> = None;
    let mut frames = 0_u64;
    let mut bytes = 0_u64;

    loop {
        let frame = match read_frame(&mut tls).await {
            Ok(frame) => frame,
            Err(munnavnc_session::SessionError::Transport(_)) => break,
            Err(error) => return Err(error.into()),
        };
        if frame.kind != FrameKind::Rfb {
            continue;
        }
        let (message, used) = ServerMessage::decode(&frame.payload)?;
        if used != frame.payload.len() {
            bail!("trailing bytes in server message");
        }
        match message {
            ServerMessage::ServerInit(init) => {
                println!(
                    "viewer: desktop {}x{} \"{}\"",
                    init.width, init.height, init.name
                );
                framebuffer = Some(Framebuffer::new(init.width, init.height)?);
                let request = ClientMessage::FramebufferUpdateRequest {
                    incremental: false,
                    x: 0,
                    y: 0,
                    width: init.width,
                    height: init.height,
                };
                write_frame(&mut tls, FrameKind::Rfb, &request.encode()?)
                    .await
                    .context("sending FramebufferUpdateRequest")?;
            }
            ServerMessage::FramebufferUpdate { rects } => {
                let Some(framebuffer) = framebuffer.as_mut() else {
                    bail!("FramebufferUpdate before ServerInit");
                };
                for rect in rects {
                    match rect.encoding {
                        RectangleEncoding::Raw(pixels) => {
                            framebuffer.apply_raw(
                                rect.x,
                                rect.y,
                                rect.width,
                                rect.height,
                                &pixels,
                            )?;
                            bytes = bytes.saturating_add(pixels.len() as u64);
                        }
                        RectangleEncoding::CopyRect { .. }
                        | RectangleEncoding::Zrle(_)
                        | RectangleEncoding::DesktopSize => {
                            // The M1 host only sends raw rectangles.
                        }
                    }
                }
                frames = frames.saturating_add(1);
            }
            ServerMessage::Bell => {}
            ServerMessage::ServerCutText { .. } => {
                bail!("server sent clipboard data in Phase 1");
            }
            ServerMessage::Error { code, message } => {
                bail!("server error {}: {message}", code.name());
            }
        }
    }

    println!("viewer: session ended, frames={frames}, bytes={bytes}");
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}
