//! M1 host runner: loopback-only, view-only, deterministic test pattern.
//!
//! This binary is a demonstration harness. It has no capture backend, no input
//! backend, no discovery, and it never binds a non-loopback address.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::Parser;
use munnavnc_host_core::{AuditEvent, AuditLogger};
use munnavnc_identity::{require_session_alpn, server_config};
use munnavnc_platform_linux::CaptureSource;
use munnavnc_protocol::{
    Capabilities, ClientMessage, EXPORTER_LABEL, FrameKind, Rectangle, RectangleEncoding,
    ServerInit, ServerMessage,
};
use munnavnc_session::transport::{ConsentDecision, host_handshake, read_frame, write_frame};
use munnavnc_testkit::{TestPatternSource, demo_peers};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[derive(Debug, Parser)]
#[command(about = "MunnaVNC M1 loopback host (view-only test pattern)")]
struct Args {
    /// Shared demo seed. Both hostd and viewer must use the same value.
    #[arg(long, default_value = "munnavnc-m1-demo")]
    seed: String,
    /// Framebuffer width for the test pattern.
    #[arg(long, default_value_t = 1920)]
    width: u16,
    /// Framebuffer height for the test pattern.
    #[arg(long, default_value_t = 1080)]
    height: u16,
    /// Seconds to stream after the handshake.
    #[arg(long, default_value_t = 5)]
    seconds: u64,
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

fn exporter(connection: &rustls::ServerConnection) -> Result<[u8; 32]> {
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
    if args.seconds == 0 {
        bail!("--seconds must be greater than zero");
    }

    let peers = demo_peers(&args.seed);
    let viewer_key = peers.viewer_device.public_key();

    let tls_config = server_config(&peers.host_tls, &peers.viewer_tls.cert_der)?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .context("binding loopback listener")?;
    let address = listener.local_addr().context("reading listener address")?;

    println!("hostd listening on 127.0.0.1:{}", address.port());
    println!("host fingerprint: {}", peers.host_tls.fingerprint);
    println!("viewer fingerprint: {}", peers.viewer_tls.fingerprint);
    println!("demo seed: {}", args.seed);

    let (tcp, peer) = listener.accept().await.context("accepting viewer")?;
    tracing::info!(%peer, "viewer connected");

    let mut tls = acceptor.accept(tcp).await.context("TLS handshake")?;
    require_session_alpn(tls.get_ref().1.alpn_protocol()).context("ALPN check")?;
    let channel_binding = exporter(tls.get_ref().1)?;
    let session = host_handshake(
        &mut tls,
        &peers.host_device,
        &viewer_key,
        Capabilities::VIEW | Capabilities::INPUT,
        Capabilities::VIEW | Capabilities::INPUT,
        &channel_binding,
        now()?,
        ConsentDecision::Approved,
    )
    .await
    .context("session handshake")?;

    if session.capabilities.intersects(Capabilities::INPUT) {
        bail!("Phase 1 host negotiated input; refusing to continue");
    }

    let mut audit = AuditLogger::new();
    audit.record(
        now()?,
        AuditEvent::SessionStarted {
            session_id: session.session_id,
            viewer_fingerprint: *peers.viewer_tls.fingerprint.as_bytes(),
            capabilities: session.capabilities.bits(),
        },
    );

    let init = ServerMessage::ServerInit(ServerInit {
        width: args.width,
        height: args.height,
        name: "MunnaVNC M1 test pattern".to_owned(),
    });
    write_frame(&mut tls, FrameKind::Rfb, &init.encode()?)
        .await
        .context("sending ServerInit")?;

    let set_encodings = read_frame(&mut tls).await.context("reading SetEncodings")?;
    let (message, used) = ClientMessage::decode(&set_encodings.payload)?;
    if used != set_encodings.payload.len() {
        bail!("trailing bytes in SetEncodings");
    }
    let ClientMessage::SetEncodings { encodings } = message else {
        bail!("expected SetEncodings");
    };
    if !encodings.contains(&munnavnc_protocol::rfb::ENCODING_RAW) {
        bail!("viewer did not advertise raw encoding");
    }

    let request = read_frame(&mut tls)
        .await
        .context("reading FramebufferUpdateRequest")?;
    let (message, used) = ClientMessage::decode(&request.payload)?;
    if used != request.payload.len() {
        bail!("trailing bytes in FramebufferUpdateRequest");
    }
    if !matches!(message, ClientMessage::FramebufferUpdateRequest { .. }) {
        bail!("expected FramebufferUpdateRequest");
    }

    let mut source = TestPatternSource::new(args.width, args.height)?;
    let frames = args.seconds.saturating_mul(30);
    let mut ticker = tokio::time::interval(Duration::from_millis(33));
    for _ in 0..frames {
        ticker.tick().await;
        let frame = source.next_frame().context("generating test pattern")?;
        let update = ServerMessage::FramebufferUpdate {
            rects: vec![Rectangle {
                x: 0,
                y: 0,
                width: frame.width,
                height: frame.height,
                encoding: RectangleEncoding::Raw(frame.pixels),
            }],
        };
        write_frame(&mut tls, FrameKind::Rfb, &update.encode()?)
            .await
            .context("sending framebuffer update")?;
    }

    audit.record(
        now()?,
        AuditEvent::SessionEnded {
            session_id: session.session_id,
            reason: munnavnc_host_core::audit::EndReason::ViewerDisconnect,
        },
    );
    println!("hostd: session complete ({} frames)", frames);
    Ok(())
}
