//! End-to-end loopback session over real TCP and pinned mutual TLS.
//!
//! This is the M1 acceptance test: two endpoints, two pinned certificates,
//! TLS 1.3, a signed consent record, view-only negotiation, and one raw
//! framebuffer update.

use std::sync::Arc;

use munnavnc_identity::{CertifiedIdentity, client_config, require_session_alpn, server_config};
use munnavnc_protocol::{
    Capabilities, EXPORTER_LABEL, FrameKind, Rectangle, RectangleEncoding, ServerInit,
    ServerMessage,
};
use munnavnc_session::transport::{
    ConsentDecision, host_handshake, read_frame, viewer_handshake, write_frame,
};
use munnavnc_testkit::{test_pattern, test_peers};
use munnavnc_viewer_core::Framebuffer;
use rustls_pki_types::ServerName;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn server_exporter(connection: &rustls::ServerConnection) -> [u8; 32] {
    let mut out = [0_u8; 32];
    connection
        .export_keying_material(&mut out, EXPORTER_LABEL, None)
        .unwrap();
    out
}

fn client_exporter(connection: &rustls::ClientConnection) -> [u8; 32] {
    let mut out = [0_u8; 32];
    connection
        .export_keying_material(&mut out, EXPORTER_LABEL, None)
        .unwrap();
    out
}

#[tokio::test]
async fn loopback_tls_session_streams_a_frame_and_denies_input() {
    let peers = test_peers();
    let acceptor = TlsAcceptor::from(Arc::new(
        server_config(&peers.host_tls, &peers.viewer_tls.cert_der).unwrap(),
    ));
    let connector = TlsConnector::from(Arc::new(
        client_config(&peers.viewer_tls, &peers.host_tls.cert_der).unwrap(),
    ));

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();

    let host_key = peers.host_device.public_key();
    let viewer_key = peers.viewer_device.public_key();

    let host_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        require_session_alpn(tls.get_ref().1.alpn_protocol()).unwrap();
        let channel_binding = server_exporter(tls.get_ref().1);
        let session = host_handshake(
            &mut tls,
            &peers.host_device,
            &viewer_key,
            Capabilities::VIEW | Capabilities::INPUT,
            Capabilities::VIEW | Capabilities::INPUT,
            &channel_binding,
            1_000_000,
            ConsentDecision::Approved,
        )
        .await
        .unwrap();
        assert_eq!(session.capabilities, Capabilities::VIEW);

        let init = ServerMessage::ServerInit(ServerInit {
            width: 64,
            height: 48,
            name: "MunnaVNC M1 test".to_owned(),
        });
        write_frame(&mut tls, FrameKind::Rfb, &init.encode().unwrap())
            .await
            .unwrap();

        let pixels = test_pattern(64, 48, 7);
        let update = ServerMessage::FramebufferUpdate {
            rects: vec![Rectangle {
                x: 0,
                y: 0,
                width: 64,
                height: 48,
                encoding: RectangleEncoding::Raw(pixels),
            }],
        };
        write_frame(&mut tls, FrameKind::Rfb, &update.encode().unwrap())
            .await
            .unwrap();
        session
    });

    let tcp = TcpStream::connect(address).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(server_name, tcp).await.unwrap();
    require_session_alpn(tls.get_ref().1.alpn_protocol()).unwrap();
    let channel_binding = client_exporter(tls.get_ref().1);

    let session = viewer_handshake(
        &mut tls,
        Capabilities::VIEW | Capabilities::INPUT,
        Capabilities::VIEW,
        &channel_binding,
        &host_key,
        &viewer_key,
        1_000_000,
    )
    .await
    .unwrap();
    assert_eq!(session.capabilities, Capabilities::VIEW);

    let init_frame = read_frame(&mut tls).await.unwrap();
    assert_eq!(init_frame.kind, FrameKind::Rfb);
    let (init, _) = ServerMessage::decode(&init_frame.payload).unwrap();
    let ServerMessage::ServerInit(init) = init else {
        panic!("expected ServerInit");
    };
    assert_eq!((init.width, init.height), (64, 48));

    let update_frame = read_frame(&mut tls).await.unwrap();
    let (update, _) = ServerMessage::decode(&update_frame.payload).unwrap();
    let ServerMessage::FramebufferUpdate { rects } = update else {
        panic!("expected FramebufferUpdate");
    };
    assert_eq!(rects.len(), 1);
    let RectangleEncoding::Raw(pixels) = &rects[0].encoding else {
        panic!("expected raw rectangle");
    };

    let mut framebuffer = Framebuffer::new(64, 48).unwrap();
    framebuffer.apply_raw(0, 0, 64, 48, pixels).unwrap();
    let source = test_pattern(64, 48, 7);
    let offset = (10 * 64 + 10) * 4;
    let expected = u32::from_le_bytes([
        source[offset],
        source[offset + 1],
        source[offset + 2],
        source[offset + 3],
    ]);
    assert_eq!(framebuffer.pixel(10, 10), Some(expected));

    let host_session = host_task.await.unwrap();
    assert_eq!(host_session.transcript, session.transcript);
}

#[tokio::test]
async fn unknown_viewer_certificate_is_rejected_by_the_host() {
    let peers = test_peers();
    let impostor = CertifiedIdentity::generate("localhost").unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(
        server_config(&peers.host_tls, &peers.viewer_tls.cert_der).unwrap(),
    ));
    let connector = TlsConnector::from(Arc::new(
        client_config(&impostor, &peers.host_tls.cert_der).unwrap(),
    ));

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();

    let host_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        acceptor.accept(tcp).await
    });

    let tcp = TcpStream::connect(address).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    let result = connector.connect(server_name, tcp).await;
    let host_result = host_task.await.unwrap();

    assert!(host_result.is_err(), "host accepted an unenrolled viewer");
    if let Ok(mut tls) = result {
        // TLS 1.3 clients can finish their side before the server's alert
        // arrives. The first application read must still fail.
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(1), read_frame(&mut tls)).await;
        assert!(
            matches!(read, Ok(Err(_)) | Err(_)),
            "client sent application data after the host rejected it"
        );
    }
}

#[tokio::test]
async fn wrong_pinned_host_certificate_aborts_before_handshake() {
    let peers = test_peers();
    let impostor = CertifiedIdentity::generate("localhost").unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(
        server_config(&peers.host_tls, &peers.viewer_tls.cert_der).unwrap(),
    ));
    let connector = TlsConnector::from(Arc::new(
        client_config(&peers.viewer_tls, &impostor.cert_der).unwrap(),
    ));

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();

    let host_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        acceptor.accept(tcp).await
    });

    let tcp = TcpStream::connect(address).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    let result = connector.connect(server_name, tcp).await;

    assert!(result.is_err(), "client accepted an unenrolled host");
    assert!(host_task.await.unwrap().is_err());
}
