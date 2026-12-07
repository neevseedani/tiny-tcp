use std::net::{Ipv4Addr, SocketAddrV4};
use tiny_tcp::{LinkConfig, TcpState, VirtualPair};

fn handshake(pair: &mut VirtualPair, port: u16) -> (u32, u32, u32) {
    let listen = pair.b.listen(port).unwrap();
    let client = pair
        .a
        .connect(
            40_000 + port,
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), port),
        )
        .unwrap();
    assert!(
        pair.run_until(5_000, |p| {
            p.b.accept_pending(listen) && p.a.state(client) == Some(TcpState::Established)
        }),
        "handshake timed out"
    );
    let server = pair.b.accept(listen).unwrap();
    assert_eq!(pair.b.state(server), Some(TcpState::Established));
    (listen, client, server)
}

#[test]
fn three_way_handshake() {
    let mut pair =
        VirtualPair::with_default(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
    let (_l, c, s) = handshake(&mut pair, 7);
    assert_eq!(pair.a.state(c), Some(TcpState::Established));
    assert_eq!(pair.b.state(s), Some(TcpState::Established));
}

#[test]
fn echo_roundtrip() {
    let mut pair = VirtualPair::new(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        LinkConfig {
            delay_ms: 2,
            ..Default::default()
        },
    );
    let (_l, client, server) = handshake(&mut pair, 7);
    let msg = b"abcdefghijklmnopqrstuvwxyz";
    pair.a.send(client, msg).unwrap();

    let mut got = Vec::new();
    assert!(pair.run_until(5_000, |p| {
        let mut buf = [0u8; 64];
        if let Ok(n) = p.b.recv(server, &mut buf) {
            if n > 0 {
                got.extend_from_slice(&buf[..n]);
                p.b.send(server, &buf[..n]).unwrap();
            }
        }
        got.len() >= msg.len()
    }));

    let mut echo = Vec::new();
    assert!(pair.run_until(5_000, |p| {
        let mut buf = [0u8; 64];
        if let Ok(n) = p.a.recv(client, &mut buf) {
            echo.extend_from_slice(&buf[..n]);
        }
        echo.len() >= msg.len()
    }));
    assert_eq!(&echo[..msg.len()], msg);
}

#[test]
fn retransmit_under_loss() {
    let mut pair = VirtualPair::new(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        LinkConfig {
            loss_rate: 0.2,
            delay_ms: 5,
            seed: 99,
            reorder_rate: 0.0,
        },
    );
    let (_l, client, server) = handshake(&mut pair, 80);
    let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    pair.a.send(client, &payload).unwrap();

    let mut received = Vec::new();
    assert!(
        pair.run_until(200_000, |p| {
            let mut buf = [0u8; 1024];
            while let Ok(n) = p.b.recv(server, &mut buf) {
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            received.len() >= payload.len()
        }),
        "lossy transfer failed at {} bytes",
        received.len()
    );
    assert_eq!(&received[..payload.len()], &payload[..]);
}

#[test]
fn reorder_delivery() {
    let mut pair = VirtualPair::new(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        LinkConfig {
            loss_rate: 0.0,
            reorder_rate: 0.4,
            delay_ms: 3,
            seed: 1234,
        },
    );
    let (_l, client, server) = handshake(&mut pair, 81);
    let payload: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
    pair.a.send(client, &payload).unwrap();

    let mut received = Vec::new();
    assert!(pair.run_until(50_000, |p| {
        let mut buf = [0u8; 1024];
        while let Ok(n) = p.b.recv(server, &mut buf) {
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }
        received.len() >= payload.len()
    }));
    assert_eq!(&received[..payload.len()], &payload[..]);
}

#[test]
fn orderly_close() {
    let mut pair = VirtualPair::new(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        LinkConfig {
            delay_ms: 2,
            ..Default::default()
        },
    );
    let (_l, client, server) = handshake(&mut pair, 82);
    pair.a.send(client, b"bye").unwrap();
    let mut got = [0u8; 8];
    assert!(pair.run_until(5_000, |p| p.b.recv(server, &mut got).unwrap_or(0) >= 3));

    pair.a.close(client).unwrap();
    // Server should see EOF (CloseWait) and then close.
    assert!(pair.run_until(5_000, |p| {
        matches!(
            p.b.state(server),
            Some(TcpState::CloseWait) | Some(TcpState::LastAck) | Some(TcpState::Closed) | None
        )
    }));
    let _ = pair.b.close(server);
    pair.run_for(2_000);
}

#[test]
fn reno_cwnd_grows_without_loss() {
    let mut pair = VirtualPair::new(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        LinkConfig {
            delay_ms: 5,
            ..Default::default()
        },
    );
    let (_l, client, server) = handshake(&mut pair, 83);
    let start_cwnd = pair.a.cwnd(client).unwrap();
    let payload = vec![0u8; 16 * 1024];
    pair.a.send(client, &payload).unwrap();
    let mut received = 0usize;
    let mut peak = start_cwnd;
    assert!(pair.run_until(100_000, |p| {
        peak = peak.max(p.a.cwnd(client).unwrap_or(0));
        let mut buf = [0u8; 2048];
        while let Ok(n) = p.b.recv(server, &mut buf) {
            if n == 0 {
                break;
            }
            received += n;
        }
        received >= payload.len()
    }));
    assert!(
        peak > start_cwnd,
        "expected cwnd growth: start={start_cwnd} peak={peak}"
    );
}
