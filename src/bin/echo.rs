//! In-process echo client/server over the virtual net (no root).
use std::net::{Ipv4Addr, SocketAddrV4};
use tiny_tcp::{LinkConfig, TcpState, VirtualPair};

fn main() {
    let mut pair = VirtualPair::new(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        LinkConfig {
            delay_ms: 2,
            ..LinkConfig::default()
        },
    );

    let listen = pair.b.listen(7).expect("listen");
    let client = pair
        .a
        .connect(40_000, SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 7))
        .expect("connect");

    assert!(pair.run_until(5_000, |p| {
        p.b.accept_pending(listen) && p.a.state(client) == Some(TcpState::Established)
    }));
    let server = pair.b.accept(listen).expect("accept");

    let msg = b"hello tiny-tcp";
    pair.a.send(client, msg).expect("send");

    let mut at_server = Vec::new();
    assert!(pair.run_until(5_000, |p| {
        let mut buf = [0u8; 64];
        if let Ok(n) = p.b.recv(server, &mut buf) {
            if n > 0 {
                at_server.extend_from_slice(&buf[..n]);
                let _ = p.b.send(server, &buf[..n]);
            }
        }
        at_server.len() >= msg.len()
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

    println!("echo ok: {}", String::from_utf8_lossy(msg));
    let _ = pair.a.close(client);
    let _ = pair.b.close(server);
    pair.run_for(1_000);
}
