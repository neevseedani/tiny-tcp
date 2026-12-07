//! File transfer goodput demo over the virtual net.
use std::net::{Ipv4Addr, SocketAddrV4};
use tiny_tcp::{LinkConfig, TcpState, VirtualPair};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let bytes: usize = args
        .get(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(64 * 1024);
    let loss: f64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0.0);

    let mut pair = VirtualPair::new(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        LinkConfig {
            loss_rate: loss,
            delay_ms: 5,
            seed: 42,
            ..LinkConfig::default()
        },
    );

    let listen = pair.b.listen(9000).expect("listen");
    let client = pair
        .a
        .connect(50_000, SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 9000))
        .expect("connect");

    assert!(
        pair.run_until(60_000, |p| {
            p.b.accept_pending(listen) && p.a.state(client) == Some(TcpState::Established)
        }),
        "handshake failed"
    );
    let server = pair.b.accept(listen).expect("accept");

    let payload: Vec<u8> = (0..bytes).map(|i| (i % 251) as u8).collect();
    pair.a.send(client, &payload).expect("send");

    let mut received = Vec::with_capacity(bytes);
    let start = pair.clock.now().0;
    let ok = pair.run_until(600_000, |p| {
        let mut buf = [0u8; 2048];
        while let Ok(n) = p.b.recv(server, &mut buf) {
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
            if received.len() >= bytes {
                return true;
            }
        }
        false
    });
    let elapsed = pair.clock.now().0.saturating_sub(start).max(1);

    assert!(
        ok,
        "transfer timed out at {} / {} bytes",
        received.len(),
        bytes
    );
    assert_eq!(&received[..bytes], &payload[..]);

    let goodput_kbps = (bytes as f64 * 8.0) / (elapsed as f64); // bits per ms = kbps
    println!(
        "transferred {bytes} bytes in {elapsed} ms virtual; loss={loss}; goodput={goodput_kbps:.2} kbit/s (virtual time)"
    );

    let _ = pair.a.close(client);
    let _ = pair.b.close(server);
    pair.run_for(2_000);
}
