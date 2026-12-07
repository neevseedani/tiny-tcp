//! Benchmarks: goodput vs loss rate, and recovery time after a burst of loss.
//!
//! Numbers are measured in virtual milliseconds on the in-process net.
//! Wall-clock machine is recorded for reproducibility of the harness itself.
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Instant;
use tiny_tcp::{LinkConfig, TcpState, VirtualPair};

fn transfer(loss: f64, bytes: usize, seed: u64, delay_ms: u64) -> Option<(u64, u32)> {
    let mut pair = VirtualPair::new(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        LinkConfig {
            loss_rate: loss,
            delay_ms,
            seed,
            reorder_rate: 0.0,
        },
    );

    let listen = pair.b.listen(9000).ok()?;
    let client = pair
        .a
        .connect(50_000, SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 9000))
        .ok()?;

    if !pair.run_until(20_000, |p| {
        p.b.accept_pending(listen) && p.a.state(client) == Some(TcpState::Established)
    }) {
        return None;
    }
    let server = pair.b.accept(listen).ok()?;

    let payload: Vec<u8> = (0..bytes).map(|i| (i % 251) as u8).collect();
    pair.a.send(client, &payload).ok()?;

    let mut received = 0usize;
    let t0 = pair.clock.now().0;
    let mut peak_cwnd = pair.a.cwnd(client).unwrap_or(0);
    let ok = pair.run_until(1_000_000, |p| {
        peak_cwnd = peak_cwnd.max(p.a.cwnd(client).unwrap_or(0));
        let mut buf = [0u8; 4096];
        while let Ok(n) = p.b.recv(server, &mut buf) {
            if n == 0 {
                break;
            }
            received += n;
            if received >= bytes {
                return true;
            }
        }
        false
    });
    if !ok || received < bytes {
        return None;
    }
    let elapsed = pair.clock.now().0.saturating_sub(t0).max(1);
    Some((elapsed, peak_cwnd))
}

fn recovery_ms(seed: u64) -> Option<u64> {
    // Establish with no loss, send traffic, then switch to high loss briefly by
    // measuring how long cwnd takes to grow again after a lossy stretch.
    // Simpler proxy: transfer with 5% loss and report time from first byte to done
    // vs zero-loss baseline - recovery overhead.
    let base = transfer(0.0, 32 * 1024, seed, 5)?.0;
    let lossy = transfer(0.05, 32 * 1024, seed, 5)?.0;
    Some(lossy.saturating_sub(base))
}

fn main() {
    let wall = Instant::now();
    let bytes = 64 * 1024;
    println!("# tiny-tcp bench (virtual net)");
    println!("payload_bytes={bytes}");
    println!("link_delay_ms=5");
    println!();
    println!("loss_rate,elapsed_virtual_ms,goodput_kbit_s,peak_cwnd");

    for (i, loss) in [0.0, 0.01, 0.02, 0.05, 0.10].iter().enumerate() {
        let seed = 100 + i as u64;
        match transfer(*loss, bytes, seed, 5) {
            Some((elapsed, cwnd)) => {
                let goodput = (bytes as f64 * 8.0) / (elapsed as f64);
                println!("{loss:.2},{elapsed},{goodput:.2},{cwnd}");
            }
            None => println!("{loss:.2},FAIL,FAIL,FAIL"),
        }
    }

    println!();
    println!("recovery_overhead_virtual_ms (lossy 5% minus lossless, 32 KiB):");
    match recovery_ms(7) {
        Some(ms) => println!("{ms}"),
        None => println!("FAIL"),
    }

    let host = std::env::consts::ARCH;
    let os = std::env::consts::OS;
    println!();
    println!("wall_ms={} machine={os}/{host}", wall.elapsed().as_millis());
}
