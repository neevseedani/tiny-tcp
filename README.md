# tiny-tcp

Userspace IPv4/TCP over an in-process virtual netdev: 3-way handshake, seq/ack, RTO retransmission, Reno congestion control, and orderly close.

## Design

The stack speaks real IPv4 + TCP wire formats (headers and checksums) but swaps packets through a `VirtualPair` instead of a kernel TUN by default. Each endpoint owns a `TcpStack`; a shared `VirtualClock` drives timers. The link can inject loss, reorder, and delay with a seeded LCG so tests are deterministic and need no root.

TCP state follows the usual machine (LISTEN / SYN_SENT / SYN_RCVD / ESTABLISHED / FIN_WAIT_* / CLOSE_WAIT / LAST_ACK / TIME_WAIT). Congestion control is Reno-lite: slow start and congestion avoidance on ACK, `ssthresh = flight/2` and `cwnd = MSS` on RTO, fast retransmit on three duplicate ACKs. MSS is 536 bytes.

Live TUN/TAP is out of scope for CI. Wiring the same `TcpStack::inject` / `take_outbound` path to a privileged TUN device is straightforward but requires root (or `CAP_NET_ADMIN`) and is not exercised here.

## Results

Measured with `cargo run --release --bin bench` on the virtual net (64 KiB payload, 5 ms one-way delay, fixed seeds). Goodput uses virtual time (bits / virtual ms = kbit/s).

Machine: Apple M4, macOS 26.6.2, aarch64.

| Loss rate | Virtual ms | Goodput (kbit/s) | Peak cwnd (bytes) |
|---|---:|---:|---:|
| 0.00 | 78 | 6721.64 | 34304 |
| 0.01 | 126 | 4161.02 | 26489 |
| 0.02 | 90 | 5825.42 | 45096 |
| 0.05 | 623 | 841.55 | 25151 |
| 0.10 | 2071 | 253.16 | 18036 |

Recovery overhead (5% loss minus lossless, 32 KiB): **72 ms** virtual. Raw log: `results/bench.txt`.

At higher loss, RTO backoff and Reno window cuts dominate; 1-2% loss still completes quickly because fast retransmit recovers many drops without a full timeout.

## Run

```
cargo test
cargo run --bin echo
cargo run --bin file_xfer -- 65536 0.02
cargo run --release --bin bench
```

CI runs `cargo fmt`, `clippy -D warnings`, `cargo test`, and the echo / file_xfer demos on Linux and macOS. All of that uses the virtual net only (no root).

On this Mac, if linking fails with `tapi error: malformed file`, build against the older SDK:

```
SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX26.sdk cargo test
```

## Layout

```
src/
  lib.rs           crate root
  clock.rs         virtual clock
  checksum.rs      IP/TCP checksums
  ip.rs            IPv4 header parse/encode
  tcp/             TCP segments, TCB, stack
  net/             virtual link + Endpoint/VirtualPair
  bin/echo.rs      echo demo
  bin/file_xfer.rs bulk transfer demo
  bin/bench.rs     goodput vs loss harness
tests/integration.rs
results/bench.txt
```
