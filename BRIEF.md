# tiny-tcp brief

Userspace TCP over a TUN device: handshake, retransmit, congestion control.

## Scope
- TUN/TAP (or a userspace loopback netdev) plus a minimal IPv4/TCP stack in Rust: 3-way handshake, sequence/ack, retransmission timer, Reno or CUBIC-lite congestion window, orderly close.
- Demo apps: echo client/server through the stack; file transfer throughput.
- Deterministic tests with a virtual clock and injected loss/reorder (no root required for unit tests). Live TUN path may need privileges - document clearly; CI uses the virtual net only.
- Benchmarks from real runs: goodput vs loss rate, RTT recovery time. Machine noted.

## Done when
Virtual-net tests + CI on Linux and macOS; README with design notes, results table from real runs, how to run, layout. No invented numbers. Do not require rented hardware.
