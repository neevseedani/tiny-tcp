use crate::clock::VirtualClock;
use crate::tcp::{SocketId, TcpError, TcpStack, TcpState};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddrV4};

/// Deterministic LCG for loss/reorder without external deps.
#[derive(Clone, Debug)]
pub struct Lcg {
    state: u64,
}

impl Lcg {
    pub fn new(seed: u64) -> Self {
        Self {
            state: seed | 1, // avoid zero lock
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        // Numerical Recipes LCG
        self.state = self.state.wrapping_mul(6364136223846793005).wrapping_add(1);
        self.state
    }

    pub fn chance(&mut self, p: f64) -> bool {
        if p <= 0.0 {
            return false;
        }
        if p >= 1.0 {
            return true;
        }
        let v = (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64);
        v < p
    }
}

#[derive(Clone, Debug)]
pub struct LinkConfig {
    pub loss_rate: f64,
    pub reorder_rate: f64,
    pub delay_ms: u64,
    pub seed: u64,
}

impl Default for LinkConfig {
    fn default() -> Self {
        Self {
            loss_rate: 0.0,
            reorder_rate: 0.0,
            delay_ms: 1,
            seed: 1,
        }
    }
}

struct Pending {
    deliver_at: u64,
    bytes: Vec<u8>,
}

/// Bidirectional virtual link with optional loss, reorder, and delay.
pub struct VirtualLink {
    cfg: LinkConfig,
    rng: Lcg,
    a_to_b: VecDeque<Pending>,
    b_to_a: VecDeque<Pending>,
    clock: VirtualClock,
}

impl VirtualLink {
    pub fn new(clock: VirtualClock, cfg: LinkConfig) -> Self {
        let rng = Lcg::new(cfg.seed);
        Self {
            cfg,
            rng,
            a_to_b: VecDeque::new(),
            b_to_a: VecDeque::new(),
            clock,
        }
    }

    fn enqueue(&mut self, to_b: bool, frame: Vec<u8>) {
        if self.rng.chance(self.cfg.loss_rate) {
            return;
        }
        let now = self.clock.now().0;
        let mut deliver_at = now.saturating_add(self.cfg.delay_ms);
        let queue = if to_b {
            &mut self.a_to_b
        } else {
            &mut self.b_to_a
        };
        if self.rng.chance(self.cfg.reorder_rate) && !queue.is_empty() {
            // Deliver slightly after the current head to swap order.
            if let Some(front) = queue.front() {
                deliver_at = front.deliver_at.saturating_add(1);
            }
        }
        queue.push_back(Pending {
            deliver_at,
            bytes: frame,
        });
    }

    fn drain(&mut self, to_b: bool) -> Vec<Vec<u8>> {
        let now = self.clock.now().0;
        let queue = if to_b {
            &mut self.a_to_b
        } else {
            &mut self.b_to_a
        };
        let mut out = Vec::new();
        while let Some(front) = queue.front() {
            if front.deliver_at > now {
                break;
            }
            out.push(queue.pop_front().unwrap().bytes);
        }
        out
    }
}

pub struct Endpoint {
    pub stack: TcpStack,
}

impl Endpoint {
    pub fn new(addr: Ipv4Addr, clock: VirtualClock) -> Self {
        Self {
            stack: TcpStack::new(addr, clock),
        }
    }

    pub fn listen(&mut self, port: u16) -> Result<SocketId, TcpError> {
        self.stack.listen(port)
    }

    pub fn connect(&mut self, local_port: u16, remote: SocketAddrV4) -> Result<SocketId, TcpError> {
        self.stack.connect(local_port, remote)
    }

    pub fn accept(&mut self, listen_id: SocketId) -> Result<SocketId, TcpError> {
        self.stack.accept(listen_id)
    }

    pub fn accept_pending(&self, listen_id: SocketId) -> bool {
        self.stack.accept_pending(listen_id)
    }

    pub fn send(&mut self, id: SocketId, data: &[u8]) -> Result<usize, TcpError> {
        self.stack.send(id, data)
    }

    pub fn recv(&mut self, id: SocketId, buf: &mut [u8]) -> Result<usize, TcpError> {
        self.stack.recv(id, buf)
    }

    pub fn close(&mut self, id: SocketId) -> Result<(), TcpError> {
        self.stack.close(id)
    }

    pub fn state(&self, id: SocketId) -> Option<TcpState> {
        self.stack.state(id)
    }

    pub fn cwnd(&self, id: SocketId) -> Option<u32> {
        self.stack.cwnd(id)
    }
}

/// Two endpoints joined by a virtual link, sharing one clock.
pub struct VirtualPair {
    pub clock: VirtualClock,
    pub a: Endpoint,
    pub b: Endpoint,
    link: VirtualLink,
}

impl VirtualPair {
    pub fn new(addr_a: Ipv4Addr, addr_b: Ipv4Addr, cfg: LinkConfig) -> Self {
        let clock = VirtualClock::new();
        let a = Endpoint::new(addr_a, clock.clone());
        let b = Endpoint::new(addr_b, clock.clone());
        let link = VirtualLink::new(clock.clone(), cfg);
        Self { clock, a, b, link }
    }

    pub fn with_default(addr_a: Ipv4Addr, addr_b: Ipv4Addr) -> Self {
        Self::new(addr_a, addr_b, LinkConfig::default())
    }

    /// Poll both stacks and exchange packets once.
    pub fn step(&mut self) {
        self.a.stack.poll();
        self.b.stack.poll();
        for frame in self.a.stack.take_outbound() {
            self.link.enqueue(true, frame);
        }
        for frame in self.b.stack.take_outbound() {
            self.link.enqueue(false, frame);
        }
        for frame in self.link.drain(true) {
            self.b.stack.inject(&frame);
        }
        for frame in self.link.drain(false) {
            self.a.stack.inject(&frame);
        }
    }

    /// Advance virtual time by `ms` in 1 ms ticks, stepping each tick.
    pub fn run_for(&mut self, ms: u64) {
        for _ in 0..ms {
            self.clock.advance(1);
            self.step();
        }
    }

    /// Drive until `pred` is true or `max_ms` elapses.
    pub fn run_until<F: FnMut(&mut Self) -> bool>(&mut self, max_ms: u64, mut pred: F) -> bool {
        for _ in 0..max_ms {
            if pred(self) {
                return true;
            }
            self.clock.advance(1);
            self.step();
        }
        pred(self)
    }
}
