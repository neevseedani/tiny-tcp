use crate::clock::Instant;
use crate::tcp::packet::TcpFlags;
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddrV4};

pub const MSS: u32 = 536;
pub const DEFAULT_WINDOW: u16 = 65535;
pub const INITIAL_RTO_MS: u64 = 200;
pub const MIN_RTO_MS: u64 = 50;
pub const MAX_RTO_MS: u64 = 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynRcvd,
    Established,
    FinWait1,
    FinWait2,
    Closing,
    TimeWait,
    CloseWait,
    LastAck,
}

#[derive(Debug, Clone)]
pub struct SendSegment {
    pub seq: u32,
    pub data: Vec<u8>,
    pub flags: TcpFlags,
    pub sent_at: Instant,
    pub retries: u32,
}

#[derive(Debug)]
pub struct Tcb {
    pub state: TcpState,
    pub local: SocketAddrV4,
    pub remote: Option<SocketAddrV4>,
    pub irs: u32,
    /// Next seq number to send (SND.NXT).
    pub snd_nxt: u32,
    /// Oldest unacknowledged seq (SND.UNA).
    pub snd_una: u32,
    /// Next expected receive seq (RCV.NXT).
    pub rcv_nxt: u32,
    pub snd_wnd: u16,
    pub cwnd: u32,
    pub ssthresh: u32,
    pub rto_ms: u64,
    pub srtt_ms: Option<u64>,
    pub rttvar_ms: u64,
    pub dup_acks: u32,
    pub parent_listen: Option<u32>,
    pub send_q: VecDeque<u8>,
    pub unacked: VecDeque<SendSegment>,
    pub recv_q: VecDeque<u8>,
    pub out_of_order: Vec<(u32, Vec<u8>)>,
    pub fin_sent: bool,
    pub fin_seq: Option<u32>,
    pub closed_by_app: bool,
    pub timewait_deadline: Option<Instant>,
    pub accept_ready: VecDeque<u32>,
}

impl Tcb {
    pub fn new_closed(local: SocketAddrV4, iss: u32) -> Self {
        Self {
            state: TcpState::Closed,
            local,
            remote: None,
            irs: 0,
            snd_nxt: iss,
            snd_una: iss,
            rcv_nxt: 0,
            snd_wnd: DEFAULT_WINDOW,
            cwnd: MSS,
            ssthresh: 64 * 1024,
            rto_ms: INITIAL_RTO_MS,
            srtt_ms: None,
            rttvar_ms: INITIAL_RTO_MS / 2,
            dup_acks: 0,
            parent_listen: None,
            send_q: VecDeque::new(),
            unacked: VecDeque::new(),
            recv_q: VecDeque::new(),
            out_of_order: Vec::new(),
            fin_sent: false,
            fin_seq: None,
            closed_by_app: false,
            timewait_deadline: None,
            accept_ready: VecDeque::new(),
        }
    }

    pub fn flight_size(&self) -> u32 {
        self.snd_nxt.wrapping_sub(self.snd_una)
    }

    pub fn effective_wnd(&self) -> u32 {
        let rwnd = self.snd_wnd as u32;
        self.cwnd.min(rwnd)
    }

    pub fn update_rtt(&mut self, sample_ms: u64) {
        // Jacobson/Karels
        match self.srtt_ms {
            None => {
                self.srtt_ms = Some(sample_ms);
                self.rttvar_ms = sample_ms / 2;
            }
            Some(srtt) => {
                let abs = sample_ms.abs_diff(srtt);
                self.rttvar_ms = (3 * self.rttvar_ms + abs) / 4;
                self.srtt_ms = Some((7 * srtt + sample_ms) / 8);
            }
        }
        let srtt = self.srtt_ms.unwrap_or(INITIAL_RTO_MS);
        self.rto_ms = (srtt + 4 * self.rttvar_ms).clamp(MIN_RTO_MS, MAX_RTO_MS);
    }

    pub fn on_timeout_reno(&mut self) {
        self.ssthresh = (self.flight_size() / 2).max(2 * MSS);
        self.cwnd = MSS;
        self.dup_acks = 0;
        self.rto_ms = (self.rto_ms.saturating_mul(2)).min(MAX_RTO_MS);
    }

    pub fn on_fast_retransmit(&mut self) {
        self.ssthresh = (self.flight_size() / 2).max(2 * MSS);
        self.cwnd = self.ssthresh + 3 * MSS;
    }

    pub fn on_ack_increase_cwnd(&mut self, acked_bytes: u32) {
        if acked_bytes == 0 {
            return;
        }
        if self.cwnd < self.ssthresh {
            // Slow start: +1 MSS per ACK (approx per MSS acked).
            let segs = acked_bytes.div_ceil(MSS);
            self.cwnd = self.cwnd.saturating_add(segs * MSS);
        } else {
            // Congestion avoidance: roughly MSS^2 / cwnd per ACK of MSS.
            let segs = acked_bytes.div_ceil(MSS);
            for _ in 0..segs {
                self.cwnd = self.cwnd.saturating_add((MSS * MSS) / self.cwnd.max(1));
            }
        }
    }

    pub fn local_ip(&self) -> Ipv4Addr {
        *self.local.ip()
    }
}
