use crate::clock::{Instant, VirtualClock};
use crate::ip::{Ipv4Packet, IP_PROTO_TCP};
use crate::tcp::packet::{TcpFlags, TcpSegment};
use crate::tcp::tcb::{Tcb, TcpState, DEFAULT_WINDOW, MSS};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};

pub type SocketId = u32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpError {
    InvalidState,
    WouldBlock,
    ConnReset,
    NoSocket,
    AddrInUse,
}

pub struct TcpStack {
    addr: Ipv4Addr,
    clock: VirtualClock,
    next_id: SocketId,
    next_iss: u32,
    next_ip_id: u16,
    sockets: HashMap<SocketId, Tcb>,
    /// (local_port, remote) -> socket id for established/half-open demux.
    by_tuple: HashMap<(u16, SocketAddrV4), SocketId>,
    /// local_port -> listening socket
    listeners: HashMap<u16, SocketId>,
    outbound: Vec<Vec<u8>>,
}

impl TcpStack {
    pub fn new(addr: Ipv4Addr, clock: VirtualClock) -> Self {
        Self {
            addr,
            clock,
            next_id: 1,
            next_iss: 1_000,
            next_ip_id: 1,
            sockets: HashMap::new(),
            by_tuple: HashMap::new(),
            listeners: HashMap::new(),
            outbound: Vec::new(),
        }
    }

    pub fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    pub fn clock(&self) -> &VirtualClock {
        &self.clock
    }

    pub fn state(&self, id: SocketId) -> Option<TcpState> {
        self.sockets.get(&id).map(|t| t.state)
    }

    pub fn cwnd(&self, id: SocketId) -> Option<u32> {
        self.sockets.get(&id).map(|t| t.cwnd)
    }

    pub fn listen(&mut self, port: u16) -> Result<SocketId, TcpError> {
        if self.listeners.contains_key(&port) {
            return Err(TcpError::AddrInUse);
        }
        let id = self.alloc_id();
        let iss = self.alloc_iss();
        let local = SocketAddrV4::new(self.addr, port);
        let mut tcb = Tcb::new_closed(local, iss);
        tcb.state = TcpState::Listen;
        self.sockets.insert(id, tcb);
        self.listeners.insert(port, id);
        Ok(id)
    }

    pub fn connect(&mut self, local_port: u16, remote: SocketAddrV4) -> Result<SocketId, TcpError> {
        let key = (local_port, remote);
        if self.by_tuple.contains_key(&key) {
            return Err(TcpError::AddrInUse);
        }
        let id = self.alloc_id();
        let iss = self.alloc_iss();
        let local = SocketAddrV4::new(self.addr, local_port);
        let mut tcb = Tcb::new_closed(local, iss);
        tcb.remote = Some(remote);
        tcb.state = TcpState::SynSent;
        tcb.snd_una = iss;
        tcb.snd_nxt = iss.wrapping_add(1);
        let syn = TcpSegment {
            src_port: local_port,
            dst_port: remote.port(),
            seq: iss,
            ack: 0,
            flags: TcpFlags::SYN,
            window: DEFAULT_WINDOW,
            payload: Vec::new(),
        };
        let now = self.clock.now();
        tcb.unacked.push_back(crate::tcp::tcb::SendSegment {
            seq: iss,
            data: Vec::new(),
            flags: TcpFlags::SYN,
            sent_at: now,
            retries: 0,
        });
        self.emit_segment(&tcb, &syn);
        self.sockets.insert(id, tcb);
        self.by_tuple.insert(key, id);
        Ok(id)
    }

    pub fn accept(&mut self, listen_id: SocketId) -> Result<SocketId, TcpError> {
        let child = {
            let tcb = self.sockets.get_mut(&listen_id).ok_or(TcpError::NoSocket)?;
            if tcb.state != TcpState::Listen {
                return Err(TcpError::InvalidState);
            }
            tcb.accept_ready.pop_front()
        };
        child.ok_or(TcpError::WouldBlock)
    }

    pub fn accept_pending(&self, listen_id: SocketId) -> bool {
        self.sockets
            .get(&listen_id)
            .map(|t| !t.accept_ready.is_empty())
            .unwrap_or(false)
    }

    pub fn send(&mut self, id: SocketId, data: &[u8]) -> Result<usize, TcpError> {
        let tcb = self.sockets.get_mut(&id).ok_or(TcpError::NoSocket)?;
        match tcb.state {
            TcpState::Established | TcpState::CloseWait => {}
            _ => return Err(TcpError::InvalidState),
        }
        tcb.send_q.extend(data.iter().copied());
        Ok(data.len())
    }

    pub fn recv(&mut self, id: SocketId, buf: &mut [u8]) -> Result<usize, TcpError> {
        let tcb = self.sockets.get_mut(&id).ok_or(TcpError::NoSocket)?;
        if buf.is_empty() {
            return Ok(0);
        }
        if tcb.recv_q.is_empty() {
            return match tcb.state {
                TcpState::CloseWait | TcpState::Closed | TcpState::LastAck | TcpState::TimeWait => {
                    Ok(0)
                }
                _ => Err(TcpError::WouldBlock),
            };
        }
        let n = buf.len().min(tcb.recv_q.len());
        for slot in buf.iter_mut().take(n) {
            *slot = tcb.recv_q.pop_front().unwrap();
        }
        Ok(n)
    }

    pub fn close(&mut self, id: SocketId) -> Result<(), TcpError> {
        let now = self.clock.now();
        let mut drop_listen: Option<u16> = None;
        let mut drop_tuple: Option<(u16, SocketAddrV4)> = None;
        let mut send_fin = false;
        {
            let tcb = self.sockets.get_mut(&id).ok_or(TcpError::NoSocket)?;
            tcb.closed_by_app = true;
            match tcb.state {
                TcpState::Listen => {
                    tcb.state = TcpState::Closed;
                    drop_listen = Some(tcb.local.port());
                }
                TcpState::SynSent => {
                    tcb.state = TcpState::Closed;
                    if let Some(r) = tcb.remote {
                        drop_tuple = Some((tcb.local.port(), r));
                    }
                }
                TcpState::Established => {
                    tcb.state = TcpState::FinWait1;
                    send_fin = true;
                }
                TcpState::CloseWait => {
                    tcb.state = TcpState::LastAck;
                    send_fin = true;
                }
                _ => {}
            }
        }
        if let Some(p) = drop_listen {
            self.listeners.remove(&p);
        }
        if let Some(k) = drop_tuple {
            self.by_tuple.remove(&k);
        }
        if send_fin {
            self.maybe_send_fin(id, now);
        }
        Ok(())
    }

    pub fn take_outbound(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.outbound)
    }

    /// Inject a raw IPv4 packet.
    pub fn inject(&mut self, frame: &[u8]) {
        let Some(ip) = Ipv4Packet::parse(frame) else {
            return;
        };
        if ip.dst != self.addr || ip.proto != IP_PROTO_TCP {
            return;
        }
        let Some(seg) = TcpSegment::parse(&ip.payload) else {
            return;
        };
        self.handle_segment(ip.src, seg);
    }

    /// Advance timers, fill congestion window, emit data/retransmits.
    pub fn poll(&mut self) {
        let now = self.clock.now();
        let ids: Vec<SocketId> = self.sockets.keys().copied().collect();
        for id in ids {
            self.retransmit_if_needed(id, now);
            self.fill_window(id, now);
            self.maybe_send_fin(id, now);
            self.expire_timewait(id, now);
        }
    }

    fn alloc_id(&mut self) -> SocketId {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }

    fn alloc_iss(&mut self) -> u32 {
        let iss = self.next_iss;
        self.next_iss = self.next_iss.wrapping_add(10_000);
        iss
    }

    fn emit_segment(&mut self, tcb: &Tcb, seg: &TcpSegment) {
        let remote = match tcb.remote {
            Some(r) => r,
            None => return,
        };
        let tcp_bytes = seg.encode(tcb.local_ip(), *remote.ip());
        let ip = Ipv4Packet {
            src: tcb.local_ip(),
            dst: *remote.ip(),
            proto: IP_PROTO_TCP,
            ttl: 64,
            ident: self.next_ip_id,
            payload: tcp_bytes,
        };
        self.next_ip_id = self.next_ip_id.wrapping_add(1);
        self.outbound.push(ip.encode());
    }

    fn emit_for_id(&mut self, id: SocketId, seg: TcpSegment) {
        let Some(tcb) = self.sockets.get(&id) else {
            return;
        };
        // Clone remote/local for emit without holding borrow across mut.
        let local_ip = tcb.local_ip();
        let remote = match tcb.remote {
            Some(r) => r,
            None => return,
        };
        let tcp_bytes = seg.encode(local_ip, *remote.ip());
        let ip = Ipv4Packet {
            src: local_ip,
            dst: *remote.ip(),
            proto: IP_PROTO_TCP,
            ttl: 64,
            ident: self.next_ip_id,
            payload: tcp_bytes,
        };
        self.next_ip_id = self.next_ip_id.wrapping_add(1);
        self.outbound.push(ip.encode());
    }

    fn handle_segment(&mut self, src_ip: Ipv4Addr, seg: TcpSegment) {
        let remote = SocketAddrV4::new(src_ip, seg.src_port);
        let local_port = seg.dst_port;

        // Exact tuple match first.
        if let Some(&id) = self.by_tuple.get(&(local_port, remote)) {
            self.input_on_socket(id, seg);
            return;
        }

        // SYN to a listener.
        if seg.flags.contains(TcpFlags::SYN) && !seg.flags.contains(TcpFlags::ACK) {
            if let Some(&listen_id) = self.listeners.get(&local_port) {
                self.accept_syn(listen_id, remote, seg);
            }
        }
    }

    fn accept_syn(&mut self, listen_id: SocketId, remote: SocketAddrV4, seg: TcpSegment) {
        let iss = self.alloc_iss();
        let child_id = self.alloc_id();
        let local_port = {
            let listener = match self.sockets.get(&listen_id) {
                Some(l) => l,
                None => return,
            };
            listener.local.port()
        };
        let local = SocketAddrV4::new(self.addr, local_port);
        let mut tcb = Tcb::new_closed(local, iss);
        tcb.remote = Some(remote);
        tcb.parent_listen = Some(listen_id);
        tcb.state = TcpState::SynRcvd;
        tcb.irs = seg.seq;
        tcb.rcv_nxt = seg.seq.wrapping_add(1);
        tcb.snd_una = iss;
        tcb.snd_nxt = iss.wrapping_add(1);

        let synack = TcpSegment {
            src_port: local_port,
            dst_port: remote.port(),
            seq: iss,
            ack: tcb.rcv_nxt,
            flags: TcpFlags::SYN.union(TcpFlags::ACK),
            window: DEFAULT_WINDOW,
            payload: Vec::new(),
        };
        let now = self.clock.now();
        tcb.unacked.push_back(crate::tcp::tcb::SendSegment {
            seq: iss,
            data: Vec::new(),
            flags: TcpFlags::SYN.union(TcpFlags::ACK),
            sent_at: now,
            retries: 0,
        });
        self.emit_segment(&tcb, &synack);
        self.by_tuple.insert((local_port, remote), child_id);
        self.sockets.insert(child_id, tcb);
    }

    fn input_on_socket(&mut self, id: SocketId, seg: TcpSegment) {
        let now = self.clock.now();
        let mut become_established = false;
        let mut notify_parent: Option<SocketId> = None;
        let mut send_ack = false;
        let mut reset = false;

        {
            let tcb = match self.sockets.get_mut(&id) {
                Some(t) => t,
                None => return,
            };

            if seg.flags.contains(TcpFlags::RST) {
                tcb.state = TcpState::Closed;
                reset = true;
            } else {
                match tcb.state {
                    TcpState::SynSent => {
                        if seg.flags.contains(TcpFlags::SYN) && seg.flags.contains(TcpFlags::ACK) {
                            if seg.ack == tcb.snd_nxt {
                                tcb.irs = seg.seq;
                                tcb.rcv_nxt = seg.seq.wrapping_add(1);
                                tcb.snd_una = seg.ack;
                                tcb.snd_wnd = seg.window;
                                tcb.unacked.clear();
                                tcb.state = TcpState::Established;
                                become_established = true;
                                send_ack = true;
                            }
                        } else if seg.flags.contains(TcpFlags::SYN) {
                            // Simultaneous open (rare): treat as syn-received.
                            tcb.irs = seg.seq;
                            tcb.rcv_nxt = seg.seq.wrapping_add(1);
                            tcb.state = TcpState::SynRcvd;
                            send_ack = true;
                        }
                    }
                    TcpState::SynRcvd => {
                        if seg.flags.contains(TcpFlags::SYN) && !seg.flags.contains(TcpFlags::ACK) {
                            // Client retransmitted SYN; refresh SYN-ACK timer.
                            if let Some(front) = tcb.unacked.front_mut() {
                                front.sent_at = Instant(0);
                            }
                        } else if seg.flags.contains(TcpFlags::ACK) && seg.ack == tcb.snd_nxt {
                            tcb.snd_una = seg.ack;
                            tcb.unacked.clear();
                            tcb.state = TcpState::Established;
                            become_established = true;
                            notify_parent = tcb.parent_listen;
                            process_data_and_fin(tcb, &seg, now, &mut send_ack);
                        }
                    }
                    TcpState::Established
                    | TcpState::FinWait1
                    | TcpState::FinWait2
                    | TcpState::Closing
                    | TcpState::CloseWait
                    | TcpState::LastAck => {
                        // Retransmitted SYN-ACK after our handshake ACK was lost.
                        if tcb.state == TcpState::Established
                            && seg.flags.contains(TcpFlags::SYN)
                            && seg.flags.contains(TcpFlags::ACK)
                        {
                            send_ack = true;
                        }
                        process_ack(tcb, &seg, now);
                        process_data_and_fin(tcb, &seg, now, &mut send_ack);
                    }
                    TcpState::TimeWait if seg.flags.contains(TcpFlags::FIN) => {
                        send_ack = true;
                        tcb.timewait_deadline =
                            Some(Instant(now.0.saturating_add(2 * tcb.rto_ms.max(200))));
                    }
                    _ => {}
                }
            }
        }

        if reset {
            self.cleanup_socket(id);
            return;
        }

        if let Some(parent) = notify_parent {
            if let Some(p) = self.sockets.get_mut(&parent) {
                p.accept_ready.push_back(id);
            }
        }

        if become_established && send_ack {
            self.send_pure_ack(id);
            send_ack = false;
        }
        if send_ack {
            self.send_pure_ack(id);
        }

        // Try to send queued data after ACK advances window.
        self.fill_window(id, now);
        if self
            .sockets
            .get(&id)
            .map(|t| t.closed_by_app && !t.fin_sent)
            .unwrap_or(false)
        {
            self.maybe_send_fin(id, now);
        }
        let _ = become_established;
    }

    fn send_pure_ack(&mut self, id: SocketId) {
        let seg = {
            let tcb = match self.sockets.get(&id) {
                Some(t) => t,
                None => return,
            };
            let remote = match tcb.remote {
                Some(r) => r,
                None => return,
            };
            TcpSegment {
                src_port: tcb.local.port(),
                dst_port: remote.port(),
                seq: tcb.snd_nxt,
                ack: tcb.rcv_nxt,
                flags: TcpFlags::ACK,
                window: DEFAULT_WINDOW,
                payload: Vec::new(),
            }
        };
        self.emit_for_id(id, seg);
    }

    fn fill_window(&mut self, id: SocketId, now: Instant) {
        loop {
            let (seg, send_seg) = {
                let tcb = match self.sockets.get_mut(&id) {
                    Some(t) => t,
                    None => return,
                };
                match tcb.state {
                    TcpState::Established
                    | TcpState::CloseWait
                    | TcpState::FinWait1
                    | TcpState::FinWait2 => {}
                    _ => return,
                }
                if tcb.send_q.is_empty() {
                    return;
                }
                let remaining_wnd = tcb.effective_wnd().saturating_sub(tcb.flight_size());
                if remaining_wnd == 0 {
                    return;
                }
                let n = (remaining_wnd as usize)
                    .min(MSS as usize)
                    .min(tcb.send_q.len());
                if n == 0 {
                    return;
                }
                let mut data = Vec::with_capacity(n);
                for _ in 0..n {
                    data.push(tcb.send_q.pop_front().unwrap());
                }
                let seq = tcb.snd_nxt;
                tcb.snd_nxt = tcb.snd_nxt.wrapping_add(n as u32);
                let remote = tcb.remote.unwrap();
                let seg = TcpSegment {
                    src_port: tcb.local.port(),
                    dst_port: remote.port(),
                    seq,
                    ack: tcb.rcv_nxt,
                    flags: TcpFlags::ACK.union(TcpFlags::PSH),
                    window: DEFAULT_WINDOW,
                    payload: data.clone(),
                };
                let send_seg = crate::tcp::tcb::SendSegment {
                    seq,
                    data,
                    flags: TcpFlags::ACK.union(TcpFlags::PSH),
                    sent_at: now,
                    retries: 0,
                };
                tcb.unacked.push_back(send_seg);
                (seg, true)
            };
            if send_seg {
                self.emit_for_id(id, seg);
            } else {
                break;
            }
        }
    }

    fn maybe_send_fin(&mut self, id: SocketId, now: Instant) {
        let seg = {
            let tcb = match self.sockets.get_mut(&id) {
                Some(t) => t,
                None => return,
            };
            // Orderly close: wait until the send queue is empty, then emit FIN.
            if tcb.fin_sent || !tcb.send_q.is_empty() {
                return;
            }
            match tcb.state {
                TcpState::FinWait1 | TcpState::LastAck => {}
                _ => return,
            }
            let remote = match tcb.remote {
                Some(r) => r,
                None => return,
            };
            let seq = tcb.snd_nxt;
            tcb.snd_nxt = tcb.snd_nxt.wrapping_add(1);
            tcb.fin_sent = true;
            tcb.fin_seq = Some(seq);
            let seg = TcpSegment {
                src_port: tcb.local.port(),
                dst_port: remote.port(),
                seq,
                ack: tcb.rcv_nxt,
                flags: TcpFlags::FIN.union(TcpFlags::ACK),
                window: DEFAULT_WINDOW,
                payload: Vec::new(),
            };
            tcb.unacked.push_back(crate::tcp::tcb::SendSegment {
                seq,
                data: Vec::new(),
                flags: TcpFlags::FIN.union(TcpFlags::ACK),
                sent_at: now,
                retries: 0,
            });
            seg
        };
        self.emit_for_id(id, seg);
    }

    fn retransmit_if_needed(&mut self, id: SocketId, now: Instant) {
        let seg = {
            let tcb = match self.sockets.get_mut(&id) {
                Some(t) => t,
                None => return,
            };
            let (fast, elapsed) = match tcb.unacked.front() {
                Some(f) => (f.sent_at.0 == 0, now.saturating_duration_since(f.sent_at)),
                None => return,
            };
            if !fast && elapsed < tcb.rto_ms {
                return;
            }
            if !fast {
                tcb.on_timeout_reno();
            }
            let remote = match tcb.remote {
                Some(r) => r,
                None => return,
            };
            let rcv_nxt = tcb.rcv_nxt;
            let local_port = tcb.local.port();
            let front = tcb.unacked.front_mut().unwrap();
            front.retries = front.retries.saturating_add(1);
            front.sent_at = now;
            TcpSegment {
                src_port: local_port,
                dst_port: remote.port(),
                seq: front.seq,
                ack: rcv_nxt,
                flags: front.flags,
                window: DEFAULT_WINDOW,
                payload: front.data.clone(),
            }
        };
        self.emit_for_id(id, seg);
    }

    fn expire_timewait(&mut self, id: SocketId, now: Instant) {
        let done = {
            let tcb = match self.sockets.get(&id) {
                Some(t) => t,
                None => return,
            };
            tcb.state == TcpState::TimeWait
                && tcb.timewait_deadline.map(|d| now.0 >= d.0).unwrap_or(false)
        };
        if done {
            if let Some(tcb) = self.sockets.get_mut(&id) {
                tcb.state = TcpState::Closed;
            }
            self.cleanup_socket(id);
        }
        // Also clean fully closed.
        let closed = self
            .sockets
            .get(&id)
            .map(|t| t.state == TcpState::Closed)
            .unwrap_or(false);
        if closed {
            self.cleanup_socket(id);
        }
    }

    fn cleanup_socket(&mut self, id: SocketId) {
        if let Some(tcb) = self.sockets.remove(&id) {
            self.listeners.remove(&tcb.local.port());
            if let Some(r) = tcb.remote {
                self.by_tuple.remove(&(tcb.local.port(), r));
            }
        }
    }
}

fn process_ack(tcb: &mut Tcb, seg: &TcpSegment, now: Instant) {
    if !seg.flags.contains(TcpFlags::ACK) {
        return;
    }
    let ack = seg.ack;
    if ack == tcb.snd_una {
        if !seg.payload.is_empty() || seg.flags.contains(TcpFlags::FIN) {
            // piggybacked ACK
        } else if tcb.flight_size() > 0 {
            tcb.dup_acks += 1;
            if tcb.dup_acks == 3 {
                tcb.on_fast_retransmit();
                if let Some(front) = tcb.unacked.front_mut() {
                    front.sent_at = Instant(0);
                }
            } else if tcb.dup_acks > 3 {
                tcb.cwnd = tcb.cwnd.saturating_add(MSS);
            }
        }
        return;
    }

    if wrapping_lt(ack, tcb.snd_una) || wrapping_gt(ack, tcb.snd_nxt) {
        return;
    }

    let acked = ack.wrapping_sub(tcb.snd_una);
    tcb.dup_acks = 0;
    tcb.snd_wnd = seg.window;

    if let Some(front) = tcb.unacked.front() {
        if front.retries == 0 && wrapping_leq(front.seq.wrapping_add(seg_data_len(front)), ack) {
            let sample = now.saturating_duration_since(front.sent_at);
            if sample > 0 {
                tcb.update_rtt(sample);
            }
        }
    }

    while let Some(front) = tcb.unacked.front() {
        let end = front.seq.wrapping_add(seg_data_len(front));
        if wrapping_leq(end, ack) {
            tcb.unacked.pop_front();
        } else {
            break;
        }
    }
    tcb.snd_una = ack;
    tcb.on_ack_increase_cwnd(acked);

    let fin_acked = tcb
        .fin_sent
        .then_some(tcb.fin_seq)
        .flatten()
        .map(|f| wrapping_leq(f.wrapping_add(1), ack))
        .unwrap_or(false);
    match tcb.state {
        TcpState::FinWait1 if fin_acked => tcb.state = TcpState::FinWait2,
        TcpState::Closing if fin_acked => {
            tcb.state = TcpState::TimeWait;
            tcb.timewait_deadline = Some(Instant(now.0.saturating_add(2 * tcb.rto_ms.max(200))));
        }
        TcpState::LastAck if fin_acked => tcb.state = TcpState::Closed,
        _ => {}
    }
}

fn process_data_and_fin(tcb: &mut Tcb, seg: &TcpSegment, now: Instant, send_ack: &mut bool) {
    if !seg.payload.is_empty() {
        if seg.seq == tcb.rcv_nxt {
            tcb.recv_q.extend(seg.payload.iter().copied());
            tcb.rcv_nxt = tcb.rcv_nxt.wrapping_add(seg.payload.len() as u32);
            while let Some(idx) = tcb.out_of_order.iter().position(|(s, _)| *s == tcb.rcv_nxt) {
                let (_, data) = tcb.out_of_order.swap_remove(idx);
                tcb.rcv_nxt = tcb.rcv_nxt.wrapping_add(data.len() as u32);
                tcb.recv_q.extend(data);
            }
            *send_ack = true;
        } else if wrapping_gt(seg.seq, tcb.rcv_nxt) {
            tcb.out_of_order.push((seg.seq, seg.payload.clone()));
            *send_ack = true;
        } else {
            *send_ack = true;
        }
    }

    if seg.flags.contains(TcpFlags::FIN) {
        let fin_seq = seg.seq.wrapping_add(seg.payload.len() as u32);
        if fin_seq == tcb.rcv_nxt {
            tcb.rcv_nxt = tcb.rcv_nxt.wrapping_add(1);
            *send_ack = true;
            match tcb.state {
                TcpState::Established => tcb.state = TcpState::CloseWait,
                TcpState::FinWait1 => {
                    let our_fin_acked = tcb
                        .fin_sent
                        .then_some(tcb.fin_seq)
                        .flatten()
                        .map(|f| wrapping_leq(f.wrapping_add(1), tcb.snd_una))
                        .unwrap_or(false);
                    if our_fin_acked {
                        tcb.state = TcpState::TimeWait;
                        tcb.timewait_deadline = Some(Instant(now.0.saturating_add(400)));
                    } else {
                        tcb.state = TcpState::Closing;
                    }
                }
                TcpState::FinWait2 => {
                    tcb.state = TcpState::TimeWait;
                    tcb.timewait_deadline = Some(Instant(now.0.saturating_add(400)));
                }
                _ => {}
            }
        }
    }
}

fn seg_data_len(s: &crate::tcp::tcb::SendSegment) -> u32 {
    let mut n = s.data.len() as u32;
    if s.flags.contains(TcpFlags::SYN) {
        n += 1;
    }
    if s.flags.contains(TcpFlags::FIN) {
        n += 1;
    }
    n
}

fn wrapping_lt(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) > 0x8000_0000
}

fn wrapping_gt(a: u32, b: u32) -> bool {
    wrapping_lt(b, a)
}

fn wrapping_leq(a: u32, b: u32) -> bool {
    a == b || wrapping_lt(a, b)
}
