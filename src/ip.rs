use crate::checksum::internet_checksum;
use std::net::Ipv4Addr;

pub const IP_PROTO_TCP: u8 = 6;
pub const IPV4_HEADER_LEN: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Packet {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: u8,
    pub ttl: u8,
    pub ident: u16,
    pub payload: Vec<u8>,
}

impl Ipv4Packet {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < IPV4_HEADER_LEN {
            return None;
        }
        let ver_ihl = buf[0];
        if ver_ihl >> 4 != 4 {
            return None;
        }
        let ihl = (ver_ihl & 0x0f) as usize * 4;
        if ihl < IPV4_HEADER_LEN || buf.len() < ihl {
            return None;
        }
        let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if total_len < ihl || total_len > buf.len() {
            return None;
        }
        // Soft-check checksum; accept if zeroed (some virtual paths skip).
        let header = &buf[..ihl];
        let csum = internet_checksum(header);
        if csum != 0 {
            // Still accept in virtual path if checksum field is zero.
            if header[10] != 0 || header[11] != 0 {
                return None;
            }
        }
        let proto = buf[9];
        let ttl = buf[8];
        let ident = u16::from_be_bytes([buf[4], buf[5]]);
        let src = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
        let dst = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
        let payload = buf[ihl..total_len].to_vec();
        Some(Self {
            src,
            dst,
            proto,
            ttl,
            ident,
            payload,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let total_len = IPV4_HEADER_LEN + self.payload.len();
        let mut buf = vec![0u8; total_len];
        buf[0] = 0x45; // v4, IHL=5
        buf[1] = 0; // DSCP/ECN
        buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        buf[4..6].copy_from_slice(&self.ident.to_be_bytes());
        buf[6..8].copy_from_slice(&0u16.to_be_bytes()); // flags/frag
        buf[8] = self.ttl;
        buf[9] = self.proto;
        // checksum zeroed for computation
        let src = self.src.octets();
        let dst = self.dst.octets();
        buf[12..16].copy_from_slice(&src);
        buf[16..20].copy_from_slice(&dst);
        let csum = internet_checksum(&buf[..IPV4_HEADER_LEN]);
        buf[10..12].copy_from_slice(&csum.to_be_bytes());
        buf[IPV4_HEADER_LEN..].copy_from_slice(&self.payload);
        buf
    }
}
