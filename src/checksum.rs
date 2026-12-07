/// Internet checksum (ones' complement) over `data`.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    if let Some(&b) = remainder.first() {
        sum += (b as u32) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// TCP checksum including the IPv4 pseudo-header.
pub fn tcp_checksum(src: [u8; 4], dst: [u8; 4], tcp_and_payload: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(12 + tcp_and_payload.len());
    buf.extend_from_slice(&src);
    buf.extend_from_slice(&dst);
    buf.push(0);
    buf.push(6); // TCP
    let len = tcp_and_payload.len() as u16;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(tcp_and_payload);
    internet_checksum(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_empty_is_ffff() {
        assert_eq!(internet_checksum(&[]), 0xffff);
    }

    #[test]
    fn checksum_known_vector() {
        // Classic example: bytes of "123456789" checksum is 0xE5CC in some docs;
        // verify self-consistency: checksum of data||checksum == 0.
        let data =
            b"\x45\x00\x00\x3c\x1c\x46\x40\x00\x40\x06\x00\x00\xac\x10\x0a\x63\xac\x10\x0a\x0c";
        let c = internet_checksum(data);
        let mut with = data.to_vec();
        with[10] = (c >> 8) as u8;
        with[11] = (c & 0xff) as u8;
        assert_eq!(internet_checksum(&with), 0);
    }
}
