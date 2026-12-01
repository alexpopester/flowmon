//! Which packet is this? A fingerprint built only from what survives the path: routing
//! and NAT rewrite addresses, ports, TTL and checksums, and each capture point may frame
//! the packet differently (Ethernet on `eth0`, Linux cooked on `-i any`), so none of
//! those go in. The fingerprint covers the protocol, the IP length, the IPv4 ID, TCP
//! sequence numbers, and the first [`PAYLOAD_BYTES`] of payload.

pub const LINKTYPE_ETHERNET: u32 = 1;
/// Raw IP; tcpdump on Linux writes 101 or (from older libpcap) 12 for it.
pub const LINKTYPE_RAW: u32 = 101;
const DLT_RAW: u32 = 12;
pub const LINKTYPE_LINUX_SLL: u32 = 113;
pub const LINKTYPE_LINUX_SLL2: u32 = 276;

/// Payload bytes that go into a fingerprint. Kept small so they fit in the snaplen
/// after the largest usual headers.
pub const PAYLOAD_BYTES: usize = 16;

/// The packet's fingerprint, or None when it isn't IP or too little of it was captured.
pub fn fingerprint(link_type: u32, data: &[u8]) -> Option<u64> {
    let ip = ip_packet(link_type, data)?;
    let mut h = Fnv::new();
    match ip.first()? >> 4 {
        4 => {
            let ihl = (ip[0] & 0x0f) as usize * 4;
            let total = be16(ip, 2)? as usize;
            let proto = *ip.get(9)?;
            h.write(&[4, proto]);
            h.write(ip.get(2..6)?); // total length, ID
            let captured = ip.get(ihl..total.min(ip.len()).max(ihl))?;
            transport(&mut h, proto, captured, total.checked_sub(ihl)?)?;
        }
        6 => {
            // No ID: the payload has to tell datagrams apart. Extension headers are
            // hashed as payload, which is still stable end to end.
            let len = be16(ip, 4)? as usize;
            let next = *ip.get(6)?;
            h.write(&[6, next]);
            h.write(ip.get(4..6)?); // payload length
            let captured = ip.get(40..(40 + len).min(ip.len()).max(40))?;
            transport(&mut h, next, captured, len)?;
        }
        _ => return None,
    }
    Some(h.finish())
}

fn be16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]))
}

/// The IP packet inside a captured frame.
fn ip_packet(link_type: u32, data: &[u8]) -> Option<&[u8]> {
    let (mut ethertype, mut rest) = match link_type {
        LINKTYPE_RAW | DLT_RAW => return Some(data),
        LINKTYPE_ETHERNET => (be16(data, 12)?, data.get(14..)?),
        LINKTYPE_LINUX_SLL => (be16(data, 14)?, data.get(16..)?),
        LINKTYPE_LINUX_SLL2 => (be16(data, 0)?, data.get(20..)?),
        _ => return None,
    };
    // 802.1Q / 802.1ad tags, possibly stacked.
    while matches!(ethertype, 0x8100 | 0x88a8) {
        ethertype = be16(rest, 2)?;
        rest = rest.get(4..)?;
    }
    matches!(ethertype, 0x0800 | 0x86dd).then_some(rest)
}

/// Hash what the transport layer keeps end to end. `l4` is what was captured of the
/// `len` bytes after the IP header.
fn transport(h: &mut Fnv, proto: u8, l4: &[u8], len: usize) -> Option<()> {
    let header = match proto {
        UDP => 8,
        TCP => {
            h.write(l4.get(4..14)?); // sequence, acknowledgement, data offset, flags
            (l4[12] >> 4) as usize * 4
        }
        _ => 0,
    };
    let wanted = len.checked_sub(header)?.min(PAYLOAD_BYTES);
    h.write(l4.get(header..header + wanted)?);
    Some(())
}

const TCP: u8 = 6;
const UDP: u8 = 17;

/// FNV-1a, 64 bit: stable across runs and hosts, and plenty for telling packets apart
/// within seconds of each other.
struct Fnv(u64);

impl Fnv {
    fn new() -> Self {
        Fnv(0xcbf2_9ce4_8422_2325)
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= b as u64;
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
    }

    fn finish(&self) -> u64 {
        self.0
    }
}
