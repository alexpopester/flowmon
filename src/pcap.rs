//! Streaming pcap parser: bytes arrive in arbitrary chunks (from a pipe), packets come out.

use std::time::Duration;

/// One captured packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// Capture timestamp (since the Unix epoch), as recorded by the capturing host.
    pub ts: Duration,
    /// Length of the packet on the wire.
    pub orig_len: u32,
    /// The captured bytes (at most snaplen).
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PcapError {
    /// The stream doesn't start with a pcap magic number. Holds the start of what
    /// arrived instead (often an error message from a shell or sudo), for display.
    NotPcap { starts_with: String },
    /// A record claims more captured bytes than any real capture produces: the stream is
    /// out of sync or damaged.
    Corrupt { captured_len: u32 },
}

impl std::fmt::Display for PcapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PcapError::NotPcap { starts_with } => {
                write!(f, "not a pcap stream (starts with: {starts_with:?})")
            }
            PcapError::Corrupt { captured_len } => {
                write!(
                    f,
                    "corrupt pcap stream (record claims {captured_len} captured bytes)"
                )
            }
        }
    }
}

impl std::error::Error for PcapError {}

const MAGIC_US: u32 = 0xa1b2_c3d4;
const MAGIC_NS: u32 = 0xa1b2_3c4d;
const GLOBAL_HEADER_LEN: usize = 24;
const RECORD_HEADER_LEN: usize = 16;
/// tcpdump's own maximum snaplen; nothing legitimate is bigger.
const MAX_CAPTURED_LEN: u32 = 262_144;

#[derive(Clone, Copy)]
struct Format {
    big_endian: bool,
    nanos: bool,
}

impl Format {
    fn from_magic(magic: [u8; 4]) -> Option<Format> {
        let (big_endian, nanos) = if magic == MAGIC_US.to_le_bytes() {
            (false, false)
        } else if magic == MAGIC_US.to_be_bytes() {
            (true, false)
        } else if magic == MAGIC_NS.to_le_bytes() {
            (false, true)
        } else if magic == MAGIC_NS.to_be_bytes() {
            (true, true)
        } else {
            return None;
        };
        Some(Format { big_endian, nanos })
    }

    fn subsec_nanos(self, frac: u32) -> u32 {
        if self.nanos {
            frac
        } else {
            frac.saturating_mul(1000)
        }
    }

    fn u32(self, b: &[u8]) -> u32 {
        let b: [u8; 4] = b[..4].try_into().unwrap();
        if self.big_endian {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    }
}

#[derive(Default)]
pub struct PcapStream {
    buf: Vec<u8>,
    /// Known once the global header has been read.
    format: Option<Format>,
    link_type: Option<u32>,
}

impl PcapStream {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed the next chunk of the stream; returns every packet completed by it.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<Packet>, PcapError> {
        self.buf.extend_from_slice(chunk);
        let mut pos = 0;
        let mut packets = Vec::new();

        let format = match self.format {
            Some(f) => f,
            None => match self.read_global_header()? {
                Some(f) => {
                    pos = GLOBAL_HEADER_LEN;
                    f
                }
                None => return Ok(packets),
            },
        };

        while self.buf.len() - pos >= RECORD_HEADER_LEN {
            let h = &self.buf[pos..pos + RECORD_HEADER_LEN];
            let secs = format.u32(&h[0..]);
            let frac = format.u32(&h[4..]);
            let captured_len = format.u32(&h[8..]);
            let orig_len = format.u32(&h[12..]);
            if captured_len > MAX_CAPTURED_LEN {
                return Err(PcapError::Corrupt { captured_len });
            }
            let end = pos + RECORD_HEADER_LEN + captured_len as usize;
            if self.buf.len() < end {
                break;
            }
            packets.push(Packet {
                ts: Duration::new(secs as u64, format.subsec_nanos(frac)),
                orig_len,
                data: self.buf[pos + RECORD_HEADER_LEN..end].to_vec(),
            });
            pos = end;
        }

        self.buf.drain(..pos);
        Ok(packets)
    }

    /// The stream's link type (1 = Ethernet), once its header has been read.
    pub fn link_type(&self) -> Option<u32> {
        self.link_type
    }

    /// Recognise the stream format as soon as the magic number is in, so a non-pcap
    /// stream fails fast. `Ok(None)` means more bytes are needed.
    fn read_global_header(&mut self) -> Result<Option<Format>, PcapError> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let Some(format) = Format::from_magic(self.buf[..4].try_into().unwrap()) else {
            let shown = &self.buf[..self.buf.len().min(80)];
            return Err(PcapError::NotPcap {
                starts_with: String::from_utf8_lossy(shown).into_owned(),
            });
        };
        if self.buf.len() < GLOBAL_HEADER_LEN {
            return Ok(None);
        }
        self.format = Some(format);
        self.link_type = Some(format.u32(&self.buf[20..24]));
        Ok(Some(format))
    }
}

/// A pcap global header for packets written by [`write_packet`]: little-endian, with
/// nanosecond timestamps.
pub fn write_header(link_type: u32) -> Vec<u8> {
    let mut h = Vec::with_capacity(GLOBAL_HEADER_LEN);
    h.extend(MAGIC_NS.to_le_bytes());
    h.extend(2u16.to_le_bytes()); // version 2.4
    h.extend(4u16.to_le_bytes());
    h.extend(0u32.to_le_bytes()); // thiszone
    h.extend(0u32.to_le_bytes()); // sigfigs
    h.extend(MAX_CAPTURED_LEN.to_le_bytes()); // snaplen: an upper bound is enough
    h.extend(link_type.to_le_bytes());
    h
}

/// One complete pcap record (see [`write_header`]).
pub fn write_packet(p: &Packet) -> Vec<u8> {
    let mut r = Vec::with_capacity(RECORD_HEADER_LEN + p.data.len());
    r.extend((p.ts.as_secs() as u32).to_le_bytes());
    r.extend(p.ts.subsec_nanos().to_le_bytes());
    r.extend((p.data.len() as u32).to_le_bytes());
    r.extend(p.orig_len.to_le_bytes());
    r.extend(&p.data);
    r
}
