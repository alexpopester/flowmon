//! Test helpers: build pcap byte streams by hand, independent of the parser under test.
#![allow(dead_code)]

pub const MAGIC_US: u32 = 0xa1b2_c3d4;
pub const MAGIC_NS: u32 = 0xa1b2_3c4d;

#[derive(Clone, Copy)]
pub enum Endian {
    Little,
    Big,
}

pub struct PcapBuilder {
    endian: Endian,
    bytes: Vec<u8>,
}

impl PcapBuilder {
    pub fn new(magic: u32, endian: Endian) -> Self {
        let mut b = PcapBuilder {
            endian,
            bytes: Vec::new(),
        };
        b.u32(magic);
        b.u16(2); // version major
        b.u16(4); // version minor
        b.u32(0); // thiszone
        b.u32(0); // sigfigs
        b.u32(96); // snaplen
        b.u32(1); // linktype: ethernet
        b
    }

    pub fn little_us() -> Self {
        Self::new(MAGIC_US, Endian::Little)
    }

    /// Append one record: timestamp (seconds, sub-second units), captured data, original length.
    pub fn packet(mut self, secs: u32, frac: u32, data: &[u8], orig_len: u32) -> Self {
        self.u32(secs);
        self.u32(frac);
        self.u32(data.len() as u32);
        self.u32(orig_len);
        self.bytes.extend_from_slice(data);
        self
    }

    pub fn build(self) -> Vec<u8> {
        self.bytes
    }

    fn u32(&mut self, v: u32) {
        match self.endian {
            Endian::Little => self.bytes.extend_from_slice(&v.to_le_bytes()),
            Endian::Big => self.bytes.extend_from_slice(&v.to_be_bytes()),
        }
    }

    fn u16(&mut self, v: u16) {
        match self.endian {
            Endian::Little => self.bytes.extend_from_slice(&v.to_le_bytes()),
            Endian::Big => self.bytes.extend_from_slice(&v.to_be_bytes()),
        }
    }
}

pub mod sshd;

// ---- Fake tcpdump and process helpers (shared by the end-to-end tests) ----

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

pub fn tmp(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name)
}

pub struct FakeTcpdump {
    pub script: PathBuf,
    /// The arguments it was started with, one per line.
    pub args: PathBuf,
    /// Its pid, written once it is running.
    pub pid: PathBuf,
}

/// A stand-in tcpdump: records its arguments and pid, streams `pcap`, then stays
/// running like a live capture would.
pub fn fake_tcpdump(name: &str, pcap: &[u8]) -> FakeTcpdump {
    let pcap_path = tmp(&format!("{name}.pcap"));
    std::fs::write(&pcap_path, pcap).unwrap();
    let fake = FakeTcpdump {
        script: tmp(&format!("{name}.sh")),
        args: tmp(&format!("{name}.args")),
        pid: tmp(&format!("{name}.pid")),
    };
    let _ = std::fs::remove_file(&fake.pid);
    std::fs::write(
        &fake.script,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\ncat {}\necho $$ > {}.tmp && mv {}.tmp {}\nexec sleep 30\n",
            fake.args.display(),
            pcap_path.display(),
            fake.pid.display(),
            fake.pid.display(),
            fake.pid.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake.script, std::fs::Permissions::from_mode(0o755)).unwrap();
    fake
}

pub fn alive(pid: &str) -> bool {
    Command::new("kill")
        .args(["-0", pid])
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap()
        .success()
}

pub fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub fn three_packets() -> Vec<u8> {
    PcapBuilder::little_us()
        .packet(1, 0, &[0; 10], 100)
        .packet(1, 1, &[0; 10], 100)
        .packet(1, 2, &[0; 10], 100)
        .build()
}

/// A stand-in tcpdump that keeps flowing: a packet every 100 ms until stopped.
pub fn fake_tcpdump_streaming(name: &str) -> PathBuf {
    let header = tmp(&format!("{name}-header.pcap"));
    let packet = tmp(&format!("{name}-packet.pcap"));
    let one = PcapBuilder::little_us().packet(1, 0, &[0; 10], 100).build();
    std::fs::write(&header, &one[..24]).unwrap();
    std::fs::write(&packet, &one[24..]).unwrap();
    let script = tmp(&format!("{name}.sh"));
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncat {}\nwhile :; do cat {} || exit; sleep 0.1; done\n",
            header.display(),
            packet.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

/// An Ethernet frame carrying an IPv4/UDP datagram with this IP ID and payload.
#[allow(dead_code)]
pub fn udp_frame(id: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0xaa; 12];
    f.extend([0x08, 0x00, 0x45, 0]);
    f.extend(((28 + payload.len()) as u16).to_be_bytes());
    f.extend(id.to_be_bytes());
    f.extend([0x40, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    f.extend([0x13, 0x88, 0x13, 0x88]);
    f.extend(((8 + payload.len()) as u16).to_be_bytes());
    f.extend([0, 0]);
    f.extend(payload);
    f
}
