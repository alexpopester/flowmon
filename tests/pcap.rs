mod common;

use common::PcapBuilder;
use flowmon::pcap::PcapStream;
use std::time::Duration;

#[test]
fn reads_a_packet_from_little_endian_microsecond_pcap() {
    let bytes = PcapBuilder::little_us()
        .packet(1_700_000_000, 250_000, &[0xaa; 60], 1514)
        .build();

    let mut stream = PcapStream::new();
    let packets = stream.feed(&bytes).unwrap();

    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].orig_len, 1514);
    assert_eq!(packets[0].data, vec![0xaa; 60]);
    assert_eq!(packets[0].ts, Duration::new(1_700_000_000, 250_000_000));
}

#[test]
fn reassembles_packets_split_across_arbitrary_chunks() {
    let bytes = PcapBuilder::little_us()
        .packet(1, 0, &[1; 10], 100)
        .packet(2, 0, &[2; 20], 200)
        .packet(3, 0, &[3; 30], 300)
        .build();

    let mut stream = PcapStream::new();
    let mut lens = Vec::new();
    for byte in &bytes {
        for p in stream.feed(std::slice::from_ref(byte)).unwrap() {
            lens.push(p.orig_len);
        }
    }

    assert_eq!(lens, vec![100, 200, 300]);
}

#[test]
fn reads_big_endian_pcap() {
    let bytes = PcapBuilder::new(common::MAGIC_US, common::Endian::Big)
        .packet(5, 500_000, &[7; 4], 64)
        .build();

    let packets = PcapStream::new().feed(&bytes).unwrap();

    assert_eq!(packets[0].orig_len, 64);
    assert_eq!(packets[0].ts, Duration::new(5, 500_000_000));
}

#[test]
fn reads_nanosecond_pcap() {
    let bytes = PcapBuilder::new(common::MAGIC_NS, common::Endian::Little)
        .packet(9, 123_456_789, &[0; 4], 64)
        .build();

    let packets = PcapStream::new().feed(&bytes).unwrap();

    assert_eq!(packets[0].ts, Duration::new(9, 123_456_789));
}

#[test]
fn rejects_a_stream_that_is_not_pcap() {
    let text = b"sudo: a terminal is required to read the password\n";

    let err = PcapStream::new().feed(text).unwrap_err();

    assert!(err.to_string().contains("not a pcap stream"), "{err}");
}

#[test]
fn rejects_a_record_longer_than_any_real_packet() {
    let mut bytes = PcapBuilder::little_us().build();
    // Record header claiming 0x7fff_ffff captured bytes.
    for v in [1u32, 0, 0x7fff_ffff, 0x7fff_ffff] {
        bytes.extend_from_slice(&v.to_le_bytes());
    }

    let err = PcapStream::new().feed(&bytes).unwrap_err();

    assert!(err.to_string().contains("corrupt"), "{err}");
}

#[test]
fn written_packets_read_back_the_same_with_the_input_s_link_type() {
    use common::{Endian, MAGIC_US};
    use flowmon::pcap::{PcapStream, write_header, write_packet};
    let input = PcapBuilder::new(MAGIC_US, Endian::Big)
        .packet(1, 250_000, &[1, 2, 3], 60)
        .packet(2, 0, &[4; 10], 1500)
        .build();
    let mut reader = PcapStream::new();
    let packets = reader.feed(&input).unwrap();
    let link_type = reader.link_type().expect("known after the header");
    assert_eq!(link_type, 1);

    let mut out = write_header(link_type);
    for p in &packets {
        out.extend(write_packet(p));
    }

    assert_eq!(PcapStream::new().feed(&out).unwrap(), packets);
}
