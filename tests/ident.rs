use flowmon::ident::{
    LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2, LINKTYPE_RAW, fingerprint,
};

/// An IPv4 header around `l4` (protocol `proto`), with the fields routing and NAT
/// rewrite (addresses, TTL, checksum) taken from `hop`.
fn ipv4(hop: u8, id: u16, proto: u8, l4: &[u8]) -> Vec<u8> {
    let total = (20 + l4.len()) as u16;
    let mut p = vec![0x45, 0];
    p.extend(total.to_be_bytes());
    p.extend(id.to_be_bytes());
    p.extend([0x40, 0]); // DF
    p.extend([64 - hop, proto]);
    p.extend([hop, hop]); // checksum
    p.extend([10, hop, 0, 1, 10, hop, 0, 2]);
    p.extend(l4);
    p
}

fn udp(hop: u8, payload: &[u8]) -> Vec<u8> {
    let mut u = vec![0x13, hop, 0x13, 0x88]; // ports change through NAT
    u.extend(((8 + payload.len()) as u16).to_be_bytes());
    u.extend([hop, 0]); // checksum
    u.extend(payload);
    u
}

fn ethernet(ip: &[u8]) -> Vec<u8> {
    let mut f = vec![0xaa; 12];
    f.extend([0x08, 0x00]);
    f.extend(ip);
    f
}

/// What `tcpdump -i any` writes: Linux cooked capture v2.
fn sll2(ip: &[u8]) -> Vec<u8> {
    let mut f = vec![0x08, 0x00, 0, 0]; // protocol, reserved
    f.extend(3u32.to_be_bytes()); // interface index
    f.extend([0, 1, 0, 6]); // ARPHRD_ETHER, packet type, address length
    f.extend([0xbb; 8]);
    f.extend(ip);
    f
}

#[test]
fn the_same_datagram_matches_across_hops_and_link_types() {
    let payload = b"reading 42 from sensor 7";
    let at_sender = ethernet(&ipv4(1, 777, 17, &udp(1, payload)));
    let at_receiver = sll2(&ipv4(2, 777, 17, &udp(2, payload)));

    let a = fingerprint(LINKTYPE_ETHERNET, &at_sender);
    let b = fingerprint(LINKTYPE_LINUX_SLL2, &at_receiver);

    assert!(a.is_some());
    assert_eq!(a, b);
}

#[test]
fn different_packets_differ() {
    let fp = |id, payload: &[u8]| {
        fingerprint(
            LINKTYPE_ETHERNET,
            &ethernet(&ipv4(1, id, 17, &udp(1, payload))),
        )
    };

    assert_ne!(fp(777, b"one"), fp(777, b"two"));
    assert_ne!(fp(777, b"same"), fp(778, b"same"));
}

#[test]
fn a_capture_cut_short_has_no_fingerprint_rather_than_a_different_one() {
    let frame = ethernet(&ipv4(1, 777, 17, &udp(1, b"reading 42 from sensor 7")));

    // Everything but the last payload bytes needed.
    let cut = &frame[..14 + 20 + 8 + 10];

    assert_eq!(fingerprint(LINKTYPE_ETHERNET, cut), None);
}

#[test]
fn a_short_payload_is_fingerprinted_whole() {
    let frame = ethernet(&ipv4(1, 777, 17, &udp(1, b"hi")));

    assert!(fingerprint(LINKTYPE_ETHERNET, &frame).is_some());
}

#[test]
fn a_long_packet_cut_at_the_snaplen_still_matches_its_whole_self() {
    let whole = ethernet(&ipv4(1, 777, 17, &udp(1, &[7; 1400])));
    let other_hop = sll2(&ipv4(2, 777, 17, &udp(2, &[7; 1400])));

    let a = fingerprint(LINKTYPE_ETHERNET, &whole[..128]);
    let b = fingerprint(LINKTYPE_LINUX_SLL2, &other_hop);

    assert!(a.is_some());
    assert_eq!(a, b);
}

/// A TCP segment with 12 bytes of options (as Linux sends with timestamps).
fn tcp(hop: u8, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut t = vec![0x13, hop, 0x01, 0xbb]; // ports change through NAT
    t.extend(seq.to_be_bytes());
    t.extend(9u32.to_be_bytes()); // ack
    t.extend([8 << 4, 0x18]); // data offset 32 bytes, PSH+ACK
    t.extend([0x01, 0xf5, hop, hop, 0, 0]); // window, checksum, urgent
    t.extend([1, 1, 8, 10, 0, 0, 0, 5, 0, 0, 0, 1]); // NOP NOP timestamps (end to end)
    t.extend(payload);
    t
}

#[test]
fn a_tcp_segment_through_nat_matches_itself_and_not_its_neighbours() {
    let fp = |hop, seq| {
        fingerprint(
            LINKTYPE_ETHERNET,
            &ethernet(&ipv4(hop, 777, 6, &tcp(hop, seq, b"GET / HTTP/1.1\r\n"))),
        )
    };

    assert!(fp(1, 1000).is_some());
    assert_eq!(fp(1, 1000), fp(2, 1000));
    assert_ne!(fp(1, 1000), fp(1, 2000));
}

#[test]
fn every_framing_tcpdump_uses_on_linux_gives_the_same_fingerprint() {
    let ip = ipv4(1, 777, 17, &udp(1, b"reading 42 from sensor 7"));
    let mut vlan = vec![0xaa; 12];
    vlan.extend([0x81, 0x00, 0x00, 0x2a, 0x08, 0x00]);
    vlan.extend(&ip);
    let mut sll = vec![0, 0, 0, 1, 0, 6];
    sll.extend([0xbb; 8]);
    sll.extend([0x08, 0x00]);
    sll.extend(&ip);

    let expected = fingerprint(LINKTYPE_ETHERNET, &ethernet(&ip));

    assert!(expected.is_some());
    assert_eq!(fingerprint(LINKTYPE_ETHERNET, &vlan), expected, "802.1Q");
    assert_eq!(fingerprint(LINKTYPE_LINUX_SLL, &sll), expected, "cooked v1");
    assert_eq!(
        fingerprint(LINKTYPE_LINUX_SLL2, &sll2(&ip)),
        expected,
        "cooked v2"
    );
    assert_eq!(fingerprint(LINKTYPE_RAW, &ip), expected, "raw IP");
}

fn ipv6(hop: u8, next: u8, l4: &[u8]) -> Vec<u8> {
    let mut p = vec![0x60, 0, 0, 0];
    p.extend((l4.len() as u16).to_be_bytes());
    p.extend([next, 64 - hop]);
    p.extend([0xfd, hop]);
    p.extend([0; 14]);
    p.extend([0xfd, hop]);
    p.extend([0; 13]);
    p.push(2);
    p.extend(l4);
    p
}

#[test]
fn ipv6_datagrams_match_across_hops_and_differ_by_payload() {
    let fp = |hop, payload: &[u8]| {
        let mut f = vec![0xaa; 12];
        f.extend([0x86, 0xdd]);
        f.extend(ipv6(hop, 17, &udp(hop, payload)));
        fingerprint(LINKTYPE_ETHERNET, &f)
    };

    assert!(fp(1, b"seq 1").is_some());
    assert_eq!(fp(1, b"seq 1"), fp(2, b"seq 1"));
    assert_ne!(fp(1, b"seq 1"), fp(1, b"seq 2"));
}

#[test]
fn what_is_not_ip_has_no_fingerprint() {
    let mut arp = vec![0xaa; 12];
    arp.extend([0x08, 0x06]);
    arp.extend([0; 28]);

    assert_eq!(fingerprint(LINKTYPE_ETHERNET, &arp), None);
    assert_eq!(fingerprint(LINKTYPE_ETHERNET, &[0; 5]), None);
}
