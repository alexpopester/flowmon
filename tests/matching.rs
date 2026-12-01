use flowmon::matching::{MatchOptions, Trail, compare};
use std::time::Duration;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Packet `i` (fingerprint i) seen upstream at 10 ms intervals from t = 100 s.
fn upstream(n: u64) -> Trail {
    let mut t = Trail::default();
    for i in 0..n {
        t.push(i, Duration::from_secs(100) + ms(10 * i));
    }
    t
}

/// The packets of `upstream` that `keep` lets through, `delay` later.
fn downstream(n: u64, delay: Duration, keep: impl Fn(u64) -> bool) -> Trail {
    let mut t = Trail::default();
    for i in (0..n).filter(|&i| keep(i)) {
        t.push(i, Duration::from_secs(100) + ms(10 * i) + delay);
    }
    t
}

#[test]
fn counts_exactly_which_packets_arrived_and_how_late() {
    // 9 s of traffic: the 5 s window ends 2 s before the newest upstream packet.
    let up = upstream(900);
    let down = downstream(900, ms(3), |i| i % 10 >= 3);

    let m = compare(&up, &down, &MatchOptions::default()).expect("comparable");

    assert_eq!(m.sent, 500);
    assert_eq!(m.arrived, 350);
    assert!((m.loss - 0.3).abs() < 1e-9, "{m:?}");
    let latency = m.latency.unwrap();
    assert!((latency - 0.003).abs() < 1e-6, "{m:?}");
}

#[test]
fn a_backlog_arriving_in_a_burst_does_not_skew_the_loss() {
    // What netem + ARP did: the first 300 packets queued, then delivered at once.
    let up = upstream(900);
    let mut down = Trail::default();
    for i in (0..900).filter(|i| i % 10 >= 3) {
        let at = if i < 300 { ms(3000) } else { ms(10 * i) };
        down.push(i, Duration::from_secs(100) + at);
    }

    let m = compare(&up, &down, &MatchOptions::default()).unwrap();

    assert!((m.loss - 0.3).abs() < 1e-9, "{m:?}");
}

#[test]
fn traffic_that_matches_nothing_upstream_is_not_comparable() {
    // Same rate downstream, but encapsulated or rewritten: no fingerprint survives.
    let up = upstream(900);
    let mut down = Trail::default();
    for i in 0..900 {
        down.push(1_000_000 + i, Duration::from_secs(100) + ms(10 * i));
    }

    assert_eq!(compare(&up, &down, &MatchOptions::default()), None);
}

#[test]
fn a_hop_that_sees_nothing_lost_everything() {
    let m = compare(&upstream(900), &Trail::default(), &MatchOptions::default()).unwrap();

    assert_eq!(m.arrived, 0);
    assert_eq!(m.loss, 1.0);
    assert_eq!(m.latency, None);
}

#[test]
fn too_little_upstream_traffic_is_not_judged() {
    // 5 packets in 2 s: under the minimum, and mostly within the grace period.
    let few = {
        let mut t = Trail::default();
        for i in 0..5 {
            t.push(i, Duration::from_secs(100) + ms(400 * i));
        }
        t
    };

    assert_eq!(compare(&few, &few, &MatchOptions::default()), None);
}

#[test]
fn a_trail_keeps_only_the_last_ten_seconds() {
    let t = upstream(3000); // 30 s

    assert_eq!(t.len(), 1001);
}
