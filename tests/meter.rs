use flowmon::meter::{Meter, TapState};
use std::time::{Duration, Instant};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

#[test]
fn rate_counts_packets_and_bits_seen_in_the_last_second() {
    let t0 = Instant::now();
    let mut meter = Meter::new(t0);
    for i in 0..10 {
        meter.record(t0 + ms(100 * i), 1000);
    }

    let snap = meter.snapshot(t0 + ms(999));

    assert_eq!(snap.pps, 10.0);
    assert_eq!(snap.bps, 80_000.0);
    assert_eq!(snap.state, TapState::Flowing);
}

#[test]
fn a_tap_that_has_seen_nothing_is_never() {
    let t0 = Instant::now();
    let meter = Meter::new(t0);

    let snap = meter.snapshot(t0 + ms(5000));

    assert_eq!(snap.state, TapState::Never);
    assert_eq!(snap.pps, 0.0);
    assert_eq!(snap.last_seen_ago, None);
}

#[test]
fn a_tap_that_goes_quiet_becomes_idle_after_the_threshold() {
    let t0 = Instant::now();
    let mut meter = Meter::new(t0);
    meter.record(t0, 500);

    let still_flowing = meter.snapshot(t0 + ms(1900));
    let idle = meter.snapshot(t0 + ms(2100));

    assert_eq!(still_flowing.state, TapState::Flowing);
    assert_eq!(idle.state, TapState::Idle);
    assert_eq!(idle.pps, 0.0);
    assert_eq!(idle.last_seen_ago, Some(ms(2100)));
}

#[test]
fn idle_threshold_is_configurable() {
    let t0 = Instant::now();
    let mut meter = Meter::new(t0).idle_after(ms(500));
    meter.record(t0, 500);

    assert_eq!(meter.snapshot(t0 + ms(600)).state, TapState::Idle);
}

#[test]
fn history_holds_packets_per_second_for_the_sparkline_newest_last() {
    let t0 = Instant::now();
    let mut meter = Meter::new(t0);
    for i in 0..5 {
        meter.record(t0 + ms(100 * i), 100); // second 0: 5 packets
    }
    for i in 0..3 {
        meter.record(t0 + ms(2000 + 100 * i), 100); // second 2: 3 packets
    }

    let snap = meter.snapshot(t0 + ms(2500));

    assert_eq!(snap.history.len(), 10);
    assert_eq!(&snap.history[7..], &[5, 0, 3]);
    assert_eq!(&snap.history[..7], &[0; 7]);
}

#[test]
fn totals_count_everything_since_start() {
    let t0 = Instant::now();
    let mut meter = Meter::new(t0);
    meter.record(t0, 100);
    meter.record(t0 + ms(30_000), 60);

    let snap = meter.snapshot(t0 + ms(60_000));

    assert_eq!(snap.total_packets, 2);
    assert_eq!(snap.total_bytes, 160);
}

#[test]
fn recent_counts_the_last_five_seconds_up_to_the_current_tenth() {
    let t0 = Instant::now();
    let mut meter = Meter::new(t0);
    meter.record(t0 + ms(1_000), 100); // more than 5 s before: not counted
    for i in 0..10 {
        meter.record(t0 + ms(5_000 + 100 * i), 100); // counted
    }
    meter.record(t0 + ms(6_950), 100); // in the current, unfinished tenth: not counted

    let snap = meter.snapshot(t0 + ms(6_990));

    assert_eq!(snap.recent_packets, 10);
}

#[test]
fn recent_windows_of_meters_started_at_different_times_line_up() {
    // Second boundaries differ between taps (each counts from its own start), but the
    // recent window ends at "now" for both, so the same traffic gives the same count.
    let t0 = Instant::now();
    let mut a = Meter::new(t0);
    let mut b = Meter::new(t0 + ms(550));
    for i in 0..60 {
        let t = t0 + ms(1_000 + 100 * i);
        a.record(t, 100);
        b.record(t, 100);
    }

    let now = t0 + ms(7_000);
    assert_eq!(
        a.snapshot(now).recent_packets,
        b.snapshot(now).recent_packets
    );
}

#[test]
fn a_gauge_shows_its_latest_reading_and_the_last_reading_of_each_second() {
    let t0 = Instant::now();
    let mut meter = Meter::new(t0);
    meter.record_value(t0 + ms(100), 5.0);
    meter.record_value(t0 + ms(900), 7.0);
    // Nothing in second 1.
    meter.record_value(t0 + ms(2500), 3.5);

    let snap = meter.snapshot(t0 + ms(2600));

    assert_eq!(snap.value, Some(3.5));
    assert_eq!(snap.state, TapState::Flowing);
    assert_eq!(snap.total_packets, 3, "readings count like events");
    let n = snap.values.len();
    assert_eq!(snap.values[n - 3..], [Some(7.0), None, Some(3.5)]);
}

#[test]
fn a_meter_counting_events_has_no_value() {
    let t0 = Instant::now();
    let mut meter = Meter::new(t0);
    meter.record(t0, 100);

    let snap = meter.snapshot(t0 + ms(10));

    assert_eq!(snap.value, None);
    assert!(snap.values.iter().all(Option::is_none));
}
