use flowmon::fmt;
use std::time::Duration;

#[test]
fn counts_use_short_si_prefixes() {
    assert_eq!(fmt::count(7.0), "7");
    assert_eq!(fmt::count(1234.0), "1.2k");
    assert_eq!(fmt::count(3_400_000.0), "3.4M");
}

#[test]
fn rates_show_bits_by_default_and_bytes_on_request() {
    assert_eq!(fmt::rate(0.0, false), "0 b/s");
    assert_eq!(fmt::rate(9_800_000.0, false), "9.8 Mb/s");
    assert_eq!(fmt::rate(9_800_000.0, true), "1.2 MB/s");
}

#[test]
fn last_seen_reads_as_time_ago() {
    assert_eq!(fmt::last_seen(None), "never");
    assert_eq!(
        fmt::last_seen(Some(Duration::from_millis(1250))),
        "1.2s ago"
    );
    assert_eq!(fmt::last_seen(Some(Duration::from_secs(125))), "2m05s ago");
}
