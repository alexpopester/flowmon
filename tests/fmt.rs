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

#[test]
fn exact_loss_comes_with_latency_and_an_estimate_says_so() {
    use flowmon::chain::Verdict;
    let exact = |loss, latency| Verdict {
        loss: Some(loss),
        exact: true,
        latency: Some(latency),
        ..Verdict::default()
    };
    let estimate = Verdict {
        loss: Some(0.3),
        ..Verdict::default()
    };

    assert_eq!(fmt::verdict_note(&exact(0.3, 0.003)), "−30% · 3.0ms");
    assert_eq!(fmt::verdict_note(&exact(0.0, 0.00042)), "0.42ms");
    assert_eq!(fmt::verdict_note(&exact(0.0, 0.25)), "250ms");
    assert_eq!(fmt::verdict_note(&exact(0.0, 1.5)), "1.50s");
    // Different hosts' clocks: shown as measured.
    assert_eq!(fmt::verdict_note(&exact(0.0, -0.002)), "−2.0ms");
    assert_eq!(fmt::verdict_note(&estimate), "≈−30%");
}

#[test]
fn gauge_values_keep_small_decimals_and_shorten_big_numbers() {
    assert_eq!(fmt::value(42.0), "42");
    assert_eq!(fmt::value(0.42), "0.42");
    assert_eq!(fmt::value(17.5), "17.5");
    assert_eq!(fmt::value(-3.0), "-3");
    assert_eq!(fmt::value(1234.0), "1.2k");
    assert_eq!(fmt::value(-2_500_000.0), "-2.5M");
}

#[test]
fn a_gauge_out_of_bounds_says_which_bound() {
    use flowmon::chain::{OutOfRange, Verdict};
    let out = |o| Verdict {
        out_of_range: Some(o),
        degraded: true,
        ..Verdict::default()
    };

    assert_eq!(
        fmt::verdict_note(&out(OutOfRange::Above(500.0))),
        "above max 500"
    );
    assert_eq!(
        fmt::verdict_note(&out(OutOfRange::Below(0.5))),
        "below min 0.5"
    );
}
