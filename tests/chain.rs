use flowmon::chain::{self, ChainOptions, Verdict};
use flowmon::meter::{Snapshot, TapState};
use std::time::Duration;

fn hop(state: TapState, recent: u64) -> Snapshot {
    Snapshot {
        state,
        pps: recent as f64 / 5.0,
        bps: 0.0,
        last_seen_ago: (state != TapState::Never).then(|| Duration::from_millis(100)),
        history: vec![0; 10],
        recent_packets: recent,
        total_packets: recent,
        total_bytes: 0,
        error: None,
        matched: None,
        value: None,
        values: vec![None; 10],
    }
}

use TapState::*;

fn analyze(hops: &[Snapshot]) -> Vec<Verdict> {
    chain::analyze(hops, &ChainOptions::default())
}

#[test]
fn loss_is_the_drop_in_rate_from_the_previous_hop() {
    let v = analyze(&[hop(Flowing, 1000), hop(Flowing, 1000), hop(Flowing, 260)]);

    assert_eq!(v[0].loss, None, "nothing before the first hop");
    assert_eq!(v[1].loss, Some(0.0));
    assert!((v[2].loss.unwrap() - 0.74).abs() < 1e-9, "{:?}", v[2]);
}

#[test]
fn a_big_drop_is_degraded_and_a_small_one_is_not() {
    let v = analyze(&[hop(Flowing, 1000), hop(Flowing, 850), hop(Flowing, 600)]);

    assert!(!v[1].degraded, "15% is under the default 20%");
    assert!(v[2].degraded, "~29% is over it");
}

#[test]
fn the_degraded_threshold_is_configurable() {
    let opts = ChainOptions {
        degraded_drop: 0.1,
        ..ChainOptions::default()
    };
    let v = chain::analyze(&[hop(Flowing, 1000), hop(Flowing, 850)], &opts);

    assert!(v[1].degraded);
}

#[test]
fn too_few_packets_upstream_give_no_loss_figure() {
    // 3 vs 1 packets says nothing useful.
    let v = analyze(&[hop(Flowing, 3), hop(Flowing, 1)]);

    assert_eq!(v[1].loss, None);
    assert!(!v[1].degraded);
}

#[test]
fn more_downstream_than_upstream_is_a_negative_loss_and_never_degraded() {
    // Different filters, or traffic joining in between.
    let v = analyze(&[hop(Flowing, 100), hop(Flowing, 150)]);

    assert!(v[1].loss.unwrap() < 0.0);
    assert!(!v[1].degraded);
}

#[test]
fn the_flow_stops_at_the_first_hop_not_flowing_after_flowing_ones() {
    let v = analyze(&[
        hop(Flowing, 100),
        hop(Flowing, 100),
        hop(Never, 0),
        hop(Never, 0),
    ]);

    let stops: Vec<bool> = v.iter().map(|v| v.stops_here).collect();
    assert_eq!(stops, [false, false, true, false]);
    assert!(!v[2].degraded, "stopped, not degraded");
}

#[test]
fn idle_and_failed_hops_stop_the_flow_too() {
    let idle = analyze(&[hop(Flowing, 100), hop(Idle, 0)]);
    let failed = analyze(&[hop(Flowing, 100), hop(Error, 0)]);

    assert!(idle[1].stops_here);
    assert!(failed[1].stops_here);
}

#[test]
fn nothing_is_marked_when_nothing_flows_or_a_gap_is_upstream() {
    // Nothing at all (e.g. just started): no hop to blame yet.
    let none = analyze(&[hop(Never, 0), hop(Never, 0)]);
    assert!(none.iter().all(|v| !v.stops_here));

    // Hop 2 is down but hop 3 sees traffic: only hop 2 is where it stops.
    let gap = analyze(&[hop(Flowing, 100), hop(Error, 0), hop(Flowing, 100)]);
    let stops: Vec<bool> = gap.iter().map(|v| v.stops_here).collect();
    assert_eq!(stops, [false, true, false]);
}

#[test]
fn a_hop_flowing_below_its_expected_rate_is_degraded() {
    // recent_packets covers 5 s: 2500 is 500 pps.
    let opts = ChainOptions {
        expect_pps: vec![None, Some(1000.0), Some(400.0)],
        ..ChainOptions::default()
    };
    let v = chain::analyze(
        &[hop(Flowing, 2500), hop(Flowing, 2500), hop(Flowing, 2500)],
        &opts,
    );

    assert!(v[1].degraded, "500 pps < 1000 expected");
    assert!(!v[2].degraded, "500 pps >= 400 expected");
    assert!(v[1].below_expected && !v[2].below_expected);
}

#[test]
fn a_grid_has_no_loss_or_stops_but_still_expected_rates() {
    let opts = ChainOptions {
        grid: true,
        expect_pps: vec![None, None, Some(1000.0)],
        ..ChainOptions::default()
    };
    let v = chain::analyze(
        &[hop(Flowing, 1000), hop(Never, 0), hop(Flowing, 100)],
        &opts,
    );

    assert!(v.iter().all(|v| v.loss.is_none() && !v.stops_here), "{v:?}");
    assert!(v[2].degraded);
}

#[test]
fn packets_and_lines_are_not_compared_but_the_flow_can_stop_at_either() {
    let opts = ChainOptions {
        line_taps: vec![false, true, true],
        ..ChainOptions::default()
    };

    let v = chain::analyze(
        &[hop(Flowing, 1000), hop(Flowing, 10), hop(Flowing, 5)],
        &opts,
    );
    assert_eq!(v[1].loss, None, "packets vs log lines: no loss figure");
    assert!(!v[1].degraded);
    assert!(
        (v[2].loss.unwrap() - 0.5).abs() < 1e-9,
        "line vs line compares"
    );

    let v = chain::analyze(&[hop(Flowing, 1000), hop(Idle, 0), hop(Never, 0)], &opts);
    assert!(v[1].stops_here, "packets arrive, the app logs nothing");
}

#[test]
fn matched_packets_give_exact_loss_and_latency_over_the_rate_estimate() {
    use flowmon::matching::Match;
    let mut hops = [hop(Flowing, 1000), hop(Flowing, 950), hop(Flowing, 900)];
    hops[1].matched = Some(Match {
        sent: 500,
        arrived: 350,
        loss: 0.3,
        latency: Some(0.003),
    });
    // The third hop isn't comparable packet by packet: it keeps the estimate.

    let v = analyze(&hops);

    assert_eq!(v[1].loss, Some(0.3));
    assert!(v[1].exact);
    assert_eq!(v[1].latency, Some(0.003));
    assert!(v[1].degraded, "30% exact loss is over 20%");
    assert!((v[2].loss.unwrap() - 0.0526).abs() < 1e-3, "{:?}", v[2]);
    assert!(!v[2].exact);
    assert_eq!(v[2].latency, None);
}

fn gauge(state: TapState, value: Option<f64>) -> Snapshot {
    Snapshot {
        value,
        ..hop(state, 50)
    }
}

fn with_gauges(hops: &[Snapshot], gauges: Vec<Option<Bounds>>) -> Vec<Verdict> {
    chain::analyze(
        hops,
        &ChainOptions {
            gauges,
            ..ChainOptions::default()
        },
    )
}

use flowmon::chain::{Bounds, OutOfRange};

#[test]
fn a_gauge_is_not_a_hop_loss_skips_over_it() {
    let hops = [
        hop(Flowing, 1000),
        gauge(Flowing, Some(7.0)),
        hop(Flowing, 700),
    ];

    let v = with_gauges(&hops, vec![None, Some(Bounds::default())]);

    assert_eq!(v[1].loss, None);
    assert!((v[2].loss.unwrap() - 0.3).abs() < 1e-9, "{:?}", v[2]);
}

#[test]
fn a_silent_gauge_is_not_where_the_flow_stops() {
    let hops = [hop(Flowing, 1000), gauge(Idle, Some(7.0)), hop(Never, 0)];

    let v = with_gauges(&hops, vec![None, Some(Bounds::default())]);

    assert!(!v[1].stops_here);
    assert!(v[2].stops_here, "the hop after it still is");
}

#[test]
fn a_gauge_outside_its_bounds_is_degraded() {
    let bounds = Bounds {
        min: Some(1.0),
        max: Some(500.0),
    };
    let hops = [
        gauge(Flowing, Some(600.0)),
        gauge(Flowing, Some(0.5)),
        gauge(Flowing, Some(42.0)),
        gauge(Never, None),
    ];

    let v = with_gauges(&hops, vec![Some(bounds); 4]);

    assert_eq!(v[0].out_of_range, Some(OutOfRange::Above(500.0)));
    assert!(v[0].degraded);
    assert_eq!(v[1].out_of_range, Some(OutOfRange::Below(1.0)));
    assert!(v[1].degraded);
    assert_eq!(v[2].out_of_range, None);
    assert!(!v[2].degraded);
    assert_eq!(v[3].out_of_range, None, "no reading, nothing to judge");
}
