//! What a path of taps says as a whole: how much is lost between neighbouring hops,
//! where the flow stops, which taps run below their expected rate, and which gauges
//! are out of bounds. Pure: snapshots (with packet matches) in, verdicts out.

use crate::meter::{RECENT_SECS, Snapshot, TapState};

#[derive(Debug, Clone, PartialEq)]
pub struct ChainOptions {
    /// A hop is degraded when it sees this fraction less than the hop before it.
    pub degraded_drop: f64,
    /// Below this many recent packets upstream, a loss figure would be noise.
    pub min_packets: u64,
    /// The taps are unrelated, not hops in order: no loss and no "stops here".
    pub grid: bool,
    /// Per tap (by index; missing means none): degraded when flowing below this rate.
    pub expect_pps: Vec<Option<f64>>,
    /// Per tap (by index; missing means no): counts lines, not packets. Loss is only
    /// worked out between neighbours of the same kind.
    pub line_taps: Vec<bool>,
    /// Per tap (by index; missing means not a gauge): a gauge's bounds. Gauges are
    /// observations, not hops: they have no loss, are never where the flow stops, and
    /// the hop after one is compared with the hop before it.
    pub gauges: Vec<Option<Bounds>>,
}

impl Default for ChainOptions {
    fn default() -> Self {
        ChainOptions {
            degraded_drop: 0.2,
            min_packets: 10,
            grid: false,
            expect_pps: Vec::new(),
            line_taps: Vec::new(),
            gauges: Vec::new(),
        }
    }
}

/// Where a gauge's value should stay.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Bounds {
    pub min: Option<f64>,
    pub max: Option<f64>,
}

/// A gauge value past one of its bounds (which it holds).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum OutOfRange {
    Below(f64),
    Above(f64),
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Verdict {
    /// Fraction fewer packets than the previous hop (0.74 = 74% lost; negative when
    /// this hop sees more).
    pub loss: Option<f64>,
    /// `loss` counts which packets arrived. Otherwise it's an estimate from the rate
    /// difference, only meaningful when neighbouring taps' filters select the same
    /// traffic, and skewed while a hop delivers a backlog.
    pub exact: bool,
    /// Median seconds since the previous hop saw the same packets (with the clock
    /// difference between their hosts).
    pub latency: Option<f64>,
    /// Flowing, but losing more than `degraded_drop` since the previous hop, below
    /// its expected rate, or (a gauge) out of bounds.
    pub degraded: bool,
    /// Flowing below its expected rate.
    pub below_expected: bool,
    /// A gauge whose latest value is outside its bounds.
    pub out_of_range: Option<OutOfRange>,
    /// The first hop not flowing, while every hop before it is.
    pub stops_here: bool,
}

pub fn analyze(hops: &[Snapshot], opts: &ChainOptions) -> Vec<Verdict> {
    let is_line = |i: usize| opts.line_taps.get(i).copied().unwrap_or(false);
    let bounds = |i: usize| opts.gauges.get(i).copied().flatten();
    let mut verdicts = Vec::with_capacity(hops.len());
    let mut all_flowing_so_far = true;
    // The last tap that is a hop (not a gauge).
    let mut last_hop: Option<usize> = None;
    for (i, hop) in hops.iter().enumerate() {
        let flowing = hop.state == TapState::Flowing;
        if let Some(b) = bounds(i) {
            let out_of_range = match (hop.value, b.min, b.max) {
                (Some(v), Some(min), _) if v < min => Some(OutOfRange::Below(min)),
                (Some(v), _, Some(max)) if v > max => Some(OutOfRange::Above(max)),
                _ => None,
            };
            verdicts.push(Verdict {
                degraded: out_of_range.is_some(),
                out_of_range,
                ..Verdict::default()
            });
            continue;
        }
        let previous = last_hop.filter(|&p| !opts.grid && is_line(p) == is_line(i));
        // Where the same packets were found at both, loss is exact.
        let matched = previous.and(hop.matched.clone());
        let estimate = || {
            previous
                .map(|p| hops[p].recent_packets)
                .filter(|&upstream| upstream >= opts.min_packets)
                .map(|upstream| 1.0 - hop.recent_packets as f64 / upstream as f64)
        };
        let loss = matched.as_ref().map(|m| m.loss).or_else(estimate);
        let rate = hop.recent_packets as f64 / RECENT_SECS as f64;
        let below_expected = flowing
            && opts
                .expect_pps
                .get(i)
                .copied()
                .flatten()
                .is_some_and(|expected| rate < expected);
        verdicts.push(Verdict {
            loss,
            exact: matched.is_some(),
            latency: matched.and_then(|m| m.latency),
            degraded: below_expected || (flowing && loss.is_some_and(|l| l >= opts.degraded_drop)),
            below_expected,
            out_of_range: None,
            stops_here: !opts.grid && last_hop.is_some() && all_flowing_so_far && !flowing,
        });
        all_flowing_so_far &= flowing;
        last_hop = Some(i);
    }
    verdicts
}
