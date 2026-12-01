//! What a path of taps says as a whole: how much is lost between neighbouring hops,
//! where the flow stops, and which taps run below their expected rate. Pure:
//! snapshots (and packet matches) in, verdicts out.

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
}

impl Default for ChainOptions {
    fn default() -> Self {
        ChainOptions {
            degraded_drop: 0.2,
            min_packets: 10,
            grid: false,
            expect_pps: Vec::new(),
            line_taps: Vec::new(),
        }
    }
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
    /// Flowing, but losing more than `degraded_drop` since the previous hop, or below
    /// its expected rate.
    pub degraded: bool,
    /// Flowing below its expected rate.
    pub below_expected: bool,
    /// The first hop not flowing, while every hop before it is.
    pub stops_here: bool,
}

pub fn analyze(hops: &[Snapshot], opts: &ChainOptions) -> Vec<Verdict> {
    let is_line = |i: usize| opts.line_taps.get(i).copied().unwrap_or(false);
    let mut verdicts = Vec::with_capacity(hops.len());
    let mut all_flowing_so_far = true;
    for (i, hop) in hops.iter().enumerate() {
        let flowing = hop.state == TapState::Flowing;
        let previous = i
            .checked_sub(1)
            .filter(|&p| !opts.grid && is_line(p) == is_line(i));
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
            stops_here: !opts.grid && i > 0 && all_flowing_so_far && !flowing,
        });
        all_flowing_so_far &= flowing;
    }
    verdicts
}
