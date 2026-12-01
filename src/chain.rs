//! What a chain of taps says as a whole: how much is lost between neighbouring hops,
//! and where the flow stops. Pure: snapshots in, verdicts out.

use crate::meter::{Snapshot, TapState};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ChainOptions {
    /// A hop is degraded when it sees this fraction less than the hop before it.
    pub degraded_drop: f64,
    /// Below this many recent packets upstream, a loss figure would be noise.
    pub min_packets: u64,
}

impl Default for ChainOptions {
    fn default() -> Self {
        ChainOptions {
            degraded_drop: 0.2,
            min_packets: 10,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Verdict {
    /// Fraction fewer packets than the previous hop (0.74 = 74% lost; negative when
    /// this hop sees more). An estimate: only meaningful when neighbouring taps'
    /// filters select the same traffic.
    pub loss: Option<f64>,
    /// Flowing, but losing more than `degraded_drop` since the previous hop.
    pub degraded: bool,
    /// The first hop not flowing, while every hop before it is.
    pub stops_here: bool,
}

pub fn analyze(hops: &[Snapshot], opts: &ChainOptions) -> Vec<Verdict> {
    let mut verdicts = Vec::with_capacity(hops.len());
    let mut all_flowing_so_far = true;
    for (i, hop) in hops.iter().enumerate() {
        let flowing = hop.state == TapState::Flowing;
        let loss = i
            .checked_sub(1)
            .map(|p| hops[p].recent_packets)
            .filter(|&upstream| upstream >= opts.min_packets)
            .map(|upstream| 1.0 - hop.recent_packets as f64 / upstream as f64);
        verdicts.push(Verdict {
            loss,
            degraded: flowing && loss.is_some_and(|l| l >= opts.degraded_drop),
            stops_here: i > 0 && all_flowing_so_far && !flowing,
        });
        all_flowing_so_far &= flowing;
    }
    verdicts
}
