//! Exact loss and latency between two hops, by finding the same packets at both (see
//! [`crate::ident`]). Pure: trails of (fingerprint, capture time) in, a [`Match`] out.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

/// The fingerprints a tap saw recently, oldest first, with their capture timestamps
/// (the capturing host's clock).
#[derive(Debug, Clone)]
pub struct Trail {
    entries: VecDeque<(u64, Duration)>,
    /// Latest timestamp pushed (capture order isn't strictly timestamp order).
    newest: Option<Duration>,
    keep: Duration,
    cap: usize,
}

impl Default for Trail {
    fn default() -> Self {
        Trail {
            entries: VecDeque::new(),
            newest: None,
            keep: Duration::from_secs(10),
            cap: 500_000,
        }
    }
}

impl Trail {
    pub fn push(&mut self, fingerprint: u64, ts: Duration) {
        self.entries.push_back((fingerprint, ts));
        let newest = self.newest.map_or(ts, |n| n.max(ts));
        self.newest = Some(newest);
        while let Some(&(_, old)) = self.entries.front() {
            if newest.saturating_sub(old) > self.keep || self.entries.len() > self.cap {
                self.entries.pop_front();
            } else {
                break;
            }
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// (fingerprint, capture time), oldest first.
    pub fn entries(&self) -> impl Iterator<Item = (u64, Duration)> + '_ {
        self.entries.iter().copied()
    }

    fn newest(&self) -> Option<Duration> {
        self.newest
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MatchOptions {
    /// Upstream packets younger than this (behind the newest one) may still be on
    /// their way: they aren't judged yet.
    pub grace: Duration,
    /// How much upstream traffic is judged.
    pub window: Duration,
    /// Below this many upstream packets in the window, a figure would be noise.
    pub min_packets: u64,
    /// Below this fraction of downstream packets matching anything upstream, the two
    /// hops are not comparable packet by packet.
    pub min_explained: f64,
}

impl Default for MatchOptions {
    fn default() -> Self {
        MatchOptions {
            grace: Duration::from_secs(2),
            window: Duration::from_secs(5),
            min_packets: 10,
            min_explained: 0.5,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Match {
    /// Upstream packets judged.
    pub sent: u64,
    /// Of those, how many the downstream hop saw.
    pub arrived: u64,
    /// `1 - arrived / sent`.
    pub loss: f64,
    /// Median seconds from upstream to downstream capture. Across hosts this includes
    /// the difference between their clocks, so it can even be negative.
    pub latency: Option<f64>,
}

/// How `down` compares with `up`, its upstream neighbour; None when there's too little
/// upstream traffic to judge.
pub fn compare(up: &Trail, down: &Trail, opts: &MatchOptions) -> Option<Match> {
    let end = up.newest()?.checked_sub(opts.grace)?;
    let start = end.saturating_sub(opts.window);
    let judged: Vec<(u64, Duration)> = up
        .entries
        .iter()
        .copied()
        .filter(|&(_, ts)| ts >= start && ts < end)
        .collect();
    let sent = judged.len() as u64;
    if sent < opts.min_packets {
        return None;
    }

    // If downstream traffic mostly matches nothing upstream, packet identity didn't
    // survive between the two (encapsulation, rewriting, different filters): any loss
    // worked out here would be nonsense.
    let upstream: HashSet<u64> = up.entries.iter().map(|&(fp, _)| fp).collect();
    let (mut there, mut explained) = (0u64, 0u64);
    for &(fp, _) in down
        .entries
        .iter()
        .filter(|&&(_, ts)| ts >= start && ts < end)
    {
        there += 1;
        explained += upstream.contains(&fp) as u64;
    }
    if there >= opts.min_packets && (explained as f64) < there as f64 * opts.min_explained {
        return None;
    }

    // Each downstream sighting explains at most one upstream packet, in order.
    let mut seen: HashMap<u64, VecDeque<Duration>> = HashMap::new();
    for &(fp, ts) in &down.entries {
        seen.entry(fp).or_default().push_back(ts);
    }
    let mut delays = Vec::new();
    for &(fp, ts) in &judged {
        if let Some(at) = seen.get_mut(&fp).and_then(VecDeque::pop_front) {
            delays.push(at.as_secs_f64() - ts.as_secs_f64());
        }
    }
    let arrived = delays.len() as u64;
    delays.sort_by(f64::total_cmp);
    Some(Match {
        sent,
        arrived,
        loss: 1.0 - arrived as f64 / sent as f64,
        latency: delays.get(delays.len() / 2).copied(),
    })
}
