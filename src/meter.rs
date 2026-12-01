//! Rate and state tracking for one tap. Time is always passed in, never read here.
//!
//! Packets are counted into a ring of 100 ms buckets covering the history span, so
//! memory stays fixed whatever the packet rate.

use std::time::{Duration, Instant};

const BUCKET: Duration = Duration::from_millis(100);
const BUCKETS_PER_SEC: u64 = 10;
/// Seconds of per-second history kept for the sparkline.
pub const HISTORY_SECS: usize = 10;
const RING_LEN: usize = HISTORY_SECS * BUCKETS_PER_SEC as usize;
/// Span of [`Snapshot::recent_packets`], for comparing taps with each other.
pub const RECENT_SECS: u64 = 5;
const DEFAULT_IDLE_AFTER: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TapState {
    /// No packet since the tap started.
    Never,
    Flowing,
    /// Packets were seen, but none for longer than the idle threshold.
    Idle,
    /// The capture itself failed (see [`Snapshot::error`]). Set by the tap, never the meter.
    Error,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub state: TapState,
    /// Packets per second over the last second.
    pub pps: f64,
    /// Wire bits per second over the last second.
    pub bps: f64,
    /// Time since the most recent packet, if any.
    pub last_seen_ago: Option<Duration>,
    /// Packets in each of the last `HISTORY_SECS` seconds, oldest first; the last
    /// entry is the current (partial) second.
    pub history: Vec<u64>,
    /// Packets in the `RECENT_SECS` before the current (unfinished) 100 ms bucket. It
    /// ends at "now" rather than at a second boundary, so it lines up across taps
    /// started at different times: what loss between hops is worked out from.
    pub recent_packets: u64,
    pub total_packets: u64,
    pub total_bytes: u64,
    /// Why the capture failed, when `state` is `Error`.
    pub error: Option<String>,
    /// The same packets found here and at the tap before this one in its path. Set
    /// by the path, never the meter.
    pub matched: Option<crate::matching::Match>,
    /// A gauge's latest reading (None for taps that count events).
    pub value: Option<f64>,
    /// A gauge's last reading in each of the last `HISTORY_SECS` seconds, oldest first.
    pub values: Vec<Option<f64>>,
}

#[derive(Clone, Copy, Default)]
struct Bucket {
    tick: u64,
    packets: u64,
    bytes: u64,
    /// A gauge's last reading in this bucket.
    value: Option<f64>,
}

pub struct Meter {
    started: Instant,
    ring: [Bucket; RING_LEN],
    last_seen: Option<Instant>,
    idle_after: Duration,
    total_packets: u64,
    total_bytes: u64,
    /// A gauge's latest reading, and when it was taken.
    value: Option<(Instant, f64)>,
}

impl Meter {
    pub fn new(started: Instant) -> Self {
        Meter {
            started,
            // Tick u64::MAX marks a bucket as never used.
            ring: [Bucket {
                tick: u64::MAX,
                ..Bucket::default()
            }; RING_LEN],
            last_seen: None,
            idle_after: DEFAULT_IDLE_AFTER,
            total_packets: 0,
            total_bytes: 0,
            value: None,
        }
    }

    pub fn idle_after(mut self, d: Duration) -> Self {
        self.idle_after = d;
        self
    }

    /// One packet of `wire_len` bytes arrived at `now`.
    pub fn record(&mut self, now: Instant, wire_len: u32) {
        let tick = self.tick(now);
        let slot = &mut self.ring[(tick % RING_LEN as u64) as usize];
        if slot.tick != tick {
            *slot = Bucket {
                tick,
                packets: 0,
                bytes: 0,
                value: None,
            };
        }
        slot.packets += 1;
        slot.bytes += wire_len as u64;
        self.total_packets += 1;
        self.total_bytes += wire_len as u64;
        self.last_seen = Some(self.last_seen.map_or(now, |t| t.max(now)));
    }

    /// A gauge reading `v` taken at `now`. It counts as an event too, so the state
    /// (flowing, idle, ...) works as for any tap.
    pub fn record_value(&mut self, now: Instant, v: f64) {
        self.record(now, 0);
        let tick = self.tick(now);
        self.ring[(tick % RING_LEN as u64) as usize].value = Some(v);
        if self.value.is_none_or(|(at, _)| at <= now) {
            self.value = Some((now, v));
        }
    }

    pub fn snapshot(&self, now: Instant) -> Snapshot {
        let cur = self.tick(now);

        let (packets, bytes) = self.sum_ticks(cur.saturating_sub(BUCKETS_PER_SEC - 1), cur);

        let cur_sec = cur / BUCKETS_PER_SEC;
        let history = (0..HISTORY_SECS as u64)
            .map(|i| {
                let back = HISTORY_SECS as u64 - 1 - i;
                match cur_sec.checked_sub(back) {
                    Some(sec) => {
                        let first = sec * BUCKETS_PER_SEC;
                        self.sum_ticks(first, first + BUCKETS_PER_SEC - 1).0
                    }
                    None => 0,
                }
            })
            .collect();
        let values = (0..HISTORY_SECS as u64)
            .map(|i| {
                let sec = cur_sec.checked_sub(HISTORY_SECS as u64 - 1 - i)?;
                let first = sec * BUCKETS_PER_SEC;
                self.last_value(first, first + BUCKETS_PER_SEC - 1)
            })
            .collect();

        let recent = RECENT_SECS * BUCKETS_PER_SEC;
        let recent_packets = match cur.checked_sub(1) {
            Some(last) => self.sum_ticks(last.saturating_sub(recent - 1), last).0,
            None => 0,
        };

        let last_seen_ago = self.last_seen.map(|t| now.saturating_duration_since(t));
        let state = match last_seen_ago {
            None => TapState::Never,
            Some(ago) if ago > self.idle_after => TapState::Idle,
            Some(_) => TapState::Flowing,
        };

        Snapshot {
            state,
            pps: packets as f64,
            bps: (bytes * 8) as f64,
            last_seen_ago,
            history,
            recent_packets,
            total_packets: self.total_packets,
            total_bytes: self.total_bytes,
            error: None,
            matched: None,
            value: self.value.map(|(_, v)| v),
            values,
        }
    }

    fn tick(&self, t: Instant) -> u64 {
        (t.saturating_duration_since(self.started).as_nanos() / BUCKET.as_nanos()) as u64
    }

    /// The latest gauge reading in ticks `first..=last` still held by the ring.
    fn last_value(&self, first: u64, last: u64) -> Option<f64> {
        self.ring
            .iter()
            .filter(|b| b.tick != u64::MAX && b.tick >= first && b.tick <= last)
            .filter_map(|b| Some((b.tick, b.value?)))
            .max_by_key(|&(tick, _)| tick)
            .map(|(_, v)| v)
    }

    /// Packets and bytes in ticks `first..=last` still held by the ring.
    fn sum_ticks(&self, first: u64, last: u64) -> (u64, u64) {
        self.ring
            .iter()
            .filter(|b| b.tick != u64::MAX && b.tick >= first && b.tick <= last)
            .fold((0, 0), |(p, by), b| (p + b.packets, by + b.bytes))
    }
}
