//! Human-readable numbers, shared by the TUI and the plain table.

use crate::meter::TapState;
use std::time::Duration;

/// 1234.0 -> "1.2k".
pub fn count(v: f64) -> String {
    si(v, "")
}

/// Bits per second, shown as bits ("9.8 Mb/s") or bytes ("1.2 MB/s").
pub fn rate(bps: f64, bytes: bool) -> String {
    if bytes {
        si(bps / 8.0, "B/s")
    } else {
        si(bps, "b/s")
    }
}

pub fn last_seen(ago: Option<Duration>) -> String {
    match ago {
        None => "never".into(),
        Some(d) if d < Duration::from_secs(60) => format!("{:.1}s ago", d.as_secs_f64()),
        Some(d) => format!("{}m{:02}s ago", d.as_secs() / 60, d.as_secs() % 60),
    }
}

pub fn state_label(s: TapState) -> &'static str {
    match s {
        TapState::Never => "never",
        TapState::Flowing => "flowing",
        TapState::Idle => "idle",
        TapState::Error => "error",
    }
}

fn si(v: f64, unit: &str) -> String {
    let (scaled, prefix) = match v {
        v if v >= 1e9 => (v / 1e9, "G"),
        v if v >= 1e6 => (v / 1e6, "M"),
        v if v >= 1e3 => (v / 1e3, "k"),
        v => (v, ""),
    };
    let number = if prefix.is_empty() {
        format!("{scaled:.0}")
    } else {
        format!("{scaled:.1}")
    };
    if unit.is_empty() {
        format!("{number}{prefix}")
    } else {
        format!("{number} {prefix}{unit}")
    }
}

/// A loss fraction as shown next to a hop ("−74%"), or `None` when it rounds to
/// nothing lost (including gains, which are not losses).
pub fn loss(fraction: f64) -> Option<String> {
    let percent = (fraction * 100.0).round();
    (percent >= 1.0).then(|| format!("−{percent}%"))
}

/// Seconds between hops: "0.42ms", "250ms", "1.50s"; negative when the hosts' clocks
/// disagree by more than the latency.
pub fn latency(secs: f64) -> String {
    let sign = if secs < 0.0 { "−" } else { "" };
    match secs.abs() {
        a if a < 0.001 => format!("{sign}{:.2}ms", a * 1e3),
        a if a < 0.01 => format!("{sign}{:.1}ms", a * 1e3),
        a if a < 1.0 => format!("{sign}{:.0}ms", a * 1e3),
        a => format!("{sign}{a:.2}s"),
    }
}

/// Loss, latency and rate remarks for a hop ("−74% · 3.0ms", "≈−74%" when estimated
/// from rates, "below expected rate"), or "".
pub fn verdict_note(v: &crate::chain::Verdict) -> String {
    let lost = v.loss.and_then(loss).map(|l| match v.exact {
        true => l,
        false => format!("≈{l}"),
    });
    let mut parts: Vec<String> = Vec::new();
    match (lost, v.latency.map(latency)) {
        (Some(l), Some(t)) => parts.push(format!("{l} · {t}")),
        (Some(s), None) | (None, Some(s)) => parts.push(s),
        (None, None) => {}
    }
    if v.below_expected {
        parts.push("below expected rate".into());
    }
    match v.out_of_range {
        Some(crate::chain::OutOfRange::Above(max)) => {
            parts.push(format!("above max {}", value(max)))
        }
        Some(crate::chain::OutOfRange::Below(min)) => {
            parts.push(format!("below min {}", value(min)))
        }
        None => {}
    }
    parts.join(", ")
}

/// A gauge reading: "42", "0.42", "17.5", "1.2k".
pub fn value(v: f64) -> String {
    if v.abs() >= 1000.0 {
        let sign = if v < 0.0 { "-" } else { "" };
        return format!("{sign}{}", count(v.abs()));
    }
    let s = format!("{v:.2}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s == "-0" { "0".into() } else { s.into() }
}
