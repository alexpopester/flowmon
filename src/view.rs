//! The chain view: one row per tap, drawn into a ratatui frame. Pure rendering — no
//! terminal, clock or taps — so it is tested by drawing into a `TestBackend`.

use crate::chain::Verdict;
use crate::fmt;
use crate::meter::{Snapshot, TapState};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// What one tap row shows.
pub struct Row<'a> {
    pub name: &'a str,
    pub iface: &'a str,
    pub filter: &'a str,
    pub status: &'a Snapshot,
    /// What the chain says about this hop (default in a grid: nothing).
    pub verdict: Verdict,
    /// Counts lines, not packets.
    pub lines: bool,
    /// Reads a value: shown instead of the rate.
    pub gauge: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ViewOptions {
    /// Path name shown in the header.
    pub title: String,
    /// Index of the highlighted row.
    pub selected: usize,
    /// Show rates in bytes instead of bits.
    pub bytes: bool,
    /// Unordered taps: no chain connectors.
    pub grid: bool,
    /// The display is frozen (taps keep counting underneath).
    pub paused: bool,
    /// All paths, when there is more than one, and which is shown.
    pub tabs: Vec<String>,
    pub tab: usize,
}

const SPARKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
const KEYS: &str = "↑↓ select  p pause  s bits/bytes  q quit ";

pub fn draw(frame: &mut Frame, rows: &[Row], opts: &ViewOptions) {
    let area = frame.area();
    let [header, rule, body] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Fill(1),
    ])
    .areas(area);

    let mut title = if opts.tabs.len() > 1 {
        let mut spans = vec![Span::raw(" PATH:")];
        for (i, name) in opts.tabs.iter().enumerate() {
            let style = match i == opts.tab {
                true => Style::new().add_modifier(Modifier::BOLD | Modifier::REVERSED),
                false => Style::new().fg(Color::DarkGray),
            };
            spans.push(Span::raw(" "));
            spans.push(Span::styled(format!(" {} {name} ", i + 1), style));
        }
        spans
    } else {
        vec![Span::styled(
            format!(" PATH: {}", opts.title),
            Style::new().add_modifier(Modifier::BOLD),
        )]
    };
    if opts.paused {
        title.push(Span::styled("  ⏸ PAUSED", Style::new().fg(Color::Yellow)));
    }
    frame.render_widget(Paragraph::new(Line::from(title)), header);
    let keys = match opts.tabs.len() > 1 {
        true => format!("Tab path  {KEYS}"),
        false => KEYS.to_string(),
    };
    frame.render_widget(
        Paragraph::new(keys)
            .alignment(Alignment::Right)
            .style(Style::new().fg(Color::DarkGray)),
        header,
    );
    frame.render_widget(
        Paragraph::new("─".repeat(rule.width as usize)).style(Style::new().fg(Color::DarkGray)),
        rule,
    );

    frame.render_widget(Paragraph::new(body_lines(rows, opts)), body);
}

fn body_lines<'a>(rows: &[Row], opts: &ViewOptions) -> Vec<Line<'a>> {
    let w_name = col_width(rows.iter().map(|r| r.name));
    let w_iface = col_width(rows.iter().map(|r| r.iface));
    let w_filter = col_width(rows.iter().map(|r| r.filter)).min(28);

    let mut lines: Vec<Line> = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        if i > 0 && !opts.grid {
            lines.push(Line::styled("   │", Style::new().fg(Color::DarkGray)));
        }
        let s = r.status;
        let v = r.verdict;
        let (dot, color) = match v.degraded {
            true => ('◐', Color::Yellow),
            false => state_dot(s.state),
        };
        let row_style = if i == opts.selected {
            Style::new().add_modifier(Modifier::REVERSED)
        } else {
            Style::new()
        };
        lines.push(
            Line::from(vec![
                Span::styled(format!(" {dot} "), Style::new().fg(color)),
                Span::raw(format!("{:w_name$}  ", r.name)),
                Span::raw(format!("{:w_iface$}  ", r.iface)),
                Span::raw(format!("{:w_filter$}  ", truncate(r.filter, w_filter))),
                Span::raw(format!("{:>9}  ", rate_or_value(r))),
                Span::raw(format!(
                    "{:>10}  ",
                    match r.gauge {
                        true => String::new(),
                        false => fmt::rate(s.bps, opts.bytes),
                    }
                )),
                Span::styled(
                    format!(
                        "{}  ",
                        match r.gauge {
                            true => value_sparkline(&s.values),
                            false => sparkline(&s.history),
                        }
                    ),
                    Style::new().fg(color),
                ),
                Span::raw(format!("{:<10}", fmt::last_seen(s.last_seen_ago))),
                note(&v),
            ])
            .style(row_style),
        );
        if let Some(e) = &s.error {
            lines.push(Line::styled(
                format!("   └ {e}"),
                Style::new().fg(Color::Red),
            ));
        }
    }
    lines
}

/// Loss and "stops here", after the row.
fn note<'a>(v: &Verdict) -> Span<'a> {
    if v.stops_here {
        return Span::styled(
            "  ✖ STOPS HERE",
            Style::new().fg(Color::Red).add_modifier(Modifier::BOLD),
        );
    }
    let text = fmt::verdict_note(v);
    match (text.is_empty(), v.degraded) {
        (true, _) => Span::raw(""),
        (false, true) => Span::styled(format!("  ⚠ {text}"), Style::new().fg(Color::Yellow)),
        (false, false) => Span::styled(format!("  {text}"), Style::new().fg(Color::DarkGray)),
    }
}

fn state_dot(state: TapState) -> (char, Color) {
    match state {
        TapState::Flowing => ('●', Color::Green),
        TapState::Idle => ('◌', Color::Yellow),
        TapState::Never => ('○', Color::DarkGray),
        TapState::Error => ('✖', Color::Red),
    }
}

/// Bars scaled to the busiest second shown; a second with no packets is blank.
fn sparkline(history: &[u64]) -> String {
    let max = history.iter().copied().max().unwrap_or(0);
    history
        .iter()
        .map(|&v| {
            if max == 0 || v == 0 {
                ' '
            } else {
                SPARKS[((v * (SPARKS.len() as u64 - 1)) / max) as usize]
            }
        })
        .collect()
}

/// Events per second, or a gauge's latest value.
fn rate_or_value(r: &Row) -> String {
    match (r.gauge, r.status.value) {
        (true, Some(v)) => fmt::value(v),
        (true, None) => "-".into(),
        (false, _) => format!(
            "{} {}",
            fmt::count(r.status.pps),
            if r.lines { "l/s" } else { "pps" }
        ),
    }
}

/// Readings scaled from the lowest to the highest shown; a gap where a second had none.
fn value_sparkline(values: &[Option<f64>]) -> String {
    let present = values.iter().flatten().copied();
    let lo = present.clone().fold(f64::INFINITY, f64::min);
    let hi = present.fold(f64::NEG_INFINITY, f64::max);
    let top = (SPARKS.len() - 1) as f64;
    values
        .iter()
        .map(|v| match v {
            None => ' ',
            Some(_) if hi <= lo => SPARKS[SPARKS.len() / 2],
            Some(v) => SPARKS[((v - lo) / (hi - lo) * top) as usize],
        })
        .collect()
}

fn col_width<'a>(values: impl Iterator<Item = &'a str>) -> usize {
    values.map(|v| v.chars().count()).max().unwrap_or(0)
}

fn truncate(s: &str, width: usize) -> String {
    if s.chars().count() <= width {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(width.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}
