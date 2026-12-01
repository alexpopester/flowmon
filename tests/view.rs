use flowmon::chain::Verdict;
use flowmon::meter::{Snapshot, TapState};
use flowmon::view::{self, Row, ViewOptions};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use std::time::Duration;

fn snap(state: TapState, pps: f64, bps: f64) -> Snapshot {
    Snapshot {
        state,
        pps,
        bps,
        last_seen_ago: match state {
            TapState::Never => None,
            _ => Some(Duration::from_millis(100)),
        },
        history: vec![1, 2, 3, 4, 5, 6, 7, 8, 8, 8],
        recent_packets: 0,
        total_packets: 0,
        total_bytes: 0,
        error: None,
        matched: None,
        value: None,
        values: vec![None; 10],
    }
}

fn row<'a>(name: &'a str, status: &'a Snapshot) -> Row<'a> {
    Row {
        name,
        iface: "eth1",
        filter: "udp dst port 5000",
        status,
        verdict: Verdict::default(),
        lines: false,
        gauge: false,
    }
}

/// Render and return the screen as lines of text.
fn render(rows: &[Row], opts: &ViewOptions) -> Vec<String> {
    let mut terminal = Terminal::new(TestBackend::new(110, 16)).unwrap();
    terminal.draw(|f| view::draw(f, rows, opts)).unwrap();
    let buf = terminal.backend().buffer().clone();
    (0..buf.area.height)
        .map(|y| {
            (0..buf.area.width)
                .map(|x| buf[(x, y)].symbol())
                .collect::<String>()
        })
        .collect()
}

fn line_with<'a>(screen: &'a [String], needle: &str) -> &'a str {
    screen
        .iter()
        .find(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("no line containing {needle:?} in:\n{}", screen.join("\n")))
}

#[test]
fn a_flowing_tap_shows_its_rate_sparkline_and_last_seen() {
    let s = snap(TapState::Flowing, 1200.0, 9_800_000.0);
    let screen = render(&[row("sensor-gw", &s)], &ViewOptions::default());

    let line = line_with(&screen, "sensor-gw");
    for part in [
        "●",
        "eth1",
        "udp dst port 5000",
        "1.2k pps",
        "9.8 Mb/s",
        "0.1s ago",
    ] {
        assert!(line.contains(part), "missing {part:?} in {line:?}");
    }
    assert!(line.contains('█'), "sparkline peak in {line:?}");
}

#[test]
fn chain_rows_are_joined_and_failures_explain_themselves() {
    let a = snap(TapState::Flowing, 10.0, 8000.0);
    let mut b = snap(TapState::Error, 0.0, 0.0);
    b.error = Some("sudo: a password is required (exit status: 1)".into());
    let c = snap(TapState::Never, 0.0, 0.0);
    let screen = render(
        &[row("fw-01", &a), row("relay-a", &b), row("ingest-01", &c)],
        &ViewOptions::default(),
    );

    let at = |needle: &str| screen.iter().position(|l| l.contains(needle)).unwrap();
    let (fw, relay, ingest) = (at("fw-01"), at("relay-a"), at("ingest-01"));
    assert!(fw < relay && relay < ingest, "rows keep chain order");
    assert!(
        screen[fw + 1].trim_start().starts_with('│'),
        "connector after first hop:\n{}",
        screen.join("\n")
    );

    assert!(line_with(&screen, "relay-a").contains('✖'));
    assert!(
        line_with(&screen, "password is required")
            .find("sudo")
            .unwrap()
            > 3,
        "error indented under its row"
    );
    let ingest_line = line_with(&screen, "ingest-01");
    assert!(
        ingest_line.contains('○') && ingest_line.contains("never"),
        "{ingest_line}"
    );
}

use ratatui::style::Modifier;

fn render_buffer(rows: &[Row], opts: &ViewOptions) -> ratatui::buffer::Buffer {
    let mut terminal = Terminal::new(TestBackend::new(110, 16)).unwrap();
    terminal.draw(|f| view::draw(f, rows, opts)).unwrap();
    terminal.backend().buffer().clone()
}

#[test]
fn the_selected_row_is_highlighted() {
    let (a, b) = (
        snap(TapState::Flowing, 1.0, 8.0),
        snap(TapState::Flowing, 1.0, 8.0),
    );
    let rows = [row("first", &a), row("second", &b)];
    let opts = ViewOptions {
        selected: 1,
        ..ViewOptions::default()
    };

    let buf = render_buffer(&rows, &opts);
    let screen = render(&rows, &opts);
    let y_of = |name: &str| screen.iter().position(|l| l.contains(name)).unwrap() as u16;
    let reversed = |y: u16| buf[(5, y)].modifier.contains(Modifier::REVERSED);

    assert!(reversed(y_of("second")));
    assert!(!reversed(y_of("first")));
}

#[test]
fn bytes_mode_shows_rates_in_bytes() {
    let s = snap(TapState::Flowing, 1.0, 9_800_000.0);
    let opts = ViewOptions {
        bytes: true,
        ..ViewOptions::default()
    };

    let screen = render(&[row("gw", &s)], &opts);

    assert!(line_with(&screen, "gw").contains("1.2 MB/s"));
}

#[test]
fn a_grid_path_has_no_chain_connectors() {
    let (a, b) = (
        snap(TapState::Flowing, 1.0, 8.0),
        snap(TapState::Flowing, 1.0, 8.0),
    );
    let opts = ViewOptions {
        grid: true,
        ..ViewOptions::default()
    };

    let screen = render(&[row("first", &a), row("second", &b)], &opts);

    assert!(
        !screen.iter().any(|l| l.trim_start().starts_with('│')),
        "{}",
        screen.join("\n")
    );
}

#[test]
fn the_header_names_the_path_and_shows_when_paused() {
    let s = snap(TapState::Flowing, 1.0, 8.0);
    let opts = ViewOptions {
        title: "telemetry-ingest".into(),
        paused: true,
        ..ViewOptions::default()
    };

    let screen = render(&[row("gw", &s)], &opts);

    let header = &screen[0];
    assert!(header.contains("telemetry-ingest"), "{header}");
    assert!(header.contains("PAUSED"), "{header}");
    assert!(header.contains("q quit"), "{header}");
}

#[test]
fn a_degraded_hop_shows_its_loss_as_a_warning() {
    let s = snap(TapState::Flowing, 310.0, 2_500_000.0);
    let degraded = Row {
        verdict: Verdict {
            loss: Some(0.74),
            degraded: true,
            stops_here: false,
            below_expected: false,
            ..Verdict::default()
        },
        ..row("relay-a", &s)
    };
    let screen = render(&[degraded], &ViewOptions::default());

    let line = line_with(&screen, "relay-a");
    assert!(line.contains("◐"), "{line}");
    assert!(line.contains("⚠ ≈−74%"), "estimated from rates: {line}");
}

#[test]
fn a_small_loss_is_shown_quietly_and_a_gain_not_at_all() {
    let s = snap(TapState::Flowing, 1200.0, 9_800_000.0);
    let lossy = Row {
        verdict: Verdict {
            loss: Some(0.05),
            ..Verdict::default()
        },
        ..row("fw-01", &s)
    };
    let gain = Row {
        verdict: Verdict {
            loss: Some(-0.3),
            ..Verdict::default()
        },
        ..row("fw-02", &s)
    };
    let screen = render(&[lossy, gain], &ViewOptions::default());

    let lossy = line_with(&screen, "fw-01");
    assert!(lossy.contains("−5%") && !lossy.contains('⚠'), "{lossy}");
    assert!(lossy.contains('●'), "still plain flowing: {lossy}");
    let gain = line_with(&screen, "fw-02");
    assert!(!gain.contains('%'), "{gain}");
}

#[test]
fn the_hop_where_the_flow_stops_says_so() {
    let up = snap(TapState::Flowing, 1200.0, 9_800_000.0);
    let down = snap(TapState::Never, 0.0, 0.0);
    let stopped = Row {
        verdict: Verdict {
            stops_here: true,
            ..Verdict::default()
        },
        ..row("ingest-01", &down)
    };
    let screen = render(&[row("sensor-gw", &up), stopped], &ViewOptions::default());

    assert!(line_with(&screen, "ingest-01").contains("✖ STOPS HERE"));
    assert!(!line_with(&screen, "sensor-gw").contains("STOPS"));
}

#[test]
fn a_hop_below_its_expected_rate_says_so() {
    let s = snap(TapState::Flowing, 310.0, 2_500_000.0);
    let slow = Row {
        verdict: Verdict {
            degraded: true,
            below_expected: true,
            ..Verdict::default()
        },
        ..row("fw-01", &s)
    };
    let screen = render(&[slow], &ViewOptions::default());

    let line = line_with(&screen, "fw-01");
    assert!(
        line.contains("◐") && line.contains("⚠ below expected rate"),
        "{line}"
    );
}

#[test]
fn with_several_paths_the_header_lists_them_numbered() {
    let s = snap(TapState::Flowing, 1.0, 8.0);
    let opts = ViewOptions {
        title: "admin".into(),
        tabs: vec!["telemetry-ingest".into(), "admin".into()],
        tab: 1,
        ..ViewOptions::default()
    };
    let screen = render(&[row("web", &s)], &opts);

    assert!(screen[0].contains(" 1 telemetry-ingest "), "{}", screen[0]);
    assert!(screen[0].contains(" 2 admin "), "{}", screen[0]);
    assert!(screen[0].contains("Tab path"), "{}", screen[0]);

    let single = render(
        &[row("web", &s)],
        &ViewOptions {
            title: "x".into(),
            ..ViewOptions::default()
        },
    );
    assert!(
        single[0].contains("PATH: x") && !single[0].contains("Tab"),
        "{}",
        single[0]
    );
}

#[test]
fn a_line_tap_shows_lines_per_second() {
    let s = snap(TapState::Flowing, 12.0, 8000.0);
    let log = Row {
        lines: true,
        iface: "line",
        filter: "tail -F /app/log",
        ..row("web:tail", &s)
    };
    let screen = render(&[log], &ViewOptions::default());

    let line = line_with(&screen, "web:tail");
    assert!(line.contains("12 l/s") && !line.contains("pps"), "{line}");
    assert!(line.contains("tail -F /app/log"), "{line}");
}

#[test]
fn a_gauge_shows_its_value_and_a_sparkline_of_values() {
    let s = Snapshot {
        value: Some(42.0),
        values: vec![None, None, Some(10.0), Some(20.0), Some(42.0)],
        ..snap(TapState::Flowing, 1.0, 0.0)
    };
    let conns = Row {
        gauge: true,
        iface: "gauge",
        filter: "ss -tn | wc -l",
        ..row("vm:ss", &s)
    };
    let screen = render(&[conns], &ViewOptions::default());

    let line = line_with(&screen, "vm:ss");
    assert!(line.contains(" 42 "), "{line}");
    assert!(!line.contains("pps") && !line.contains("b/s"), "{line}");
    assert!(line.contains("  ▁▃█"), "lowest to highest reading: {line}");
}
