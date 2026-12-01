use flowmon::app::App;
use flowmon::meter::{Meter, Snapshot};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::time::Instant;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

#[test]
fn selection_moves_with_arrows_and_vim_keys_and_stays_in_range() {
    let mut app = App::new("p", 3);

    app.handle_key(key(KeyCode::Up));
    assert_eq!(app.view_options().selected, 0);
    for _ in 0..5 {
        app.handle_key(key(KeyCode::Char('j')));
    }
    assert_eq!(app.view_options().selected, 2);
    app.handle_key(key(KeyCode::Char('k')));
    assert_eq!(app.view_options().selected, 1);
}

#[test]
fn p_and_s_toggle_pause_and_byte_rates() {
    let mut app = App::new("p", 1);

    app.handle_key(key(KeyCode::Char('p')));
    app.handle_key(key(KeyCode::Char('s')));
    assert!(app.view_options().paused);
    assert!(app.view_options().bytes);

    app.handle_key(key(KeyCode::Char('p')));
    assert!(!app.view_options().paused);
}

#[test]
fn q_escape_and_ctrl_c_quit() {
    for k in [
        key(KeyCode::Char('q')),
        key(KeyCode::Esc),
        KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
    ] {
        let mut app = App::new("p", 1);
        assert!(!app.should_quit());
        app.handle_key(k);
        assert!(app.should_quit(), "{k:?}");
    }
}

/// A frame of one tap's status, told apart by its packet total.
fn frame(total: u64) -> Vec<Snapshot> {
    let mut s = Meter::new(Instant::now()).snapshot(Instant::now());
    s.total_packets = total;
    vec![s]
}

fn totals(frame: Vec<Snapshot>) -> Vec<u64> {
    frame.iter().map(|s| s.total_packets).collect()
}

#[test]
fn pausing_freezes_what_is_shown_while_live_values_move_on() {
    let mut app = App::new("p", 1);

    assert_eq!(totals(app.shown(frame(1))), [1]);
    app.handle_key(key(KeyCode::Char('p')));
    assert_eq!(
        totals(app.shown(frame(2))),
        [2],
        "the frame at pause time is kept"
    );
    assert_eq!(
        totals(app.shown(frame(3))),
        [2],
        "later frames are ignored while paused"
    );
    app.handle_key(key(KeyCode::Char('p')));
    assert_eq!(totals(app.shown(frame(4))), [4]);
}
