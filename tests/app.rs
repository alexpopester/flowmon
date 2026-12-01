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

fn tabs() -> App {
    App::with_tabs(vec![("a".into(), 3), ("b".into(), 2), ("c".into(), 1)])
}

#[test]
fn tab_and_number_keys_switch_paths() {
    let mut app = tabs();
    assert_eq!(app.tab(), 0);
    assert_eq!(app.view_options().tabs, ["a", "b", "c"]);

    app.handle_key(key(KeyCode::Tab));
    assert_eq!((app.tab(), app.view_options().title.as_str()), (1, "b"));
    app.handle_key(key(KeyCode::Tab));
    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.tab(), 0, "wraps around");
    app.handle_key(key(KeyCode::BackTab));
    assert_eq!(app.tab(), 2);
    app.handle_key(key(KeyCode::Char('2')));
    assert_eq!(app.tab(), 1);
    app.handle_key(key(KeyCode::Char('9')));
    assert_eq!(app.tab(), 1, "no such path");
}

#[test]
fn each_path_keeps_its_own_selection() {
    let mut app = tabs();
    app.handle_key(key(KeyCode::Down));
    app.handle_key(key(KeyCode::Down));
    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.view_options().selected, 0);
    app.handle_key(key(KeyCode::Down));
    app.handle_key(key(KeyCode::Down));
    assert_eq!(app.view_options().selected, 1, "path b has 2 taps");

    app.handle_key(key(KeyCode::BackTab));
    assert_eq!(app.view_options().selected, 2);
}

#[test]
fn switching_paths_while_paused_freezes_the_new_path() {
    let mut app = tabs();
    let t0 = Instant::now();
    let frame = |n: usize| vec![Meter::new(t0).snapshot(t0); n];
    app.handle_key(key(KeyCode::Char('p')));
    assert_eq!(app.shown(frame(3)).len(), 3);

    app.handle_key(key(KeyCode::Tab));

    assert_eq!(app.shown(frame(2)).len(), 2, "path b's frame, not a's");
    assert!(app.view_options().paused);
}
