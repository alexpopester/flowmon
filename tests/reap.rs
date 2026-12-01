//! `flowmon reap` stops every leftover flowmon capture of this user on the given hosts,
//! so it lives in its own test binary with a single test: nothing else runs captures
//! alongside it.

mod common;

use common::*;
use flowmon::spec::{Capture, TapSpec};
use std::process::{Child, Command, Stdio};

fn reap(extra: &[&str], tap: &str) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_flowmon"))
        .args(["reap", "--no-sudo"])
        .args(extra)
        .args(["-t", tap])
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

/// Start `tap`'s command as a leftover: its stdin stays open (as if a flowmon still
/// held it), so only reap can stop it. Returns it and the capture's pid.
fn leftover(name: &str, tap: &str, ssh_config: Option<String>) -> (Child, String) {
    let fake = fake_tcpdump(name, &three_packets());
    let spec: TapSpec = tap.parse().unwrap();
    let cmd = spec.command(&Capture {
        sudo: false,
        tcpdump: fake.script.display().to_string(),
        ssh_config,
        ..Capture::default()
    });
    let child = Command::new(&cmd[0])
        .args(&cmd[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    wait_until("leftover capture running", || fake.pid.exists());
    let pid = std::fs::read_to_string(&fake.pid)
        .unwrap()
        .trim()
        .to_string();
    (child, pid)
}

#[test]
fn reap_stops_leftover_captures_and_then_finds_none() {
    let (mut child, pid) = leftover("reap-local", "local|lo|udp", None);

    let (ok, text) = reap(&[], "local|lo|udp");

    assert!(ok, "{text}");
    assert!(text.contains("local: stopped leftover captures"), "{text}");
    wait_until("leftover capture stopped", || !alive(&pid));
    child.wait().unwrap();

    let (ok, text) = reap(&[], "local|lo|udp");
    assert!(ok, "{text}");
    assert!(text.contains("local: none found"), "{text}");

    // The same over ssh, on the host the tap lives on.
    let Some(sshd) = common::sshd::sshd("reap") else {
        return;
    };
    let config = sshd.config.display().to_string();
    let (mut child, pid) = leftover("reap-ssh", "ssh:hop1|eth0|udp", Some(config.clone()));

    let (ok, text) = reap(&["--ssh-config", &config], "ssh:hop1|eth0|udp");

    assert!(ok, "{text}");
    assert!(text.contains("hop1: stopped leftover captures"), "{text}");
    wait_until("remote leftover stopped", || !alive(&pid));
    // With its remote side gone, the leftover ssh ends too.
    child.wait().unwrap();
}
