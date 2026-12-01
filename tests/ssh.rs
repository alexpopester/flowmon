//! Through real ssh: each test starts its own unprivileged sshd on a random localhost
//! port with throwaway keys, and an ssh config whose hosts all lead to it.

mod common;

use common::sshd::{TestSshd, sshd};
use common::*;
use flowmon::meter::TapState;
use flowmon::spec::{Capture, TapSpec};
use flowmon::tap::Tap;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn capture(fake: &FakeTcpdump, sshd: &TestSshd) -> Capture {
    Capture {
        sudo: false,
        tcpdump: fake.script.display().to_string(),
        ssh_config: Some(sshd.config.display().to_string()),
        ..Capture::default()
    }
}

fn wait_for_packets(tap: &Tap, n: u64) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let s = tap.status();
        if s.total_packets >= n {
            return;
        }
        assert!(Instant::now() < deadline, "timed out; last status: {s:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

const AWKWARD_FILTER: &str = "udp port 5000 and not host 10.9.9.9 # $HOME 'quoted' \"too\"";

#[test]
fn captures_through_one_ssh_hop_with_the_filter_intact() {
    let Some(sshd) = sshd("one-hop") else { return };
    let fake = fake_tcpdump("ssh-one-hop", &three_packets());
    let spec: TapSpec = format!("ssh:hop1|eth0|{AWKWARD_FILTER}").parse().unwrap();

    let tap = Tap::start(spec.command(&capture(&fake, &sshd)));

    wait_for_packets(&tap, 3);
    assert_eq!(tap.status().state, TapState::Flowing);
    let args = std::fs::read_to_string(&fake.args).unwrap();
    assert_eq!(args.lines().last(), Some(AWKWARD_FILTER));
}

#[test]
fn captures_through_jump_hosts() {
    let Some(sshd) = sshd("jumps") else { return };
    let fake = fake_tcpdump("ssh-jumps", &three_packets());
    let spec: TapSpec = format!("ssh:hop1>ssh:hop2>ssh:hop3|eth0|{AWKWARD_FILTER}")
        .parse()
        .unwrap();

    let tap = Tap::start(spec.command(&capture(&fake, &sshd)));

    wait_for_packets(&tap, 3);
    let args = std::fs::read_to_string(&fake.args).unwrap();
    assert_eq!(args.lines().last(), Some(AWKWARD_FILTER));
}

#[test]
fn an_ssh_login_failure_shows_ssh_s_reason() {
    let Some(sshd) = sshd("denied") else { return };
    let fake = fake_tcpdump("ssh-denied", &three_packets());
    // Swap in a key the server doesn't know.
    let dir = sshd.config.parent().unwrap().to_path_buf();
    std::fs::write(dir.join("authorized_keys"), "").unwrap();
    let spec: TapSpec = "ssh:hop1|eth0|udp".parse().unwrap();

    let tap = Tap::start(spec.command(&capture(&fake, &sshd)));

    let deadline = Instant::now() + Duration::from_secs(10);
    while tap.status().state != TapState::Error {
        assert!(Instant::now() < deadline, "{:?}", tap.status());
        std::thread::sleep(Duration::from_millis(20));
    }
    let error = tap.status().error.unwrap();
    assert!(error.contains("Permission denied"), "{error}");
}

#[test]
fn the_remote_capture_stops_when_the_ssh_connection_dies() {
    let Some(sshd) = sshd("conn-dies") else {
        return;
    };
    let fake = fake_tcpdump("ssh-conn-dies", &three_packets());
    let spec: TapSpec = "ssh:hop1|eth0|udp".parse().unwrap();
    let cmd = spec.command(&capture(&fake, &sshd));
    // Spawned like a tap does: stdin is a pipe that stays open while we run.
    let mut ssh = Command::new(&cmd[0])
        .args(&cmd[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    wait_until("remote capture running", || fake.pid.exists());
    let remote = std::fs::read_to_string(&fake.pid)
        .unwrap()
        .trim()
        .to_string();

    // The local ssh dies without a word, and the capture is never going to write
    // again (quiet link): only the cleanup wrapper can stop it.
    ssh.kill().unwrap();
    ssh.wait().unwrap();

    wait_until("remote capture stopped", || !alive(&remote));
}

#[test]
fn a_remote_capture_failure_still_shows_its_own_error() {
    let Some(sshd) = sshd("remote-fails") else {
        return;
    };
    let script = tmp("ssh-remote-fails.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\necho 'tcpdump: eth9: No such device exists' >&2\nexit 1\n",
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let spec: TapSpec = "ssh:hop1|eth9|udp".parse().unwrap();
    let capture = Capture {
        sudo: false,
        tcpdump: script.display().to_string(),
        ssh_config: Some(sshd.config.display().to_string()),
        ..Capture::default()
    };

    let tap = Tap::start(spec.command(&capture));

    let deadline = Instant::now() + Duration::from_secs(10);
    while tap.status().error.is_none() {
        assert!(Instant::now() < deadline, "{:?}", tap.status());
        std::thread::sleep(Duration::from_millis(20));
    }
    let error = tap.status().error.unwrap();
    assert!(error.contains("No such device exists"), "{error}");
    assert!(error.contains("exit status: 1"), "{error}");
}

#[test]
fn a_line_tap_runs_its_command_intact_through_ssh() {
    let Some(sshd) = sshd("line") else { return };
    let spec = TapSpec::parse_line(
        "ssh:hop1>ssh:hop2|printf '%s\\n' \"it's $((1+1))\" 'a  b' c; exec sleep 30",
    )
    .unwrap();
    let capture = Capture {
        sudo: false,
        ssh_config: Some(sshd.config.display().to_string()),
        ..Capture::default()
    };
    let opts = flowmon::tap::TapOptions {
        stream: flowmon::tap::Stream::Lines,
        ..Default::default()
    };

    let tap = Tap::start_with(spec.command(&capture), opts);

    wait_for_packets(&tap, 3);
    std::thread::sleep(Duration::from_millis(200));
    let s = tap.status();
    assert_eq!(s.total_packets, 3);
    // "it's 2\n" + "a  b\n" + "c\n": quoting and the shell arithmetic made it through.
    assert_eq!(s.total_bytes, 7 + 5 + 2, "{s:?}");
}
