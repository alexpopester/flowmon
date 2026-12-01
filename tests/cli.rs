//! End-to-end: the real binary, with a fake tcpdump that replays a fixture.

mod common;

use common::*;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

fn flowmon(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_flowmon"))
        .args(args)
        .output()
        .unwrap()
}

fn path_str(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn shows_a_flowing_local_tap_and_exits_after_the_duration() {
    let fake = fake_tcpdump("e2e-flowing", &three_packets());

    let started = Instant::now();
    let out = flowmon(&[
        "--no-sudo",
        "--tcpdump",
        path_str(&fake.script),
        "--for",
        "1",
        "-t",
        "local|lo|udp port 5000",
    ]);

    assert!(
        started.elapsed() < Duration::from_secs(5),
        "should exit after --for"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let last_row = stdout
        .lines()
        .rev()
        .find(|l| l.contains("local:lo"))
        .expect(&stdout);
    assert!(last_row.contains("flowing"), "{last_row}");
    assert!(
        last_row.split_whitespace().any(|w| w == "3"),
        "total packets: {last_row}"
    );

    let args = std::fs::read_to_string(&fake.args).unwrap();
    let args: Vec<&str> = args.lines().collect();
    assert!(args.windows(2).any(|w| w == ["-i", "lo"]), "{args:?}");
    assert_eq!(args.last(), Some(&"udp port 5000"));

    let pid = std::fs::read_to_string(&fake.pid)
        .unwrap()
        .trim()
        .to_string();
    wait_until("capture stopped after exit", || !alive(&pid));
}

#[test]
fn ctrl_c_stops_every_capture_before_exiting() {
    let fake = fake_tcpdump("e2e-sigint", &three_packets());
    let mut child = Command::new(env!("CARGO_BIN_EXE_flowmon"))
        .args([
            "--no-sudo",
            "--tcpdump",
            path_str(&fake.script),
            "-t",
            "local|lo|",
        ])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    wait_until("capture running", || fake.pid.exists());
    let pid = std::fs::read_to_string(&fake.pid)
        .unwrap()
        .trim()
        .to_string();

    Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();

    let status = child.wait().unwrap();
    assert!(status.success() || status.code() == Some(130), "{status:?}");
    wait_until("capture stopped after Ctrl-C", || !alive(&pid));
}

/// Run flowmon inside a pseudo-terminal (util-linux `script`), so it takes the TUI path.
fn flowmon_in_pty(args: &str) -> Option<std::process::Child> {
    if Command::new("script").arg("--version").output().is_err() {
        eprintln!("skipped: util-linux `script` not available");
        return None;
    }
    // A pty made from a pipe starts at 0x0; give it a real size first.
    let cmd = format!(
        "stty cols 120 rows 30; {} {args}",
        env!("CARGO_BIN_EXE_flowmon")
    );
    Some(
        Command::new("script")
            .args(["-qec", &cmd, "/dev/null"])
            .env("TERM", "xterm-256color")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    )
}

#[test]
fn in_a_terminal_it_draws_the_chain_view_and_q_quits_cleanly() {
    use std::io::Write;
    let fake = fake_tcpdump("e2e-tui", &three_packets());
    let args = format!(
        "--no-sudo --tcpdump {} -t 'local|lo|udp'",
        path_str(&fake.script)
    );
    let Some(mut child) = flowmon_in_pty(&args) else {
        return;
    };

    wait_until("capture running", || fake.pid.exists());
    let pid = std::fs::read_to_string(&fake.pid)
        .unwrap()
        .trim()
        .to_string();
    std::thread::sleep(Duration::from_millis(500));
    child.stdin.as_mut().unwrap().write_all(b"q").unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("q did not quit the TUI");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{:?}", out.status);
    let screen = String::from_utf8_lossy(&out.stdout);
    assert!(screen.contains("PATH:"), "chain view header in:\n{screen}");
    assert!(screen.contains("local:lo"), "{screen}");
    wait_until("capture stopped after quit", || !alive(&pid));
}

#[test]
fn plan_prints_each_taps_final_command_without_starting_anything() {
    let fake = fake_tcpdump("e2e-plan", &three_packets());
    let tap = "ssh:jump01>ssh:vm-07|eth0|udp port 5000";

    let out = flowmon(&[
        "plan",
        "--tcpdump",
        path_str(&fake.script),
        "--ssh-config",
        "/etc/flowmon-test-ssh-config",
        "-t",
        tap,
    ]);

    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let spec: flowmon::spec::TapSpec = tap.parse().unwrap();
    let capture = flowmon::spec::Capture {
        tcpdump: path_str(&fake.script).into(),
        ssh_config: Some("/etc/flowmon-test-ssh-config".into()),
        ..Default::default()
    };
    let command = spec.command(&capture);
    let script = path_str(&fake.script);
    let expected = format!(
        "# vm-07:eth0: on vm-07 (via jump01)\n\
         #   sudo -n {script} -i eth0 -Q in -s 128 -U --immediate-mode -w - 'udp port 5000'\n\
         {}\n",
        flowmon::shell::join(command.iter().map(String::as_str))
    );
    assert_eq!(stdout, expected);
    std::thread::sleep(Duration::from_millis(200));
    assert!(!fake.pid.exists(), "plan must not start captures");
}

#[test]
fn a_capture_dies_with_flowmon_even_when_flowmon_is_killed_outright() {
    let fake = fake_tcpdump("e2e-sigkill", &three_packets());
    let mut child = Command::new(env!("CARGO_BIN_EXE_flowmon"))
        .args([
            "--no-sudo",
            "--tcpdump",
            path_str(&fake.script),
            "-t",
            "local|lo|",
        ])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    wait_until("capture running", || fake.pid.exists());
    let pid = std::fs::read_to_string(&fake.pid)
        .unwrap()
        .trim()
        .to_string();

    // No chance to clean up: the capture has to notice on its own.
    child.kill().unwrap();
    child.wait().unwrap();

    wait_until("capture stopped after SIGKILL", || !alive(&pid));
}

/// A tcpdump that streams three packets, except on interface `dead`: nothing there.
fn fake_tcpdump_dead_on(name: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let flowing = tmp(&format!("{name}-flowing.pcap"));
    let empty = tmp(&format!("{name}-empty.pcap"));
    std::fs::write(&flowing, three_packets()).unwrap();
    std::fs::write(&empty, PcapBuilder::little_us().build()).unwrap();
    let script = tmp(&format!("{name}.sh"));
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncase \" $* \" in *' -i dead '*) cat {};; *) cat {};; esac\nexec sleep 30\n",
            empty.display(),
            flowing.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

#[test]
fn check_passes_when_every_hop_is_flowing() {
    let script = fake_tcpdump_dead_on("check-ok");
    let out = flowmon(&[
        "check",
        "--no-sudo",
        "--tcpdump",
        path_str(&script),
        "--for",
        "1",
        "-t",
        "local|eth0|",
        "-t",
        "local|eth1|",
    ]);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("OK: all 2 taps flowing"), "{stdout}");
}

#[test]
fn check_fails_and_names_the_hop_where_the_flow_stops() {
    let script = fake_tcpdump_dead_on("check-fail");
    let out = flowmon(&[
        "check",
        "--no-sudo",
        "--tcpdump",
        path_str(&script),
        "--for",
        "1",
        "-t",
        "local|eth0|",
        "-t",
        "local|dead|",
        "-t",
        "local|eth1|",
    ]);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    let row = stdout
        .lines()
        .rev()
        .find(|l| l.starts_with("local:dead"))
        .expect(&stdout);
    assert!(row.contains("STOPS HERE"), "{row}");
    assert!(
        stdout.contains("FAIL: local:dead never (flow stops here)"),
        "{stdout}"
    );
}

fn write_config(name: &str, text: &str) -> std::path::PathBuf {
    let path = tmp(&format!("{name}.toml"));
    std::fs::write(&path, text).unwrap();
    path
}

const TWO_PATHS: &str = r#"
[locations]
here = "local"

[path.ingest]
taps = [
  { name = "edge", via = "here", iface = "eth0", filter = "udp port 5000" },
  { name = "relay", via = "here", iface = "dead", filter = "udp port 5000" },
]

[path.admin]
layout = "grid"
taps = [{ name = "ssh-in", iface = "eth1", filter = "tcp port 22" }]
"#;

#[test]
fn a_config_file_runs_all_its_paths_by_their_names() {
    let script = fake_tcpdump_dead_on("cfg-all");
    let config = write_config("cfg-all", TWO_PATHS);

    let out = flowmon(&[
        path_str(&config),
        "--no-sudo",
        "--tcpdump",
        path_str(&script),
        "--for",
        "1",
    ]);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let last = &stdout[stdout.rfind("== ingest ==").expect(&stdout)..];
    assert!(last.contains("== admin =="), "{last}");
    let relay = last.lines().find(|l| l.starts_with("relay")).expect(last);
    assert!(relay.contains("STOPS HERE"), "{relay}");
    let ssh = last.lines().find(|l| l.starts_with("ssh-in")).expect(last);
    assert!(ssh.contains("flowing"), "{ssh}");
}

#[test]
fn check_can_run_a_single_path_of_a_config() {
    let script = fake_tcpdump_dead_on("cfg-one");
    let config = write_config("cfg-one", TWO_PATHS);
    let run = |path: &str| {
        flowmon(&[
            "check",
            path_str(&config),
            path,
            "--no-sudo",
            "--tcpdump",
            path_str(&script),
            "--for",
            "1",
        ])
    };

    let admin = run("admin");
    let stdout = String::from_utf8_lossy(&admin.stdout);
    assert!(admin.status.success(), "{stdout}");
    assert!(!stdout.contains("edge"), "only the admin path: {stdout}");

    let ingest = run("ingest");
    let stdout = String::from_utf8_lossy(&ingest.stdout);
    assert_eq!(ingest.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("FAIL: relay never (flow stops here)"),
        "{stdout}"
    );

    let missing = run("nope");
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert_eq!(missing.status.code(), Some(2));
    assert!(
        stderr.contains("no path \"nope\"") && stderr.contains("ingest, admin"),
        "{stderr}"
    );
}

#[test]
fn a_bad_config_names_the_file_and_the_problem() {
    let config = write_config(
        "cfg-bad",
        "[path.p]\ntaps = [{ via = \"ingst\", iface = \"eth0\" }]\n",
    );

    let out = flowmon(&["plan", path_str(&config)]);

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr.contains("cfg-bad.toml") && stderr.contains("ingst"),
        "{stderr}"
    );
}

#[test]
fn saved_ad_hoc_taps_plan_exactly_like_the_originals() {
    let saved = tmp("cfg-saved.toml");
    let _ = std::fs::remove_file(&saved);
    let taps = [
        "-t",
        "ssh:jump01>ssh:vm-07|eth0|udp port 5000",
        "-t",
        "docker:ingest|eth0|",
    ];
    let plan = |args: &[&str]| {
        let out = flowmon(&[&["plan"], args].concat());
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };

    let original = plan(&[&["--save", path_str(&saved)], &taps[..]].concat());

    assert_eq!(plan(&[path_str(&saved)]), original);
    // Never overwrites.
    let again = flowmon(&[&["plan", "--save", path_str(&saved)], &taps[..]].concat());
    assert_eq!(again.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));
}

#[test]
fn in_a_terminal_tab_switches_between_a_config_s_paths() {
    use std::io::Write;
    let script = fake_tcpdump_dead_on("cfg-tui");
    let config = write_config("cfg-tui", TWO_PATHS);
    let args = format!(
        "{} --no-sudo --tcpdump {}",
        path_str(&config),
        path_str(&script)
    );
    let Some(mut child) = flowmon_in_pty(&args) else {
        return;
    };

    std::thread::sleep(Duration::from_millis(700));
    let stdin = child.stdin.as_mut().unwrap();
    stdin.write_all(b"\t").unwrap();
    std::thread::sleep(Duration::from_millis(700));
    stdin.write_all(b"q").unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("q did not quit the TUI");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let screen = String::from_utf8_lossy(&child.wait_with_output().unwrap().stdout).to_string();
    assert!(
        screen.contains("1 ingest") && screen.contains("2 admin"),
        "{screen}"
    );
    assert!(screen.contains("edge"), "first path drawn: {screen}");
    assert!(
        screen.contains("ssh-in"),
        "second path drawn after Tab: {screen}"
    );
}

#[test]
fn check_counts_a_line_tap_and_flags_where_lines_stop_after_packets() {
    let script = fake_tcpdump_dead_on("line-chain");
    let out = flowmon(&[
        "check",
        "--no-sudo",
        "--tcpdump",
        path_str(&script),
        "--for",
        "1",
        "-l",
        "local|printf 'a\\nb\\nc\\n'; exec sleep 30",
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    let row = stdout
        .lines()
        .find(|l| l.starts_with("local:printf"))
        .expect(&stdout);
    assert!(
        row.contains("flowing") && row.split_whitespace().any(|w| w == "3"),
        "{row}"
    );

    let script = fake_tcpdump_streaming("line-chain-streaming");
    // Packets arrive, the app logs nothing: that's where it stops.
    let out = flowmon(&[
        "check",
        "--no-sudo",
        "--tcpdump",
        path_str(&script),
        "--for",
        "2",
        "-t",
        "local|eth0|",
        "-l",
        "local|exec sleep 30",
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("FAIL: local:exec never (flow stops here)"),
        "{stdout}"
    );
}

#[test]
fn record_writes_each_tap_to_a_file_named_after_it_and_never_overwrites() {
    let script = fake_tcpdump_dead_on("record");
    let dir = tmp("record-dir");
    let _ = std::fs::remove_dir_all(&dir);
    let args = [
        "--no-sudo",
        "--tcpdump",
        path_str(&script),
        "--for",
        "1",
        "--record",
        path_str(&dir),
        "-t",
        "local|eth0|",
        "-l",
        "local|printf 'a\\nb\\n'; exec sleep 30",
    ];

    let out = flowmon(&args);

    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pcap = std::fs::read(dir.join("local_eth0.pcap")).unwrap();
    let packets = flowmon::pcap::PcapStream::new().feed(&pcap).unwrap();
    assert_eq!(packets.len(), 3);
    assert_eq!(
        std::fs::read_to_string(dir.join("local_printf.log")).unwrap(),
        "a\nb\n"
    );

    let again = flowmon(&args);
    assert_eq!(again.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));
}

#[test]
fn reap_skips_kubectl_taps_and_plan_shows_the_debug_image() {
    let out = flowmon(&["reap", "-t", "kubectl:prod/ingest|eth0|"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("ingest: skipped"), "{stdout}");

    let out = flowmon(&[
        "plan",
        "--debug-image",
        "registry.local/netshoot:1",
        "-t",
        "kubectl:prod/ingest|eth0|",
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("# ingest:eth0: on this machine, in pod prod/ingest"),
        "{stdout}"
    );
    assert!(
        stdout.contains("--image=registry.local/netshoot:1"),
        "{stdout}"
    );
}

/// Two hops replaying the same 9 s of datagrams (10 ms apart): `-i b` sees 70% of
/// what `-i a` sees, each 3 ms later.
fn fake_tcpdump_lossy_pair(name: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let (mut a, mut b) = (PcapBuilder::little_us(), PcapBuilder::little_us());
    for i in 0..900u32 {
        let frame = udp_frame(i as u16, &i.to_be_bytes());
        let t = 100_000_000 + 10_000 * i; // µs
        a = a.packet(t / 1_000_000, t % 1_000_000, &frame, frame.len() as u32);
        if i % 10 >= 3 {
            let t = t + 3_000;
            b = b.packet(t / 1_000_000, t % 1_000_000, &frame, frame.len() as u32);
        }
    }
    let (a_path, b_path) = (
        tmp(&format!("{name}-a.pcap")),
        tmp(&format!("{name}-b.pcap")),
    );
    std::fs::write(&a_path, a.build()).unwrap();
    std::fs::write(&b_path, b.build()).unwrap();
    let script = tmp(&format!("{name}.sh"));
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncase \" $* \" in *' -i b '*) cat {};; *) cat {};; esac\nexec sleep 30\n",
            b_path.display(),
            a_path.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

#[test]
fn loss_between_hops_is_exact_when_the_same_packets_are_found_at_both() {
    let script = fake_tcpdump_lossy_pair("matched");
    let out = flowmon(&[
        "check",
        "--no-sudo",
        "--tcpdump",
        path_str(&script),
        "--for",
        "1",
        "-t",
        "local|a|",
        "-t",
        "local|b|",
    ]);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let row = stdout
        .lines()
        .rev()
        .find(|l| l.starts_with("local:b"))
        .expect(&stdout);
    assert!(row.contains("−30% · 3.0ms"), "{stdout}");
    assert!(
        stdout.contains("WARN: local:b degraded (−30% · 3.0ms)"),
        "{stdout}"
    );
}

#[test]
fn a_gauge_tap_shows_the_number_its_command_prints() {
    let out = flowmon(&["--for", "1", "-g", "local|echo 'load average: 0.42, 0.30'"]);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let row = stdout
        .lines()
        .rev()
        .find(|l| l.starts_with("local:echo"))
        .expect(&stdout);
    assert!(row.contains("flowing"), "{stdout}");
    assert!(row.contains(" 0.42 "), "{stdout}");
    assert!(!row.contains("b/s"), "{stdout}");
}

#[test]
fn check_warns_when_a_gauge_is_out_of_bounds() {
    let config = write_config(
        "gauge-bounds",
        r#"
[path.app]
taps = [
  { name = "conns", kind = "gauge", cmd = "echo 'estab: 42'", pattern = "estab: {}", max = 10 },
]
"#,
    );

    let out = flowmon(&["check", path_str(&config), "--for", "1"]);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "out of bounds only warns: {stdout}");
    assert!(
        stdout.contains("WARN: conns degraded (above max 10)"),
        "{stdout}"
    );
}

#[test]
fn a_gauge_between_two_hops_does_not_stop_packet_matching_across_it() {
    let script = fake_tcpdump_lossy_pair("matched-gauge");
    let out = flowmon(&[
        "check",
        "--no-sudo",
        "--tcpdump",
        path_str(&script),
        "--for",
        "1",
        "-t",
        "local|a|",
        "-g",
        "local|echo 3",
        "-t",
        "local|b|",
    ]);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let row = stdout
        .lines()
        .rev()
        .find(|l| l.starts_with("local:b"))
        .expect(&stdout);
    assert!(row.contains("−30% · 3.0ms"), "{stdout}");
}

#[test]
fn version_prints_the_crate_version() {
    for flag in ["--version", "-V"] {
        let out = flowmon(&[flag]);
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            format!("flowmon {}", env!("CARGO_PKG_VERSION"))
        );
    }
}
