mod common;

use common::PcapBuilder;
use flowmon::meter::TapState;
use flowmon::tap::Tap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn fixture(name: &str, bytes: &[u8]) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// Poll until `cond` holds, failing the test after 5 s.
fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn counts_packets_streamed_by_the_capture_command() {
    let pcap = PcapBuilder::little_us()
        .packet(1, 0, &[0; 10], 100)
        .packet(1, 1, &[0; 10], 200)
        .packet(1, 2, &[0; 10], 300)
        .build();
    let path = fixture("three.pcap", &pcap);

    let tap = Tap::start(argv(&["cat", path.to_str().unwrap()]));

    wait_until("3 packets", || tap.status().total_packets == 3);
    let status = tap.status();
    assert_eq!(status.total_bytes, 600);
    assert_eq!(status.state, TapState::Flowing);
}

#[test]
fn a_failing_capture_command_shows_as_error_with_its_last_stderr_line() {
    let tap = Tap::start(argv(&[
        "sh",
        "-c",
        "echo 'tcpdump: listening...' >&2; echo 'tcpdump: eth9: No such device exists' >&2; exit 1",
    ]));

    wait_until("error state", || tap.status().state == TapState::Error);
    let error = tap.status().error.unwrap();
    assert!(error.contains("eth9: No such device exists"), "{error}");
    assert!(error.contains("exit status: 1"), "{error}");
}

#[test]
fn stdout_that_is_not_pcap_is_an_error_even_while_the_command_runs() {
    let tap = Tap::start(argv(&["sh", "-c", "echo 'Welcome to bastion01'; sleep 30"]));

    wait_until("error state", || tap.status().state == TapState::Error);
    let error = tap.status().error.unwrap();
    assert!(error.contains("not a pcap stream"), "{error}");
    assert!(error.contains("Welcome to bastion01"), "{error}");
}

fn alive(pid: &str) -> bool {
    std::process::Command::new("kill")
        .args(["-0", pid])
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap()
        .success()
}

#[test]
fn dropping_a_tap_kills_the_whole_capture_process_tree() {
    let pidfile = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("grandchild.pid");
    let _ = std::fs::remove_file(&pidfile);
    let script = format!("sleep 300 & echo $! > {}; wait", pidfile.display());

    let tap = Tap::start(argv(&["sh", "-c", &script]));
    wait_until("grandchild started", || {
        pidfile.exists() && std::fs::read_to_string(&pidfile).unwrap().ends_with('\n')
    });
    let pid = std::fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .to_string();
    assert!(alive(&pid));

    drop(tap);

    wait_until("grandchild killed", || !alive(&pid));
}

#[test]
fn a_command_that_cannot_start_is_an_error_not_a_crash() {
    let tap = Tap::start(argv(&["flowmon-no-such-command-xyz", "-i", "eth0"]));

    let status = tap.status();
    assert_eq!(status.state, TapState::Error);
    let error = status.error.unwrap();
    assert!(error.contains("flowmon-no-such-command-xyz"), "{error}");
}

use flowmon::tap::Retry;

fn fast_retry() -> Retry {
    Retry {
        initial: Duration::from_millis(20),
        max: Duration::from_millis(80),
    }
}

/// A command that appends a line to `counter` each time it is started.
fn counting(counter: &std::path::Path, then: &str) -> Vec<String> {
    let _ = std::fs::remove_file(counter);
    argv(&[
        "sh",
        "-c",
        &format!("echo run >> {}; {then}", counter.display()),
    ])
}

fn runs(counter: &std::path::Path) -> usize {
    std::fs::read_to_string(counter)
        .map(|s| s.lines().count())
        .unwrap_or(0)
}

#[test]
fn a_capture_that_dies_is_restarted_and_counting_continues() {
    let pcap = PcapBuilder::little_us().packet(1, 0, &[0; 10], 100).build();
    let path = fixture("one.pcap", &pcap);

    let tap = Tap::start_with(argv(&["cat", path.to_str().unwrap()]), fast_retry());

    wait_until("restarted twice", || tap.status().total_packets >= 3);
}

#[test]
fn while_waiting_to_retry_the_error_says_so() {
    let counter = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("retry-msg.count");
    let retry = Retry {
        initial: Duration::from_secs(5),
        max: Duration::from_secs(5),
    };

    let tap = Tap::start_with(
        counting(
            &counter,
            "echo 'ssh: connect to host vm-07 port 22: Connection refused' >&2; exit 255",
        ),
        retry,
    );

    wait_until("error", || tap.status().state == TapState::Error);
    let error = tap.status().error.unwrap();
    assert!(error.contains("Connection refused"), "{error}");
    assert!(error.contains("retrying in 5s"), "{error}");
}

#[test]
fn failures_that_will_not_fix_themselves_are_not_retried() {
    for (i, stderr) in [
        "sudo: a password is required",
        "alex@vm-07: Permission denied (publickey).",
        "Host key verification failed.",
    ]
    .iter()
    .enumerate()
    {
        let counter = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("fatal-{i}.count"));
        let tap = Tap::start_with(
            counting(&counter, &format!("echo '{stderr}' >&2; exit 1")),
            fast_retry(),
        );

        wait_until("error", || tap.status().state == TapState::Error);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(runs(&counter), 1, "{stderr}");
        assert!(!tap.status().error.unwrap().contains("retrying"));
    }
}

#[test]
fn retries_back_off() {
    let counter = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("backoff.count");
    let retry = Retry {
        initial: Duration::from_millis(50),
        max: Duration::from_millis(400),
    };

    let _tap = Tap::start_with(counting(&counter, "exit 1"), retry);
    std::thread::sleep(Duration::from_millis(1500));

    // Fixed 50 ms retries would run ~30 times; 50, 100, 200, 400, 400... runs ~6.
    let n = runs(&counter);
    assert!((3..=9).contains(&n), "{n} runs");
}

#[test]
fn dropping_a_tap_stops_its_retries() {
    let counter = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("drop-retry.count");

    let tap = Tap::start_with(counting(&counter, "exit 1"), fast_retry());
    wait_until("first run", || runs(&counter) >= 1);
    drop(tap);
    std::thread::sleep(Duration::from_millis(100));
    let after_drop = runs(&counter);
    std::thread::sleep(Duration::from_millis(300));

    assert_eq!(runs(&counter), after_drop);
}

#[test]
fn the_idle_threshold_can_be_set_per_tap() {
    use flowmon::tap::TapOptions;
    let path = fixture("idle-after.pcap", &common::three_packets());
    let opts = TapOptions {
        idle_after: Duration::from_millis(300),
        ..TapOptions::default()
    };
    // Streams three packets, then stays quiet.
    let tap = Tap::start_with(
        argv(&[
            "sh",
            "-c",
            &format!("cat {}; exec sleep 30", path.display()),
        ]),
        opts,
    );

    wait_until("idle", || tap.status().state == TapState::Idle);
    assert_eq!(tap.status().total_packets, 3);
}

fn line_tap(script: &str) -> Tap {
    use flowmon::tap::{Stream, TapOptions};
    Tap::start_with(
        argv(&["sh", "-c", script]),
        TapOptions {
            stream: Stream::Lines,
            ..TapOptions::default()
        },
    )
}

#[test]
fn a_line_tap_counts_each_line_as_one_event() {
    // A line split across writes is still one line; the unterminated tail isn't one yet.
    let tap = line_tap("printf 'one\\ntw'; sleep 0.2; printf 'o\\nthree\\nfour'; exec sleep 30");

    wait_until("3 lines", || tap.status().total_packets == 3);
    std::thread::sleep(Duration::from_millis(100));
    let s = tap.status();
    assert_eq!(s.total_packets, 3, "{s:?}");
    assert_eq!(s.total_bytes, 4 + 4 + 6, "line lengths with their newlines");
    assert_eq!(s.state, TapState::Flowing);
}

#[test]
fn a_line_tap_that_fails_shows_its_error_like_any_tap() {
    let tap = line_tap("echo 'tail: cannot open x' >&2; exit 1");

    wait_until("error", || tap.status().error.is_some());
    assert!(tap.status().error.unwrap().contains("tail: cannot open x"));
}

#[test]
fn a_recorded_tap_writes_one_valid_pcap_across_restarts() {
    use flowmon::pcap::PcapStream;
    use flowmon::tap::TapOptions;
    let pcap = fixture("record.pcap", &common::three_packets());
    let out = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("record-out.pcap");
    let _ = std::fs::remove_file(&out);
    // Streams its three packets and exits: restarted, it streams them (and a header)
    // again.
    let tap = Tap::start_with(
        argv(&["cat", pcap.to_str().unwrap()]),
        TapOptions {
            retry: fast_retry(),
            record: Some(out.clone()),
            ..TapOptions::default()
        },
    );

    wait_until("two runs", || tap.status().total_packets >= 6);
    drop(tap);
    let bytes = std::fs::read(&out).unwrap();
    let packets = PcapStream::new()
        .feed(&bytes)
        .expect("one valid pcap stream");
    assert!(packets.len() >= 6, "{}", packets.len());
    assert_eq!(packets.len() % 3, 0, "whole runs only");
}

#[test]
fn a_recorded_line_tap_writes_its_lines() {
    use flowmon::tap::{Stream, TapOptions};
    let out = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("record-out.log");
    let _ = std::fs::remove_file(&out);
    let tap = Tap::start_with(
        argv(&["sh", "-c", "printf 'a\\nb\\n'; exec sleep 30"]),
        TapOptions {
            stream: Stream::Lines,
            record: Some(out.clone()),
            ..TapOptions::default()
        },
    );

    wait_until("2 lines", || tap.status().total_packets == 2);
    drop(tap);
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "a\nb\n");
}

#[test]
fn a_recording_that_cannot_be_written_is_a_tap_error() {
    use flowmon::tap::TapOptions;
    let tap = Tap::start_with(
        argv(&["sh", "-c", "exec sleep 30"]),
        TapOptions {
            record: Some("/nonexistent-dir/x.pcap".into()),
            ..TapOptions::default()
        },
    );

    let error = tap.status().error.expect("error straight away");
    assert!(
        error.contains("cannot record to /nonexistent-dir/x.pcap"),
        "{error}"
    );
}

#[test]
fn keeps_a_trail_of_which_packets_it_saw_and_when() {
    let (a, b) = (
        common::udp_frame(1, b"first"),
        common::udp_frame(2, b"second"),
    );
    let pcap = PcapBuilder::little_us()
        .packet(100, 250_000, &a, a.len() as u32)
        .packet(100, 500_000, &b, b.len() as u32)
        .packet(100, 750_000, &[0; 10], 100) // not IP: counted, not in the trail
        .build();
    let path = fixture("trail.pcap", &pcap);

    let tap = Tap::start(argv(&["cat", path.to_str().unwrap()]));

    wait_until("3 packets", || tap.status().total_packets == 3);
    let trail: Vec<_> = tap.trail().entries().collect();
    use flowmon::ident::{LINKTYPE_ETHERNET, fingerprint};
    assert_eq!(
        trail,
        [
            (
                fingerprint(LINKTYPE_ETHERNET, &a).unwrap(),
                Duration::new(100, 250_000_000)
            ),
            (
                fingerprint(LINKTYPE_ETHERNET, &b).unwrap(),
                Duration::new(100, 500_000_000)
            ),
        ]
    );
}

fn gauge(pattern: &str) -> flowmon::tap::TapOptions {
    flowmon::tap::TapOptions {
        stream: flowmon::tap::Stream::Gauge(pattern.parse().unwrap()),
        ..Default::default()
    }
}

#[test]
fn a_gauge_tap_reads_values_from_the_lines_that_have_one() {
    let tap = Tap::start_with(
        argv(&[
            "sh",
            "-c",
            "echo 'lag: 5'; echo noise; echo 'lag: 7'; exec sleep 30",
        ]),
        gauge("lag: {}"),
    );

    wait_until("2 readings", || tap.status().total_packets == 2);
    std::thread::sleep(Duration::from_millis(100));
    let status = tap.status();
    assert_eq!(status.value, Some(7.0));
    assert_eq!(status.total_packets, 2, "the noise line isn't a reading");
    assert_eq!(status.state, TapState::Flowing);
}

#[test]
fn a_gauge_command_that_prints_once_is_rerun_at_its_interval() {
    let counter = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("gauge-counter");
    let _ = std::fs::remove_file(&counter);
    let script = format!(
        "n=$(cat {c} 2>/dev/null || echo 0); n=$((n+1)); echo $n > {c}; echo \"n=$n\"",
        c = counter.display()
    );
    let opts = flowmon::tap::TapOptions {
        rerun: Some(Duration::from_millis(100)),
        ..gauge("n={}")
    };

    let tap = Tap::start_with(argv(&["sh", "-c", &script]), opts);

    // The restart backoff would start runs at 0, 1, 3 and 7 s: 4 at most within 10 s.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !tap.status().value.is_some_and(|v| v >= 5.0) {
        assert!(Instant::now() < deadline, "5 runs: {:?}", tap.status());
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(tap.status().error, None);
}
