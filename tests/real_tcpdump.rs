//! Against a real tcpdump on loopback. Needs root or cached sudo credentials, so it only
//! runs when FLOWMON_REAL_TCPDUMP=1 (see `just test-real`).

use flowmon::meter::TapState;
use flowmon::spec::{Capture, TapSpec};
use flowmon::tap::Tap;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

fn enabled() -> bool {
    std::env::var("FLOWMON_REAL_TCPDUMP").is_ok_and(|v| v == "1")
}

/// Absolute tcpdump path from PATH, since sudo's secure_path may not include it.
fn tcpdump_path() -> String {
    std::env::var("PATH")
        .unwrap()
        .split(':')
        .map(|d| std::path::Path::new(d).join("tcpdump"))
        .find(|p| p.is_file())
        .expect("tcpdump on PATH")
        .to_string_lossy()
        .into_owned()
}

#[test]
fn counts_each_loopback_udp_packet_exactly_once() {
    if !enabled() {
        eprintln!("skipped: set FLOWMON_REAL_TCPDUMP=1 (needs sudo) to run");
        return;
    }
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = receiver.local_addr().unwrap().port();
    let spec: TapSpec = format!("local|lo|udp dst port {port}").parse().unwrap();
    let local_root = rustix::process::geteuid().is_root();
    let capture = Capture {
        local_root,
        tcpdump: tcpdump_path(),
        ..Capture::default()
    };

    let tap = Tap::start(spec.capture_argv(&capture));
    // tcpdump needs a moment to attach before packets are visible to it.
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(tap.status().error, None, "tcpdump failed to start");

    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    for _ in 0..20 {
        sender.send_to(&[0u8; 100], ("127.0.0.1", port)).unwrap();
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    while tap.status().total_packets < 20 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(300)); // catch any duplicates
    let status = tap.status();
    assert_eq!(status.total_packets, 20, "{status:?}");
    assert_eq!(status.state, TapState::Flowing);
    // 100 bytes payload + 8 UDP + 20 IPv4 + 14 Ethernet (Linux lo has a fake one).
    assert_eq!(status.total_bytes, 20 * 142);
}

#[test]
fn the_binary_shows_live_loopback_traffic_and_skips_sudo_when_root() {
    if !enabled() || !rustix::process::geteuid().is_root() {
        eprintln!("skipped: needs FLOWMON_REAL_TCPDUMP=1 and root (see `just test-real`)");
        return;
    }
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = receiver.local_addr().unwrap().port();
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_flowmon"))
        .args(["--tcpdump", &tcpdump_path(), "--for", "3"])
        .args(["-t", &format!("local|lo|udp dst port {port}")])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let until = Instant::now() + Duration::from_millis(2900);
    while Instant::now() < until {
        sender.send_to(&[0u8; 100], ("127.0.0.1", port)).unwrap();
        std::thread::sleep(Duration::from_millis(10));
    }

    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let last_row = stdout
        .lines()
        .rev()
        .find(|l| l.contains("local:lo"))
        .expect(&stdout);
    assert!(last_row.contains("flowing"), "{stdout}");
}

#[test]
fn a_container_tap_sees_traffic_in_the_container_s_network_only() {
    if !enabled() || !rustix::process::geteuid().is_root() {
        eprintln!("skipped: needs FLOWMON_REAL_TCPDUMP=1 and root (see `just test-real`)");
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    // The "container": its own network namespace, sending UDP on its own loopback.
    let mut container = std::process::Command::new("unshare")
        .args([
            "-n",
            "bash",
            "-c",
            "ip link set lo up; while :; do echo x >/dev/udp/127.0.0.1/5000; sleep 0.02; done",
        ])
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // A docker that knows just this one container.
    let bin = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("real-ctr-bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(
        bin.join("docker"),
        format!("#!/bin/sh\necho {}\n", container.id()),
    )
    .unwrap();
    std::fs::set_permissions(bin.join("docker"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("PATH={}:{}", bin.display(), std::env::var("PATH").unwrap());
    let capture = Capture {
        local_root: true,
        tcpdump: tcpdump_path(),
        ..Capture::default()
    };
    let start = |tap: &str| {
        let spec: TapSpec = tap.parse().unwrap();
        let cmd = ["env".to_string(), path.clone()]
            .into_iter()
            .chain(spec.command(&capture))
            .collect();
        Tap::start(cmd)
    };

    let inside = start("docker:fake|lo|udp dst port 5000");
    let host = start("local|lo|udp dst port 5000");

    let deadline = Instant::now() + Duration::from_secs(5);
    while inside.status().total_packets < 10 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let status = inside.status();
    let _ = container.kill();
    let _ = container.wait();
    assert!(status.total_packets >= 10, "{status:?}");
    assert_eq!(host.status().total_packets, 0, "{:?}", host.status());
    assert_eq!(host.status().error, None);
}

#[test]
fn a_recording_reads_back_with_tcpdump_itself() {
    if !enabled() || !rustix::process::geteuid().is_root() {
        eprintln!("skipped: needs FLOWMON_REAL_TCPDUMP=1 and root (see `just test-real`)");
        return;
    }
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = receiver.local_addr().unwrap().port();
    let file = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("real-record.pcap");
    let _ = std::fs::remove_file(&file);
    let spec: TapSpec = format!("local|lo|udp dst port {port}").parse().unwrap();
    let capture = Capture {
        local_root: true,
        tcpdump: tcpdump_path(),
        ..Capture::default()
    };
    let tap = Tap::start_with(
        spec.command(&capture),
        flowmon::tap::TapOptions {
            record: Some(file.clone()),
            ..Default::default()
        },
    );
    std::thread::sleep(Duration::from_millis(1500));
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    for _ in 0..7 {
        sender.send_to(&[0u8; 100], ("127.0.0.1", port)).unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while tap.status().total_packets < 7 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(tap);

    let out = std::process::Command::new(tcpdump_path())
        .args(["-nr"])
        .arg(&file)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(text.lines().count(), 7, "{text}");
    assert!(
        text.lines().all(|l| l.contains(&format!(".{port}: UDP"))),
        "{text}"
    );
}
