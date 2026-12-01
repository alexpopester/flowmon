//! A real data path with real loss: sender → relay → receiver, each in its own network
//! namespace joined by veth links, with netem dropping packets on the relay's way out.
//! flowmon taps the relay and the receiver as "containers" (a stand-in `docker` that
//! knows their namespaces) and must report the loss, and where the flow stops.
//!
//! Needs root in a throwaway user + network namespace, so it only runs when
//! FLOWMON_REAL_TCPDUMP=1 (see `just test-real`).

use std::net::UdpSocket;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

fn enabled() -> bool {
    std::env::var("FLOWMON_REAL_TCPDUMP").is_ok_and(|v| v == "1")
        && rustix::process::geteuid().is_root()
}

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

/// The test process is the sender (10.N.1.1). The relay forwards 10.N.1.2 → 10.N.2.1,
/// and the receiver is 10.N.2.2. Each test picks its own N, so tests can run in
/// parallel: only the sender's end of the first link is in the shared namespace.
struct Chain {
    net: u8,
    relay: Child,
    dest: Child,
    bin: PathBuf,
}

impl Chain {
    /// `netem` is what netem does on the relay's link to the receiver ("loss 30%").
    fn new(net: u8, netem: &str) -> Chain {
        let holder = || {
            Command::new("unshare")
                .args(["-n", "sleep", "infinity"])
                .spawn()
                .unwrap()
        };
        let chain = Chain {
            net,
            relay: holder(),
            dest: holder(),
            bin: PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("netem-{net}-bin")),
        };
        let (r, d) = (chain.relay.id(), chain.dest.id());
        std::thread::sleep(Duration::from_millis(100)); // let unshare get there
        sh(&format!(
            "ip link set lo up
             ip link add s{net} type veth peer name r0 netns {r}
             ip link add s1 netns {r} type veth peer name d0 netns {d}
             ip addr add 10.{net}.1.1/24 dev s{net} && ip link set s{net} up
             ip route add 10.{net}.2.0/24 via 10.{net}.1.2
             nsenter -t {r} -n sh -ec '
                 ip addr add 10.{net}.1.2/24 dev r0 && ip link set r0 up
                 ip addr add 10.{net}.2.1/24 dev s1 && ip link set s1 up
                 echo 1 > /proc/sys/net/ipv4/ip_forward
                 tc qdisc add dev s1 root netem {netem}
                 # A fixed neighbour: ARP through netem would lose requests too, and
                 # the packets queued meanwhile reach the receiver in a burst, which
                 # skews any rate-based loss for a few seconds.
                 ip neigh replace 10.{net}.2.2 lladdr 02:00:00:00:02:02 dev s1 nud permanent'
             nsenter -t {d} -n sh -ec '
                 ip link set lo up
                 ip link set d0 address 02:00:00:00:02:02
                 ip addr add 10.{net}.2.2/24 dev d0 && ip link set d0 up
                 ip route add default via 10.{net}.2.1'"
        ));
        std::fs::create_dir_all(&chain.bin).unwrap();
        let docker = chain.bin.join("docker");
        std::fs::write(
            &docker,
            format!("#!/bin/sh\ncase \"$5\" in relay) echo {r};; dest) echo {d};; esac\n"),
        )
        .unwrap();
        std::fs::set_permissions(&docker, std::fs::Permissions::from_mode(0o755)).unwrap();
        chain
    }

    /// `flowmon check` over the chain while the test process sends 200 packets/s.
    fn check(&self, secs: u32) -> Output {
        let stop = Arc::new(AtomicBool::new(false));
        let sender = {
            let stop = stop.clone();
            let net = self.net;
            std::thread::spawn(move || {
                let socket = UdpSocket::bind(format!("10.{net}.1.1:0")).unwrap();
                while !stop.load(Ordering::Relaxed) {
                    socket
                        .send_to(&[0u8; 100], format!("10.{net}.2.2:5000"))
                        .unwrap();
                    std::thread::sleep(Duration::from_millis(5));
                }
            })
        };
        let path = format!("{}:{}", self.bin.display(), std::env::var("PATH").unwrap());
        let out = Command::new(env!("CARGO_BIN_EXE_flowmon"))
            .env("PATH", path)
            .args(["check", "--no-sudo", "--tcpdump", &tcpdump_path()])
            .args(["--for", &secs.to_string()])
            .args(["-t", "docker:relay|r0|udp dst port 5000"])
            .args(["-t", "docker:dest|d0|udp dst port 5000"])
            .stderr(Stdio::inherit())
            .output()
            .unwrap();
        stop.store(true, Ordering::Relaxed);
        sender.join().unwrap();
        out
    }
}

impl Chain {
    /// Change netem's loss on the relay's link to the receiver, mid-run.
    fn set_loss(relay: u32, loss: &str) {
        sh(&format!(
            "nsenter -t {relay} -n tc qdisc change dev s1 root netem loss {loss}"
        ));
    }
}

impl Drop for Chain {
    fn drop(&mut self) {
        for c in [&mut self.relay, &mut self.dest] {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn sh(script: &str) {
    let out = Command::new("sh").args(["-ec", script]).output().unwrap();
    assert!(
        out.status.success(),
        "network setup failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The loss flowmon reports for the receiver, from its WARN line: "−31%" → 31.
fn reported_loss(stdout: &str) -> Option<u32> {
    let warn = stdout.lines().find(|l| l.starts_with("WARN:"))?;
    let (_, after) = warn.split_once('−')?;
    after.split('%').next()?.parse().ok()
}

#[test]
fn reports_the_loss_netem_injects_between_relay_and_receiver() {
    if !enabled() {
        eprintln!("skipped: needs FLOWMON_REAL_TCPDUMP=1 and root (see `just test-real`)");
        return;
    }
    let chain = Chain::new(30, "loss 30%");

    let out = chain.check(7);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert!(
        !stdout.contains('≈'),
        "loss counted packet by packet: {stdout}"
    );
    let loss = reported_loss(&stdout).expect(&stdout);
    // ~1000 packets in the window: 30% ± a few points of chance.
    assert!((20..=40).contains(&loss), "{loss}%: {stdout}");
}

#[test]
fn a_clean_chain_passes_without_warnings() {
    if !enabled() {
        eprintln!("skipped: needs FLOWMON_REAL_TCPDUMP=1 and root (see `just test-real`)");
        return;
    }
    let chain = Chain::new(31, "loss 0%");

    let out = chain.check(4);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("OK: all 2 taps flowing"), "{stdout}");
    assert!(!stdout.contains("WARN"), "{stdout}");
}

#[test]
fn a_link_that_drops_everything_is_where_the_flow_stops() {
    if !enabled() {
        eprintln!("skipped: needs FLOWMON_REAL_TCPDUMP=1 and root (see `just test-real`)");
        return;
    }
    let chain = Chain::new(32, "loss 100%");

    let out = chain.check(4);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    let dest = stdout
        .lines()
        .rev()
        .find(|l| l.starts_with("dest:d0"))
        .expect(&stdout);
    assert!(dest.contains("STOPS HERE"), "{stdout}");
    assert!(stdout.contains("(flow stops here)"), "{stdout}");
}

#[test]
fn a_link_that_dies_mid_run_stops_the_flow_there() {
    if !enabled() {
        eprintln!("skipped: needs FLOWMON_REAL_TCPDUMP=1 and root (see `just test-real`)");
        return;
    }
    let chain = Chain::new(33, "loss 0%");
    let relay = chain.relay.id();
    let cut = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(3));
        Chain::set_loss(relay, "100%");
    });

    let out = chain.check(8);
    cut.join().unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    let dest = stdout
        .lines()
        .rev()
        .find(|l| l.starts_with("dest:d0"))
        .expect(&stdout);
    assert!(dest.contains("STOPS HERE"), "{stdout}");
    // It did flow: stopped, not "never".
    assert!(!dest.contains("never"), "{stdout}");
}

#[test]
fn a_slow_link_shows_its_delay_as_latency_between_the_hops() {
    if !enabled() {
        eprintln!("skipped: needs FLOWMON_REAL_TCPDUMP=1 and root (see `just test-real`)");
        return;
    }
    let chain = Chain::new(34, "delay 20ms");

    let out = chain.check(5);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert!(!stdout.contains("WARN"), "{stdout}");
    let dest = stdout
        .lines()
        .rev()
        .find(|l| l.starts_with("dest:d0"))
        .expect(&stdout);
    let ms: f64 = dest
        .rsplit(' ')
        .next()
        .and_then(|t| t.strip_suffix("ms"))
        .and_then(|t| t.parse().ok())
        .expect(&stdout);
    assert!((19.0..25.0).contains(&ms), "{ms}ms: {stdout}");
}
