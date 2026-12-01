//! Container taps against stand-in `docker` and `nsenter` (first on PATH), so the
//! lookup script and its error paths run for real without a container runtime.

mod common;

use common::*;
use flowmon::meter::TapState;
use flowmon::spec::{Capture, TapSpec};
use flowmon::tap::Tap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

struct FakeRuntime {
    bin: PathBuf,
    docker_args: PathBuf,
    nsenter_args: PathBuf,
}

fn script(path: &PathBuf, body: &str) {
    std::fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// `docker`/`podman container inspect` know "ingest" (pid 4242) and "stopped" (pid 0);
/// `nsenter -t <pid> -n <cmd...>` just runs the command.
fn fake_runtime(name: &str) -> FakeRuntime {
    let bin = tmp(&format!("{name}-bin"));
    std::fs::create_dir_all(&bin).unwrap();
    let fake = FakeRuntime {
        docker_args: bin.join("docker.args"),
        nsenter_args: bin.join("nsenter.args"),
        bin,
    };
    script(
        &fake.bin.join("docker"),
        &format!(
            "printf '%s\\n' \"$@\" > {}\n\
             [ \"$1\" = exec ] && {{ shift 2; exec \"$@\"; }}\n\
             case \"$5\" in ingest) echo 4242;; stopped) echo 0;; \
             *) echo \"Error: No such container: $5\" >&2; exit 1;; esac\n",
            fake.docker_args.display()
        ),
    );
    std::fs::copy(fake.bin.join("docker"), fake.bin.join("podman")).unwrap();
    // kubectl: record the arguments, then run what follows `--` (as the pod would).
    script(
        &fake.bin.join("kubectl"),
        &format!(
            "printf '%s\\n' \"$@\" > {}\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n",
            fake.bin.join("kubectl.args").display()
        ),
    );
    // crictl: knows the ready pod prod/ingest (sandbox abc123, pid 4242).
    script(
        &fake.bin.join("crictl"),
        &format!(
            "printf '%s\\n' \"$@\" >> {}\n\
             case \"$1 $4 $6\" in\n\
             'pods ^prod$ ^ingest$') echo abc123;;\n\
             'inspectp --template abc123') echo 4242;;\n\
             esac\n",
            fake.bin.join("crictl.args").display()
        ),
    );
    script(
        &fake.bin.join("nsenter"),
        &format!(
            "printf '%s\\n' \"$@\" > {}\nshift 3\nexec \"$@\"\n",
            fake.nsenter_args.display()
        ),
    );
    fake
}

fn start(fake: &FakeRuntime, tcpdump: &FakeTcpdump, tap: &str) -> Tap {
    let spec: TapSpec = tap.parse().unwrap();
    let cmd = spec.command(&Capture {
        sudo: false,
        tcpdump: tcpdump.script.display().to_string(),
        ..Capture::default()
    });
    let path = format!(
        "PATH={}:{}",
        fake.bin.display(),
        std::env::var("PATH").unwrap()
    );
    Tap::start(["env".to_string(), path].into_iter().chain(cmd).collect())
}

fn wait_for(tap: &Tap, what: &str, cond: impl Fn(&flowmon::meter::Snapshot) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let s = tap.status();
        if cond(&s) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: {s:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn captures_inside_a_container_s_network_namespace() {
    let fake = fake_runtime("ctr-ok");
    let tcpdump = fake_tcpdump("ctr-ok", &three_packets());

    let tap = start(&fake, &tcpdump, "docker:ingest|eth0|udp port 5000");

    wait_for(&tap, "packets", |s| s.total_packets == 3);
    assert_eq!(tap.status().state, TapState::Flowing);
    let docker = std::fs::read_to_string(&fake.docker_args).unwrap();
    assert_eq!(
        docker.lines().collect::<Vec<_>>(),
        [
            "container",
            "inspect",
            "--format",
            "{{.State.Pid}}",
            "ingest"
        ]
    );
    let nsenter = std::fs::read_to_string(&fake.nsenter_args).unwrap();
    let nsenter: Vec<&str> = nsenter.lines().collect();
    assert_eq!(nsenter[..3], ["-t", "4242", "-n"]);
    assert_eq!(nsenter.last(), Some(&"udp port 5000"));
}

#[test]
fn a_missing_container_is_an_error_that_keeps_retrying() {
    let fake = fake_runtime("ctr-missing");
    let tcpdump = fake_tcpdump("ctr-missing", &three_packets());

    let tap = start(&fake, &tcpdump, "docker:nope|eth0|");

    wait_for(&tap, "error", |s| s.error.is_some());
    let error = tap.status().error.unwrap();
    assert!(error.contains("cannot find container nope"), "{error}");
    // It may be (re)created any moment.
    assert!(error.contains("retrying in"), "{error}");
}

#[test]
fn a_stopped_container_says_so() {
    let fake = fake_runtime("ctr-stopped");
    let tcpdump = fake_tcpdump("ctr-stopped", &three_packets());

    let tap = start(&fake, &tcpdump, "podman:stopped|eth0|");

    wait_for(&tap, "error", |s| s.error.is_some());
    let error = tap.status().error.unwrap();
    assert!(
        error.contains("container stopped is not running"),
        "{error}"
    );
}

#[test]
fn a_line_tap_in_a_container_runs_through_exec() {
    let fake = fake_runtime("ctr-line");
    let spec = TapSpec::parse_line("docker:web|printf 'x\\ny\\n'; exec sleep 30").unwrap();
    let cmd = spec.command(&Capture {
        sudo: false,
        ..Capture::default()
    });
    let path = format!(
        "PATH={}:{}",
        fake.bin.display(),
        std::env::var("PATH").unwrap()
    );
    let tap = Tap::start_with(
        ["env".to_string(), path]
            .into_iter()
            .chain(cmd)
            .collect::<Vec<_>>(),
        flowmon::tap::TapOptions {
            stream: flowmon::tap::Stream::Lines,
            ..Default::default()
        },
    );

    wait_for(&tap, "lines", |s| s.total_packets == 2);
    let docker = std::fs::read_to_string(&fake.docker_args).unwrap();
    assert_eq!(docker.lines().take(2).collect::<Vec<_>>(), ["exec", "web"]);
}

#[test]
fn a_kubectl_tap_captures_through_a_debug_container() {
    let fake = fake_runtime("kube-ok");
    let tcpdump = fake_tcpdump("kube-ok", &three_packets());

    let tap = start(
        &fake,
        &tcpdump,
        "kubectl:prod/ingest/app|eth0|udp port 5000",
    );

    wait_for(&tap, "packets", |s| s.total_packets == 3);
    let args = std::fs::read_to_string(fake.bin.join("kubectl.args")).unwrap();
    let args: Vec<&str> = args.lines().collect();
    assert_eq!(args[..3], ["debug", "--namespace", "prod"]);
    assert!(args.contains(&"--target=app"), "{args:?}");
}

#[test]
fn a_crictl_tap_finds_the_pod_sandbox_and_enters_its_network() {
    let fake = fake_runtime("cri-ok");
    let tcpdump = fake_tcpdump("cri-ok", &three_packets());

    let tap = start(&fake, &tcpdump, "crictl:prod/ingest|eth0|");

    wait_for(&tap, "packets", |s| s.total_packets == 3);
    let nsenter = std::fs::read_to_string(&fake.nsenter_args).unwrap();
    assert_eq!(
        nsenter.lines().take(3).collect::<Vec<_>>(),
        ["-t", "4242", "-n"]
    );
    let crictl = std::fs::read_to_string(fake.bin.join("crictl.args")).unwrap();
    assert!(
        crictl.lines().any(|l| l == "^ingest$"),
        "exact pod name: {crictl}"
    );
}

#[test]
fn a_missing_pod_is_an_error_that_keeps_retrying() {
    let fake = fake_runtime("cri-missing");
    let tcpdump = fake_tcpdump("cri-missing", &three_packets());

    let tap = start(&fake, &tcpdump, "crictl:prod/nope|eth0|");

    wait_for(&tap, "error", |s| s.error.is_some());
    let error = tap.status().error.unwrap();
    assert!(error.contains("cannot find pod prod/nope"), "{error}");
    assert!(error.contains("retrying in"), "{error}");
}
