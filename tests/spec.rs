use flowmon::spec::{Hop, TapSpec};

#[test]
fn parses_a_local_cli_tap() {
    let spec: TapSpec = "local|lo|tcp port 80".parse().unwrap();

    assert_eq!(spec.via, vec![Hop::Local]);
    assert_eq!(spec.iface, "lo");
    assert_eq!(spec.filter, "tcp port 80");
    assert_eq!(spec.name, "local:lo");
}

fn err(s: &str) -> String {
    s.parse::<TapSpec>().unwrap_err().to_string()
}

#[test]
fn a_spec_missing_its_interface_is_rejected_with_the_expected_form() {
    let e = err("local");
    assert!(e.contains("<hops>|<iface>|<filter>"), "{e}");
    let e = err("local||udp");
    assert!(e.contains("interface"), "{e}");
}

#[test]
fn an_unknown_hop_is_rejected_by_name() {
    let e = err("telnet:box|eth0|udp");
    assert!(e.contains("telnet:box"), "{e}");
}

use flowmon::spec::Capture;

#[test]
fn a_local_tap_captures_inbound_headers_with_sudo() {
    let spec: TapSpec = "local|eth0|udp dst port 5000".parse().unwrap();

    assert_eq!(
        spec.capture_argv(&Capture::default()),
        [
            "sudo",
            "-n",
            "tcpdump",
            "-i",
            "eth0",
            "-Q",
            "in",
            "-s",
            "128",
            "-U",
            "--immediate-mode",
            "-w",
            "-",
            "udp dst port 5000",
        ]
    );
}

#[test]
fn already_root_skips_sudo_and_an_empty_filter_is_left_out() {
    let spec: TapSpec = "local|eth0".parse().unwrap();

    let argv = spec.capture_argv(&Capture {
        sudo: false,
        ..Capture::default()
    });

    assert_eq!(argv.first().unwrap(), "tcpdump");
    assert_eq!(argv.last().unwrap(), "-");
}

#[test]
fn parses_a_chain_of_ssh_hops_named_after_the_last_host() {
    let spec: TapSpec = "ssh:jump01 > ssh:alex@vm-07|eth0|udp".parse().unwrap();

    assert_eq!(
        spec.via,
        vec![Hop::Ssh("jump01".into()), Hop::Ssh("alex@vm-07".into())]
    );
    assert_eq!(spec.name, "vm-07:eth0");
}

#[test]
fn an_ssh_hop_needs_a_host() {
    let e = err("ssh:|eth0|udp");
    assert!(e.contains("host"), "{e}");
}

const SSH_OPTS: [&str; 9] = [
    "-T",
    "-o",
    "BatchMode=yes",
    "-o",
    "ConnectTimeout=10",
    "-o",
    "ServerAliveInterval=5",
    "-o",
    "ServerAliveCountMax=3",
];

#[test]
fn a_local_tap_runs_the_capture_in_its_wrapper_directly() {
    let spec: TapSpec = "local|eth0|udp".parse().unwrap();
    let capture = Capture::default();

    assert_eq!(spec.command(&capture), spec.capture_command(&capture));
}

#[test]
fn consecutive_ssh_hops_become_one_ssh_with_jump_hosts_and_a_quoted_remote_command() {
    let spec: TapSpec = "ssh:jump01>ssh:jump02>ssh:vm-07|eth0|udp port 5000 and not host 10.0.0.1"
        .parse()
        .unwrap();
    let capture = Capture::default();

    let mut expected: Vec<String> = vec!["ssh".into()];
    expected.extend(SSH_OPTS.map(String::from));
    expected.extend(["-J", "jump01,jump02", "--", "vm-07"].map(String::from));
    expected.push(flowmon::shell::join(
        spec.capture_command(&capture).iter().map(String::as_str),
    ));

    assert_eq!(spec.command(&capture), expected);
}

#[test]
fn an_ssh_config_file_is_passed_to_ssh() {
    let spec: TapSpec = "ssh:vm|eth0|".parse().unwrap();
    let capture = Capture {
        ssh_config: Some("/tmp/test_config".into()),
        ..Capture::default()
    };

    let cmd = spec.command(&capture);

    let f = cmd.iter().position(|a| a == "-F").expect("-F");
    assert_eq!(cmd[f + 1], "/tmp/test_config");
}

#[test]
fn being_root_here_skips_sudo_only_for_local_taps() {
    let capture = Capture {
        local_root: true,
        ..Capture::default()
    };
    let local: TapSpec = "local|eth0|".parse().unwrap();
    let remote: TapSpec = "ssh:vm|eth0|".parse().unwrap();

    let local_cmd = local.command(&capture);
    assert_eq!(local_cmd[4], "tcpdump", "{local_cmd:?}");
    let remote_cmd = remote.command(&capture);
    assert!(
        remote_cmd
            .last()
            .unwrap()
            .ends_with("flowmon-tap sudo -n tcpdump -i eth0 -Q in -s 128 -U --immediate-mode -w -"),
        "{remote_cmd:?}"
    );
}

#[test]
fn the_wrapper_runs_the_bare_capture_unchanged_and_is_marked_for_reap() {
    let spec: TapSpec = "local|eth0|udp port 5000".parse().unwrap();
    let capture = Capture::default();

    let wrapped = spec.capture_command(&capture);
    let bare = spec.capture_argv(&capture);

    // `sh -c <script> flowmon-tap`, then the capture as is, sudo and all (sudoers only
    // has to allow tcpdump).
    assert_eq!(&wrapped[..2], ["sh", "-c"]);
    assert_eq!(wrapped[3], flowmon::spec::MARKER);
    assert_eq!(&wrapped[4..], &bare[..]);
    assert_eq!(&bare[..3], ["sudo", "-n", "tcpdump"]);
}

use flowmon::spec::Runtime;

#[test]
fn parses_container_hops_named_after_the_container() {
    let spec: TapSpec = "ssh:vm-07>docker:ingest|eth0|udp".parse().unwrap();
    assert_eq!(
        spec.via,
        vec![
            Hop::Ssh("vm-07".into()),
            Hop::Container(Runtime::Docker, "ingest".into())
        ]
    );
    assert_eq!(spec.name, "ingest:eth0");
    assert_eq!(spec.location(), "vm-07", "where the capture actually runs");

    let spec: TapSpec = "podman:relay|eth0|".parse().unwrap();
    assert_eq!(
        spec.via,
        vec![Hop::Container(Runtime::Podman, "relay".into())]
    );
    assert_eq!(spec.location(), "local");
}

#[test]
fn a_container_hop_must_come_last_and_name_a_container() {
    let e = err("docker:a>ssh:vm|eth0|");
    assert!(e.contains("last"), "{e}");
    let e = err("docker:|eth0|");
    assert!(e.contains("container"), "{e}");
}

#[test]
fn a_container_tap_captures_in_the_container_s_network_from_its_host() {
    let spec: TapSpec = "ssh:vm>docker:ingest|eth0|udp".parse().unwrap();
    let capture = Capture::default();

    let argv = spec.capture_argv(&capture);

    // Not inside the container (no tcpdump needed there): its host looks up the
    // container's pid and runs tcpdump in its network namespace.
    let runtime = argv.iter().position(|a| a == "docker").expect("runtime");
    assert_eq!(argv[runtime + 1], "ingest");
    assert!(argv[..runtime].iter().all(|a| a != "tcpdump"));
    let tcpdump = argv.iter().position(|a| a == "tcpdump").unwrap();
    assert_eq!(
        &argv[tcpdump..],
        &spec_without_container().capture_argv(&capture)[2..]
    );
    // The wrapper and reap work as for any other tap.
    let remote = spec.command(&capture);
    assert!(
        remote.last().unwrap().contains("flowmon-tap sh -c"),
        "{remote:?}"
    );
    assert_eq!(
        spec.reap_command(&capture),
        spec_without_container().reap_command(&capture)
    );
}

fn spec_without_container() -> TapSpec {
    "ssh:vm|eth0|udp".parse().unwrap()
}

#[test]
fn a_summary_says_where_and_what_without_the_plumbing() {
    let capture = Capture::default();
    let summary = |tap: &str| tap.parse::<TapSpec>().unwrap().summary(&capture);

    assert_eq!(
        summary("local|eth0|udp"),
        "on this machine\nsudo -n tcpdump -i eth0 -Q in -s 128 -U --immediate-mode -w - udp"
    );
    assert_eq!(
        summary("ssh:a>ssh:b>docker:ingest|eth0|"),
        "on b (via a), in docker container ingest's network\n\
         sudo -n nsenter -t <pid of ingest> -n tcpdump -i eth0 -Q in -s 128 -U --immediate-mode -w -"
    );
}

use flowmon::spec::Kind;

#[test]
fn a_cli_line_tap_runs_its_command_through_sh_where_it_lives() {
    let spec = TapSpec::parse_line("ssh:vm-07|tail -F /var/log/app.log | grep --line-buffered ok")
        .unwrap();

    assert_eq!(spec.via, [Hop::Ssh("vm-07".into())]);
    assert_eq!(
        spec.kind,
        Kind::Line(vec![
            "sh".into(),
            "-c".into(),
            "tail -F /var/log/app.log | grep --line-buffered ok".into()
        ])
    );
    assert_eq!(
        spec.name, "vm-07:tail",
        "named after the place and the program"
    );
    let e = TapSpec::parse_line("ssh:vm").unwrap_err().to_string();
    assert!(e.contains("<hops>|<command>"), "{e}");
}

#[test]
fn a_line_tap_runs_in_the_cleanup_wrapper_without_sudo() {
    let spec = TapSpec::parse_line("local|journalctl -f").unwrap();

    let cmd = spec.capture_command(&Capture::default());

    assert_eq!(&cmd[..2], ["sh", "-c"]);
    assert_eq!(cmd[3], flowmon::spec::MARKER);
    assert_eq!(
        &cmd[4..],
        ["sh", "-c", "journalctl -f"],
        "no sudo: add it to the command if needed"
    );
}

#[test]
fn a_line_tap_in_a_container_uses_exec() {
    let spec = TapSpec::parse_line("ssh:vm>docker:web|tail -F /app/log").unwrap();

    let cmd = spec.capture_command(&Capture::default());

    assert_eq!(
        &cmd[4..],
        ["docker", "exec", "web", "sh", "-c", "tail -F /app/log"]
    );
    assert_eq!(spec.name, "web:tail");
    let summary = spec.summary(&Capture::default());
    assert_eq!(
        summary,
        "on vm, in docker container web\ndocker exec web sh -c 'tail -F /app/log'"
    );
}

#[test]
fn parses_kubectl_hops_with_optional_container_and_context() {
    let spec: TapSpec = "kubectl:prod/ingest-7d9f|eth0|udp".parse().unwrap();
    assert_eq!(
        spec.via,
        [Hop::Kube {
            namespace: "prod".into(),
            pod: "ingest-7d9f".into(),
            container: None,
            context: None,
        }]
    );
    assert_eq!(spec.name, "ingest-7d9f:eth0");

    let spec: TapSpec = "ssh:bastion>kubectl:prod/ingest-7d9f/app@eu-1|eth0|"
        .parse()
        .unwrap();
    assert_eq!(
        spec.via[1],
        Hop::Kube {
            namespace: "prod".into(),
            pod: "ingest-7d9f".into(),
            container: Some("app".into()),
            context: Some("eu-1".into()),
        }
    );
    assert_eq!(spec.location(), "bastion", "kubectl runs there");

    let e = err("kubectl:ingest|eth0|");
    assert!(e.contains("kubectl:<namespace>/<pod>"), "{e}");
    let e = err("kubectl:a/b>ssh:c|eth0|");
    assert!(e.contains("last"), "{e}");
}

#[test]
fn a_kubectl_tap_captures_from_a_debug_container_in_the_pod() {
    let spec: TapSpec = "kubectl:prod/ingest/app@eu-1|eth0|udp port 5000"
        .parse()
        .unwrap();
    let capture = Capture::default();

    let cmd = spec.command(&capture);

    let dashdash = cmd.iter().position(|a| a == "--").unwrap();
    assert_eq!(
        &cmd[..dashdash],
        [
            "kubectl",
            "--context",
            "eu-1",
            "debug",
            "--namespace",
            "prod",
            "ingest",
            "--stdin",
            "--quiet",
            "--profile=netadmin",
            "--image=nicolaka/netshoot",
            "--target=app"
        ]
    );
    // Then the wrapper and tcpdump as arguments (no shell in between, so no quoting),
    // without sudo: the debug container runs as root.
    assert_eq!(&cmd[dashdash + 1..dashdash + 3], ["sh", "-c"]);
    assert_eq!(cmd[dashdash + 4], flowmon::spec::MARKER);
    assert_eq!(cmd[dashdash + 5], "tcpdump");
    assert_eq!(cmd.last().unwrap(), "udp port 5000");
}

#[test]
fn the_debug_image_can_be_changed() {
    let spec: TapSpec = "kubectl:prod/ingest|eth0|".parse().unwrap();
    let capture = Capture {
        debug_image: "registry.local/netshoot:1".into(),
        ..Capture::default()
    };
    assert!(
        spec.command(&capture)
            .contains(&"--image=registry.local/netshoot:1".to_string())
    );
}

#[test]
fn a_kubectl_line_tap_execs_in_the_pod_s_container() {
    let spec = TapSpec::parse_line("kubectl:prod/ingest/app|tail -F /log").unwrap();

    let cmd = spec.command(&Capture::default());

    let dashdash = cmd.iter().position(|a| a == "--").unwrap();
    assert_eq!(
        &cmd[..dashdash],
        [
            "kubectl",
            "exec",
            "--namespace",
            "prod",
            "ingest",
            "--stdin",
            "--container",
            "app"
        ]
    );
    assert_eq!(&cmd[cmd.len() - 3..], ["sh", "-c", "tail -F /log"]);
}

#[test]
fn a_crictl_hop_captures_in_the_pod_s_network_from_the_node() {
    let spec: TapSpec = "ssh:node-3>crictl:prod/ingest-7d9f|eth0|".parse().unwrap();
    assert_eq!(
        spec.via[1],
        Hop::Container(Runtime::Crictl, "prod/ingest-7d9f".into())
    );
    assert_eq!(spec.name, "ingest-7d9f:eth0");

    let argv = spec.capture_argv(&Capture::default());
    let rt = argv.iter().position(|a| a == "crictl").expect("runtime");
    assert_eq!(argv[rt + 1], "prod/ingest-7d9f");
    let e = err("crictl:ingest|eth0|");
    assert!(e.contains("crictl:<namespace>/<pod>"), "{e}");
}

#[test]
fn a_cli_gauge_tap_reads_the_first_number_every_five_seconds_by_default() {
    let spec = TapSpec::parse_gauge("ssh:vm>docker:web|ss -tn | wc -l").unwrap();

    let flowmon::spec::Kind::Gauge(cmd, gauge) = &spec.kind else {
        panic!("{spec:?}");
    };
    assert_eq!(cmd, &["sh", "-c", "ss -tn | wc -l"]);
    assert_eq!(gauge.pattern, flowmon::gauge::Pattern::default());
    assert_eq!(gauge.every, std::time::Duration::from_secs(5));
    assert_eq!(spec.name, "web:ss");
    assert_eq!(spec.what(), "ss -tn | wc -l");
    // Run like a line tap: no sudo, a plain exec into the container.
    let cmd = spec.capture_command(&Capture::default());
    assert_eq!(
        &cmd[4..],
        ["docker", "exec", "web", "sh", "-c", "ss -tn | wc -l"]
    );
}

#[test]
fn a_gauge_tap_needs_a_command() {
    let e = TapSpec::parse_gauge("local| ").unwrap_err().to_string();
    assert!(e.contains("missing command"), "{e}");
}
