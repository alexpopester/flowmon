use flowmon::config::{Config, Layout};
use flowmon::spec::{Hop, Runtime};
use std::time::Duration;

const EXAMPLE: &str = r#"
[locations]
ingest = ["ssh:jump01", "ssh:vm-07", "docker:ingest"]
vm = "ssh:vm-07"

[path.telemetry-ingest]
layout = "chain"
idle_after = "2s"
degraded_drop = 0.3
taps = [
  { name = "sensor-gw", via = ["ssh:sensor-gw"], iface = "eth1", filter = "udp dst port 5000" },
  { name = "fw-01", via = "ssh:fw-01", iface = "bond0", filter = "udp dst port 5000", expect_pps = 1000 },
  { name = "ingest", via = "ingest", iface = "eth0", filter = "udp dst port 5000" },
]

[path.admin]
layout = "grid"
taps = [
  { via = ["vm", "docker:web"], iface = "eth0" },
  { via = "local", iface = "lo", filter = "tcp port 22" },
]
"#;

fn parse(text: &str) -> Config {
    Config::parse(text).unwrap_or_else(|e| panic!("{e}"))
}

fn error(text: &str) -> String {
    match Config::parse(text) {
        Ok(_) => panic!("expected an error"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn paths_come_in_file_order_with_their_settings() {
    let config = parse(EXAMPLE);

    let names: Vec<&str> = config.paths.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        names,
        ["telemetry-ingest", "admin"],
        "file order, not sorted"
    );
    let p = &config.paths[0];
    assert_eq!(p.layout, Layout::Chain);
    assert_eq!(p.idle_after, Duration::from_secs(2));
    assert_eq!(p.degraded_drop, 0.3);
    assert_eq!(config.paths[1].layout, Layout::Grid);
}

#[test]
fn taps_resolve_hops_and_location_aliases() {
    let config = parse(EXAMPLE);
    let taps = &config.paths[0].taps;

    assert_eq!(taps[0].spec.name, "sensor-gw");
    assert_eq!(taps[0].spec.via, [Hop::Ssh("sensor-gw".into())]);
    assert_eq!(taps[0].spec.iface, "eth1");
    assert_eq!(taps[0].spec.filter, "udp dst port 5000");
    assert_eq!(
        taps[1].spec.via,
        [Hop::Ssh("fw-01".into())],
        "a single hop as a string"
    );
    assert_eq!(taps[1].expect_pps, Some(1000.0));
    assert_eq!(taps[0].expect_pps, None);
    assert_eq!(
        taps[2].spec.via,
        [
            Hop::Ssh("jump01".into()),
            Hop::Ssh("vm-07".into()),
            Hop::Container(Runtime::Docker, "ingest".into())
        ],
        "an alias"
    );
    // An alias inside a list, followed by more hops.
    let admin = &config.paths[1].taps;
    assert_eq!(
        admin[0].spec.via,
        [
            Hop::Ssh("vm-07".into()),
            Hop::Container(Runtime::Docker, "web".into())
        ]
    );
}

#[test]
fn unnamed_taps_are_named_like_cli_taps_and_settings_have_defaults() {
    let config = parse(EXAMPLE);
    let admin = &config.paths[1];

    assert_eq!(admin.taps[0].spec.name, "web:eth0");
    assert_eq!(admin.taps[1].spec.name, "local:lo");
    assert_eq!(admin.taps[0].spec.filter, "");
    assert_eq!(admin.idle_after, Duration::from_secs(2));
    assert_eq!(admin.degraded_drop, 0.2);
}

#[test]
fn durations_take_common_units() {
    for (text, expected) in [("500ms", 500), ("1.5s", 1500), ("1m", 60_000)] {
        let config = parse(&format!(
            "[path.p]\nidle_after = \"{text}\"\ntaps = [{{ via = \"local\", iface = \"lo\" }}]\n"
        ));
        assert_eq!(
            config.paths[0].idle_after,
            Duration::from_millis(expected),
            "{text}"
        );
    }
}

#[test]
fn mistakes_name_the_path_and_tap() {
    let e = error("[path.p]\ntaps = [{ via = \"ingst\", iface = \"eth0\" }]\n");
    assert!(
        e.contains("path p") && e.contains("tap 1") && e.contains("ingst"),
        "{e}"
    );

    let e = error(
        "[path.p]\ntaps = [{ name = \"x\", via = \"docker:a\", iface = \"eth0\" }, { via = [\"docker:a\", \"ssh:b\"], iface = \"eth0\" }]\n",
    );
    assert!(e.contains("tap 2") && e.contains("last"), "{e}");

    let e = error("[path.p]\nidle_after = \"soon\"\ntaps = []\n");
    assert!(e.contains("path p") && e.contains("soon"), "{e}");
}

#[test]
fn typos_and_unsupported_settings_are_errors_not_ignored() {
    let e = error("[path.p]\nlayuot = \"grid\"\ntaps = []\n");
    assert!(e.contains("layuot"), "{e}");
    assert!(e.contains("line 2"), "points at the line: {e}");

    let e = error("[path.p]\nlayout = \"ring\"\ntaps = []\n");
    assert!(e.contains("ring"), "{e}");
}

#[test]
fn a_file_without_paths_is_an_error() {
    let e = error("[locations]\nvm = \"ssh:vm\"\n");
    assert!(e.contains("no paths"), "{e}");
}

#[test]
fn a_via_of_the_wrong_type_says_what_is_expected() {
    let e = error("[path.p]\ntaps = [{ via = 3, iface = \"eth0\" }]\n");
    assert!(
        e.contains("a hop or location name, or a list of them"),
        "{e}"
    );
}

#[test]
fn saved_taps_read_back_the_same() {
    use flowmon::spec::TapSpec;
    let taps: Vec<TapSpec> = [
        "local|lo|udp port 5000",
        "ssh:jump01>ssh:alex@vm-07>docker:ingest|eth0|",
        "podman:relay|eth0|host 10.0.0.1 and \"quoted\" \\ back\\slash\ttab",
        "ssh:bastion>kubectl:prod/ingest/app@eu-1|eth0|udp",
        "ssh:node-3>crictl:prod/ingest|eth0|",
    ]
    .iter()
    .map(|t| t.parse().unwrap())
    .collect();

    let text = flowmon::config::to_toml("ad-hoc", &taps);
    let config = parse(&text);

    assert_eq!(config.paths[0].name, "ad-hoc");
    let back: Vec<TapSpec> = config.paths[0]
        .taps
        .iter()
        .map(|t| t.spec.clone())
        .collect();
    assert_eq!(back, taps, "{text}");
}

#[test]
fn a_saved_path_name_that_needs_quoting_survives() {
    let taps = vec!["local|lo|".parse().unwrap()];
    let text = flowmon::config::to_toml("ad hoc.1", &taps);
    assert_eq!(parse(&text).paths[0].name, "ad hoc.1", "{text}");
}

#[test]
fn the_example_config_parses() {
    let config = parse(include_str!("../examples/paths.toml"));
    assert_eq!(config.paths.len(), 3);
    assert_eq!(config.paths[0].taps.len(), 5);
}

#[test]
fn line_taps_take_a_command_as_a_list_or_a_shell_string() {
    use flowmon::spec::Kind;
    let config = parse(
        r#"
[path.p]
taps = [
  { via = ["ssh:vm", "docker:web"], kind = "line", cmd = ["tail", "-F", "/app/log"] },
  { name = "errors", via = "ssh:vm", kind = "line", cmd = "journalctl -f | grep --line-buffered ERR" },
]
"#,
    );
    let taps = &config.paths[0].taps;

    assert_eq!(
        taps[0].spec.kind,
        Kind::Line(vec!["tail".into(), "-F".into(), "/app/log".into()])
    );
    assert_eq!(taps[0].spec.name, "web:tail");
    assert_eq!(
        taps[1].spec.kind,
        Kind::Line(vec![
            "sh".into(),
            "-c".into(),
            "journalctl -f | grep --line-buffered ERR".into()
        ])
    );
}

#[test]
fn line_taps_need_a_command_and_take_no_interface_or_filter() {
    let e = error("[path.p]\ntaps = [{ kind = \"line\" }]\n");
    assert!(e.contains("cmd"), "{e}");
    let e = error("[path.p]\ntaps = [{ kind = \"line\", cmd = \"x\", iface = \"eth0\" }]\n");
    assert!(e.contains("iface"), "{e}");
    let e = error("[path.p]\ntaps = [{ via = \"local\", iface = \"eth0\", cmd = \"x\" }]\n");
    assert!(e.contains("kind = \"line\""), "a cmd without kind: {e}");
}

#[test]
fn saved_line_taps_read_back_the_same() {
    use flowmon::spec::TapSpec;
    let taps = vec![
        TapSpec::parse_line("ssh:vm>docker:web|tail -F '/app/my log' | grep \"x\"").unwrap(),
        "local|lo|udp".parse().unwrap(),
    ];

    let text = flowmon::config::to_toml("p", &taps);

    let back: Vec<TapSpec> = parse(&text).paths[0]
        .taps
        .iter()
        .map(|t| t.spec.clone())
        .collect();
    assert_eq!(back, taps, "{text}");
}

#[test]
fn gauge_taps_take_a_command_pattern_interval_and_bounds() {
    use flowmon::spec::{Gauge, Kind};
    let config = parse(
        r#"
[path.p]
taps = [
  { via = "ssh:vm", kind = "gauge", cmd = "ss -tn | wc -l", every = "10s", min = 1, max = 500 },
  { name = "lag", kind = "gauge", cmd = ["kafka-lag", "ingest"], pattern = "lag: {}" },
]
"#,
    );
    let taps = &config.paths[0].taps;

    assert_eq!(
        taps[0].spec.kind,
        Kind::Gauge(
            vec!["sh".into(), "-c".into(), "ss -tn | wc -l".into()],
            Gauge {
                every: Duration::from_secs(10),
                ..Gauge::default()
            }
        )
    );
    assert_eq!((taps[0].min, taps[0].max), (Some(1.0), Some(500.0)));
    let Kind::Gauge(_, gauge) = &taps[1].spec.kind else {
        panic!("{:?}", taps[1]);
    };
    assert_eq!(gauge.pattern, "lag: {}".parse().unwrap());
    assert_eq!(gauge.every, Duration::from_secs(5));
    assert_eq!((taps[1].min, taps[1].max), (None, None));
}

#[test]
fn gauge_settings_are_checked() {
    let e = error("[path.p]\ntaps = [{ kind = \"gauge\", cmd = \"x\", pattern = \"lag\" }]\n");
    assert!(e.contains("{}"), "{e}");
    let e = error("[path.p]\ntaps = [{ kind = \"line\", cmd = \"x\", pattern = \"n={}\" }]\n");
    assert!(e.contains("gauge"), "{e}");
    let e = error("[path.p]\ntaps = [{ iface = \"eth0\", max = 3 }]\n");
    assert!(e.contains("gauge"), "{e}");
    let e = error("[path.p]\ntaps = [{ kind = \"gauge\", cmd = \"x\", every = \"often\" }]\n");
    assert!(e.contains("every"), "{e}");
}

#[test]
fn saved_gauge_taps_read_back_the_same() {
    use flowmon::spec::{Gauge, TapSpec};
    let gauge = Gauge {
        pattern: "p99={}ms".parse().unwrap(),
        every: Duration::from_millis(2500),
    };
    let taps = vec![
        TapSpec::parse_gauge("ssh:vm|ss -tn | wc -l").unwrap(),
        TapSpec::new_gauge(vec![Hop::Local], vec!["lat".into()], gauge, None).unwrap(),
    ];

    let text = flowmon::config::to_toml("p", &taps);

    let back: Vec<TapSpec> = parse(&text).paths[0]
        .taps
        .iter()
        .map(|t| t.spec.clone())
        .collect();
    assert_eq!(back, taps, "{text}");
}
