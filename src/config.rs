//! The config file: named paths of taps, plus location aliases they can share.
//!
//! ```toml
//! [locations]
//! ingest = ["ssh:jump01", "ssh:vm-07", "docker:ingest"]
//!
//! [path.telemetry-ingest]
//! layout = "chain"          # or "grid"
//! idle_after = "2s"
//! degraded_drop = 0.2
//! taps = [
//!   { name = "fw-01", via = "ssh:fw-01", iface = "bond0", filter = "udp dst port 5000", expect_pps = 1000 },
//!   { name = "ingest", via = "ingest", iface = "eth0", filter = "udp dst port 5000" },
//! ]
//! ```

use crate::spec::{Hop, Kind, TapSpec};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Layout {
    /// Taps are hops along one path, in order: loss and "stops here" apply.
    #[default]
    Chain,
    /// Unrelated taps.
    Grid,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    /// In file order.
    pub paths: Vec<Path>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Path {
    pub name: String,
    pub layout: Layout,
    pub idle_after: Duration,
    pub degraded_drop: f64,
    pub taps: Vec<PathTap>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PathTap {
    pub spec: TapSpec,
    /// Degraded when flowing below this rate.
    pub expect_pps: Option<f64>,
}

pub const DEFAULT_IDLE_AFTER: Duration = Duration::from_secs(2);
pub const DEFAULT_DEGRADED_DROP: f64 = 0.2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

// ---- The file as written ----

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    locations: BTreeMap<String, OneOrMany>,
    #[serde(default)]
    path: BTreeMap<String, toml::Spanned<RawPath>>,
}

#[derive(Deserialize)]
#[serde(untagged, expecting = "a hop or location name, or a list of them")]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    fn items(&self) -> &[String] {
        match self {
            OneOrMany::One(s) => std::slice::from_ref(s),
            OneOrMany::Many(v) => v,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPath {
    #[serde(default)]
    layout: Layout,
    idle_after: Option<String>,
    degraded_drop: Option<f64>,
    #[serde(default)]
    taps: Vec<RawTap>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTap {
    name: Option<String>,
    via: Option<OneOrMany>,
    iface: Option<String>,
    filter: Option<String>,
    expect_pps: Option<f64>,
    kind: Option<String>,
    cmd: Option<Command>,
}

#[derive(Deserialize)]
#[serde(
    untagged,
    expecting = "a command: a string (run by sh -c) or a list of arguments"
)]
enum Command {
    Shell(String),
    Argv(Vec<String>),
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, ConfigError> {
        let raw: RawConfig = toml::from_str(text).map_err(|e| ConfigError(e.to_string()))?;
        if raw.path.is_empty() {
            return Err(ConfigError(
                "no paths defined (add a [path.<name>] table)".into(),
            ));
        }
        let mut paths: Vec<(usize, Path)> = Vec::new();
        for (name, spanned) in &raw.path {
            let at = spanned.span().start;
            let path = resolve_path(name, spanned.get_ref(), &raw.locations)
                .map_err(|e| ConfigError(format!("path {name}: {e}")))?;
            paths.push((at, path));
        }
        // Tables come back sorted by name; their position in the file gives tab order.
        paths.sort_by_key(|(at, _)| *at);
        Ok(Config {
            paths: paths.into_iter().map(|(_, p)| p).collect(),
        })
    }
}

fn resolve_path(
    name: &str,
    raw: &RawPath,
    locations: &BTreeMap<String, OneOrMany>,
) -> Result<Path, String> {
    let idle_after = match &raw.idle_after {
        None => DEFAULT_IDLE_AFTER,
        Some(s) => parse_duration(s)
            .ok_or_else(|| format!("idle_after: not a duration: {s:?} (e.g. \"2s\", \"500ms\")"))?,
    };
    let taps = raw
        .taps
        .iter()
        .enumerate()
        .map(|(i, t)| resolve_tap(t, locations).map_err(|e| format!("tap {}: {e}", i + 1)))
        .collect::<Result<_, _>>()?;
    Ok(Path {
        name: name.to_string(),
        layout: raw.layout,
        idle_after,
        degraded_drop: raw.degraded_drop.unwrap_or(DEFAULT_DEGRADED_DROP),
        taps,
    })
}

fn resolve_tap(raw: &RawTap, locations: &BTreeMap<String, OneOrMany>) -> Result<PathTap, String> {
    let line = match raw.kind.as_deref() {
        None | Some("pcap") => false,
        Some("line") => true,
        Some(other) => {
            return Err(format!(
                "unknown kind {other:?} (expected \"pcap\" or \"line\")"
            ));
        }
    };
    let local = OneOrMany::One("local".into());
    let mut via = Vec::new();
    for item in raw.via.as_ref().unwrap_or(&local).items() {
        match locations.get(item) {
            Some(alias) => {
                for hop in alias.items() {
                    via.push(
                        hop.parse::<Hop>()
                            .map_err(|e| format!("location {item}: {e}"))?,
                    );
                }
            }
            None => via.push(
                item.parse::<Hop>()
                    .map_err(|_| format!("unknown location or hop {item:?}"))?,
            ),
        }
    }
    let spec = if line {
        if raw.iface.is_some() || raw.filter.is_some() {
            return Err("a line tap takes cmd, not iface or filter".into());
        }
        let cmd = match raw.cmd.as_ref().ok_or("a line tap needs cmd")? {
            Command::Shell(s) => ["sh", "-c", s].map(String::from).into(),
            Command::Argv(argv) => argv.clone(),
        };
        TapSpec::new_line(via, cmd, raw.name.clone())
    } else {
        if raw.cmd.is_some() {
            return Err("cmd is for line taps: add kind = \"line\"".into());
        }
        let iface = raw.iface.clone().ok_or("missing iface")?;
        TapSpec::new(
            via,
            iface,
            raw.filter.clone().unwrap_or_default(),
            raw.name.clone(),
        )
    }
    .map_err(|e| e.to_string())?;
    Ok(PathTap {
        spec,
        expect_pps: raw.expect_pps,
    })
}

/// "500ms", "2s", "1.5s", "1m", "1h".
pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    let split = s.find(|c: char| c.is_ascii_alphabetic())?;
    let (number, unit) = s.split_at(split);
    let n: f64 = number.trim().parse().ok()?;
    let secs = match unit {
        "ms" => n / 1000.0,
        "s" => n,
        "m" => n * 60.0,
        "h" => n * 3600.0,
        _ => return None,
    };
    Duration::try_from_secs_f64(secs).ok()
}

/// One path of `taps` as config text, for `--save`. Every setting is spelled out, so
/// the file shows what can be changed.
pub fn to_toml(path: &str, taps: &[TapSpec]) -> String {
    let mut out = format!(
        "[path.{}]\nlayout = \"chain\"\nidle_after = \"2s\"\ndegraded_drop = {DEFAULT_DEGRADED_DROP}\ntaps = [\n",
        toml_string(path)
    );
    for t in taps {
        let via: Vec<String> = t.via.iter().map(|h| toml_string(&h.to_string())).collect();
        let what = match &t.kind {
            Kind::Pcap => format!(
                "iface = {}, filter = {}",
                toml_string(&t.iface),
                toml_string(&t.filter)
            ),
            Kind::Line(cmd) => {
                let cmd: Vec<String> = cmd.iter().map(|a| toml_string(a)).collect();
                format!("kind = \"line\", cmd = [{}]", cmd.join(", "))
            }
        };
        out += &format!(
            "  {{ name = {}, via = [{}], {what} }},\n",
            toml_string(&t.name),
            via.join(", "),
        );
    }
    out + "]\n"
}

/// A TOML basic string.
fn toml_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out += "\\\"",
            '\\' => out += "\\\\",
            '\n' => out += "\\n",
            '\t' => out += "\\t",
            '\r' => out += "\\r",
            c if c.is_control() => out += &format!("\\u{:04X}", c as u32),
            c => out.push(c),
        }
    }
    out + "\""
}
