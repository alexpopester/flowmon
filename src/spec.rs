//! Tap specifications: where a capture runs, on which interface, with which filter.
//!
//! CLI form: `<hop>[><hop>...]|<iface>|<filter>`, e.g. `local|lo|tcp port 80`.

use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hop {
    /// Run on this machine.
    Local,
    /// `ssh <host>` (as written: `user@host` and `~/.ssh/config` aliases both work).
    Ssh(String),
    /// A container on the host reached so far. Must be the last hop. For crictl, the
    /// name is `<namespace>/<pod>`.
    Container(Runtime, String),
    /// A Kubernetes pod, through `kubectl` on the host reached so far: an ephemeral
    /// debug container in the pod (packet taps) or `kubectl exec` (line taps). Must be
    /// the last hop.
    Kube {
        namespace: String,
        pod: String,
        /// The container to target (default: the pod's default container).
        container: Option<String>,
        /// The kubeconfig context (default: the current one).
        context: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runtime {
    Docker,
    Podman,
    /// A Kubernetes node's container runtime, for a pod's network (node access, no
    /// kubectl needed).
    Crictl,
}

impl Runtime {
    fn command(self) -> &'static str {
        match self {
            Runtime::Docker => "docker",
            Runtime::Podman => "podman",
            Runtime::Crictl => "crictl",
        }
    }
}

impl Hop {
    /// The host this hop lands on; `None` for `local` and containers (which don't
    /// move the capture to another machine).
    fn host(&self) -> Option<&str> {
        match self {
            Hop::Local | Hop::Container(..) | Hop::Kube { .. } => None,
            Hop::Ssh(dest) => Some(dest.rsplit('@').next().unwrap_or(dest)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapSpec {
    pub name: String,
    pub via: Vec<Hop>,
    /// Packet taps only (empty for line taps).
    pub iface: String,
    pub filter: String,
    pub kind: Kind,
}

/// What a tap counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// Packets, from tcpdump's pcap output.
    Pcap,
    /// Output lines of this command (one line, one event).
    Line(Vec<String>),
    /// Numbers this command prints (one line, one reading).
    Gauge(Vec<String>, Gauge),
}

impl Kind {
    /// The command a line or gauge tap runs.
    pub fn cmd(&self) -> Option<&[String]> {
        match self {
            Kind::Pcap => None,
            Kind::Line(cmd) | Kind::Gauge(cmd, _) => Some(cmd),
        }
    }

    /// "line tap", "gauge tap": for messages.
    fn label(&self) -> &'static str {
        match self {
            Kind::Pcap => "tap",
            Kind::Line(_) => "line tap",
            Kind::Gauge(..) => "gauge tap",
        }
    }
}

/// How a gauge tap reads its command's output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gauge {
    pub pattern: crate::gauge::Pattern,
    /// When the command prints and exits, run it again this often.
    pub every: std::time::Duration,
}

impl Default for Gauge {
    fn default() -> Self {
        Gauge {
            pattern: crate::gauge::Pattern::default(),
            every: std::time::Duration::from_secs(5),
        }
    }
}

/// How captures are run, wherever the tap lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    /// Prefix with `sudo -n` (never prompts; a password requirement shows up as a tap
    /// error). Off with `--no-sudo` (tcpdump has `cap_net_raw`, or logging in as root).
    pub sudo: bool,
    /// flowmon itself runs as root: local taps need no sudo. Remote taps still do.
    pub local_root: bool,
    /// The tcpdump executable.
    pub tcpdump: String,
    /// `ssh -F <file>` for the ssh that runs on this machine (tests; non-default configs).
    pub ssh_config: Option<String>,
    /// Image of the ephemeral container kubectl taps capture from (needs tcpdump).
    pub debug_image: String,
}

impl Default for Capture {
    fn default() -> Self {
        Capture {
            sudo: true,
            local_root: false,
            tcpdump: "tcpdump".into(),
            ssh_config: None,
            debug_image: "nicolaka/netshoot".into(),
        }
    }
}

/// Never prompt (a prompt can't be answered inside the TUI: fail and show why instead),
/// and notice a dead connection within ~15 s.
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

/// Hops grouped the way they are run: a run of consecutive ssh hops is one ssh
/// invocation (`-J` for all but the last).
enum Segment<'a> {
    Ssh(Vec<&'a str>),
    Kube(&'a Hop),
}

impl Segment<'_> {
    /// Wrap `inner` so it runs at the far end of this segment. `local` is true for the
    /// segment that runs on this machine.
    fn wrap(&self, inner: Vec<String>, capture: &Capture, local: bool, line: bool) -> Vec<String> {
        match self {
            Segment::Kube(Hop::Kube {
                namespace,
                pod,
                container,
                context,
            }) => {
                let mut argv: Vec<String> = vec!["kubectl".into()];
                if let Some(ctx) = context {
                    argv.extend(["--context".into(), ctx.clone()]);
                }
                // kubectl passes the command on as arguments: no shell, no quoting.
                if line {
                    argv.extend(
                        ["exec", "--namespace", namespace, pod, "--stdin"].map(String::from),
                    );
                    if let Some(c) = container {
                        argv.extend(["--container".into(), c.clone()]);
                    }
                } else {
                    // An ephemeral container in the pod shares its network; it can't be
                    // removed afterwards, but stops when the capture does.
                    argv.extend(
                        [
                            "debug",
                            "--namespace",
                            namespace,
                            pod,
                            "--stdin",
                            "--quiet",
                            "--profile=netadmin",
                        ]
                        .map(String::from),
                    );
                    argv.push(format!("--image={}", capture.debug_image));
                    if let Some(c) = container {
                        argv.push(format!("--target={c}"));
                    }
                }
                argv.push("--".into());
                argv.extend(inner);
                argv
            }
            Segment::Kube(_) => unreachable!("only built from kubectl hops"),
            Segment::Ssh(dests) => {
                let mut argv: Vec<String> = vec!["ssh".into()];
                argv.extend(SSH_OPTS.map(String::from));
                if local && let Some(cfg) = &capture.ssh_config {
                    argv.extend(["-F".into(), cfg.clone()]);
                }
                let (target, jumps) = dests.split_last().expect("segment has a host");
                if !jumps.is_empty() {
                    argv.extend(["-J".into(), jumps.join(",")]);
                }
                // `--` so a destination can never be read as an ssh option.
                argv.extend(["--".into(), target.to_string()]);
                // ssh hands its command to the remote user's shell as one string.
                argv.push(crate::shell::join(inner.iter().map(String::as_str)));
                argv
            }
        }
    }
}

fn segments(via: &[Hop]) -> Vec<Segment<'_>> {
    let mut out: Vec<Segment> = Vec::new();
    for hop in via {
        match hop {
            // A container tap's capture runs on the container's host (see `capture_argv`).
            Hop::Local | Hop::Container(..) => {}
            Hop::Kube { .. } => out.push(Segment::Kube(hop)),
            Hop::Ssh(dest) => match out.last_mut() {
                Some(Segment::Ssh(dests)) => dests.push(dest),
                _ => out.push(Segment::Ssh(vec![dest])),
            },
        }
    }
    out
}

/// $0 of every capture wrapper: how `flowmon reap` recognises leftovers.
pub const MARKER: &str = "flowmon-tap";

/// Runs the capture (its arguments) in the background and stops it when stdin reaches
/// EOF, i.e. when flowmon or the ssh connection to it goes away; otherwise a remote
/// tcpdump on a quiet link would never notice, as it only fails when it next writes.
/// Exits with the capture's status when the capture ends by itself.
///
/// The wrapper itself runs unprivileged (sudoers only has to allow tcpdump). sudo
/// ignores signals from its own process group, assuming the command got them too, so
/// the capture is started in a session of its own (`setsid`, where available) for the
/// wrapper's `kill` to reach tcpdump.
const WRAPPER: &str = concat!(
    // Keep stdin as fd 3 for the watcher only.
    "exec 3<&0 </dev/null; ",
    "command -v setsid >/dev/null && set -- setsid \"$@\"; ",
    "\"$@\" 3<&- & p=$!; ",
    "trap 'kill $p 2>/dev/null' TERM HUP INT; ",
    // `read` is a builtin: killing the watcher leaves nothing behind holding the
    // connection open.
    "(while read -r _; do :; done; kill $p 2>/dev/null) <&3 >/dev/null 2>&1 & w=$!; ",
    "exec 3<&-; wait $p; s=$?; kill $w 2>/dev/null; exit $s",
);

/// Runs the capture (its arguments) in a container's network namespace, from the
/// container's host: no tcpdump needed in the image. Arguments: runtime, container,
/// `sudo` or `-`, then tcpdump's. The lookup tries without sudo first (docker group,
/// rootless podman), then with it.
const ENTER_CONTAINER: &str = concat!(
    "rt=$1 ctr=$2 su=$3; shift 3; ",
    "inspect() { if [ \"$rt\" = crictl ]; then ",
    // crictl: the pod sandbox's pid (its containers share its network).
    "id=$(\"$@\" pods -q --namespace \"^${ctr%%/*}\\$\" --name \"^${ctr#*/}\\$\" --state ready | head -n 1) ",
    "&& [ -n \"$id\" ] && \"$@\" inspectp --output go-template --template '{{.info.pid}}' \"$id\"; ",
    "else \"$@\" container inspect --format '{{.State.Pid}}' \"$ctr\"; fi; }; ",
    "if [ \"$su\" = sudo ]; then pid=$(inspect \"$rt\" 2>/dev/null || inspect sudo -n \"$rt\"); ",
    "else pid=$(inspect \"$rt\"); fi ",
    "|| { what=container; [ \"$rt\" = crictl ] && what=pod; ",
    "echo \"$0: cannot find $what $ctr ($rt lookup failed)\" >&2; exit 1; }; ",
    "[ \"$pid\" -gt 0 ] 2>/dev/null ",
    "|| { echo \"$0: container $ctr is not running\" >&2; exit 1; }; ",
    "if [ \"$su\" = sudo ]; then set -- sudo -n nsenter -t \"$pid\" -n \"$@\"; ",
    "else set -- nsenter -t \"$pid\" -n \"$@\"; fi; ",
    "exec \"$@\"",
);

/// Matches a capture wrapper (`sh -c <script> flowmon-tap ...`) but not an ssh carrying
/// one, nor the shell running this very pkill: `[p]` doesn't match its own text.
const REAP: [&str; 3] = ["pkill", "-f", "^sh -c .*flowmon-ta[p] "];

/// Header-only capture keeps the stream small. Room for the largest usual headers
/// (cooked v2 20 + IPv6 40 + TCP with timestamps 32) plus the payload bytes a
/// fingerprint needs (see `ident`).
const SNAPLEN: &str = "128";

impl TapSpec {
    /// The command to run on this machine: the capture, wrapped by each hop from the
    /// innermost outwards.
    pub fn command(&self, capture: &Capture) -> Vec<String> {
        self.at_location(self.capture_command(capture), capture)
    }

    /// Stops every leftover capture wrapper where this tap lives (the wrappers run as
    /// the login user, so no sudo). `pkill` exits 1 when there was nothing to stop.
    pub fn reap_command(&self, capture: &Capture) -> Vec<String> {
        self.at_location(REAP.map(String::from).into(), capture)
    }

    /// Where this tap's capture runs: the last host, or `local`.
    pub fn location(&self) -> &str {
        self.via.iter().rev().find_map(Hop::host).unwrap_or("local")
    }

    /// Two lines for people: where the capture runs, and the capture itself, without
    /// the wrapper and quoting `command` adds.
    pub fn summary(&self, capture: &Capture) -> String {
        let hosts: Vec<&str> = self.via.iter().filter_map(Hop::host).collect();
        let mut place = match hosts.split_last() {
            None => "on this machine".to_string(),
            Some((last, [])) => format!("on {last}"),
            Some((last, jumps)) => format!("on {last} (via {})", jumps.join(", ")),
        };
        if self.kind.cmd().is_some() {
            if let Some(Hop::Container(runtime, name)) = self.via.last() {
                place += &format!(", in {} container {name}", runtime.command());
            }
            let what = self.capture_argv(capture);
            return format!(
                "{place}\n{}",
                crate::shell::join(what.iter().map(String::as_str))
            );
        }
        let mut what: Vec<String> = self.sudo(capture).iter().map(|s| s.to_string()).collect();
        if let Some(Hop::Kube { namespace, pod, .. }) = self.via.last() {
            place += &format!(", in pod {namespace}/{pod} (kubectl debug container)");
        }
        if let Some(Hop::Container(runtime, name)) = self.via.last() {
            place += &match runtime {
                Runtime::Crictl => format!(", in pod {name}'s network"),
                _ => format!(", in {} container {name}'s network", runtime.command()),
            };
            what.extend(["nsenter", "-t", &format!("<pid of {name}>"), "-n"].map(String::from));
        }
        what.extend(self.tcpdump_argv(capture));
        let what: Vec<String> = what
            .iter()
            .map(|a| match a.starts_with("<pid of") {
                true => a.clone(),
                false => crate::shell::quote(a),
            })
            .collect();
        format!("{place}\n{}", what.join(" "))
    }

    /// `cmd` wrapped by each hop, from the innermost outwards, to run on this machine.
    fn at_location(&self, mut cmd: Vec<String>, capture: &Capture) -> Vec<String> {
        let segments = segments(&self.via);
        for (i, segment) in segments.iter().enumerate().rev() {
            let line = self.kind.cmd().is_some();
            cmd = segment.wrap(cmd, capture, i == 0, line);
        }
        cmd
    }

    /// The capture inside its cleanup wrapper, as run where the tap lives.
    pub fn capture_command(&self, capture: &Capture) -> Vec<String> {
        let mut argv: Vec<String> = ["sh", "-c", WRAPPER, MARKER].map(String::from).into();
        argv.extend(self.capture_argv(capture));
        argv
    }

    fn sudo(&self, capture: &Capture) -> &'static [&'static str] {
        let remote = self.via.iter().any(|h| matches!(h, Hop::Ssh(_)));
        // A kubectl debug container runs as root.
        let in_pod = matches!(self.via.last(), Some(Hop::Kube { .. }));
        if in_pod {
            &[]
        } else if capture.sudo && (remote || !capture.local_root) {
            &["sudo", "-n"]
        } else {
            &[]
        }
    }

    /// The bare capture, unwrapped: tcpdump writing pcap to stdout.
    pub fn capture_argv(&self, capture: &Capture) -> Vec<String> {
        if let Some(cmd) = self.kind.cmd() {
            // A plain exec into the container: the command is meant to run there.
            let mut argv: Vec<String> = match self.via.last() {
                Some(Hop::Container(runtime, name)) => {
                    vec![runtime.command().into(), "exec".into(), name.clone()]
                }
                _ => Vec::new(),
            };
            argv.extend(cmd.iter().cloned());
            return argv;
        }
        let sudo = self.sudo(capture);
        let mut argv: Vec<String> = match self.via.last() {
            Some(Hop::Container(runtime, name)) => {
                let use_sudo = if sudo.is_empty() { "-" } else { "sudo" };
                [
                    "sh",
                    "-c",
                    ENTER_CONTAINER,
                    "flowmon-ctr",
                    runtime.command(),
                    name,
                    use_sudo,
                ]
                .map(String::from)
                .into()
            }
            _ => sudo.iter().map(|s| s.to_string()).collect(),
        };
        argv.extend(self.tcpdump_argv(capture));
        argv
    }

    fn tcpdump_argv(&self, capture: &Capture) -> Vec<String> {
        let mut argv: Vec<&str> = Vec::new();
        argv.extend([
            capture.tcpdump.as_str(),
            "-i",
            &self.iface,
            "-Q",
            "in",
            "-s",
            SNAPLEN,
        ]);
        // Flush every packet straight away: this is a live display, not a recording.
        argv.extend(["-U", "--immediate-mode", "-w", "-"]);
        if !self.filter.is_empty() {
            argv.push(&self.filter);
        }
        argv.into_iter().map(String::from).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecError(pub String);

impl std::fmt::Display for SpecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SpecError {}

impl FromStr for TapSpec {
    type Err = SpecError;

    fn from_str(s: &str) -> Result<Self, SpecError> {
        // The filter is last and may itself contain '|'.
        let mut parts = s.splitn(3, '|');
        let location = parts.next().unwrap_or_default();
        let Some(iface) = parts.next() else {
            return Err(SpecError(format!(
                "tap {s:?}: expected <hops>|<iface>|<filter>"
            )));
        };
        let iface = iface.trim().to_string();
        if iface.is_empty() {
            return Err(SpecError(format!("tap {s:?}: missing interface")));
        }
        let filter = parts.next().unwrap_or_default().trim().to_string();
        let via = parse_hops(location)?;
        TapSpec::new(via, iface, filter, None).map_err(|e| SpecError(format!("tap {s:?}: {e}")))
    }
}

impl TapSpec {
    /// A tap from its parts. Without a name, it is named `<place>:<iface>`, the place
    /// being the container or the last host.
    pub fn new(
        via: Vec<Hop>,
        iface: String,
        filter: String,
        name: Option<String>,
    ) -> Result<TapSpec, SpecError> {
        check_container_last(&via)?;
        let mut spec = TapSpec {
            name: String::new(),
            via,
            iface,
            filter,
            kind: Kind::Pcap,
        };
        spec.name = name.unwrap_or_else(|| format!("{}:{}", spec.place(), spec.iface));
        Ok(spec)
    }

    /// A line tap: counts the lines `cmd` prints. Without a name, it is named
    /// `<place>:<program>`.
    pub fn new_line(
        via: Vec<Hop>,
        cmd: Vec<String>,
        name: Option<String>,
    ) -> Result<TapSpec, SpecError> {
        TapSpec::new_command(via, Kind::Line(cmd), name)
    }

    /// A gauge tap: reads the numbers `cmd` prints. Named like a line tap.
    pub fn new_gauge(
        via: Vec<Hop>,
        cmd: Vec<String>,
        gauge: Gauge,
        name: Option<String>,
    ) -> Result<TapSpec, SpecError> {
        TapSpec::new_command(via, Kind::Gauge(cmd, gauge), name)
    }

    fn new_command(via: Vec<Hop>, kind: Kind, name: Option<String>) -> Result<TapSpec, SpecError> {
        let label = kind.label();
        check_container_last(&via)?;
        if let Some(Hop::Container(Runtime::Crictl, _)) = via.last() {
            return Err(SpecError(format!(
                "{label}s can't use a crictl hop: use kubectl:<namespace>/<pod>"
            )));
        }
        if kind
            .cmd()
            .is_none_or(|cmd| cmd.is_empty() || cmd[0].is_empty())
        {
            return Err(SpecError(format!("a {label} needs a command")));
        }
        let mut spec = TapSpec {
            name: String::new(),
            via,
            iface: String::new(),
            filter: String::new(),
            kind,
        };
        spec.name = name.unwrap_or_else(|| format!("{}:{}", spec.place(), spec.program()));
        Ok(spec)
    }

    /// CLI form of a line tap: `<hops>|<command>`, the command run by `sh -c`.
    pub fn parse_line(s: &str) -> Result<TapSpec, SpecError> {
        TapSpec::parse_command(s, Kind::Line(Vec::new()))
    }

    /// CLI form of a gauge tap: `<hops>|<command>`, reading the first number on each
    /// line, the command re-run every 5 s when it exits.
    pub fn parse_gauge(s: &str) -> Result<TapSpec, SpecError> {
        TapSpec::parse_command(s, Kind::Gauge(Vec::new(), Gauge::default()))
    }

    /// `<hops>|<command>` as a tap of `kind`, whose command is filled in here.
    fn parse_command(s: &str, kind: Kind) -> Result<TapSpec, SpecError> {
        let label = kind.label();
        let Some((location, command)) = s.split_once('|') else {
            return Err(SpecError(format!(
                "{label} {s:?}: expected <hops>|<command>"
            )));
        };
        let command = command.trim();
        if command.is_empty() {
            return Err(SpecError(format!("{label} {s:?}: missing command")));
        }
        let via = parse_hops(location)?;
        let cmd: Vec<String> = ["sh", "-c", command].map(String::from).into();
        let kind = match kind {
            Kind::Gauge(_, gauge) => Kind::Gauge(cmd, gauge),
            _ => Kind::Line(cmd),
        };
        TapSpec::new_command(via, kind, None).map_err(|e| SpecError(format!("{label} {s:?}: {e}")))
    }

    /// The container, or the last host: for names.
    fn place(&self) -> &str {
        match self.via.last() {
            Some(Hop::Container(Runtime::Crictl, name)) => name.rsplit('/').next().unwrap_or(name),
            Some(Hop::Container(_, name)) => name,
            Some(Hop::Kube { pod, .. }) => pod,
            _ => self.location(),
        }
    }

    /// The program a line tap runs, for its name: `tail` for `sh -c 'tail -F x'`.
    fn program(&self) -> &str {
        let Some(cmd) = self.kind.cmd() else {
            return "";
        };
        let first = match cmd {
            [sh, c, script, ..] if sh == "sh" && c == "-c" => {
                script.split_whitespace().next().unwrap_or(sh)
            }
            [first, ..] => first,
            [] => "",
        };
        first.rsplit('/').next().unwrap_or(first)
    }
}

fn check_container_last(via: &[Hop]) -> Result<(), SpecError> {
    match via
        .iter()
        .position(|h| matches!(h, Hop::Container(..) | Hop::Kube { .. }))
    {
        Some(i) if i + 1 != via.len() => Err(SpecError(
            "a container or kubectl hop must be the last hop".into(),
        )),
        _ => Ok(()),
    }
}

fn parse_hops(location: &str) -> Result<Vec<Hop>, SpecError> {
    location.split('>').map(|h| h.trim().parse()).collect()
}

impl FromStr for Hop {
    type Err = SpecError;

    fn from_str(s: &str) -> Result<Self, SpecError> {
        match s.split_once(':') {
            None if s == "local" => Ok(Hop::Local),
            Some(("ssh", dest)) if dest.trim().is_empty() => Err(SpecError(format!(
                "hop {s:?}: ssh needs a host (ssh:<host>)"
            ))),
            Some(("ssh", dest)) => Ok(Hop::Ssh(dest.trim().to_string())),
            Some((rt @ ("docker" | "podman"), name)) => {
                let runtime = if rt == "docker" {
                    Runtime::Docker
                } else {
                    Runtime::Podman
                };
                match name.trim() {
                    "" => Err(SpecError(format!(
                        "hop {s:?}: {rt} needs a container ({rt}:<container>)"
                    ))),
                    name => Ok(Hop::Container(runtime, name.to_string())),
                }
            }
            Some(("crictl", pod)) => match pod.trim().split_once('/') {
                Some((ns, name)) if !ns.is_empty() && !name.is_empty() && !name.contains('/') => {
                    Ok(Hop::Container(Runtime::Crictl, pod.trim().to_string()))
                }
                _ => Err(SpecError(format!(
                    "hop {s:?}: expected crictl:<namespace>/<pod>"
                ))),
            },
            Some(("kubectl", target)) => {
                let usage = || {
                    SpecError(format!(
                        "hop {s:?}: expected kubectl:<namespace>/<pod>[/<container>][@<context>]"
                    ))
                };
                let (target, context) = match target.trim().split_once('@') {
                    Some((t, c)) if !c.is_empty() => (t, Some(c.to_string())),
                    Some(_) => return Err(usage()),
                    None => (target.trim(), None),
                };
                let parts: Vec<&str> = target.split('/').collect();
                if parts.iter().any(|p| p.is_empty()) {
                    return Err(usage());
                }
                match parts.as_slice() {
                    [ns, pod] | [ns, pod, _] => Ok(Hop::Kube {
                        namespace: ns.to_string(),
                        pod: pod.to_string(),
                        container: parts.get(2).map(|c| c.to_string()),
                        context,
                    }),
                    _ => Err(usage()),
                }
            }
            _ => Err(SpecError(format!("unknown or unsupported hop {s:?}"))),
        }
    }
}

/// The same form it is parsed from.
impl std::fmt::Display for Hop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Hop::Local => f.write_str("local"),
            Hop::Ssh(dest) => write!(f, "ssh:{dest}"),
            Hop::Container(runtime, name) => write!(f, "{}:{name}", runtime.command()),
            Hop::Kube {
                namespace,
                pod,
                container,
                context,
            } => {
                write!(f, "kubectl:{namespace}/{pod}")?;
                if let Some(c) = container {
                    write!(f, "/{c}")?;
                }
                if let Some(c) = context {
                    write!(f, "@{c}")?;
                }
                Ok(())
            }
        }
    }
}

impl TapSpec {
    /// What it captures, in a word or two: the filter, or a line tap's command (its
    /// script, when that is `sh -c <script>`).
    pub fn what(&self) -> String {
        match &self.kind {
            Kind::Pcap => self.filter.clone(),
            Kind::Line(cmd) | Kind::Gauge(cmd, _) => match cmd.as_slice() {
                [sh, c, script] if sh == "sh" && c == "-c" => script.clone(),
                _ => crate::shell::join(cmd.iter().map(String::as_str)),
            },
        }
    }
}

impl TapSpec {
    /// Whether `flowmon reap` can reach this tap's leftovers. Not through kubectl: that
    /// would start another debug container rather than look inside the old one.
    pub fn reapable(&self) -> bool {
        !matches!(self.via.last(), Some(Hop::Kube { .. }))
    }
}
