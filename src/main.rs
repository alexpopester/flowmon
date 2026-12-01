use flowmon::app::App;
use flowmon::chain::{self, Bounds, ChainOptions, Verdict};
use flowmon::config::{self, Config, Layout, Path, PathTap};
use flowmon::matching::{self, Match, MatchOptions};
use flowmon::meter::{Snapshot, TapState};
use flowmon::spec::{Capture, Kind, TapSpec};
use flowmon::tap::{Stream, Tap, TapOptions};
use flowmon::view::{self, Row};
use flowmon::{fmt, shell};
use ratatui::crossterm::event::{self, Event, KeyEventKind};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use std::cell::RefCell;
use std::io::IsTerminal;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const USAGE: &str = "\
usage: flowmon [plan|check|reap] [<config.toml> [<path>]] [options] [-t <tap> ...]

  <config.toml>          paths of taps (all of them, as tabs, unless <path> names one);
                         see docs/design.md for the format
  -t, --tap <spec>       an ad hoc tap: <hops>|<iface>|<filter>, hops joined by '>', e.g.
                         'local|eth0|udp port 5000'  'ssh:jump01>ssh:vm-07|eth0|udp'
                         hops: local, ssh:<host>; last, if any: docker:<ctr>,
                         podman:<ctr> (the container's network, from its host),
                         kubectl:<ns>/<pod>[/<ctr>][@<context>] (a debug container in
                         the pod), crictl:<ns>/<pod> (the pod's network, on its node)
  -l, --line <spec>      an ad hoc line tap: <hops>|<command>, counting the lines the
                         command prints (run by sh -c where the tap lives), e.g.
                         'ssh:vm-07>docker:ingest|tail -F /var/log/ingest.log'
  -g, --gauge <spec>     an ad hoc gauge tap: <hops>|<command>, showing the first number
                         on each line it prints; re-run every 5 s if it exits, e.g.
                         'ssh:vm-07|ss -tn state established | wc -l'
                         Ad hoc taps are a path in order: loss is shown against the tap
                         before.
      --grid             ad hoc taps are not in path order: no loss or \"stops here\"
      --save <file>      also write the ad hoc taps to a new config file
      --record <dir>     also write each tap to <dir>/<tap>.pcap (headers only: snaplen
                         128) or <tap>.log; one subdirectory per path if several
      --for <secs>       run for this long, print the final table, and exit
      --plain            print a plain table every second instead of the full-screen view
      --no-sudo          run tcpdump directly (cap_net_raw, or logging in as root)
      --tcpdump <path>   tcpdump executable (default: tcpdump)
      --ssh-config <f>   ssh config file for the local ssh (default: ~/.ssh/config)
      --debug-image <i>  image for kubectl taps' debug containers, with tcpdump
                         (default: nicolaka/netshoot)
  -h, --help             show this help
  -V, --version          show the version

  plan, --dry-run        print each tap's exact command instead of running it
  check                  headless: run --for <secs> (default 10), print the table, and
                         exit 1 unless every tap is flowing
  reap                   stop leftover flowmon captures on each tap's host (every one of
                         yours there, including those of a flowmon still running)

The full-screen view is used when stdout is a terminal (and --for isn't given).";

#[derive(PartialEq)]
enum Mode {
    Run,
    Plan,
    Check,
    Reap,
}

struct Args {
    mode: Mode,
    config: Option<String>,
    path: Option<String>,
    taps: Vec<TapSpec>,
    duration: Option<Duration>,
    plain: bool,
    grid: bool,
    save: Option<String>,
    record: Option<String>,
    capture: Capture,
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut parsed = Args {
        mode: Mode::Run,
        config: None,
        path: None,
        taps: Vec::new(),
        duration: None,
        plain: false,
        grid: false,
        save: None,
        record: None,
        capture: Capture::default(),
    };
    let mut args = args.by_ref().peekable();
    if let Some(sub) = args.next_if(|a| ["plan", "check", "reap"].contains(&a.as_str())) {
        parsed.mode = match sub.as_str() {
            "plan" => Mode::Plan,
            "check" => Mode::Check,
            _ => Mode::Reap,
        };
    }
    // Already root locally: sudo would add nothing (and may not even work, e.g. in a
    // user namespace).
    parsed.capture.local_root = rustix::process::geteuid().is_root();
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "-l" | "--line" => {
                let spec = value(&arg)?;
                parsed
                    .taps
                    .push(TapSpec::parse_line(&spec).map_err(|e| format!("{e}"))?);
            }
            "-g" | "--gauge" => {
                let spec = value(&arg)?;
                parsed
                    .taps
                    .push(TapSpec::parse_gauge(&spec).map_err(|e| format!("{e}"))?);
            }
            "-t" | "--tap" => {
                let spec = value(&arg)?;
                parsed.taps.push(spec.parse().map_err(|e| format!("{e}"))?);
            }
            "--for" => {
                let v = value(&arg)?;
                let secs: f64 = v
                    .parse()
                    .map_err(|_| format!("--for: not a number: {v:?}"))?;
                parsed.duration = Some(Duration::from_secs_f64(secs));
            }
            "--plain" => parsed.plain = true,
            "--grid" => parsed.grid = true,
            "--save" => parsed.save = Some(value(&arg)?),
            "--record" => parsed.record = Some(value(&arg)?),
            "--no-sudo" => parsed.capture.sudo = false,
            "--tcpdump" => parsed.capture.tcpdump = value(&arg)?,
            "--ssh-config" => parsed.capture.ssh_config = Some(value(&arg)?),
            "--debug-image" => parsed.capture.debug_image = value(&arg)?,
            "--dry-run" => parsed.mode = Mode::Plan,
            "-h" | "--help" => return Err(String::new()),
            other if other.starts_with('-') => return Err(format!("unknown argument {other:?}")),
            _ if parsed.config.is_none() => parsed.config = Some(arg),
            _ if parsed.path.is_none() => parsed.path = Some(arg),
            other => return Err(format!("unexpected argument {other:?}")),
        }
    }
    if parsed.mode == Mode::Check && parsed.duration.is_none() {
        parsed.duration = Some(Duration::from_secs(10));
    }
    Ok(parsed)
}

/// The paths to show: from the config file (all, or the one named), then the ad hoc
/// taps as one more. Writes `--save` first.
fn load_paths(args: &Args) -> Result<Vec<Path>, String> {
    let mut paths = Vec::new();
    if let Some(file) = &args.config {
        let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
        let config = Config::parse(&text).map_err(|e| format!("{file}: {e}"))?;
        match &args.path {
            None => paths = config.paths,
            Some(name) => {
                let names: Vec<&str> = config.paths.iter().map(|p| p.name.as_str()).collect();
                let path = config
                    .paths
                    .iter()
                    .find(|p| &p.name == name)
                    .ok_or(format!(
                        "{file}: no path {name:?} (it has: {})",
                        names.join(", ")
                    ))?;
                paths.push(path.clone());
            }
        }
    }
    if let Some(file) = &args.save {
        if args.taps.is_empty() {
            return Err("--save needs ad hoc taps (-t)".into());
        }
        save(file, &args.taps)?;
    }
    if !args.taps.is_empty() {
        paths.push(Path {
            name: "ad hoc".into(),
            layout: if args.grid {
                Layout::Grid
            } else {
                Layout::Chain
            },
            idle_after: config::DEFAULT_IDLE_AFTER,
            degraded_drop: config::DEFAULT_DEGRADED_DROP,
            taps: args
                .taps
                .iter()
                .map(|spec| PathTap {
                    spec: spec.clone(),
                    expect_pps: None,
                    min: None,
                    max: None,
                })
                .collect(),
        });
    }
    if paths.iter().all(|p| p.taps.is_empty()) {
        return Err("no taps given (a config file, or -t)".into());
    }
    Ok(paths)
}

/// Write `taps` to a new config file; never overwrites one.
fn save(file: &str, taps: &[TapSpec]) -> Result<(), String> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(file)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => {
                format!("--save: {file} already exists; not overwriting it")
            }
            _ => format!("--save: {file}: {e}"),
        })?;
    f.write_all(config::to_toml("ad-hoc", taps).as_bytes())
        .map_err(|e| format!("--save: {file}: {e}"))?;
    eprintln!("flowmon: saved {} taps to {file}", taps.len());
    Ok(())
}

/// A path whose captures are running.
struct Running {
    path: Path,
    taps: Vec<Tap>,
    /// Packet matches between neighbouring taps, and when they were worked out.
    matches: RefCell<(Option<Instant>, Vec<Option<Match>>)>,
}

impl Running {
    fn statuses(&self) -> Vec<Snapshot> {
        let matches = self.matches();
        self.taps
            .iter()
            .zip(matches)
            .map(|(tap, matched)| Snapshot {
                matched,
                ..tap.status()
            })
            .collect()
    }

    /// Per tap, the same packets found there and at the tap before it. Worked out at
    /// most once a second: at high rates it takes a while.
    fn matches(&self) -> Vec<Option<Match>> {
        let mut cache = self.matches.borrow_mut();
        let (at, matches) = &mut *cache;
        if at.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
            *at = Some(Instant::now());
            *matches = vec![None; self.taps.len()];
            if self.path.layout == Layout::Chain {
                let trails: Vec<_> = self.taps.iter().map(Tap::trail).collect();
                // Gauges aren't hops: each hop is matched with the last hop before it.
                let mut previous: Option<usize> = None;
                for (i, tap) in self.path.taps.iter().enumerate() {
                    if is_gauge(&tap.spec) {
                        continue;
                    }
                    if let Some(p) = previous {
                        matches[i] =
                            matching::compare(&trails[p], &trails[i], &MatchOptions::default());
                    }
                    previous = Some(i);
                }
            }
        }
        matches.clone()
    }

    fn verdicts(&self, statuses: &[Snapshot]) -> Vec<Verdict> {
        let opts = ChainOptions {
            degraded_drop: self.path.degraded_drop,
            grid: self.path.layout == Layout::Grid,
            expect_pps: self.path.taps.iter().map(|t| t.expect_pps).collect(),
            line_taps: self.path.taps.iter().map(|t| is_line(&t.spec)).collect(),
            gauges: self
                .path
                .taps
                .iter()
                .map(|t| {
                    is_gauge(&t.spec).then_some(Bounds {
                        min: t.min,
                        max: t.max,
                    })
                })
                .collect(),
            ..ChainOptions::default()
        };
        chain::analyze(statuses, &opts)
    }
}

fn main() -> ExitCode {
    if std::env::args()
        .skip(1)
        .any(|a| a == "--version" || a == "-V")
    {
        println!("flowmon {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let paths = match parse_args(std::env::args().skip(1)).and_then(|a| {
        let paths = load_paths(&a)?;
        Ok((a, paths))
    }) {
        Ok(ok) => ok,
        Err(e) if e.is_empty() => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("flowmon: {e}\n\nRun `flowmon --help` for usage.");
            return ExitCode::from(2);
        }
    };
    let (args, paths) = paths;

    match args.mode {
        Mode::Reap => return reap(&paths, &args.capture),
        Mode::Plan => {
            plan(&paths, &args.capture);
            return ExitCode::SUCCESS;
        }
        Mode::Run | Mode::Check => {}
    }

    let records = match &args.record {
        Some(dir) => match record_files(dir, &paths) {
            Ok(files) => files,
            Err(e) => {
                eprintln!("flowmon: --record: {e}");
                return ExitCode::from(2);
            }
        },
        None => vec![Vec::new(); paths.len()],
    };

    let running: Vec<Running> = paths
        .into_iter()
        .zip(records)
        .map(|(path, mut records)| {
            let opts = TapOptions {
                idle_after: path.idle_after,
                ..TapOptions::default()
            };
            let taps = path
                .taps
                .iter()
                .enumerate()
                .map(|(i, t)| {
                    let (stream, rerun, idle_after) = match &t.spec.kind {
                        Kind::Pcap => (Stream::Pcap, None, opts.idle_after),
                        Kind::Line(_) => (Stream::Lines, None, opts.idle_after),
                        // A command that prints once and exits is quiet between runs.
                        Kind::Gauge(_, g) => (
                            Stream::Gauge(g.pattern.clone()),
                            Some(g.every),
                            opts.idle_after + g.every,
                        ),
                    };
                    Tap::start_with(
                        t.spec.command(&args.capture),
                        TapOptions {
                            stream,
                            rerun,
                            idle_after,
                            record: records.get_mut(i).map(std::mem::take),
                            ..opts.clone()
                        },
                    )
                })
                .collect();
            Running {
                path,
                taps,
                matches: RefCell::default(),
            }
        })
        .collect();

    // Captures run in their own process groups, so a terminal Ctrl-C never reaches
    // them: catch it here and stop them ourselves. (In the full-screen view Ctrl-C
    // arrives as a key instead; SIGTERM/SIGHUP still come this way.)
    let stop = Arc::new(AtomicBool::new(false));
    for sig in [SIGINT, SIGTERM, SIGHUP] {
        signal_hook::flag::register(sig, Arc::clone(&stop)).expect("register signal handler");
    }

    let tui = args.mode == Mode::Run
        && !args.plain
        && args.duration.is_none()
        && std::io::stdout().is_terminal();
    let (interrupted, last) = if tui {
        (run_tui(&running, &stop), Vec::new())
    } else {
        // A check reports once, at the end.
        let every_second = args.mode != Mode::Check;
        run_plain(&running, &stop, args.duration, every_second)
    };

    let exit = if interrupted {
        ExitCode::from(130)
    } else if args.mode == Mode::Check {
        check_summary(&running, &last)
    } else {
        ExitCode::SUCCESS
    };
    // Dropping the taps stops their captures.
    drop(running);
    exit
}

/// The file each tap records to, per path: `<dir>/<tap>.pcap|.log`, under a directory
/// per path when there are several. Creates the directories; refuses existing files.
fn record_files(dir: &str, paths: &[Path]) -> Result<Vec<Vec<std::path::PathBuf>>, String> {
    let safe = |name: &str| -> String {
        name.chars()
            .map(|c| match c.is_ascii_alphanumeric() || "._-".contains(c) {
                true => c,
                false => '_',
            })
            .collect()
    };
    let mut all = Vec::new();
    for path in paths {
        let mut base = std::path::PathBuf::from(dir);
        if paths.len() > 1 {
            base.push(safe(&path.name));
        }
        std::fs::create_dir_all(&base).map_err(|e| format!("{}: {e}", base.display()))?;
        let mut files: Vec<std::path::PathBuf> = Vec::new();
        for tap in &path.taps {
            let ext = if tap.spec.kind.cmd().is_some() {
                "log"
            } else {
                "pcap"
            };
            let stem = safe(&tap.spec.name);
            let mut file = base.join(format!("{stem}.{ext}"));
            let mut n = 2;
            while files.contains(&file) {
                file = base.join(format!("{stem}-{n}.{ext}"));
                n += 1;
            }
            if file.exists() {
                return Err(format!(
                    "{} already exists; not overwriting it (record to a new directory)",
                    file.display()
                ));
            }
            files.push(file);
        }
        all.push(files);
    }
    Ok(all)
}

fn is_line(spec: &TapSpec) -> bool {
    matches!(spec.kind, Kind::Line(_))
}

fn is_gauge(spec: &TapSpec) -> bool {
    matches!(spec.kind, Kind::Gauge(..))
}

fn all_taps(paths: &[Path]) -> impl Iterator<Item = &TapSpec> {
    paths.iter().flat_map(|p| p.taps.iter().map(|t| &t.spec))
}

fn plan(paths: &[Path], capture: &Capture) {
    for path in paths {
        if paths.len() > 1 {
            println!("## {}", path.name);
        }
        for tap in &path.taps {
            let spec = &tap.spec;
            let command = spec.command(capture);
            let summary = spec.summary(capture);
            let (place, what) = summary.split_once('\n').unwrap_or((&summary, ""));
            println!("# {}: {place}", spec.name);
            println!("#   {what}");
            println!("{}", shell::join(command.iter().map(String::as_str)));
        }
    }
}

/// A line saying whether every tap was flowing at the end; exit 1 if not. Degraded
/// hops are reported but don't fail the check: loss is an estimate.
fn check_summary(running: &[Running], last: &[Vec<Snapshot>]) -> ExitCode {
    let mut failed = Vec::new();
    let mut warned = Vec::new();
    let mut count = 0;
    for (r, statuses) in running.iter().zip(last) {
        let verdicts = r.verdicts(statuses);
        for ((tap, s), v) in r.path.taps.iter().zip(statuses).zip(&verdicts) {
            count += 1;
            let name = match running.len() > 1 {
                true => format!("{}/{}", r.path.name, tap.spec.name),
                false => tap.spec.name.clone(),
            };
            if s.state != TapState::Flowing {
                let mut what = format!("{name} {}", fmt::state_label(s.state));
                if v.stops_here {
                    what += " (flow stops here)";
                }
                failed.push(what);
            } else if v.degraded {
                warned.push(format!("{name} degraded ({})", fmt::verdict_note(v)));
            }
        }
    }
    if !warned.is_empty() {
        println!("WARN: {}", warned.join(", "));
    }
    if failed.is_empty() {
        println!("OK: all {count} taps flowing");
        ExitCode::SUCCESS
    } else {
        println!("FAIL: {}", failed.join(", "));
        ExitCode::FAILURE
    }
}

/// Run each distinct location's reap command, and say what happened there.
fn reap(paths: &[Path], capture: &Capture) -> ExitCode {
    let mut done: Vec<Vec<String>> = Vec::new();
    let mut failed = false;
    for spec in all_taps(paths) {
        if !spec.reapable() {
            println!(
                "{}: skipped (a kubectl debug container ends with its connection)",
                spec.name
                    .rsplit_once(':')
                    .map_or(spec.name.as_str(), |(p, _)| p)
            );
            continue;
        }
        let cmd = spec.reap_command(capture);
        if done.contains(&cmd) {
            continue;
        }
        let place = spec.location();
        match std::process::Command::new(&cmd[0]).args(&cmd[1..]).output() {
            Ok(out) if out.status.success() => println!("{place}: stopped leftover captures"),
            Ok(out) if out.status.code() == Some(1) && out.stderr.is_empty() => {
                println!("{place}: none found")
            }
            Ok(out) => {
                failed = true;
                let stderr = String::from_utf8_lossy(&out.stderr);
                let why = stderr.lines().rev().find(|l| !l.is_empty()).unwrap_or("");
                println!("{place}: failed: {why} ({})", out.status);
            }
            Err(e) => {
                failed = true;
                println!("{place}: failed: cannot run {}: {e}", cmd[0]);
            }
        }
        done.push(cmd);
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Full-screen view until `q`. Returns whether it was stopped by a signal.
fn run_tui(running: &[Running], stop: &AtomicBool) -> bool {
    let mut terminal = ratatui::init();
    let mut app = App::with_tabs(
        running
            .iter()
            .map(|r| (r.path.name.clone(), r.taps.len()))
            .collect(),
    );
    let interrupted = loop {
        if stop.load(Ordering::Relaxed) {
            break true;
        }
        let r = &running[app.tab()];
        let shown = app.shown(r.statuses());
        let verdicts = r.verdicts(&shown);
        let whats: Vec<String> = r.path.taps.iter().map(|t| t.spec.what()).collect();
        let rows: Vec<Row> = r
            .path
            .taps
            .iter()
            .zip(&shown)
            .zip(verdicts)
            .zip(&whats)
            .map(|(((tap, status), verdict), what)| Row {
                name: &tap.spec.name,
                iface: match &tap.spec.kind {
                    Kind::Line(_) => "line",
                    Kind::Gauge(..) => "gauge",
                    Kind::Pcap => &tap.spec.iface,
                },
                filter: what,
                status,
                verdict,
                lines: is_line(&tap.spec),
                gauge: is_gauge(&tap.spec),
            })
            .collect();
        let mut opts = app.view_options();
        opts.grid = r.path.layout == Layout::Grid;
        if terminal.draw(|f| view::draw(f, &rows, &opts)).is_err() {
            break false;
        }
        if event::poll(Duration::from_millis(250)).unwrap_or(false)
            && let Ok(Event::Key(key)) = event::read()
            && key.kind == KeyEventKind::Press
        {
            app.handle_key(key);
        }
        if app.should_quit() {
            break false;
        }
    };
    ratatui::restore();
    interrupted
}

/// Plain tables every second (and once more at the end of `duration`). Returns
/// whether it was stopped by a signal, and the statuses last printed, per path.
fn run_plain(
    running: &[Running],
    stop: &AtomicBool,
    duration: Option<Duration>,
    every_second: bool,
) -> (bool, Vec<Vec<Snapshot>>) {
    let started = Instant::now();
    let mut next_print = started;
    let mut last = Vec::new();
    loop {
        if stop.load(Ordering::Relaxed) {
            return (true, last);
        }
        let now = Instant::now();
        let finished = duration.is_some_and(|d| now >= started + d);
        if (every_second && now >= next_print) || finished {
            last = running.iter().map(Running::statuses).collect();
            for (r, statuses) in running.iter().zip(&last) {
                if running.len() > 1 {
                    println!("== {} ==", r.path.name);
                }
                print_table(r, statuses);
            }
            next_print += Duration::from_secs(1);
        }
        if finished {
            return (false, last);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn print_table(r: &Running, statuses: &[Snapshot]) {
    let width = r
        .path
        .taps
        .iter()
        .map(|t| t.spec.name.len())
        .max()
        .unwrap_or(0)
        .max(4);
    println!(
        "{:width$}  {:8}  {:>9}  {:>11}  {:>9}  {:>10}  NOTE",
        "NAME", "STATE", "PPS", "RATE", "LAST", "PACKETS"
    );
    let verdicts = r.verdicts(statuses);
    for ((tap, s), v) in r.path.taps.iter().zip(statuses).zip(&verdicts) {
        let state = match v.degraded {
            true => "degraded",
            false => fmt::state_label(s.state),
        };
        let note = match v.stops_here {
            true => "STOPS HERE".to_string(),
            false => fmt::verdict_note(v),
        };
        println!(
            "{:width$}  {:8}  {:>9}  {:>11}  {:>9}  {:>10}  {note}",
            tap.spec.name,
            state,
            match (is_gauge(&tap.spec), s.value) {
                (true, Some(v)) => fmt::value(v),
                (true, None) => "-".into(),
                (false, _) => fmt::count(s.pps),
            },
            match is_gauge(&tap.spec) {
                true => String::new(),
                false => fmt::rate(s.bps, false),
            },
            fmt::last_seen(s.last_seen_ago),
            s.total_packets
        );
        if let Some(e) = &s.error {
            println!("{:width$}  └ {e}", "");
        }
    }
    println!();
}
