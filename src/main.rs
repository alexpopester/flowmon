use flowmon::app::App;
use flowmon::chain::{self, ChainOptions, Verdict};
use flowmon::meter::{Snapshot, TapState};
use flowmon::spec::{Capture, TapSpec};
use flowmon::tap::Tap;
use flowmon::view::{self, Row};
use flowmon::{fmt, shell};
use ratatui::crossterm::event::{self, Event, KeyEventKind};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use std::io::IsTerminal;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const USAGE: &str = "\
usage: flowmon [plan|check|reap] [options] -t <tap> [-t <tap> ...]

  -t, --tap <spec>       <hops>|<iface>|<filter>, hops joined by '>', e.g.
                         'local|eth0|udp port 5000'  'ssh:jump01>ssh:vm-07|eth0|udp'
                         hops: local, ssh:<host>, docker:<ctr>, podman:<ctr> (last;
                         captures in the container's network from its host)
                         Taps are a path in order: loss is shown against the tap before.
      --grid             taps are not in path order: no loss or \"stops here\"
      --for <secs>       run for this long, print the final table, and exit
      --plain            print a plain table every second instead of the full-screen view
      --no-sudo          run tcpdump directly (cap_net_raw, or logging in as root)
      --tcpdump <path>   tcpdump executable (default: tcpdump)
      --ssh-config <f>   ssh config file for the local ssh (default: ~/.ssh/config)
  -h, --help             show this help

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
    taps: Vec<TapSpec>,
    duration: Option<Duration>,
    plain: bool,
    grid: bool,
    capture: Capture,
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut parsed = Args {
        mode: Mode::Run,
        taps: Vec::new(),
        duration: None,
        plain: false,
        grid: false,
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
            "--no-sudo" => parsed.capture.sudo = false,
            "--tcpdump" => parsed.capture.tcpdump = value(&arg)?,
            "--ssh-config" => parsed.capture.ssh_config = Some(value(&arg)?),
            "--dry-run" => parsed.mode = Mode::Plan,
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    if parsed.taps.is_empty() {
        return Err("no taps given".into());
    }
    if parsed.mode == Mode::Check && parsed.duration.is_none() {
        parsed.duration = Some(Duration::from_secs(10));
    }
    Ok(parsed)
}

type Taps = Vec<(TapSpec, Tap)>;

fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) if e.is_empty() => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("flowmon: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    match args.mode {
        Mode::Reap => return reap(&args),
        Mode::Plan => {
            plan(&args);
            return ExitCode::SUCCESS;
        }
        Mode::Run | Mode::Check => {}
    }

    let taps: Taps = args
        .taps
        .iter()
        .map(|spec| (spec.clone(), Tap::start(spec.command(&args.capture))))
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
        (run_tui(&taps, &stop, args.grid), Vec::new())
    } else {
        // A check reports once, at the end.
        let every_second = args.mode != Mode::Check;
        run_plain(&taps, &stop, args.duration, args.grid, every_second)
    };

    // Dropping the taps stops their captures.
    drop(taps);
    if interrupted {
        ExitCode::from(130)
    } else if args.mode == Mode::Check {
        check_summary(&args.taps, &last, args.grid)
    } else {
        ExitCode::SUCCESS
    }
}

fn plan(args: &Args) {
    for spec in &args.taps {
        let command = spec.command(&args.capture);
        let summary = spec.summary(&args.capture);
        let (place, what) = summary.split_once('\n').unwrap_or((&summary, ""));
        println!("# {}: {place}", spec.name);
        println!("#   {what}");
        println!("{}", shell::join(command.iter().map(String::as_str)));
    }
}

/// What the chain says about each tap; nothing for a grid.
fn verdicts(statuses: &[Snapshot], grid: bool) -> Vec<Verdict> {
    if grid {
        vec![Verdict::default(); statuses.len()]
    } else {
        chain::analyze(statuses, &ChainOptions::default())
    }
}

/// A line saying whether every tap was flowing at the end; exit 1 if not. Degraded
/// hops are reported but don't fail the check: loss is an estimate.
fn check_summary(specs: &[TapSpec], statuses: &[Snapshot], grid: bool) -> ExitCode {
    let verdicts = verdicts(statuses, grid);
    let mut failed = Vec::new();
    let mut warned = Vec::new();
    for ((spec, s), v) in specs.iter().zip(statuses).zip(&verdicts) {
        if s.state != TapState::Flowing {
            let mut what = format!("{} {}", spec.name, fmt::state_label(s.state));
            if v.stops_here {
                what += " (flow stops here)";
            }
            failed.push(what);
        } else if v.degraded {
            let loss = v.loss.and_then(fmt::loss).unwrap_or_default();
            warned.push(format!("{} degraded ({loss})", spec.name));
        }
    }
    if !warned.is_empty() {
        println!("WARN: {}", warned.join(", "));
    }
    if failed.is_empty() {
        println!("OK: all {} taps flowing", specs.len());
        ExitCode::SUCCESS
    } else {
        println!("FAIL: {}", failed.join(", "));
        ExitCode::FAILURE
    }
}

/// Run each distinct location's reap command, and say what happened there.
fn reap(args: &Args) -> ExitCode {
    let mut done: Vec<Vec<String>> = Vec::new();
    let mut failed = false;
    for spec in &args.taps {
        let cmd = spec.reap_command(&args.capture);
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
fn run_tui(taps: &Taps, stop: &AtomicBool, grid: bool) -> bool {
    let mut terminal = ratatui::init();
    let mut app = App::new("ad hoc", taps.len());
    let interrupted = loop {
        if stop.load(Ordering::Relaxed) {
            break true;
        }
        let shown = app.shown(taps.iter().map(|(_, t)| t.status()).collect());
        let verdicts = verdicts(&shown, grid);
        let rows: Vec<Row> = taps
            .iter()
            .zip(&shown)
            .zip(verdicts)
            .map(|(((spec, _), status), verdict)| Row {
                name: &spec.name,
                iface: &spec.iface,
                filter: &spec.filter,
                status,
                verdict,
            })
            .collect();
        let mut opts = app.view_options();
        opts.grid = grid;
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

/// A plain table every second (and once more at the end of `duration`). Returns
/// whether it was stopped by a signal, and the statuses last printed.
fn run_plain(
    taps: &Taps,
    stop: &AtomicBool,
    duration: Option<Duration>,
    grid: bool,
    every_second: bool,
) -> (bool, Vec<Snapshot>) {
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
            last = taps.iter().map(|(_, t)| t.status()).collect();
            print_table(taps, &last, grid);
            next_print += Duration::from_secs(1);
        }
        if finished {
            return (false, last);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn print_table(taps: &Taps, statuses: &[Snapshot], grid: bool) {
    let width = taps
        .iter()
        .map(|(s, _)| s.name.len())
        .max()
        .unwrap_or(0)
        .max(4);
    println!(
        "{:width$}  {:8}  {:>9}  {:>11}  {:>9}  {:>10}  NOTE",
        "NAME", "STATE", "PPS", "RATE", "LAST", "PACKETS"
    );
    let verdicts = verdicts(statuses, grid);
    for (((spec, _), s), v) in taps.iter().zip(statuses).zip(&verdicts) {
        let state = match v.degraded {
            true => "degraded",
            false => fmt::state_label(s.state),
        };
        let note = match (v.stops_here, v.loss.and_then(fmt::loss)) {
            (true, _) => "STOPS HERE".to_string(),
            (false, Some(loss)) => loss,
            (false, None) => String::new(),
        };
        println!(
            "{:width$}  {:8}  {:>9}  {:>11}  {:>9}  {:>10}  {note}",
            spec.name,
            state,
            fmt::count(s.pps),
            fmt::rate(s.bps, false),
            fmt::last_seen(s.last_seen_ago),
            s.total_packets
        );
        if let Some(e) = &s.error {
            println!("{:width$}  └ {e}", "");
        }
    }
    println!();
}
