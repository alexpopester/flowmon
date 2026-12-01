use flowmon::app::App;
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
usage: flowmon [plan|reap] [options] -t <tap> [-t <tap> ...]

  -t, --tap <spec>       <hops>|<iface>|<filter>, hops joined by '>', e.g.
                         'local|eth0|udp port 5000'  'ssh:jump01>ssh:vm-07|eth0|udp'
                         hops: local, ssh:<host>, docker:<ctr>, podman:<ctr> (last;
                         captures in the container's network from its host)
      --for <secs>       run for this long, print the final table, and exit
      --plain            print a plain table every second instead of the full-screen view
      --no-sudo          run tcpdump directly (cap_net_raw, or logging in as root)
      --tcpdump <path>   tcpdump executable (default: tcpdump)
      --ssh-config <f>   ssh config file for the local ssh (default: ~/.ssh/config)
  -h, --help             show this help

  plan, --dry-run        print each tap's exact command instead of running it
  reap                   stop leftover flowmon captures on each tap's host (every one of
                         yours there, including those of a flowmon still running)

The full-screen view is used when stdout is a terminal (and --for isn't given).";

struct Args {
    taps: Vec<TapSpec>,
    duration: Option<Duration>,
    plain: bool,
    plan: bool,
    reap: bool,
    capture: Capture,
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut parsed = Args {
        taps: Vec::new(),
        duration: None,
        plain: false,
        plan: false,
        reap: false,
        capture: Capture::default(),
    };
    let mut args = args.by_ref().peekable();
    if args.next_if(|a| a == "plan").is_some() {
        parsed.plan = true;
    } else if args.next_if(|a| a == "reap").is_some() {
        parsed.reap = true;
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
            "--no-sudo" => parsed.capture.sudo = false,
            "--tcpdump" => parsed.capture.tcpdump = value(&arg)?,
            "--ssh-config" => parsed.capture.ssh_config = Some(value(&arg)?),
            "--dry-run" => parsed.plan = true,
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    if parsed.taps.is_empty() {
        return Err("no taps given".into());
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

    if args.reap {
        return reap(&args);
    }

    if args.plan {
        for spec in &args.taps {
            let command = spec.command(&args.capture);
            let summary = spec.summary(&args.capture);
            let (place, what) = summary.split_once('\n').unwrap_or((&summary, ""));
            println!("# {}: {place}", spec.name);
            println!("#   {what}");
            println!("{}", shell::join(command.iter().map(String::as_str)));
        }
        return ExitCode::SUCCESS;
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

    let tui = !args.plain && args.duration.is_none() && std::io::stdout().is_terminal();
    let interrupted = if tui {
        run_tui(&taps, &stop)
    } else {
        run_plain(&taps, &stop, args.duration)
    };

    // Dropping the taps stops their captures.
    drop(taps);
    if interrupted {
        ExitCode::from(130)
    } else {
        ExitCode::SUCCESS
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
fn run_tui(taps: &Taps, stop: &AtomicBool) -> bool {
    let mut terminal = ratatui::init();
    let mut app = App::new("ad hoc", taps.len());
    let interrupted = loop {
        if stop.load(Ordering::Relaxed) {
            break true;
        }
        let shown = app.shown(taps.iter().map(|(_, t)| t.status()).collect());
        let rows: Vec<Row> = taps
            .iter()
            .zip(&shown)
            .map(|((spec, _), status)| Row {
                name: &spec.name,
                iface: &spec.iface,
                filter: &spec.filter,
                status,
            })
            .collect();
        let opts = app.view_options();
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
/// whether it was stopped by a signal.
fn run_plain(taps: &Taps, stop: &AtomicBool, duration: Option<Duration>) -> bool {
    let started = Instant::now();
    let mut next_print = started;
    loop {
        if stop.load(Ordering::Relaxed) {
            return true;
        }
        let now = Instant::now();
        let finished = duration.is_some_and(|d| now >= started + d);
        if now >= next_print || finished {
            print_table(taps);
            next_print += Duration::from_secs(1);
        }
        if finished {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn print_table(taps: &Taps) {
    let width = taps
        .iter()
        .map(|(s, _)| s.name.len())
        .max()
        .unwrap_or(0)
        .max(4);
    println!(
        "{:width$}  {:8}  {:>9}  {:>11}  {:>9}  {:>10}",
        "NAME", "STATE", "PPS", "RATE", "LAST", "PACKETS"
    );
    for (spec, tap) in taps {
        let s = tap.status();
        println!(
            "{:width$}  {:8}  {:>9}  {:>11}  {:>9}  {:>10}",
            spec.name,
            fmt::state_label(s.state),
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
