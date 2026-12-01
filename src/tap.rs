//! A running capture: spawns the capture command, parses its pcap stdout, and keeps a
//! live [`Meter`]. If the command dies it is restarted with backoff, unless the failure
//! won't fix itself (bad credentials, a sudo prompt, ...). This is where real time
//! enters; everything below takes time as input.

use crate::ident::fingerprint;
use crate::matching::Trail;
use crate::meter::{Meter, Snapshot, TapState};
use crate::pcap::{PcapError, PcapStream};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Restart delays: `initial`, doubling up to `max`.
#[derive(Debug, Clone, Copy)]
pub struct Retry {
    pub initial: Duration,
    pub max: Duration,
}

impl Default for Retry {
    fn default() -> Self {
        Retry {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(30),
        }
    }
}

/// How a tap runs: restart delays, and when a quiet tap counts as idle.
#[derive(Debug, Clone)]
pub struct TapOptions {
    pub retry: Retry,
    pub idle_after: Duration,
    /// What the command's stdout carries.
    pub stream: Stream,
    /// Also write what is counted to this new file: one pcap across restarts (whole
    /// packets only), or the lines.
    pub record: Option<std::path::PathBuf>,
    /// After the command exits successfully, run it again this long after, instead of
    /// with the restart backoff: for a gauge command that prints once.
    pub rerun: Option<Duration>,
}

/// What a capture command writes to stdout.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Stream {
    /// A pcap stream: each packet is an event.
    #[default]
    Pcap,
    /// Text: each line is an event.
    Lines,
    /// Text: each line with a number (as the pattern finds it) is a reading.
    Gauge(crate::gauge::Pattern),
}

impl Default for TapOptions {
    fn default() -> Self {
        TapOptions {
            retry: Retry::default(),
            idle_after: Duration::from_secs(2),
            stream: Stream::Pcap,
            record: None,
            rerun: None,
        }
    }
}

impl From<Retry> for TapOptions {
    fn from(retry: Retry) -> Self {
        TapOptions {
            retry,
            ..TapOptions::default()
        }
    }
}

/// stderr lines that mean retrying is pointless until someone fixes something.
const FATAL: [&str; 5] = [
    "Permission denied",
    "a password is required",
    "a terminal is required",
    "Host key verification failed",
    "REMOTE HOST IDENTIFICATION HAS CHANGED",
];

struct Shared {
    meter: Meter,
    /// Which packets were seen when, for matching against other taps.
    trail: Trail,
    error: Option<String>,
    /// When the next restart happens, while waiting for one.
    retry_at: Option<Instant>,
    /// Process group of the running capture command.
    pgid: Option<u32>,
    /// The tap was dropped: stop, and don't restart.
    stopped: bool,
}

pub struct Tap {
    shared: Arc<Mutex<Shared>>,
}

impl Drop for Tap {
    fn drop(&mut self) {
        let mut s = self.shared.lock().unwrap();
        s.stopped = true;
        if let Some(pgid) = s.pgid.take() {
            stop_group(pgid);
        }
    }
}

/// SIGTERM the capture's process group (letting ssh close its connection cleanly, which
/// ends the remote side), then SIGKILL whatever is left shortly after.
fn stop_group(pgid: u32) {
    use rustix::process::{Pid, Signal, kill_process_group};
    let Some(pid) = Pid::from_raw(pgid as i32) else {
        return;
    };
    let _ = kill_process_group(pid, Signal::TERM);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        let _ = kill_process_group(pid, Signal::KILL);
    });
}

/// Its own process group, so stopping the tap reaches every process it started
/// (sh → ssh, sudo → tcpdump, ...), not just the first one.
fn spawn(argv: &[String]) -> std::io::Result<Child> {
    Command::new(&argv[0])
        .args(&argv[1..])
        .process_group(0)
        // Held open and never written: when flowmon goes away, however it goes, the
        // capture wrapper sees EOF and stops the capture (through ssh too).
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

/// How one run of the capture command ended.
enum Outcome {
    /// Exited successfully (e.g. a replay reached its end): restart quietly.
    Ended,
    /// Failed in a way that may recover: show why, restart later.
    Failed(String),
    /// Failed in a way that won't recover by itself: show why, stop.
    Fatal(String),
}

impl Tap {
    /// Start `argv`, whose stdout must be a pcap stream, restarting it with the default
    /// backoff (1 s doubling to 30 s) whenever it dies.
    pub fn start(argv: Vec<String>) -> Tap {
        Tap::start_with(argv, TapOptions::default())
    }

    pub fn start_with(argv: Vec<String>, opts: impl Into<TapOptions>) -> Tap {
        let opts = opts.into();
        let shared = Arc::new(Mutex::new(Shared {
            meter: Meter::new(Instant::now()).idle_after(opts.idle_after),
            trail: Trail::default(),
            error: None,
            retry_at: None,
            pgid: None,
            stopped: false,
        }));

        let recorder = match opts.record.as_deref().map(Recorder::create).transpose() {
            Ok(r) => r,
            Err(e) => {
                shared.lock().unwrap().error = Some(e);
                return Tap { shared };
            }
        };

        // The first start is synchronous, so "cannot start" shows immediately.
        match spawn(&argv) {
            Ok(child) => {
                shared.lock().unwrap().pgid = Some(child.id());
                let s = Arc::clone(&shared);
                std::thread::spawn(move || supervise(argv, child, opts, recorder, &s));
            }
            Err(e) => {
                shared.lock().unwrap().error = Some(format!("cannot start {}: {e}", argv[0]));
            }
        }
        Tap { shared }
    }

    /// A copy of the recent packets' fingerprints (empty for line taps).
    pub fn trail(&self) -> Trail {
        self.shared.lock().unwrap().trail.clone()
    }

    pub fn status(&self) -> Snapshot {
        let s = self.shared.lock().unwrap();
        let now = Instant::now();
        let mut snap = s.meter.snapshot(now);
        if let Some(e) = &s.error {
            snap.state = TapState::Error;
            snap.error = Some(match s.retry_at {
                Some(at) => {
                    let secs = at.saturating_duration_since(now).as_secs_f64().ceil();
                    format!("{e}; retrying in {secs}s")
                }
                None => e.clone(),
            });
        }
        snap
    }
}

/// Run the capture until the tap is dropped: wait for each run to end, then restart it
/// after a growing delay (reset after a run that stayed up longer than `retry.max`).
fn supervise(
    argv: Vec<String>,
    first: Child,
    opts: TapOptions,
    mut recorder: Option<Recorder>,
    shared: &Mutex<Shared>,
) {
    let retry = opts.retry;
    let mut child = first;
    let mut delay = retry.initial;
    loop {
        let started = Instant::now();
        let outcome = run(child, shared, &opts.stream, recorder.as_mut());
        if started.elapsed() > retry.max {
            delay = retry.initial;
        }

        {
            let mut s = shared.lock().unwrap();
            s.pgid = None;
            if s.stopped {
                return;
            }
            match outcome {
                Outcome::Fatal(msg) => {
                    s.error = Some(msg);
                    return;
                }
                Outcome::Failed(msg) => s.error = Some(msg),
                Outcome::Ended => {
                    if let Some(every) = opts.rerun {
                        delay = every;
                    }
                }
            }
            s.retry_at = Some(Instant::now() + delay);
        }

        // Sleep in small steps so a dropped tap stops promptly.
        let until = Instant::now() + delay;
        while Instant::now() < until {
            if shared.lock().unwrap().stopped {
                return;
            }
            std::thread::sleep(Duration::from_millis(10).min(delay));
        }
        delay = (delay * 2).min(retry.max);

        let mut s = shared.lock().unwrap();
        if s.stopped {
            return;
        }
        s.retry_at = None;
        match spawn(&argv) {
            Ok(c) => {
                s.error = None;
                s.pgid = Some(c.id());
                child = c;
            }
            Err(e) => {
                s.error = Some(format!("cannot start {}: {e}", argv[0]));
                return;
            }
        }
    }
}

/// One run: count packets until stdout ends, then work out why it ended.
fn run(
    mut child: Child,
    shared: &Mutex<Shared>,
    stream: &Stream,
    recorder: Option<&mut Recorder>,
) -> Outcome {
    let pgid = child.id();
    let _keep_alive = child.stdin.take();
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let last_stderr = std::thread::spawn(move || {
        BufReader::new(stderr)
            .lines()
            .map_while(Result::ok)
            .filter(|l| !l.is_empty())
            .last()
    });

    let read = match stream {
        Stream::Pcap => read_packets(stdout, shared, recorder),
        Stream::Lines => {
            read_lines(stdout, shared, recorder);
            Ok(())
        }
        Stream::Gauge(pattern) => {
            read_gauge(stdout, pattern, shared, recorder);
            Ok(())
        }
    };
    if let Err(e) = read {
        // Whatever printed that will print it again: don't retry.
        stop_group(pgid);
        let _ = child.wait();
        return Outcome::Fatal(e.to_string());
    }
    let last_line = last_stderr.join().ok().flatten();
    let status = match child.wait() {
        Ok(s) => s,
        Err(e) => return Outcome::Failed(format!("lost the capture command: {e}")),
    };
    if status.success() {
        return Outcome::Ended;
    }
    let msg = match &last_line {
        Some(line) => format!("{line} ({status})"),
        None => format!("capture command failed ({status})"),
    };
    let fatal = last_line.is_some_and(|l| FATAL.iter().any(|f| l.contains(f)));
    if fatal {
        Outcome::Fatal(msg)
    } else {
        Outcome::Failed(msg)
    }
}

/// Count stdout's complete lines into the meter until EOF. Bytes include the newline.
fn read_lines(mut stdout: impl Read, shared: &Mutex<Shared>, mut recorder: Option<&mut Recorder>) {
    let mut buf = vec![0u8; 64 * 1024];
    // Length so far of a line not yet ended by a newline.
    let mut partial: u32 = 0;
    loop {
        let n = match stdout.read(&mut buf) {
            Ok(0) | Err(_) => {
                // Don't run the next run's first line into this one's unfinished last.
                if let Some(r) = recorder.as_deref_mut().filter(|_| partial > 0) {
                    r.write(b"\n");
                }
                return;
            }
            Ok(n) => n,
        };
        if let Some(r) = recorder.as_deref_mut() {
            r.write(&buf[..n]);
        }
        let now = Instant::now();
        let mut s = shared.lock().unwrap();
        let mut start = 0;
        for end in newlines(&buf[..n]) {
            let len = partial.saturating_add((end + 1 - start) as u32);
            s.meter.record(now, len);
            partial = 0;
            start = end + 1;
        }
        partial = partial.saturating_add((n - start) as u32);
    }
}

/// Read stdout's lines into the meter as readings until EOF; lines without a value
/// are skipped (but recorded).
fn read_gauge(
    stdout: impl Read,
    pattern: &crate::gauge::Pattern,
    shared: &Mutex<Shared>,
    mut recorder: Option<&mut Recorder>,
) {
    let mut stdout = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        match stdout.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if let Some(r) = recorder.as_deref_mut() {
            r.write(line.as_bytes());
        }
        if let Some(v) = pattern.extract(line.trim_end()) {
            shared.lock().unwrap().meter.record_value(Instant::now(), v);
        }
    }
}

fn newlines(chunk: &[u8]) -> impl Iterator<Item = usize> + '_ {
    chunk
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'\n')
        .map(|(i, _)| i)
}

/// Feed stdout through the pcap parser into the meter until EOF.
fn read_packets(
    mut stdout: impl Read,
    shared: &Mutex<Shared>,
    mut recorder: Option<&mut Recorder>,
) -> Result<(), PcapError> {
    let mut stream = PcapStream::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match stdout.read(&mut buf) {
            Ok(0) | Err(_) => return Ok(()),
            Ok(n) => n,
        };
        let packets = stream.feed(&buf[..n])?;
        if let Some(r) = recorder.as_deref_mut() {
            r.write_packets(&packets, stream.link_type().unwrap_or(1));
        }
        let link_type = stream.link_type().unwrap_or(1);
        let now = Instant::now();
        let mut s = shared.lock().unwrap();
        for p in packets {
            s.meter.record(now, p.orig_len);
            if let Some(fp) = fingerprint(link_type, &p.data) {
                s.trail.push(fp, p.ts);
            }
        }
    }
}

/// Where a recorded tap writes. Write errors are ignored: the recording is a side
/// show, and the live counts matter more.
struct Recorder {
    file: std::io::BufWriter<std::fs::File>,
    header_written: bool,
}

impl Recorder {
    fn create(path: &std::path::Path) -> Result<Recorder, String> {
        let file = std::fs::File::create_new(path)
            .map_err(|e| format!("cannot record to {}: {e}", path.display()))?;
        Ok(Recorder {
            file: std::io::BufWriter::new(file),
            header_written: false,
        })
    }

    fn write(&mut self, bytes: &[u8]) {
        use std::io::Write;
        let _ = self.file.write_all(bytes);
        let _ = self.file.flush();
    }

    /// One pcap header for the whole recording, then whole packets: a run cut off
    /// mid-packet can't corrupt what follows.
    fn write_packets(&mut self, packets: &[crate::pcap::Packet], link_type: u32) {
        if packets.is_empty() {
            return;
        }
        let mut out = Vec::new();
        if !self.header_written {
            out = crate::pcap::write_header(link_type);
            self.header_written = true;
        }
        for p in packets {
            out.extend(crate::pcap::write_packet(p));
        }
        self.write(&out);
    }
}
