# flowmon — design

A terminal display that runs many packet captures ("taps") along a data path at the same time and answers, at a glance:

1. **Is anything arriving** at each hop?
2. **At what rate** (pps / bps)?
3. **Where along the chain does it stop**, and how much is lost between hops?

Single local Rust binary. Nothing is installed on remote hosts.

For using it, see the [README](../README.md) and the [quickstart](quickstart.md). This document records how it works and why. Sections marked *Implemented in step N* describe what was built; the build order at the end shows where things stand.

## Scope

| v1 | v2 |
|---|---|
| ✅ tcpdump taps over local / ssh / docker / podman / kubectl / crictl hops | ✅ Packet matching (exact loss + per-hop latency) |
| ✅ Rate, states, "stops here", loss estimated from rate difference vs previous hop | Optional remote helper binary for high rates (waiting for a real run to show it's needed) |
| ✅ Ordered chains + free grid, multiple paths as tabs | ✅ Gauge taps (extract a number from output) |
| ✅ Line taps (any command; one line = one event) | |
| ✅ `plan`, `check`, `reap`, `--record` | |

## Concepts

- **Tap**: one capture, made of a *location* (hop chain) and a *kind*: `pcap` (an *interface* and a *filter*), `line` or `gauge` (a command).
- **Hop chain** (`via`): ordered list of hops; each hop wraps the command of the next.
  - `local`
  - `ssh:<host>` — the system `ssh` binary, so `~/.ssh/config`, ProxyJump, agent and ControlMaster all apply
  - `docker:<ctr>` / `podman:<ctr>` (last hop only)
  - `kubectl:<ns>/<pod>[/<ctr>][@<context>]` (last hop only)
  - `crictl:<ns>/<pod>` (last hop only, after `ssh:<node>`)
- **Path**: named, ordered list of taps (`layout = "chain"`) or unordered (`layout = "grid"`).
- **Location alias**: a named hop chain that taps can reuse.

## Capture strategy

- **pcap taps**: `sudo -n tcpdump -i <if> -Q in -s 128 -U --immediate-mode -w - '<filter>'`. The pcap stream is parsed locally, giving exact packet and byte counts.
  - Only incoming traffic is counted (`-Q in`), so a packet passing through a host is counted once, at the interface it arrives on.
  - *Planned but not built:* a per-tap `direction` (in / out / both), a per-tap `snaplen`, a per-tap packet cap, a warning when a tap's stream gets heavy, and a warning for `-i any`.
- **Containers (docker/podman)**: a pcap tap does **not** exec into the container. It resolves the container PID on its host and runs `sudo nsenter -t <pid> -n tcpdump ...` there, so the image needs no tcpdump. Line taps use plain `exec`.
  - *Implemented in step 4:* `docker:<ctr>` / `podman:<ctr>` must be the last hop, and the tap is named after the container. The PID comes from `<runtime> container inspect --format '{{.State.Pid}}'`, tried without sudo first (docker group, rootless podman) and then with `sudo -n`. A missing or stopped container gets its own message and is retried, since it may come back.
  - `plan` prints a readable summary above each command, e.g. `on vm-07 (via jump01), in docker container ingest's network` / `sudo -n nsenter -t <pid of ingest> -n tcpdump …`.
- **k8s**: two modes:
  - `kubectl debug` with an ephemeral netshoot-style container (kubectl access only)
  - node access: ssh to the node, then `crictl` to find the PID, then nsenter
  - *Implemented in step 6:*
    - `kubectl:<ns>/<pod>[/<ctr>][@<context>]` runs `kubectl [--context] debug --namespace <ns> <pod> --stdin --quiet --profile=netadmin --image=<--debug-image, default nicolaka/netshoot> [--target=<ctr>] -- <wrapper> tcpdump …`. No sudo, because the debug container runs as root. kubectl passes the command as arguments, so there's no quoting layer. kubectl runs wherever the hop chain has reached (e.g. `ssh:bastion>kubectl:…`).
    - Ephemeral containers can't be removed. Each (re)start adds a terminated one to the pod spec.
    - Line taps use `kubectl exec --stdin [--container]`. `reap` skips kubectl taps, since it would only start another debug container; the wrapper ends the capture when the connection closes.
    - `crictl:<ns>/<pod>` (after `ssh:<node>`) finds the ready pod sandbox with anchored name and namespace regexes, gets its pid via `inspectp`, then runs nsenter + tcpdump like the docker hop. Packet taps only.
    - Flags checked against kubectl 1.37 and cri-tools 1.37 help output; behaviour tested only against fakes, since no cluster was available.
- **Privileges**: assume `sudo -n`. Recognized sudo/auth failures become a clear error state and are not retried.

## Command construction & quoting

Commands are built as **argv lists**, never as strings. At each ssh boundary the argv is shell-quoted in-house (a small, heavily unit-tested module). `flowmon plan` and `--dry-run` print the exact final command for each tap, so you can copy, paste and debug it.

**Decided in step 3:**
- **Consecutive ssh hops collapse into one `ssh -J jump1,jump2 -- target '<cmd>'`** (ProxyJump), rather than ssh inside ssh. Keys and agent stay local, no tools are needed on the bastions, and there's only one level of remote quoting. Nested wrapping still applies when a non-ssh hop sits in between (e.g. `ssh → docker`). Not covered yet: bastions that forbid TCP forwarding, which would need a nested-ssh hop type.
- **ssh options:** `-T`, `BatchMode=yes` (fail and show why instead of prompting inside the TUI), `ConnectTimeout=10`, and `ServerAliveInterval=5` × 3 (a dead link is noticed within ~15s). There's a `--` before the destination, so a host string can never be parsed as an option. `--ssh-config` adds `-F`, but only to the local ssh.
- **sudo:** being root locally skips sudo only for local taps; remote taps keep `sudo -n` unless `--no-sudo` is given.
- **Retry (implemented):** a dead capture restarts after 1s, doubling to 30s, and the backoff resets after a run that stayed up longer than that. The error row shows `…; retrying in Ns`. Not retried: `Permission denied`, sudo password/terminal prompts, host-key failures, non-pcap stdout, and commands that can't start. A clean exit (status 0) restarts quietly.

## Line taps

**Implemented in step 6.** `kind = "line"` with `cmd` as an argv list or a string (run by `sh -c`); on the CLI, `-l '<hops>|<command>'`.
- Each complete line is one event, and bytes include the newline. Counting happens in the same tap runner, using `Stream::Lines` instead of the pcap parser.
- Runs inside the same cleanup wrapper (so `reap` and stop-on-disconnect apply), **without sudo**: put it in the command if needed. In a container it uses plain `<runtime> exec <ctr> …`.
- Named `<place>:<program>`, e.g. `web:tail` (for `sh -c` it uses the script's first word). Shown as `l/s` with the command in the filter column.
- In a chain, loss is only computed between neighbours of the same kind. "Stops here" crosses kinds: "packets reach the VM, the app logs nothing" is the case it's for.

## Gauge taps

**Implemented in step 7.** `kind = "gauge"` with `cmd` (as for line taps), plus optional `pattern`, `every`, `min` and `max`. On the CLI it's `-g '<hops>|<command>'`.
- Each line the command prints gives one reading. Lines without a number are skipped, but still recorded.
  - With no `pattern`, the reading is the first number on the line. A dash inside a word, as in `eth-1`, isn't read as a minus sign.
  - `pattern = "lag: {}"` names the text around the number, with `{}` where the number is: `"{} connections"`, `"p99={}ms"`.
  - This replaces the regex planned in the scope table, so there's no regex dependency.
- **Running:** a command that keeps printing (`vmstat 1`) streams readings. One that prints and exits is re-run every `every` (default `5s`) instead of using the restart backoff. Its idle threshold is `idle_after + every`, so it doesn't look idle between runs. Over ssh, each run is a new connection: an ssh `ControlMaster` makes that cheap.
- **Display:** the latest value goes in the rate column, and the sparkline shows the last value of each second, scaled from the lowest to the highest shown. Outside `min`/`max` it's degraded (`⚠ above max 500`), which `check` reports as a `WARN`.
- **Not a hop:** gauges are observations. They have no loss, are never "stops here", and the hops either side of one are compared with each other, including for packet matching. A gauge that stops reporting still fails `check`, like any tap.
- Runs like a line tap: inside the cleanup wrapper, without sudo, through `<runtime> exec` / `kubectl exec` in containers. Named `<place>:<program>`, and `--record` writes its lines to `<tap>.log`.

## Recording

**Implemented in step 6.** `--record <dir>` writes `<dir>/<tap>.pcap` (`.log` for line taps), with one subdirectory per path when there are several. It refuses existing files (as `--save` does).
- A pcap recording is **re-encoded from the parsed packets**: one header (little-endian, nanosecond timestamps, the input's link type), then whole records only. A capture that restarts, or dies mid-packet, can't corrupt the file. Verified under `just test-real`, where `tcpdump -r` reads the recording back.
- It holds headers only (snaplen 128), as the live display does. Write errors are ignored, because the live counts matter more.

## Remote cleanup

**Implemented in step 4.** Every capture, local or remote, runs inside a small `sh` wrapper (`sh -c <script> flowmon-tap <capture...>`):
- flowmon holds a pipe to each capture's stdin and never writes to it. When flowmon dies, however it dies (including SIGKILL), the pipe closes. ssh passes the EOF along, and a watcher in the wrapper kills the capture. Without this, a remote tcpdump on a quiet link would never notice, because it only fails on its next write. Tested by SIGKILLing flowmon, and by SIGKILLing only the local ssh client.
- If the capture exits on its own, the wrapper exits with the same status, so errors and retries are unchanged.
- **The wrapper runs unprivileged, and sudo wraps only tcpdump**, so sudoers needs to allow just `tcpdump` (plus `nsenter` for container taps). sudo ignores signals sent from its own process group, so the wrapper starts the capture under `setsid` where available, which lets the watcher's `kill` reach sudo. *This sudo relay is reasoned from sudo's source and not tested, since no passwordless sudo was available.*
- `$0` is `flowmon-tap`. `flowmon reap -t …` runs `pkill -f '^sh -c .*flowmon-ta[p] '` once per distinct host: no sudo needed, and it matches neither the shell running pkill nor local ssh clients. Its output per host is "stopped leftover captures", "none found" or "failed: …". It also stops captures of a flowmon that is still running on that host (those taps then retry).
- **`timeout` backstop: not done.** The stdin watcher, ssh's ServerAlive and `reap` cover the realistic cases. A forced restart every hour would cost a visible gap and add one more remote dependency. It can be added if a case turns up.

## States & metrics

| State | Meaning |
|---|---|
| flowing | packets in the current window |
| degraded | drop vs previous hop > threshold, or below `expect_pps` |
| idle | seen before, nothing for `idle_after` (default 2s) |
| never | no packet since start |
| error | transport/tcpdump failed (last stderr line shown) |

- Rate is measured over a 1s window, with a ~10s sparkline.
- **Loss (v1)** = rate difference vs the previous hop in a chain, shown as `−74%`. It's an estimate, and it's only meaningful when adjacent filters select the same traffic. It is also skewed while a hop delivers a backlog in a burst, for example packets queued during ARP resolution or a bufferbloated link. Packets counted in the window then belong to an earlier time upstream, so loss reads low or even negative until the burst leaves the 5 s window. v2 packet matching removes this.
- **"Stops here"** marks the first hop in a chain that is not flowing while the hops before it are.
- *Implemented in step 5* (`src/chain.rs`, pure):
  - Loss compares each hop with the one before it, using `recent_packets`: packets in the 5 s before the current 100 ms bucket. Per-second history can't be used for this, because each tap counts seconds from its own start time, so their second boundaries don't line up. A window ending at "now" lines up across taps to within 100 ms.
  - No loss figure when the hop before saw fewer than 10 packets (too noisy). A negative loss (more traffic downstream) is never shown and never counts as degraded.
  - Degraded = flowing with loss ≥ 20%. Shown as a ◐ dot and `⚠ −74%`; a loss under 20% shows as a grey `−5%`.
  - "Stops here" needs at least one flowing hop before it, so a chain where nothing flows yet (e.g. just started) blames nobody.
  - `--grid` turns off loss and "stops here" for taps that aren't in path order.
  - `expect_pps` (config only) makes a flowing tap degraded below that rate.
- **`check`** (implemented): runs headless for `--for` (default 10 s), prints one final table, then `OK: all N taps flowing`, or `FAIL: relay:eth0 never (flow stops here), …` and exit 1. Never/idle/error fail the check; degraded only prints a `WARN:` line, because loss is an estimate.
- **Loss (v2)**, *implemented in step 7* (`src/ident.rs`, `src/matching.rs`, both pure). It is always on, with no config; this replaces the earlier plan of opt-in `match = "payload"`.
  - **Fingerprint**: every IP packet gets a fingerprint built only from what survives the path. Addresses, ports, TTL, checksums and the link header are left out, because NAT, routing and the capture point (`eth0` vs `-i any`) change them. It hashes:
    - the protocol and IP length;
    - the IPv4 ID;
    - TCP sequence, ack and flags;
    - the first 16 payload bytes.
    - Framings covered: Ethernet (with VLAN tags), Linux cooked v1/v2, raw IP; IPv4 and IPv6.
  - **Snaplen**: raised from 96 to 128, so the 16 payload bytes still fit after cooked v2 + IPv6 + TCP with timestamps. A packet whose fingerprint bytes weren't captured gets no fingerprint rather than a different one.
  - **Trail**: each tap keeps (fingerprint, capture timestamp) for the last 10 s, at most 500k entries.
  - **Comparison**: once a second, neighbouring taps in a chain are compared.
    - Upstream packets from a 5 s window are judged; the window ends 2 s before the newest one, so packets in flight aren't counted as lost.
    - Loss = the share of those packets never seen downstream. A packet more than 2 s late counts as lost, so a long backlog reads high at first and then settles.
    - Latency = the median capture-time difference, shown as `−30% · 3.0ms`, or just `3.0ms` with no loss. Across hosts it includes their clock difference, so it can even be negative.
  - **Fallback**: when fewer than half of the downstream packets match anything upstream (encapsulation, payload rewriting, filters that select different traffic), the hops aren't comparable packet by packet. The rate estimate is shown instead, marked `≈−30%`.
  - **Unaffected by bursts**: a backlog arriving in a burst doesn't skew it, because it counts packets, not rates in a window. Checked on the netem path with ARP queueing: the estimate showed −5% against a true 30%, while matching stays near 30%.

## Failure behavior

- Transport death: state goes to `error`, then the tap retries with backoff from 1s up to a 30s cap.
- Auth/sudo failures (`a password is required`, `Permission denied (publickey)`, etc.) are not retried.
- Taps are fully independent; one failing never affects the others.

## UI

```
 PATH: telemetry-ingest                       ↑↓ select  p pause  s bits/bytes  q quit
 ──────────────────────────────────────────────────────────────────────────────────────
 ● sensor-gw  eth1   udp dst port 5000   1.2k pps   9.8 Mb/s  ▁▃▅▇▇▆▇█▇█  0.1s ago
   │
 ● fw-01      bond0  udp dst port 5000   1.2k pps   9.8 Mb/s  ▁▃▅▇▇▆▇█▇█  0.1s ago    0.21ms
   │
 ◐ relay-a    ens3   udp dst port 5000    310 pps   2.5 Mb/s  ▇▆▃▂▁▁▂▁▁▂  0.4s ago  ⚠ −74% · 1.3ms
   │
 ○ ingest-01  eth0   udp dst port 5000      0 pps      0 b/s              never     ✖ STOPS HERE
   │
 ● conns      gauge  ss -tn | wc -l            42             ▃▄▄▅▆▇▇█▇█  2.1s ago
```

Dots: ● flowing, ◐ degraded, ◌ idle, ○ never, ✖ error (with the last stderr line on the next row). A line tap shows `l/s`; a gauge shows its value instead of a rate.

Keys:

| Key | Action |
|---|---|
| `↑↓` / `j k` | select a tap |
| `p` | pause the display (taps keep counting) |
| `s` | toggle bits/bytes |
| `1-9` / `Tab` / `Shift-Tab` | switch path |
| `q` / `Esc` / `Ctrl-C` | quit (stops every capture) |

*Planned but not built:* `⏎` drill-down (stderr tail, top 5 src→dst pairs) and `r` to restart one tap.

## CLI

```
flowmon path.toml [path-name]               # run a saved path (all paths as tabs if omitted)
flowmon -t 'ssh:jump01>ssh:vm-07>docker:ingest|eth0|udp port 5000' \
        -t 'local|lo|tcp port 80'           # ad hoc taps; --save file.toml to keep them
flowmon plan path.toml                      # print final commands per tap
flowmon check path.toml --for 10            # headless; exit 1 if any hop is never/idle
flowmon reap [path.toml | -t ...]           # kill leftover remote captures
flowmon ... --record dir/                   # also write dir/<tap>.pcap
flowmon -l 'ssh:vm|journalctl -f'              # line tap: lines per second
flowmon -g 'ssh:vm|ss -tn | wc -l'             # gauge tap: the number it prints
```

In ad hoc tap syntax, `>` separates hops and `|` separates location / interface / filter.

## Config (TOML)

**Implemented** (between steps 5 and 6; see `examples/paths.toml`, which a test parses):
- Paths are tabs in **file order**: toml returns tables sorted, so each path's span start gives its position. This avoids the `preserve_order` feature and indexmap.
- `via` is a hop, a location alias, or a list mixing both (e.g. `["ingest-vm", "docker:web"]`); it defaults to `local`.
- `name` defaults to the CLI-style `<place>:<iface>`.
- `idle_after` takes `500ms` / `2s` / `1.5s` / `1m` / `1h`. `degraded_drop` defaults to 0.2. `expect_pps` makes a flowing tap degraded below that rate (`⚠ below expected rate`); it applies in grids too.
- **Strict:** unknown keys are errors with line and column (`unknown field \`layuot\``). Other mistakes name the path and tap (`path p: tap 1: unknown location or hop "ingst"`).
- CLI: `flowmon [plan|check|reap] <file> [<path>]`. `-t` taps become one more path, "ad hoc", and `--grid` applies to it. `--save <file>` writes the ad hoc taps to a new file and never overwrites; a test checks that `plan` of the saved file matches `plan` of the original taps exactly.
- Several paths: all captures run at once. The TUI shows numbered tabs (Tab / Shift-Tab / 1–9, each tab keeps its own selection, and pausing carries over to the new tab). The plain table prints `== <path> ==` sections, and `check` prefixes names with `path/`.
- Dependencies: `serde` (derive; already in the tree through ratatui) and `toml` (parse + serde only), which add toml_parser, winnow, serde_spanned and toml_datetime.

```toml
[locations]
ingest = ["ssh:jump01", "ssh:vm-07", "docker:ingest"]

[path.telemetry-ingest]
layout = "chain"            # or "grid"
idle_after = "2s"
degraded_drop = 0.2         # 20% below previous hop
taps = [
  { name = "sensor-gw", via = ["ssh:sensor-gw"], iface = "eth1",  filter = "udp dst port 5000" },
  { name = "fw-01",     via = ["ssh:fw-01"],     iface = "bond0", filter = "udp dst port 5000", expect_pps = 1000 },
  { name = "ingest",    via = "ingest",          iface = "eth0",  filter = "udp dst port 5000" },
  { name = "app log",   via = "ingest", kind = "line", cmd = ["tail", "-F", "/var/log/app.log"] },
]
```

## Stack

Rust, `ratatui` + `crossterm`, `serde` + `toml`. In-house: pcap parser, shell quoting, arg parsing, backoff. No libpcap locally. Follows the minimal-dependency policy: justify each dep, disable default features, cargo-deny.

**Changed during step 1:** std threads instead of `tokio`. Each tap uses two threads (stdout reader + stderr), which is about 40 threads for 20 taps. That's fine, and it removes the largest dependency. `tokio` is banned in `deny.toml` until something needs it. Also added:
- `rustix` (`process` feature), to signal a tap's whole process group and check euid
- `signal-hook`, to turn Ctrl-C into a clean shutdown. Crossterm depends on it anyway.

Each capture runs in its **own process group**. That way stopping a tap reaches `sh → ssh`, `sudo → tcpdump`, and so on. Because of this, a terminal's SIGINT never reaches the captures, so flowmon catches SIGINT/SIGTERM/SIGHUP itself and stops every tap before exiting (tested).

Extra flags: `--no-sudo` (tcpdump has `cap_net_raw`) and `--tcpdump <path>`. sudo is skipped automatically when already root.

Targets: Linux. macOS was planned but is untested; its tcpdump gives `-Q` a different meaning, so pcap taps would need work there.

## Testing

1. **Unit**: quoting (nested round-trips), pcap parser (incl. both endiannesses, nanosecond pcap), rate/state logic using a fake clock.
2. **Fake captures**: stand-in `tcpdump` scripts that replay pcap fixtures, used by the tap, CLI, container and TUI (pseudo-terminal) tests.
3. **Real tcpdump** (`just test-real`): runs as root inside a throwaway user + network namespace (`unshare -rn`). That gives real captures on a private loopback with no sudo. Linux only.
4. **Real ssh** (`tests/ssh.rs`): each test starts its own unprivileged `sshd` on a random localhost port with throwaway keys and its own ssh config. It covers one hop, three hops via ProxyJump, awkward filters arriving byte-for-byte, and auth failures. Skipped when sshd is missing (e.g. in the nix sandbox).
5. **Containers** (`tests/container.rs`): stand-in `docker`/`podman`/`nsenter` first on PATH, so the lookup script and its error paths run for real. Under `just test-real` a process in its own network namespace stands in for the container, and real `nsenter` + `tcpdump` must see its traffic while a host tap sees none.
6. **Reap** (`tests/reap.rs`, its own binary because it kills every flowmon capture of the user): local and over ssh.
7. **Loss on a real path** (`tests/netem.rs`, under `just test-real`): sender → relay → receiver, each in its own network namespace, joined by veth links. The relay forwards, and `tc netem` drops packets on its link to the receiver. flowmon taps the relay and the receiver as containers, through real `nsenter` + `tcpdump`. The tests check that 30% netem loss reads as about 30% (`WARN`), that a clean path reads `OK` with no warning, and that 100% loss, from the start or partway through, fails the check with "stops here" at the receiver. With matching (step 7) the 30% shows as exact, without `≈`, and 20 ms of netem delay reads as about 20 ms of latency. This replaced the planned `docker compose` setup: it needs no images and no daemon, and it runs unprivileged.
   - The relay has a permanent neighbour entry for the receiver. Without it, netem also drops ARP requests, and the packets queued meanwhile reach the receiver in one burst. For a few seconds the rate-based loss is then badly off (−5% against a true 30%). That is real behaviour, not a test artefact: see "Loss (v1)".

## Build order (tracer bullets)

1. ✅ `local` tap: tcpdump → pcap parse → pps/bps in a plain table
2. ✅ ratatui chain view with states + sparklines
3. ✅ Hop chain + quoting + `flowmon plan`; ssh hops (+ retry with backoff)
4. ✅ docker/podman nsenter hop; cleanup wrapper + `reap`
5. ✅ Loss vs previous hop, degraded state, "stops here", `check` headless mode, `--grid`
6. ✅ Line taps; kubectl hops (debug + node modes); `--record`
7. (v2) ✅ Packet matching (exact loss + per-hop latency); ✅ gauge taps; remote helper

## Open items

- **Not yet tried for real** (see the checklist in the [quickstart](quickstart.md)):
  - sudo passing the stop signal on to a remote tcpdump;
  - Kubernetes, both the kubectl and the crictl hops;
  - rootless podman;
  - packet matching across real hosts and NAT.
- **Remote helper (v2):** wait until a real run shows ssh or tcpdump can't keep up (`check` with a known `expect_pps` will show it). That's also when to settle any company policy on copying a helper binary to hosts.
- **Encryption between hops:** TLS doesn't matter, because its payload is the same at every hop. IPsec or WireGuard between two taps gives different bytes on each side, so those hops fall back to the `≈` estimate. Tapping inside the tunnel endpoints avoids that.
- **crates.io:** check the name is free before publishing there.
