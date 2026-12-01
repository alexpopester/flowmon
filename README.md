# flowmon

[![CI](https://github.com/alexpopester/flowmon/actions/workflows/ci.yml/badge.svg)](https://github.com/alexpopester/flowmon/actions/workflows/ci.yml)

Watch many packet captures along a data path at once, and see where the traffic stops.

flowmon runs tcpdump at each hop of a path, on your machine, over ssh, in containers or in Kubernetes pods. For each hop it shows whether traffic is arriving, at what rate, how much was lost since the hop before, and how long it took to get there:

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
```

It's a single binary on your machine. Nothing is installed on the hosts it watches: they need tcpdump, plus sudo allowed to run it without a password.

## Features

- **Hops**: `local`, `ssh:<host>` (your ssh config, agent and ProxyJump apply), `docker:` / `podman:` containers (captured from the host, so the image needs no tcpdump), `kubectl:` (a debug container in the pod), and `crictl:` (the pod's network, from its node).
- **Exact loss and per-hop latency**: the same packet is found at neighbouring hops, even through NAT. Where it can't be matched, flowmon falls back to an estimate from the rates, marked `≈`.
- **"Stops here"**: the first hop that sees nothing while the hops before it do.
- **Line taps** count the lines any command prints, such as a log. **Gauge taps** show a number from a command's output, with optional bounds.
- **Config files** with several paths shown as tabs, `--save` to keep ad hoc taps, and strict checking with clear errors.
- `plan` prints the exact command for each tap. `check` gives an exit code for scripts. `--record` writes pcap files. `reap` stops leftover captures.
- **Cleans up after itself**: remote captures stop when flowmon exits, however it exits, including `kill -9` and dropped connections.

## Install

Static Linux binaries are on the [releases page](https://github.com/alexpopester/flowmon/releases). Or:

```sh
nix run github:alexpopester/flowmon -- --help
cargo install --git https://github.com/alexpopester/flowmon
```

## Try it

```sh
sudo flowmon -t 'local|lo|icmp'                         # then: ping 127.0.0.1
flowmon -t 'ssh:gw|eth1|udp port 5000' -t 'ssh:sink|eth0|udp port 5000'
flowmon examples/paths.toml
```

Start with the **[quickstart](docs/quickstart.md)**, which covers host setup (one sudoers line), each kind of hop and tap, config files and troubleshooting. [`docs/design.md`](docs/design.md) explains how it works and why.

## Status

Version 0.1: every feature above is built and tested. The tests cover real tcpdump captures, real ssh, and real packet loss injected with netem between network namespaces. Kubernetes, rootless podman and long runs on real networks haven't been tried yet. The quickstart's [real-run checklist](docs/quickstart.md#10-real-run-checklist) lists what to try.

Linux only for now.

## Development

```sh
nix develop
just check       # fmt, clippy, tests
just test-real   # also real tcpdump and netem tests, in a throwaway user + network namespace
just deny        # dependency policy (cargo-deny)
```

CI (`.github/workflows/ci.yml`) runs all three, plus `nix build` of the default and static packages, on every push to main and every pull request.

Dependencies are kept minimal. Each one is justified in `Cargo.toml`.

## License

MIT or Apache-2.0, at your option.
