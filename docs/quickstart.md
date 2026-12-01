# flowmon quickstart

This takes you from nothing to watching traffic across real hosts. It ends with the checks that haven't been done on real systems yet. Each step builds on the one before, so stop wherever you have what you need.

## 1. Install

Pick one:

- **Release binary**: statically linked, so it runs on any Linux. Download `flowmon-x86_64-linux` or `flowmon-aarch64-linux` from the [releases page](https://github.com/alexpopester/flowmon/releases), then:
  ```sh
  install -m 755 flowmon-x86_64-linux ~/.local/bin/flowmon
  ```
- **Nix**: `nix run github:alexpopester/flowmon -- --help`, or `nix profile install github:alexpopester/flowmon`.
- **Cargo**: `cargo install --git https://github.com/alexpopester/flowmon`.

Check it with `flowmon --version`.

flowmon runs only on your machine. Nothing is copied to the hosts it watches.

## 2. What each host needs

**Your machine**: `ssh`, plus `sh`.

**Each host you tap** (including your own machine, if you tap it):

| Needs | For |
|---|---|
| `tcpdump` | packet taps |
| `sudo` that runs `tcpdump` (and `nsenter`, for container taps) **without a password** | flowmon always calls `sudo -n`, and never prompts |
| `setsid` (util-linux, nearly always there) | so stopping flowmon reaches a tcpdump started under sudo |
| `pkill` (procps) | `flowmon reap` |
| key-based ssh login | flowmon runs ssh with `BatchMode=yes`, so a password prompt fails instead of hanging |

A sudoers rule just for flowmon, created with `sudo visudo -f /etc/sudoers.d/flowmon`:

```
# Use the paths `command -v tcpdump nsenter` prints on that host.
youruser ALL=(root) NOPASSWD: /usr/bin/tcpdump, /usr/bin/nsenter
```

Check a host before tapping it. This should print a version, with no prompt:

```sh
ssh vm-07 sudo -n tcpdump --version
```

If you'd rather not use sudo, you can give tcpdump the capture capability (`sudo setcap cap_net_raw,cap_net_admin=eip $(command -v tcpdump)`) and pass `--no-sudo`. That flag applies to every tap, so the capability is then needed on every host.

## 3. First tap, on this machine

```sh
sudo flowmon -t 'local|lo|icmp'
```

In another terminal, run `ping 127.0.0.1`. The row turns green (●) and shows about 2 pps: each ping is one request plus one reply. Stop the ping and after 2 s the row goes idle (◌). Press `q` to quit.

Running flowmon as root skips sudo for local taps. As your own user, flowmon calls `sudo -n tcpdump` for a local tap, which needs the NOPASSWD rule above. A password cached by `sudo -v` usually doesn't count, because flowmon detaches the capture from your terminal.

A tap is written `<hops>|<interface>|<filter>`. The filter is ordinary tcpdump syntax and can be left out. Only **incoming** packets are counted on each interface.

## 4. A tap over ssh

```sh
flowmon plan -t 'ssh:vm-07|eth0|icmp'    # shows exactly what will run, and where
flowmon -t 'ssh:vm-07|eth0|icmp'
```

Ping `vm-07` from anywhere. Hosts are whatever `ssh` accepts, so aliases from `~/.ssh/config` work. Several ssh hops in a row become a ProxyJump: `ssh:jump01>ssh:vm-07|eth0|`.

If the row shows an error, the line under it is the remote command's last stderr line. See [troubleshooting](#troubleshooting).

## 5. A path: watch traffic hop by hop

List the taps in the order the traffic passes them. Use the same filter at each tap, so each one counts the same traffic:

```sh
flowmon \
  -t 'ssh:gw|eth1|udp dst port 5000' \
  -t 'ssh:relay|ens3|udp dst port 5000' \
  -t 'ssh:sink|eth0|udp dst port 5000'
```

Send some traffic, for example `iperf3 -u -b 1M -p 5000 -c sink` (with `iperf3 -s -p 5000` running on `sink`), or `while :; do echo x; sleep 0.01; done | nc -u sink 5000`.

Each hop then shows:
- **Loss against the hop before it**, as `−12% · 0.8ms`: the share of the previous hop's packets that never arrived here, and how much later the rest arrived. flowmon finds the same packets at both hops, so this is a count, not a guess.
  - Across different hosts, the latency includes the difference between their clocks, so it can even come out negative.
  - `≈−12%` (with `≈`) means the packets couldn't be matched: tunnels, rewritten payloads, or filters that select different traffic. It's then an estimate from the rate difference.
- **◐ degraded** at 20% loss or more (change it with `degraded_drop` in a config file).
- **✖ STOPS HERE** on the first hop that sees nothing while every hop before it does.

To see loss on purpose, add some on a relay's outgoing interface, then remove it:

```sh
ssh relay sudo tc qdisc add dev eth1 root netem loss 10% delay 20ms
ssh relay sudo tc qdisc del dev eth1 root
```

## 6. Containers and Kubernetes

The container must be the last hop:

```sh
flowmon -t 'ssh:vm-07>docker:ingest|eth0|udp port 5000'          # also podman:<name>
flowmon -t 'kubectl:prod/ingest-7d9f/app@eu-1|eth0|udp port 5000'
flowmon -t 'ssh:node-3>crictl:prod/ingest-7d9f|eth0|udp port 5000'
```

- **docker / podman**: flowmon looks up the container's process on its host and runs tcpdump in the container's network namespace through `nsenter`. The image doesn't need tcpdump. The lookup tries without sudo first (docker group, rootless podman), then with `sudo -n`.
- **kubectl**: flowmon starts a debug container in the pod (default image `nicolaka/netshoot`, change it with `--debug-image`). This needs permission to create ephemeral containers. Kubernetes never removes these: each start or restart leaves a stopped one in the pod spec until the pod is replaced.
- **crictl**: works from the pod's node, over ssh. It needs `crictl` and the sudoers rule there, but no kubectl access.

## 7. Line and gauge taps

These tap commands instead of interfaces. Neither uses sudo; add it to the command yourself if needed.

```sh
flowmon -l 'ssh:vm-07>docker:ingest|tail -F /var/log/ingest.log'   # lines per second
flowmon -g 'ssh:vm-07|ss -tn state established | wc -l'           # a number it prints
```

- **Line taps** count lines. In a path, "packets arrive but the app logs nothing" shows as STOPS HERE on the log tap.
- **Gauge taps** show the first number on each line. A gauge command that exits is re-run every 5 s. In a config file you can give a `pattern` such as `"lag: {}"` to pick the number, plus `every`, and `min` / `max` to warn when the value goes out of range.

## 8. Keep it in a config file

```sh
flowmon -t 'ssh:gw|eth1|udp dst port 5000' -t 'ssh:sink|eth0|udp dst port 5000' --save paths.toml
flowmon paths.toml
```

`--save` writes every setting out, so the file shows what you can change. [`examples/paths.toml`](../examples/paths.toml) has every kind of tap with comments. Several `[path.<name>]` tables show as tabs: switch with `Tab` or `1`–`9`.

## 9. Scripts and CI

```sh
flowmon check paths.toml --for 10     # prints one table; exit 0 = OK, 1 = a tap isn't flowing
flowmon paths.toml --plain            # a plain table every second, for logs
flowmon paths.toml --record caps/     # also write each tap to caps/<tap>.pcap (or .log)
flowmon reap paths.toml               # stop leftover captures on every host in the file
```

`check` fails on taps that are idle, never saw traffic, or have an error. It only warns about degraded hops.

## 10. Real-run checklist

These have only been tested against stand-ins so far. Please try whichever you can, and report what you see. Copy the `--plain` output, or `flowmon plan …` for anything that fails to start.

1. **Stopping a remote capture under sudo.** Run `flowmon -t 'ssh:<host>|eth0|'`, then from another terminal `kill -9` the flowmon process. Within a few seconds, `ssh <host> pgrep -a tcpdump` should print nothing. If a tcpdump is left over, note the host's OS and sudo version. `flowmon reap -t 'ssh:<host>|eth0|'` should clean it up.
2. **Packet matching across hosts.** Use a path of two or three hosts as in step 5.
   - Does loss show without `≈`?
   - Does `netem loss 10%` read as about −10%?
   - Is the latency plausible, given how well the hosts' clocks agree?
   - Try a hop behind NAT too, for example a container with a published port.
3. **Kubernetes.** Try a `kubectl:` tap and a `crictl:` tap on a real cluster. Do they start, count traffic, and stop when flowmon quits?
4. **Rootless podman**: does `podman:<ctr>` work?
5. **High rates.** Push traffic with `iperf3 -u -b <rate>` at increasing rates, and compare flowmon's pps with iperf3's.
   - Where do they start to disagree?
   - Is tcpdump, ssh or flowmon the busy process at that point?
   - The answer decides whether the optional remote helper is worth building.

## Troubleshooting

| What you see | Why, and what to do |
|---|---|
| `sudo: a password is required` | No NOPASSWD rule for `tcpdump` (or `nsenter`) on that host. See step 2. |
| `Permission denied (publickey…)` / `Host key verification failed` | ssh can't log in without a prompt. Run `ssh <host> true` once by hand. |
| `not a pcap stream (starts with: …)` | Something printed text where tcpdump's output should be, often a shell startup file on the remote host that echoes. The quoted start shows what it was. |
| `cannot find container …` / `container … is not running` | Wrong name, or it's stopped. flowmon keeps retrying, so it recovers when the container comes back. |
| `retrying in Ns` | The capture died and will restart: 1 s, doubling to 30 s. |
| A hop shows `≈` | Its packets couldn't be matched with the hop before. See step 5. |
| Negative latency | The two hosts' clocks disagree by more than the actual latency. |
| Nothing counted on a busy interface | Only incoming traffic is counted. Tap the interface the traffic arrives on. |
