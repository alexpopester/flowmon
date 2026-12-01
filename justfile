check:
    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo test --locked

# Against a real tcpdump, as root inside a throwaway user + network namespace
# (no sudo needed; Linux only). Traffic stays on that namespace's private loopback.
test-real:
    unshare -rn sh -c 'ip link set lo up && FLOWMON_REAL_TCPDUMP=1 cargo test --locked --test real_tcpdump --test netem -- --nocapture'

deny:
    cargo deny check
