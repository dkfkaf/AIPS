#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: bash tools/verify-rust-release.sh [--offline-only | --help]

Build and verify the Rust miniips release on Linux. The default also runs
the live IDS and inline NFQUEUE checks in separate network namespaces, using
sudo when needed. The network checks require ip, nft, unshare, and setpriv.

  --offline-only  Run the build, CLI, PCAP, and namespace guard checks.
  --help          Show this help and exit.

Set MINIIPS_NFT to an absolute executable path to override the system nft.
EOF
}

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

offline_only=false
if (( $# > 1 )); then
    usage >&2
    exit 2
fi
if (( $# == 1 )); then
    case "$1" in
        --offline-only) offline_only=true ;;
        --help|-h) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
fi

[[ $(uname -s) == Linux ]] || fail 'Rust release verification requires Linux.'
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
unset PYTHONOPTIMIZE

manifest=rust/Cargo.toml
fixtures=tests/fixtures/smoke

printf '\n== Rust format, tests, and lint ==\n'
cargo fmt --manifest-path "$manifest" --all -- --check
cargo test --manifest-path "$manifest" --locked
cargo clippy --manifest-path "$manifest" --locked --all-targets -- -D warnings

printf '\n== Build the Rust release ==\n'
# Cargo reports the executable even when its target directory is configured.
binary=$(
    cargo build --manifest-path "$manifest" --locked --release --bin miniips \
        --message-format=json-render-diagnostics |
        python3 -c '
import json
import sys

for line in sys.stdin:
    message = json.loads(line)
    if message.get("reason") != "compiler-artifact":
        continue
    target = message["target"]
    if target["name"] == "miniips" and "bin" in target["kind"] and message.get("executable"):
        print(message["executable"])
'
)
[[ -x "$binary" ]] || fail 'Cargo did not report an executable miniips release.'

printf '\n== CLI and offline JSONL checks ==\n'
"$binary" --help
"$binary" --version
python3 tests/check_jsonl_process.py "$binary" "$fixtures" rules/a5-demo.json

printf '\n== Network namespace guards ==\n'
python3 tests/check_live_guard.py tests/check_live_process.py
python3 tests/check_inline_guard.py tests/check_inline_process.py
python3 tests/check_inline_guard.py tests/check_inline_tcp.py

if "$offline_only"; then
    exit 0
fi

export PATH="$PATH:/usr/sbin:/sbin"
for tool in ip unshare setpriv timeout; do
    command -v "$tool" >/dev/null || fail "Required for isolated network checks: $tool"
done

nft_path=${MINIIPS_NFT:-}
if [[ -n "$nft_path" ]]; then
    [[ "$nft_path" == /* && -f "$nft_path" && -x "$nft_path" ]] ||
        fail 'MINIIPS_NFT must be an absolute executable path.'
else
    nft_path=$(command -v nft) || fail 'Install nftables or set MINIIPS_NFT.'
fi

privileged=()
if (( EUID != 0 )); then
    command -v sudo >/dev/null || fail 'Isolated network checks require sudo or root.'
    privileged=(sudo --)
fi

# The permission probes run miniips as UID 65534, even for a private checkout.
network_inputs=$(mktemp -d /tmp/miniips-release.XXXXXXXX)
cleanup_network_inputs() {
    rm -f -- "$network_inputs/miniips" "$network_inputs/a5-demo.json" "$network_inputs/a7-demo.json"
    rmdir -- "$network_inputs"
}
trap cleanup_network_inputs EXIT
chmod 0711 -- "$network_inputs"
install -m 0755 -- "$binary" "$network_inputs/miniips"
install -m 0644 -- rules/a5-demo.json rules/a7-demo.json "$network_inputs/"

# Keep the caller namespace token across sudo before creating each fresh netns.
host_netns=$(readlink /proc/self/ns/net)
in_netns=("${privileged[@]}" env -u PYTHONOPTIMIZE
    "MINIIPS_A6_HOST_NETNS=$host_netns" "MINIIPS_A7_HOST_NETNS=$host_netns"
    timeout --verbose --kill-after=5s 90s unshare --net -- python3)

printf '\n== Live IDS in a fresh network namespace ==\n'
"${in_netns[@]}" tests/check_live_process.py \
    "$network_inputs/miniips" "$fixtures" "$network_inputs/a5-demo.json" --check-ai

printf '\n== Inline NFQUEUE in a fresh network namespace ==\n'
"${in_netns[@]}" tests/check_inline_process.py \
    "$network_inputs/miniips" "$network_inputs/a7-demo.json" "$nft_path" --check-ai
