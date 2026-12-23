#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run this setup script as root inside the configured WSL distro." >&2
  exit 2
fi

if ! command -v bwrap >/dev/null || ! command -v nft >/dev/null || ! command -v runuser >/dev/null || ! command -v prlimit >/dev/null; then
  apt-get install -y bubblewrap nftables util-linux
fi

if ! getent passwd leon-sandbox >/dev/null; then
  useradd --system --user-group --no-create-home --home-dir /nonexistent \
    --shell /usr/sbin/nologin leon-sandbox
fi

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
install -d -o root -g root -m 0755 /usr/local/libexec
install -o root -g root -m 0755 \
  "$script_dir/wsl_sandbox_runner.py" \
  /usr/local/libexec/leon-framework-sandbox-runner
install -o root -g root -m 0644 \
  "$script_dir/bwrap_mounts.py" \
  /usr/local/libexec/bwrap_mounts.py
install -o root -g root -m 0644 \
  "$script_dir/sandbox_limits.py" \
  /usr/local/libexec/sandbox_limits.py
python3 /usr/local/libexec/leon-framework-sandbox-runner --provision

echo "Kali WSL sandbox provisioned. Its network allowlist is empty until configured by the framework."
