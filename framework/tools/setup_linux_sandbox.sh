#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  setup_linux_sandbox.sh --check
  sudo setup_linux_sandbox.sh --install --user USER

--check reports required host commands without changing the system.
--install installs the root-owned helper and its restricted sudo rule. It does
not install packages. Install any reported prerequisites with your OS package
manager, then rerun this command. The sandbox egress allowlists start empty.
EOF
}

mode=""
app_user=""
while (($#)); do
  case "$1" in
    --check|--install)
      if [[ -n "$mode" ]]; then
        echo "Choose only one of --check or --install." >&2
        exit 2
      fi
      mode="$1"
      shift
      ;;
    --user)
      if (($# < 2)); then
        echo "--user requires a username." >&2
        exit 2
      fi
      app_user="$2"
      shift 2
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$mode" ]]; then
  usage >&2
  exit 2
fi
if [[ "$mode" == "--install" && -z "$app_user" ]]; then
  echo "--install requires --user so sandbox privileges are granted to the intended app user." >&2
  exit 2
fi

missing=()
for command in python3 bwrap nft runuser prlimit sudo visudo groupadd useradd usermod getent install mktemp; do
  if ! command -v "$command" >/dev/null 2>&1; then
    missing+=("$command")
  fi
done
if ((${#missing[@]})); then
  printf 'Missing Linux sandbox prerequisites: %s\n' "${missing[*]}" >&2
  echo "Install these with your distribution's package manager, then rerun setup." >&2
  exit 1
fi

if [[ "$mode" == "--check" ]]; then
  echo "Linux sandbox commands are present. Use --install --user USER to provision the isolated runner."
  exit 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run --install through sudo as root." >&2
  exit 2
fi
if [[ ! "$app_user" =~ ^[a-z_][a-z0-9_-]*\$?$ ]]; then
  echo "Invalid Linux username." >&2
  exit 2
fi
if ! id "$app_user" >/dev/null 2>&1; then
  echo "Application user '$app_user' does not exist." >&2
  exit 2
fi
if [[ "$(id -u "$app_user")" -lt 1000 ]]; then
  echo "The sandbox grant is intended for a regular, non-root application user." >&2
  exit 2
fi

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ "$(uname -s)" != "Linux" ]]; then
  echo "Native sandbox setup is supported only on Linux." >&2
  exit 2
fi

if ! getent group leon-framework >/dev/null; then
  groupadd --system leon-framework
fi
if ! getent passwd leon-sandbox >/dev/null; then
  useradd --system --user-group --no-create-home --home-dir /nonexistent \
    --shell /usr/sbin/nologin leon-sandbox
fi
usermod --append --groups leon-framework "$app_user"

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

sudoers_temp="$(mktemp /etc/sudoers.d/leon-framework-sandbox.XXXXXX)"
trap 'rm -f -- "$sudoers_temp"' EXIT
cat >"$sudoers_temp" <<'EOF'
%leon-framework ALL=(root) NOPASSWD: /usr/local/libexec/leon-framework-sandbox-runner ""
EOF
chmod 0440 "$sudoers_temp"
visudo -cf "$sudoers_temp"
install -o root -g root -m 0440 "$sudoers_temp" /etc/sudoers.d/leon-framework-sandbox
rm -f -- "$sudoers_temp"
trap - EXIT

/usr/bin/python3 -I /usr/local/libexec/leon-framework-sandbox-runner --provision
echo "Linux sandbox provisioned. Its network allowlists are empty."
echo "The application user must start a new login session to receive the leon-framework group membership."
