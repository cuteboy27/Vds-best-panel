#!/usr/bin/env bash
# Hero Cloud VPS Panel - installer
#
# Panel (run once on the main server, as root):
#   bash <(curl -fsSL https://raw.githubusercontent.com/cuteboy27/Vds-best-panel/main/install.sh)
#
# Or copy install.sh and hero_panel.py to the server and run:  sudo bash install.sh
#
# Node (the panel shows the token under Nodes):
#   sudo bash install.sh --agent --panel http://PANEL_IP:6767 --token TOKEN
#
# Other port:  sudo bash install.sh --port 8080
#
# Supported: Ubuntu 22.04/24.04, Debian 11/12, AlmaLinux 9, Rocky Linux 9
set -Eeuo pipefail

RAW_BASE="${HERO_RAW_BASE:-https://raw.githubusercontent.com/cuteboy27/Vds-best-panel/main}"

die() { echo "ERROR: $*" >&2; exit 1; }

# older commands started with the word "panel" or "agent"
ARGS=()
case "${1:-}" in
  panel) shift ;;
  agent) shift; ARGS+=(--agent) ;;
esac
ARGS+=("$@")

[[ $EUID -eq 0 || "${HERO_DRY_RUN:-}" == 1 ]] || die "run this as root (put sudo in front)"

if ! command -v python3 >/dev/null || ! command -v curl >/dev/null; then
  echo "Installing python3 and curl..."
  if command -v apt-get >/dev/null; then
    apt-get update -y && DEBIAN_FRONTEND=noninteractive apt-get install -y python3 curl ca-certificates
  elif command -v dnf >/dev/null; then
    dnf install -y python3 curl ca-certificates
  else
    die "no apt or dnf found"
  fi
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# use the hero_panel.py that sits next to this script, otherwise download it
HERE=""
if [[ -f "${BASH_SOURCE[0]:-}" ]]; then HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; fi
if [[ -n "$HERE" && -f "$HERE/hero_panel.py" ]]; then
  echo "Using $HERE/hero_panel.py"
  cp "$HERE/hero_panel.py" "$TMP/hero_panel.py"
else
  echo "Downloading the panel..."
  curl -fsSL --retry 3 "$RAW_BASE/hero_panel.py" -o "$TMP/hero_panel.py" || die "could not download $RAW_BASE/hero_panel.py"
fi
python3 -c 'import ast,sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())' "$TMP/hero_panel.py" \
  || die "hero_panel.py is incomplete or damaged"
echo "Panel version: $(python3 "$TMP/hero_panel.py" version 2>/dev/null || echo unknown)"

# when the script is piped into bash, still ask the questions on the terminal
if [[ ! -t 0 ]] && { : </dev/tty; } 2>/dev/null; then
  python3 "$TMP/hero_panel.py" install "${ARGS[@]}" </dev/tty
else
  python3 "$TMP/hero_panel.py" install "${ARGS[@]}"
fi
