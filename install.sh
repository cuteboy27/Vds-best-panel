#!/usr/bin/env bash
# =============================================================================
#  Hero Cloud VPS Panel - installer
#
#  Panel server (run once on the main server):
#    bash <(curl -fsSL https://raw.githubusercontent.com/cuteboy27/Vds-best-panel/main/install.sh) panel
#    optional: --port 6767 --admin-user admin
#
#  Remote node (the panel gives you this exact command, with the token):
#    bash <(curl -fsSL https://raw.githubusercontent.com/cuteboy27/Vds-best-panel/main/install.sh) agent \
#         --panel http://PANEL_IP:6767 --token TOKEN
#
#  Supported: Ubuntu 22.04/24.04, Debian 11/12, AlmaLinux 9, Rocky Linux 9
# =============================================================================
set -Eeuo pipefail

RAW_BASE="${HERO_RAW_BASE:-https://raw.githubusercontent.com/cuteboy27/Vds-best-panel/main}"
APP_DIR=/opt/hero-cloud
DATA_DIR=/var/lib/hero-cloud
CONF_DIR=/etc/hero-cloud

MODE="${1:-panel}"
[[ $# -gt 0 ]] && shift
PORT=6767
ADMIN_USER=admin
PANEL_URL=""
TOKEN=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --port)       PORT="$2"; shift 2 ;;
    --admin-user) ADMIN_USER="$2"; shift 2 ;;
    --panel)      PANEL_URL="$2"; shift 2 ;;
    --token)      TOKEN="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

msg()  { echo -e "\033[1;38;5;208m==>\033[0m $*"; }
warn() { echo -e "\033[1;33mWARN:\033[0m $*" >&2; }
die()  { echo -e "\033[1;31mERROR:\033[0m $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root (sudo -i first)"
[[ -f /etc/os-release ]] || die "unsupported system (no /etc/os-release)"
# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}${ID_LIKE:-}" in
  *debian*|*ubuntu*)                          PM=apt ;;
  *rhel*|*fedora*|*centos*|*almalinux*|*rocky*) PM=dnf ;;
  *) die "unsupported OS: ${PRETTY_NAME:-unknown}" ;;
esac
msg "OS: ${PRETTY_NAME:-$ID}  |  mode: $MODE"

install_packages() {
  msg "Installing packages (KVM, LXC, Docker tools) - this takes a few minutes"
  if [[ $PM == apt ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y python3 curl ca-certificates gnupg xz-utils iproute2 \
      qemu-utils qemu-kvm libvirt-daemon-system libvirt-clients virtinst \
      cloud-image-utils lxc docker.io \
      || warn "some apt packages failed - check the output above"
  else
    dnf install -y epel-release || warn "epel-release not available"
    dnf install -y python3 curl ca-certificates gnupg2 xz qemu-img qemu-kvm \
      libvirt virt-install genisoimage lxc \
      || warn "some dnf packages failed - check the output above"
    dnf install -y docker || dnf install -y moby-engine \
      || warn "Docker not installed - BDS (Docker) VPS type will not work on this server"
  fi
}

enable_services() {
  msg "Starting services"
  systemctl enable --now libvirtd 2>/dev/null || systemctl enable --now virtqemud 2>/dev/null \
    || warn "libvirt did not start"
  virsh net-autostart default >/dev/null 2>&1 || true
  virsh net-start default >/dev/null 2>&1 || true
  systemctl enable --now lxc-net 2>/dev/null || true
  systemctl enable --now docker 2>/dev/null || true
}

install_core() {
  msg "Installing Hero Cloud core"
  mkdir -p "$APP_DIR" "$DATA_DIR" "$CONF_DIR"
  local self_dir=""
  if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    self_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  fi
  if [[ -n "$self_dir" && -f "$self_dir/hero_panel.py" ]]; then
    cp "$self_dir/hero_panel.py" "$APP_DIR/hero_panel.py"
  else
    curl -fsSL "$RAW_BASE/hero_panel.py" -o "$APP_DIR/hero_panel.py" \
      || die "cannot download hero_panel.py from $RAW_BASE"
  fi
  chmod 755 "$APP_DIR/hero_panel.py"
  python3 -m py_compile "$APP_DIR/hero_panel.py" || die "hero_panel.py failed to compile"
}

setup_panel() {
  if [[ ! -f "$CONF_DIR/admin.txt" ]]; then
    local pw
    pw="$(python3 -c 'import secrets,string;print("".join(secrets.choice(string.ascii_letters+string.digits) for _ in range(18)))')"
    HERO_DATA="$DATA_DIR" HERO_ADMIN_USER="$ADMIN_USER" HERO_ADMIN_PASS="$pw" \
      python3 "$APP_DIR/hero_panel.py" create-admin
    local ip
    ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    umask 077
    printf 'url: http://%s:%s\nuser: %s\npassword: %s\n' "${ip:-SERVER_IP}" "$PORT" "$ADMIN_USER" "$pw" \
      > "$CONF_DIR/admin.txt"
    NEW_ADMIN=1
  fi

  umask 022
  cat > "$CONF_DIR/panel.env" <<EOF
HERO_DATA=$DATA_DIR
HERO_INSTALL_URL=$RAW_BASE/install.sh
EOF

  cat > /etc/systemd/system/hero-cloud.service <<EOF
[Unit]
Description=Hero Cloud VPS Panel
After=network-online.target libvirtd.service docker.service
Wants=network-online.target

[Service]
EnvironmentFile=$CONF_DIR/panel.env
ExecStart=/usr/bin/python3 $APP_DIR/hero_panel.py serve --host 0.0.0.0 --port $PORT
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now hero-cloud

  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "^Status: active"; then
    ufw allow "$PORT"/tcp >/dev/null && msg "ufw: port $PORT opened"
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
    firewall-cmd --permanent --add-port="$PORT"/tcp >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1 \
      && msg "firewalld: port $PORT opened"
  fi
}

setup_agent() {
  [[ -n "$PANEL_URL" && -n "$TOKEN" ]] || die "agent mode needs --panel URL and --token TOKEN"
  umask 077
  cat > "$CONF_DIR/agent.env" <<EOF
HERO_DATA=$DATA_DIR
HERO_PANEL=$PANEL_URL
HERO_TOKEN=$TOKEN
EOF
  umask 022
  cat > /etc/systemd/system/hero-agent.service <<EOF
[Unit]
Description=Hero Cloud node agent
After=network-online.target libvirtd.service docker.service
Wants=network-online.target

[Service]
EnvironmentFile=$CONF_DIR/agent.env
ExecStart=/usr/bin/python3 $APP_DIR/hero_panel.py agent
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now hero-agent
}

case "$MODE" in
  panel)
    install_packages
    enable_services
    install_core
    setup_panel
    echo
    msg "Hero Cloud panel is running"
    if [[ -n "${NEW_ADMIN:-}" ]]; then
      cat "$CONF_DIR/admin.txt"
      echo "(saved in $CONF_DIR/admin.txt - change the password from Account after login)"
    else
      echo "Existing admin kept. Credentials are in $CONF_DIR/admin.txt"
    fi
    ;;
  agent)
    install_packages
    enable_services
    install_core
    setup_agent
    echo
    msg "Node agent is running - it will show as online in the panel within ~10 seconds"
    ;;
  *)
    die "mode must be 'panel' or 'agent'"
    ;;
esac
