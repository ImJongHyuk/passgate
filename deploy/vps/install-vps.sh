#!/usr/bin/env bash
# Production installer for passgate-server on an external Linux VPS (Ubuntu/Debian, ARM64 or x86_64).
# Zero inbound ports to your internal workstations: workstations connect outbound over HTTPS only.
#
# Usage:
#   sudo ./install-vps.sh <domain> [binary_path]
#   sudo ENABLE_REGISTER=1 ./install-vps.sh <domain> [binary_path]
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo" >&2; exit 1; }

DOMAIN="${1:-}"
BIN_SRC="${2:-./passgate-server}"
[ -n "$DOMAIN" ] || { echo "Usage: sudo $0 <domain> [passgate-server-binary]" >&2; exit 2; }
[ -x "$BIN_SRC" ] || { echo "Binary not found or not executable: $BIN_SRC" >&2; exit 2; }

if ! id passgate >/dev/null 2>&1; then
  useradd -r -s /usr/sbin/nologin -d /var/lib/passgate -m passgate
fi

install -m 755 "$BIN_SRC" /usr/local/bin/passgate-server
install -d -m 750 -o root -g passgate /etc/passgate
install -d -m 700 -o passgate -g passgate /var/lib/passgate

if [ ! -f /etc/passgate/secrets.env ]; then
  install -m 600 -o passgate -g passgate /dev/null /etc/passgate/secrets.env
fi
# Without a fixed root key the server makes a new one at every start, and every
# lease issued before a restart stops working. Write one once; never print it.
if ! grep -qE '^[[:space:]]*PASSGATE_ROOT_KEY_HEX=[0-9A-Fa-f]{64}' /etc/passgate/secrets.env; then
  ( umask 077; printf 'PASSGATE_ROOT_KEY_HEX=%s\n' "$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')" >> /etc/passgate/secrets.env )
  echo "Generated PASSGATE_ROOT_KEY_HEX in /etc/passgate/secrets.env"
fi

REG_LINE=""
if [ "${ENABLE_REGISTER:-0}" = "1" ]; then
  REG_LINE="  --enable-register \\"
fi

{
cat <<SYSUNIT
[Unit]
Description=passgate PQC + Passkey Macaroon lease proxy (external VPS)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=passgate
Group=passgate
UMask=0007
RuntimeDirectory=passgate
RuntimeDirectoryMode=0750
EnvironmentFile=/etc/passgate/secrets.env
ExecStart=/usr/local/bin/passgate-server \\
  --listen 127.0.0.1:8787 \\
  --public-listen 127.0.0.1:8788 \\
SYSUNIT
[ -n "$REG_LINE" ] && printf '%s\n' "$REG_LINE"
cat <<SYSUNIT
  --unix-socket /run/passgate/passgate.sock \\
  --public-base-url https://${DOMAIN} \\
  --rp-id ${DOMAIN} \\
  --devices-file /etc/passgate/devices.json \\
  --upstreams-file /etc/passgate/upstreams.json \\
  --state-file /var/lib/passgate/state.json
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/passgate /run/passgate
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
SYSUNIT
} > /etc/systemd/system/passgate-server.service

if command -v caddy >/dev/null 2>&1 && [ -f "$(dirname "$0")/Caddyfile.example" ]; then
  sed "s/passgate\.example\.com/${DOMAIN}/g" "$(dirname "$0")/Caddyfile.example" > /etc/caddy/Caddyfile
  caddy validate --config /etc/caddy/Caddyfile
  systemctl enable --now caddy
  systemctl reload caddy
fi

if command -v ufw >/dev/null 2>&1; then
  ufw allow 22/tcp >/dev/null || true
  ufw allow 80/tcp >/dev/null || true
  ufw allow 443/tcp >/dev/null || true
  echo "UFW rules ensured (22, 80, 443). Enable with: ufw enable"
fi

systemctl daemon-reload
if [ -s /etc/passgate/secrets.env ] && [ -s /etc/passgate/devices.json ] && [ -s /etc/passgate/upstreams.json ]; then
  systemctl enable --now passgate-server.service
  systemctl restart passgate-server.service
  sleep 1
  systemctl is-active passgate-server.service
  curl -fsS http://127.0.0.1:8787/healthz; echo ""
else
  echo "Installed unit. Next:"
  echo "  1) Place /etc/passgate/devices.json and /etc/passgate/upstreams.json (0640 root:passgate)"
  echo "  2) Populate /etc/passgate/secrets.env (0600 passgate:passgate): upstream keys, PASSGATE_ADMIN_TOKEN,"
  echo "     and PASSGATE_MAX_LEASE_TTL_SECS if leases may outlast the 86400 s default"
  echo "  3) Register owner Passkey once: sudo ENABLE_REGISTER=1 $0 ${DOMAIN} /usr/local/bin/passgate-server"
  echo "  4) Disable registration: sudo $0 ${DOMAIN} /usr/local/bin/passgate-server"
fi
