#!/usr/bin/env bash
# Install DenOps on this Debian or Ubuntu server:  curl -fsSL .../deploy/install.sh | PUBLIC_URL=https://192.0.2.10:8443 bash
# Safe to run again: it keeps your data, keys, lab.yaml and settings.
set -euo pipefail
REPO=${DENOPS_REPO:-palermostest25/DenOps}
H=/opt/denops
[[ $(id -u) == 0 ]] || { echo 'Run this as root.'; exit 1; }
ip=$(ip -4 route get 1.1.1.1 | sed -nE 's/.* src ([0-9.]+).*/\1/p')
command -v curl >/dev/null || { apt-get update -qq; apt-get install -yqq curl ca-certificates; }
if ! docker compose version >/dev/null 2>&1; then curl -fsSL https://get.docker.com | sh; fi
systemctl enable --now docker >/dev/null 2>&1
version=${DENOPS_VERSION:-$(curl -fsS "https://api.github.com/repos/$REPO/releases/latest" | sed -nE 's/.*"tag_name": *"v?([^"]+)".*/\1/p' | head -1)}
raw="https://raw.githubusercontent.com/$REPO/v$version/deploy"
mkdir -p $H/{data,lab,stacks,executor,join,backups}
chmod 700 $H/data $H/join $H/backups $H/executor
chown 10001 $H/data
[[ -f $H/.env ]] || {
  url=${PUBLIC_URL:-https://$ip:8443}
  p=$(sed -nE 's#https://[^:/]+:([0-9]+).*#\1#p' <<<"$url")
  printf 'PUBLIC_URL=%s\nDENOPS_PORT=%s\nTLS_HOSTS=%s\nTZ=%s\nDENOPS_TAG=%s\nAGENT_EXCLUDE=%s\n' "$url" "${p:-443}" "${TLS_HOSTS:-}" "${TZ:-Australia/Perth}" "$version" "${AGENT_EXCLUDE:-}" >$H/.env
  chmod 600 $H/.env
}
curl -fsSL "$raw/compose.yaml" -o $H/compose.yaml
curl -fsSL "$raw/denops" -o /usr/local/bin/denops && chmod 755 /usr/local/bin/denops
[[ -f $H/lab/lab.yaml ]] || curl -fsSL "$raw/lab.example/lab.yaml" | sed "s/address: 192.0.2.10, role: sandbox/address: $ip, role: sandbox/; /app:photos/d; /net:router/d" >$H/lab/lab.yaml
cat >/etc/systemd/system/denops-update.service <<'U'
[Unit]
Description=Update DenOps, going back if the new version is not healthy
After=docker.service network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/bin/denops update --auto
U
cat >/etc/systemd/system/denops-update.timer <<'U'
[Unit]
Description=Nightly DenOps update
[Timer]
OnCalendar=*-*-* 04:20
RandomizedDelaySec=20m
Persistent=true
[Install]
WantedBy=timers.target
U
cat >/etc/systemd/system/denops-backup.service <<'U'
[Unit]
Description=Back up DenOps
After=docker.service
[Service]
Type=oneshot
ExecStart=/usr/local/bin/denops backup
U
sed 's/Nightly DenOps update/Nightly DenOps backup/; s/04:20/00:20/' /etc/systemd/system/denops-update.timer >/etc/systemd/system/denops-backup.timer
systemctl daemon-reload
cd $H
docker compose --env-file .env pull -q
docker compose --env-file .env up -d core
for _ in $(seq 1 40); do curl -fsSk --max-time 5 "https://127.0.0.1:$(sed -n 's/^DENOPS_PORT=//p' .env)/healthz" >/dev/null 2>&1 && break; sleep 3; done
[[ -f join/join.json ]] || { (umask 077; docker exec denops python -m app.enroll local >join/join.new); mv join/join.new join/join.json; }
docker compose --env-file .env up -d
systemctl enable --now denops-update.timer denops-backup.timer >/dev/null 2>&1
echo
/usr/local/bin/denops status
echo "Open $(sed -n 's/^PUBLIC_URL=//p' .env)  Password: denops password"
