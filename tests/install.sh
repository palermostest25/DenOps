#!/usr/bin/env bash
# Installs the images built from this checkout on this machine's Docker, then runs every live check, an update that
# fails and goes back, a backup and a restore. For a disposable machine such as a CI runner: needs root.
set -euo pipefail
cd "$(dirname "$0")/.."
H=/opt/denops; ip=$(ip -4 route get 1.1.1.1 | sed -nE 's/.* src ([0-9.]+).*/\1/p')
trap 'docker logs --tail 60 denops 2>&1; docker logs --tail 40 denops-executor 2>&1' ERR
build() { docker build -q --target core --build-arg VERSION="$1" -t ghcr.io/palermostest25/denops:"$1" . >/dev/null; docker build -q --target executor --build-arg VERSION="$1" -t ghcr.io/palermostest25/denops-executor:"$1" . >/dev/null; }
build 0.0.1; build 0.0.2
printf 'FROM ghcr.io/palermostest25/denops:0.0.2\nENV DENOPS_VERSION=0.0.3\nCMD ["python","-c","import time; time.sleep(9999)"]\n' | docker build -q -t ghcr.io/palermostest25/denops:0.0.3 - >/dev/null
docker tag ghcr.io/palermostest25/denops-executor:0.0.2 ghcr.io/palermostest25/denops-executor:0.0.3

# The installer and updater fetch from GitHub; here they get this checkout instead.
mkdir -p /tmp/stub; cat >/tmp/stub/curl <<'S'
#!/usr/bin/env bash
for a in "$@"; do case $a in *raw.githubusercontent.com*/deploy/*) f=${a#*/deploy/};; esac; done
if [[ -n ${f:-} ]]; then out=; while (($#)); do [[ $1 == -o ]] && out=$2; shift; done; cat "$SOURCE/deploy/$f" >"${out:-/dev/stdout}"; else exec /usr/bin/curl "$@"; fi
S
cat >/tmp/stub/docker <<'S'
#!/usr/bin/env bash
for a in "$@"; do [[ $a == pull ]] && exit 0; done
exec /usr/bin/docker "$@"
S
chmod +x /tmp/stub/*; export PATH=/tmp/stub:$PATH SOURCE=$PWD
DENOPS_VERSION=0.0.1 PUBLIC_URL="https://$ip:8443" bash deploy/install.sh
export DENOPS_PASSWORD; DENOPS_PASSWORD=$(denops password)
[[ $(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' denops denops-executor | sort -u) == unless-stopped ]]
docker exec denops python -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)'
if docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' denops | grep docker.sock; then exit 1; fi
[[ $(docker inspect -f '{{.Config.User}}' denops) == denops ]]
python -m tests.live "https://$ip:8443" --ca $H/data/tls/ca.crt --shell 'bash -c'

echo '--- health check fails when DenOps is down'
docker stop denops >/dev/null; if denops health 2>/dev/null; then echo 'health passed while stopped'; exit 1; else echo 'health check failed, as it should'; fi; docker start denops >/dev/null
for _ in $(seq 30); do denops health 2>/dev/null && break; sleep 2; done; denops health
echo '--- update, a bad update, rollback'
denops update 0.0.2; denops health | grep '"version":"0.0.2"'
if denops update 0.0.3; then exit 1; fi; denops health | grep '"version":"0.0.2"'
denops rollback; denops health | grep '"version":"0.0.1"'
echo '--- backup and restore'
before=$(docker exec denops python -c "import sqlite3; print(sqlite3.connect('/data/denops.sqlite3').execute('SELECT COUNT(*) FROM audit').fetchone()[0])")
f=$(denops backup); docker stop denops >/dev/null
n=$(ls $H/backups | wc -l); if denops backup; then echo 'a backup without a database passed'; exit 1; fi; if denops update 0.0.2; then exit 1; fi; [[ $(ls $H/backups | wc -l) == "$n" ]]
rm -rf $H/data/denops.sqlite3* $H/data/.runtime.json; denops restore "$f"
after=$(docker exec denops python -c "import sqlite3; print(sqlite3.connect('/data/denops.sqlite3').execute('SELECT COUNT(*) FROM audit').fetchone()[0])")
[[ $after -ge $before && $(denops password) == "$DENOPS_PASSWORD" ]]; echo "audit entries before $before, after $after; same password"
echo 'Installation checks passed.'
