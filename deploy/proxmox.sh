#!/usr/bin/env bash
# Make a small unprivileged container for DenOps on a Proxmox host and install it there. Run on the Proxmox host as root.
#   ADDRESS=192.0.2.10/24 GATEWAY=192.0.2.1 bash proxmox.sh
set -euo pipefail
: "${ADDRESS:?Set ADDRESS, such as 192.0.2.10/24}" "${GATEWAY:?Set GATEWAY, such as 192.0.2.1}"
ID=${ID:-$(pvesh get /cluster/nextid)}
STORAGE=${STORAGE:-local-lvm}
BRIDGE=${BRIDGE:-vmbr0}
ip=${ADDRESS%/*}
if ping -c1 -W1 "$ip" >/dev/null 2>&1; then echo "$ip is already in use."; exit 1; fi
tpl=${TEMPLATE:-$(pveam list local | awk '/debian-13-standard/{print $1}' | tail -1)}
if [[ -z $tpl ]]; then
  pveam update >/dev/null; name=$(pveam available --section system | awk '/debian-13-standard/{print $2}' | tail -1)
  pveam download local "$name"; tpl="local:vztmpl/$name"
fi
pct create "$ID" "$tpl" --hostname "${NAME:-denops}" --cores 2 --memory "${MEMORY:-2048}" --swap 512 --rootfs "$STORAGE:${DISK:-16}" \
  --net0 "name=eth0,bridge=$BRIDGE,ip=$ADDRESS,gw=$GATEWAY,firewall=1" --unprivileged 1 --features nesting=1,keyctl=1 --onboot 1 \
  --description 'DenOps: watches the lab and deploys what you approve. Recovery: pct enter, then `denops`.' >/dev/null
pct start "$ID"
for _ in $(seq 1 30); do pct exec "$ID" -- getent hosts github.com >/dev/null 2>&1 && break; sleep 2; done
pct exec "$ID" -- bash -c "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -yqq curl ca-certificates >/dev/null"
pct exec "$ID" -- env PUBLIC_URL="${PUBLIC_URL:-https://$ip}" AGENT_EXCLUDE="${AGENT_EXCLUDE:-}" DENOPS_VERSION="${DENOPS_VERSION:-}" TLS_HOSTS="${TLS_HOSTS:-}" \
  bash -c "curl -fsSL https://raw.githubusercontent.com/palermostest25/DenOps/main/deploy/install.sh | bash"
echo "Container $ID is ready."
