# Connections

Save each token in the app under **Settings → Connections**. It is encrypted, can be replaced or removed, and is never shown again. Addresses and certificates go in `lab.yaml`. Give DenOps its own accounts, not your personal ones.

| Connection | Smallest access that works | What you get |
| --- | --- | --- |
| GitHub | Fine-grained token, your repositories, read-only **Contents**, **Actions**, **Metadata** | Builds, releases, and whether the running app is the latest passing build |
| Proxmox | A user with only **PVEAuditor** on `/`, and a token for it, saved as `user@pve!name=secret` | Guests, storage, backup jobs |
| TrueNAS | A user with only **Read-only Administrator**, and an API key for it | Apps, pools, snapshots, replication, alerts |
| RackPilot | A service token (Cooler → Service tokens). It could also change the cooler; DenOps only reads the schedule | Planned sleep is not reported as an outage |
| Telegram bot | A new bot nothing else uses. [Setup](telegram.md) | Alerts, questions, approvals |
| ntfy topic | A private topic, and a token if it needs one | Another way to get alerts |
| Outside observer | A check address outside your home. [Why](recovery.md#if-denops-itself-disappears) | Someone notices if DenOps goes silent |
| AI gateway | An OpenAI-compatible key, with `ai: {url, model}` in `lab.yaml` | Understands unusual phrasing |

Prometheus needs only its address in `lab.yaml`.

## Proxmox, on the host

```sh
pveum user add denops@pve --comment "DenOps, read-only"
pveum acl modify / --users denops@pve --roles PVEAuditor
pveum user token add denops@pve denops --privsep 0
```

## Self-signed certificates

Save the server's certificate next to `lab.yaml` and name it with `cert:`. DenOps then trusts exactly that certificate.

```sh
openssl s_client -connect 192.0.2.3:8006 </dev/null 2>/dev/null | openssl x509 > /opt/denops/lab/proxmox.pem
```

Compare its fingerprint with the one shown by the server itself before you trust it.

## Another Docker host

The executor needs the Docker socket, which is full control of that host. The executor limits itself to services DenOps installed, but only install it where you accept that.

```sh
denops enroll box > join.json      # on the DenOps server; the file is a secret
```

Copy it to `/opt/denops/join/join.json` on the other host (mode 600), start [executor.compose.yaml](../deploy/executor.compose.yaml), and add the host under `agents` in `lab.yaml`. It works as an Arcane project. Allow port 8788 from the DenOps server only.
