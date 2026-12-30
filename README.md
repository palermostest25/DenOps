# DenOps

DenOps watches a homelab, tells you what is broken and why, and deploys what you approve. It runs on your own network, with a web app, an iPhone app, an Android app and an optional Telegram bot.

![Overview on a computer](docs/images/desktop.webp)
![Overview, incident and deployment on a phone](docs/images/phone.webp)

- **Green is earned.** A running container counts as "not proven" until something checks that it answers. Old information is shown as out of sight, never as fine.
- **One problem, one alert.** A dead host is one incident listing what it took down. You hear when it starts, if it gets clearly worse, and when it recovers. Planned sleep and maintenance stay quiet.
- **Builds you can trace.** DenOps matches what is running to the commit, checks and release on GitHub.
- **Deployments you can undo.** Every change is a plan you read first, pinned to an exact image. It is checked over the network, and put back if it fails.
- **Rules, not a robot with root.** Automation is off until you switch on a rule for a host. AI is optional, sees only your sentence and service names, and can never approve or run anything.

## What it is

Two containers. The **core** has the web app, checks, rules and history, and never touches Docker. An **executor** runs beside each Docker host you want to deploy to. It accepts eight typed actions, each signed for one exact change, and refuses anything it did not install itself.

## Host and address

Any Debian or Ubuntu machine, or a small Proxmox container (2 cores, 2 GB). On the Proxmox host:

```sh
curl -fsSLO https://raw.githubusercontent.com/palermostest25/DenOps/main/deploy/proxmox.sh
ADDRESS=192.0.2.10/24 GATEWAY=192.0.2.1 STORAGE=local-lvm bash proxmox.sh
```

On an existing server:

```sh
curl -fsSL https://raw.githubusercontent.com/palermostest25/DenOps/main/deploy/install.sh | PUBLIC_URL=https://192.0.2.10:8443 bash
```

Then open the address it prints and sign in with the password from `denops password`.

1. Edit `/opt/denops/lab/lab.yaml` to say what to watch. [The example](deploy/lab.example/lab.yaml) explains every option.
2. Add access under **Settings → Connections**. [What each one needs](docs/connections.md).
3. Add your phone under **Settings → Phones and browsers**. [Phone apps](docs/apps.md).
4. Set an **outside observer**, so something tells you if DenOps or the whole rack goes dark. [Why and how](docs/recovery.md#if-denops-itself-disappears).

DenOps makes its own private certificate. The phone apps trust it when you pair. In a browser, install `https://your-address/ca.crt` once to remove the warning and allow notifications. That certificate can only vouch for your DenOps address.

## Ports

| Port | Where | For |
| --- | --- | --- |
| The port in `PUBLIC_URL` (8443) | DenOps server | Web app, phone apps, `/healthz` |
| 8788 | Other Docker hosts with an executor | Orders from the core only |
| 18000–18999 | Hosts with an executor | Services DenOps installs |

DenOps is for your local network. It opens nothing to the internet. Telegram works by outgoing connections only.

## Start, stop and upgrade

```sh
denops status              # what runs, and the health check
denops update              # back up, update, check, and go back by itself if it fails
denops rollback            # return to the previous version
denops auto-update off     # nightly updates are on by default
denops restart
cd /opt/denops && docker compose down      # stop
cd /opt/denops && docker compose up -d     # start
```

Both containers restart after a crash or reboot. A job that was interrupted continues where it stopped, once.

## Data location

Everything is in `/opt/denops`: `data` (database, keys, certificate), `lab` (your configuration), `stacks` (services installed on this host), `executor` (its state and service backups) and `backups`. `data/.runtime.json` holds the keys that decrypt saved tokens. Keep it private.

## Backup and restore

`denops backup` writes one private file with the database, keys and configuration to `/opt/denops/backups`. It also runs every night and keeps 14. Copy them to another machine, or back up the whole container.

```sh
denops backup
denops restore /opt/denops/backups/denops-20260101T000000Z.tar.gz
```

A restore keeps the replaced data next to the new one. To move to a new server, install DenOps there and restore the file.

## Healthcheck

```sh
curl -fsS --cacert DenOps.crt https://192.0.2.10:8443/healthz
```

Returns 200 with `"status":"ok"` only while the checks and rules are really running, and 503 when they have stalled.

## Dependencies

Docker with Compose, and the network. No other service has to be up first: anything DenOps can't reach is shown as out of sight.

## More

[Connections](docs/connections.md) · [Telegram](docs/telegram.md) · [Phone apps](docs/apps.md) · [Deploying and rules](docs/deploying.md) · [Security](docs/security.md) · [Recovery](docs/recovery.md)

To look around without a lab: `pip install -r requirements-dev.txt && python -m tests.demo`. Tests: `python -m pytest`. To prove a real installation with a disposable canary: `python -m tests.live --help`.
