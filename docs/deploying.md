# Deploying and rules

Choose **Deploy something**, or ask in the Agent tab or Telegram. Give a GitHub repository, an image or a compose file. DenOps makes a plan and shows the exact image, limits, ports, storage, backup, and how it will prove the service works.

1. **Check** the plan again on the host: policy, ports, disk space, ownership.
2. **Try** it in the sandbox, if another host has that role.
3. **Back up** the service's data (updates only).
4. **Download** the exact image and **start** it.
5. **Prove** it from the DenOps server over the network, three times in a row.
6. If that fails, **put back** the previous version, or take the new service down.

An approval works once, for that exact plan and host, for 10 minutes. Removing something or replacing data needs you to confirm it's you.

## What it refuses

Host networking, privileged mode, extra capabilities, devices, the Docker socket, folders outside the service's own, images without an exact digest, and ports outside its range. The host enforces this itself, so a mistake in the core can't get around it.

## Rules

Off by default, per host, under **Agent**:

- **Fix what breaks**: start or restart a service that stopped working, also one DenOps didn't install, where you [let it](connections.md#let-it-switch-things-on-and-off). It leaves crash loops alone, because restarting doesn't help those.
- **Restart what DenOps installed** when its check fails, with a daily limit and a pause between tries.
- **Roll out your own passing builds** of services DenOps installed from your repositories.
- **Install approved suggestions**, only from catalogue entries you ticked.

**Stop everything** is on every screen. Each host also remembers it, so nothing changes until you resume, even after a restart. Rolling back stays possible.

## Ongoing jobs

Some jobs take days. DenOps does a bit, then asks you, with buttons, in Telegram and in the app.

- **“Slowly turn stuff off on arcane, one a day”** goes through a machine and asks about one service a day, the quietest first. It leaves DNS, proxies, VPNs and databases alone unless you name them.
- **“Phase out the old wiki”** turns it off, keeps everything for a week, then asks whether to remove it.
- **“Every Sunday evening, ask me to swap the backup disk”** or **“Every morning, tell me what's broken”** does just that.

If you don't answer, nothing happens. Say “What are you working on?” to see or end these jobs.

DenOps never powers a machine on or off, never restarts a host, and never wakes anything during a planned sleep. Removing containers always needs you to confirm it's you in the app, and their volumes are kept.
