# Recovery

| What happened | What to do |
| --- | --- |
| DenOps does not open | On its server: `denops status`, then `denops logs`, then `denops restart` |
| A bad update | It goes back by itself. By hand: `denops rollback` |
| Lost or damaged data | `denops restore /opt/denops/backups/FILE` |
| A new server | Install DenOps, then `denops restore FILE` with a copied backup |
| Forgotten password | `denops password` on the server |
| Lost phone | **Settings → Phones and browsers → Remove** |
| A bad deployment | **Manage → Go back to the previous version**, or on the host: `cd /opt/denops/stacks/NAME && docker compose up -d` after copying the wanted file from `.releases` to `compose.yaml` |
| Stop all changes now | **Stop everything** in the app, `/pause` in Telegram, or `touch /opt/denops/executor/STOP` on the host |
| Remove DenOps | `cd /opt/denops && docker compose down`. Services it installed keep running |

## If DenOps itself disappears

DenOps can't report its own power cut. Something outside your home has to notice, so set **Settings → Connections → Outside observer** to one of these:

- **healthchecks.io** (free): make a check with a period of 1 minute and a grace time you like, choose how it should alert you, and paste its ping address. If your rack sleeps on a schedule, set the check's schedule or grace to cover it.
- **An ntfy topic**: paste a private `https://ntfy.sh/...` address that you follow on your phone. DenOps keeps a "gone silent" message scheduled about 25 minutes ahead and keeps pushing it back. If DenOps dies, the message arrives. It is moved past planned sleep automatically.

To watch from another always-on machine, run [observer.py](../deploy/observer.py) there. It needs only Python.
