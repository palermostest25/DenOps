"""Background work. Each loop is independent: one failing never stops the others."""
import asyncio
import json
import time
import traceback
from urllib.parse import urlparse
from . import collect, config as c, db as d, doctor, engine, github, notify, ops, probe, projects, telegram
from .net import client
from .security import redact, secret

beat = {}
born = time.time()
errors = {}
jobs = set()
switch_at = 0


async def every(name, seconds, fn, patience=900):
    while True:
        wait = seconds
        try:
            async with asyncio.timeout(patience):
                await fn()
            errors.pop(name, None)
            beat[name] = time.time()
        except asyncio.CancelledError:
            raise
        except Exception as e:
            text = redact(f'{type(e).__name__}: {e}')[:200]
            if errors.get(name) != text:
                print(f'[{name}] {text}\n' + redact(traceback.format_exc(limit=-3)), flush=True)
            errors[name] = text
            wait = max(seconds, 15)
        await asyncio.sleep(wait)


async def collector(name, fn, interval, memo):
    async def once():
        async with asyncio.timeout(120):
            await collect.run(name, fn, interval, memo)
    await every('collect:' + name, interval, once)


async def github_once(memo):
    now = time.time()
    try:
        n, state, error = len(await github.sync(memo)), 'ok', ''
    except collect.Missing as e:
        n, state, error = 0, 'missing', str(e)
    except Exception as e:
        n, state, error = 0, 'error', redact(str(e))[:200]
    with d.connect(True) as db:
        db.execute("INSERT INTO collectors(name,last_try,last_ok,error,state,interval,assets) VALUES('github',?,?,?,?,180,?) ON CONFLICT(name) DO UPDATE SET last_try=excluded.last_try,last_ok=COALESCE(excluded.last_ok,last_ok),error=excluded.error,state=excluded.state,assets=excluded.assets",
                   (now, now if state == 'ok' else None, error, state, n))


async def think():
    engine.evaluate()
    engine.announce()


async def run_jobs():
    for jid in await ops.work():
        async def one(jid=jid):
            try:
                await ops.execute(jid)
            except Exception as e:
                ops.mark(jid, 'DenOps hit an internal error: ' + redact(f'{type(e).__name__}: {e}')[:200], 'error', state='needs-you', finished_at=time.time())
        t = asyncio.create_task(one())
        jobs.add(t)
        t.add_done_callback(jobs.discard)


async def dead_man():
    """Tell an outside observer we are alive. If the whole rack goes, its silence is the alert.

    A ping address (healthchecks.io style) is simply visited. An ntfy topic instead holds one scheduled "gone silent"
    message that is pushed back every few minutes, and back to the planned wake time when the rack is about to sleep.
    """
    global switch_at
    with d.connect() as db:
        url = secret(db, 'heartbeat-url')
        seen = (d.get(db, 'sleep') or {}).get('status') or {}
    if not url or not healthy():
        return
    now = time.time()
    if 'ntfy' not in (urlparse(url).hostname or ''):
        async with client() as http:
            (await http.get(url)).raise_for_status()
        return
    if now - switch_at < 540:                      # ntfy.sh allows 250 messages a day; this uses 160
        return
    due, down, up = now + 1500, engine._stamp(seen.get('next_shutdown')), engine._stamp(seen.get('next_start'))
    if seen.get('armed') and seen.get('schedule_armed') and down and up and down - 1500 < now < up:
        due = up + 1500
    async with client() as http:
        r = await http.post(url.rstrip('/') + '/denops-silent', content='No sign of life from DenOps. The whole rack may be off, or the internet may be down at home.'.encode(),
                            headers={'Title': 'DenOps has gone silent', 'Priority': '5', 'Tags': 'rotating_light', 'At': str(int(min(due, now + 2.9 * 86400)))})
        r.raise_for_status()
    switch_at = now


async def digest():
    import datetime
    from zoneinfo import ZoneInfo
    now = datetime.datetime.now(ZoneInfo(c.TZ))
    with d.connect(True) as db:
        if not d.get(db, 'digest') or now.hour != d.get(db, 'digest_hour'):
            return
        new, still = engine.digest(db, time.time())
        text = f"{len(new)} problem{'s' if len(new) != 1 else ''} in the last day, {len(still)} still open." + ''.join('\n• ' + r['title'] for r in still[:8])
        notify.queue(db, f'digest:{now:%Y-%m-%d}', {'title': 'Good morning from DenOps', 'text': text, 'link': '#overview', 'severity': 'ok'})


async def housekeeping():
    cut = time.time() - 90 * 86400
    with d.connect(True) as db:
        db.execute("DELETE FROM timeline WHERE at<? AND kind='asset'", (cut,))
        db.execute("DELETE FROM outbox WHERE sent_at<? AND key!='baseline|log' AND key NOT IN (SELECT 'inc:'||id||':open:'||episode||'|log' FROM incidents WHERE state='open')", (cut,))
        db.execute('DELETE FROM approvals WHERE expires_at<?', (time.time() - 86400,))
        db.execute('DELETE FROM pairings WHERE expires_at<?', (time.time() - 3600,))
        db.execute('DELETE FROM chat WHERE at<?', (cut,))
        db.execute("DELETE FROM questions WHERE state!='open' AND asked_at<?", (cut,))
        db.execute('DELETE FROM diagnoses WHERE at<?', (cut,))
    backup()


def backup(keep=14):
    """A consistent daily copy next to the live database; the LXC backup and off-host copy take it from there."""
    import datetime
    import os
    import sqlite3
    folder = c.DATA / 'backups'
    folder.mkdir(exist_ok=True)
    target = folder / f'denops-{datetime.datetime.now(datetime.timezone.utc):%Y%m%d}.sqlite3'
    if not target.exists():
        tmp = target.with_suffix('.tmp')
        with sqlite3.connect(str(c.DB)) as a, sqlite3.connect(str(tmp)) as b:
            a.backup(b)
        os.chmod(tmp, 0o600)
        os.replace(tmp, target)
    for old in sorted(folder.glob('denops-*.sqlite3'))[:-keep]:
        old.unlink()
    return target


def healthy(now=None):
    now = now or time.time()
    return now - beat.get('rules', 0) < 180 and now - beat.get('probes', 0) < 300


def starting(now=None):
    """The first round of checks has not finished yet."""
    return not beat.get('probes') and (now or time.time()) - born < 300


async def start():
    ops.recover()
    memo = {}
    tasks = [collector(n, fn, s, memo) for n, (fn, s) in collect.registry().items()]
    tasks += [every('github', 180, lambda: github_once(memo), 1500), every('probes', 5, probe.sweep, 300), every('rules', 15, think), every('jobs', 2, run_jobs), every('outbox', 4, notify.flush),
              every('telegram', 1, telegram.poll), every('telegram-progress', 3, telegram.progress), every('autopilot', 30, lambda: ops.autopilot(memo)), every('heartbeat', 60, dead_man), every('projects', 30, projects.tick), every('explain', 8, doctor.explain),
              every('digest', 300, digest), every('housekeeping', 21600, housekeeping)]
    return [asyncio.create_task(t) for t in tasks]
