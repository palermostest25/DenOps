"""Rules. No AI here: status, incidents and alerts keep working when every model is down."""
import datetime
import json
import time
from zoneinfo import ZoneInfo
from . import config as c, db as d

BAD = ('down', 'warn')
RANK = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}
SETTLE = 600                 # after a planned wake, give the rack this long before judging it
BASELINE = 900               # first minutes after installation: one summary, not a storm


def ago(ts, now=None):
    if not ts:
        return 'never'
    s = max(0, (now or time.time()) - ts)
    for size, name in ((86400, 'day'), (3600, 'hour'), (60, 'minute')):
        if s >= size:
            n = int(s // size)
            return f"{n} {name}{'s' if n != 1 else ''} ago"
    return 'just now'


def local(ts, fmt='%a %-d %b %H:%M'):
    return datetime.datetime.fromtimestamp(ts, ZoneInfo(c.TZ)).strftime(fmt)


# ---------------------------------------------------------------- maintenance
def _stamp(v):
    if isinstance(v, (int, float)):
        return float(v) if v > 0 else None
    if isinstance(v, str) and v:
        try:
            return datetime.datetime.fromisoformat(v.replace('Z', '+00:00')).timestamp()
        except ValueError:
            return None
    return None


def sleeping(db, now):
    """RackPilot decides when the rack sleeps. DenOps only listens, including after losing contact mid-shutdown."""
    seen = d.get(db, 'sleep')
    if not seen:
        return None
    s, at = seen['status'], seen['at']
    down, up = _stamp(s.get('next_shutdown')), _stamp(s.get('next_start'))
    activity = s.get('activity')
    if activity in ('shutdown', 'asleep', 'startup') and now - at < 900:
        return {'shutdown': 'RackPilot is shutting the rack down.', 'asleep': 'The rack is asleep on RackPilot’s schedule.', 'startup': 'RackPilot is starting the rack.'}[activity]
    armed = s.get('armed') and s.get('schedule_armed')
    if armed and down and down - 60 <= now and now - at < 16 * 3600:
        wake = up if up and up > down else down + 10 * 3600
        if now < wake + SETTLE:
            return f'Planned sleep until {local(wake)}.'
    return None


def windows(db, now):
    return [dict(r) for r in db.execute('SELECT * FROM windows WHERE start<=? AND end>?', (now, now))]


# ---------------------------------------------------------------- status
def judge(a, attrs, probes, fresh, collector, now):
    """One asset on its own evidence -> (status, reason). Parents and windows are applied afterwards."""
    live = [p for p in probes if p['checked_at'] and now - p['checked_at'] < 300 or p['kind'] == 'tls' and p['checked_at']]
    main = [p for p in live if p['kind'] != 'tls']
    failing = [p for p in main if not p['ok'] and p['ever_ok']]
    passing = [p for p in main if p['ok']]
    never = [p for p in main if not p['ok'] and not p['ever_ok']]
    certs = [p for p in live if p['kind'] == 'tls' and not p['ok']]
    if fresh:
        if a['state'] == 'stopped':
            return ('stopped', a['reason'] or 'Stopped on purpose.') if attrs.get('intentional') else ('down', a['reason'] or 'It stopped, and nobody asked it to.')
        if a['state'] in ('down', 'looping'):
            return 'down', a['reason'] or {'looping': 'It keeps crashing and restarting.'}.get(a['state'], 'It is not running.')
    if failing:
        p = failing[0]
        if p['fails'] >= 2:
            return 'down', f"{p['detail']} ({p['target']}). It last answered {ago(p['ok_at'], now)}."
        return a['status'] if a['status'] in ('ok', 'warn', 'down') else 'unverified', a['status_reason'] or 'One check failed; checking again.'
    if not fresh and not passing:
        if collector is None or collector['state'] == 'missing':
            return 'unknown', 'DenOps has no access to the source that reports this.'
        return 'stale', f"Last seen {ago(a['observed_at'], now)}."
    if a['state'] == 'degraded':
        return 'warn', a['reason'] or 'It reports a problem.'
    if attrs.get('health') == 'unhealthy':
        return 'warn', 'It runs, but its own health check is failing.'
    pct = attrs.get('used_pct')
    if pct is not None and pct >= 90:
        return 'warn', f'{pct:g}% full.'
    if certs:
        return 'warn', certs[0]['detail'] + '.'
    if a['kind'] == 'backup job':
        if not attrs.get('known', True):
            return 'unknown', 'No run is on record yet.'
        if attrs.get('last_status') not in (None, 'OK') and not str(attrs['last_status']).startswith('WARN'):
            return 'warn', f"The last run failed {ago(attrs.get('last_run'), now)}: {attrs['last_status'][:120]}"
        limit = attrs.get('max_age_days')
        if limit and now - (attrs.get('last_good') or 0) > limit * 86400:
            return 'warn', f"The last good run was {ago(attrs.get('last_good'), now)}."
        return ('ok' if limit else 'unverified'), f"Last good run {ago(attrs.get('last_good'), now)}." + ('' if limit else ' It has no schedule, so nobody notices if it stops.')
    if a['kind'] in ('storage', 'pool'):
        return 'ok', f'{pct:g}% full.' if pct is not None else 'Available.'
    if passing:
        p = passing[0]
        return 'ok', f"{p['detail']}, {p['latency_ms']:.0f} ms."
    if attrs.get('health') == 'healthy':
        return 'ok', 'Its own health check passes.'
    if a['kind'] in ('metrics source', 'docker host', 'controller') or a['kind'] == 'host' and not attrs.get('declared'):
        return 'ok', 'Reporting.'
    head = 'Listed by hand' if attrs.get('declared') else 'Running'
    if never:
        return 'unverified', f"{head}, but it has never answered DenOps ({never[0]['detail'][:80]})."
    return 'unverified', f'{head}, but nothing checks whether it works.'


def severity(a, status):
    if status == 'warn':
        return 'low' if a['kind'] == 'metrics source' else 'medium'
    return 'critical' if a['kind'] in ('host', 'docker host', 'pool', 'gateway') else 'high'


def evaluate(now=None):
    """Recompute every status, then open, update and close incidents from the result."""
    from . import operate
    now = now or time.time()
    with d.connect(True) as db:
        if d.get(db, 'installed_at') is None:
            d.put(db, 'installed_at', now)
        assets = {r['id']: dict(r) for r in db.execute('SELECT * FROM assets WHERE gone_at IS NULL')}
        collectors = {r['name']: dict(r) for r in db.execute('SELECT * FROM collectors')}
        probes = {}
        for p in db.execute('SELECT * FROM probes WHERE enabled=1'):
            probes.setdefault(p['asset'], []).append(p)
        asleep, active = sleeping(db, now), windows(db, now)
        parked = d.get(db, 'parked') or {}
        for a in assets.values():
            a['attrs'] = json.loads(a['attrs'])
            col = collectors.get(a['source'])
            fresh = bool(col and a['observed_at'] and now - a['observed_at'] < max(180, 3 * col['interval']))
            a['new'], a['why'] = ('ignored', 'You asked DenOps to ignore it.') if a['ignored'] else judge(a, a['attrs'], probes.get(a['id'], []), fresh, col, now)
            if a['id'] in parked and not a['ignored']:
                since = parked[a['id']]['at']
                if a['state'] != 'running' or (a['observed_at'] or 0) < since + 5:
                    a['new'], a['why'] = 'stopped', f"You turned it off {ago(since, now)}."
                elif a['observed_at'] > since + 120:       # somebody turned it back on elsewhere
                    parked.pop(a['id'])
                    d.put(db, 'parked', parked)
        kids = {}
        for a in assets.values():
            kids.setdefault(a['parent'], []).append(a)
        # Most children failing together is one problem with their parent, not many problems.
        for pid, group in kids.items():
            parent = assets.get(pid)
            leaf = [a for a in group if a['kind'] in ('container', 'app', 'container guest', 'virtual machine') and a['new'] in ('ok', 'down', 'stale', 'unverified')]
            broken = [a for a in leaf if a['new'] in ('down', 'stale') and a['status'] != 'stopped']
            if parent and parent['new'] not in ('down', 'ignored') and len(broken) >= 4 and len(broken) >= .6 * len(leaf):
                parent['new'], parent['why'] = 'down', f'{len(broken)} of the {len(leaf)} services on it stopped answering together.'

        def root(a):
            """Nearest failing ancestor, if any."""
            top, seen = None, set()
            p = assets.get(a['parent'])
            while p and p['id'] not in seen:
                seen.add(p['id'])
                if p['new'] in ('down', 'stale') and p['kind'] not in ('metrics source',):
                    top = p
                p = assets.get(p['parent'])
            return top
        blamed = {}
        for a in assets.values():
            if a['new'] in ('down', 'stale', 'warn', 'unknown', 'unverified'):
                top = root(a)
                if top and (a['new'] != 'warn') and top['new'] == 'down':
                    a['root'] = top['id']
        for a in assets.values():
            if a.get('root'):
                a['new'], a['why'] = 'affected', f"{assets[a['root']]['name']} is down."
                blamed.setdefault(a['root'], []).append(a)

        def scope(a):
            names, seen = {'all', a['id']}, set()
            p = assets.get(a['parent'])
            while p and p['id'] not in seen:
                seen.add(p['id'])
                names.add(p['id'])
                p = assets.get(p['parent'])
            return names
        always_on = set(c.lab().get('always_on', []))
        for a in assets.values():
            if a['new'] in ('ok', 'stopped', 'ignored', 'unverified'):
                continue
            w = next((w for w in active if w['scope'] in scope(a)), None)
            if w:
                a['new'], a['why'] = 'maintenance', w['reason']
            elif asleep and a['id'] not in always_on:
                a['new'], a['why'] = 'maintenance', asleep
        for a in assets.values():
            db.execute('UPDATE assets SET status=?,status_reason=?,status_since=CASE WHEN status=? THEN status_since ELSE ? END WHERE id=?', (a['new'], a['why'], a['new'], now, a['id']))

        faults = {}
        for a in assets.values():
            if a['new'] in BAD:
                hit = blamed.get(a['id'], [])
                ev = [{'text': a['why'], 'at': now}]
                for p in probes.get(a['id'], []):
                    ev.append({'text': f"{p['kind'].upper()} check of {p['target']}: {p['detail']}", 'ok': bool(p['ok']), 'at': p['checked_at']})
                if a['attrs'].get('restarts'):
                    ev.append({'text': f"Restarted {a['attrs']['restarts']} times since it was created.", 'at': a['observed_at']})
                faults['asset:' + a['id']] = dict(asset=a['id'], title=f"{a['name']} {'is down' if a['new'] == 'down' else 'needs attention'}", severity=severity(a, a['new']), cause=a['why'],
                                                  evidence=ev, affected=sorted(x['name'] for x in hit), fix=suggest(a, operate.fix_for(db, a)))
            for al in a['attrs'].get('alerts') or []:
                if al['level'] in ('ERROR', 'CRITICAL', 'ALERT', 'EMERGENCY', 'WARNING') and not asleep:
                    sev = 'low' if al['level'] == 'WARNING' else 'medium'
                    faults['alert:' + al['uuid']] = dict(asset=a['id'], title=f"{a['name']}: {al['text'][:90].split('. ')[0]}", severity=sev, cause=al['text'],
                                                         evidence=[{'text': f"{a['name']} raised a {al['level'].lower()} alert ({al['klass']}).", 'at': al['at']}], affected=[],
                                                         fix={'text': f"Open {a['name']} → Alerts for the full details, then dismiss it there once dealt with."})
        faults |= delivery_faults(db, assets, now)
        for col in collectors.values():
            late = now - (col['last_ok'] or d.get(db, 'installed_at'))
            if col['state'] == 'error' and late > max(300, 4 * col['interval']) and not asleep:
                owned = [a for a in assets.values() if a['source'] == col['name']]
                if any(a['new'] in ('down', 'affected') for a in owned) and not any(a['new'] == 'ok' for a in owned if a['kind'] in ('host', 'docker host')):
                    continue                      # the outage incident already says this
                faults['collector:' + col['name']] = dict(asset=None, title=f"DenOps lost its view of {col['name']}", severity='medium', cause=col['error'],
                                                          evidence=[{'text': f"Last successful read {ago(col['last_ok'], now)}. Its {len(owned)} items are shown as stale, not as down.", 'at': col['last_try']}], affected=[],
                                                          fix={'text': 'Check that the address answers and its token has not been revoked, under Settings → Connections.'})
        settle(db, faults, now)


def suggest(a, op=None):
    at = a['attrs']
    if op:
        return {'text': 'It is running but not working. DenOps can restart it for you.' if op == 'restart' else 'It is off, and nobody asked for that. DenOps can start it for you.', 'action': op, 'service': a['id']}
    if a['state'] == 'looping':
        return {'text': 'Restarting will not help: it already restarts itself and crashes again. Its last log lines say why.'}
    if a['kind'] == 'container' and at.get('managed'):
        return {'text': 'DenOps installed this, so it can restart it for you.', 'action': 'restart', 'service': a['id']}
    where = {'container': f"In Arcane, open the {at.get('project') or a['name']} project, read its last logs, then restart it.",
             'app': f"In TrueNAS, open Apps → {a['name']} and read its logs, then restart it.",
             'container guest': f"In Proxmox, open {at.get('vmid')} ({a['name']}) → Console to see why it stopped.",
             'virtual machine': f"In Proxmox, open {at.get('vmid')} ({a['name']}) → Console to see why it stopped.",
             'backup job': 'Open the job’s last log. Until it runs, the newest restore point keeps getting older.',
             'storage': 'Free some space or move something off it. Old backups and unused images are the usual cause.',
             'pool': 'Check the pool page in TrueNAS before doing anything else. Do not restart the server.',
             'docker host': 'Check that the guest is running in Proxmox and that its network answers.',
             'metrics source': 'If this machine is retired, remove it from prometheus.yml.'}
    return {'text': where.get(a['kind'], 'Check its power and network first. DenOps never powers hardware on; RackPilot does.')}


def delivery_faults(db, assets, now):
    """GitHub problems. Kept apart from runtime health: a red build does not make a working service unhealthy."""
    from .github import epoch, verdict_of
    out = {}
    linked = {}
    for l in db.execute('SELECT * FROM links WHERE checked_at>?', (now - 7200,)):
        a, t = assets.get(l['asset']), json.loads(l['trace'])
        if not a:
            continue
        linked.setdefault(l['repo'], []).append((a, l['ref']))
        if a['new'] in ('stopped', 'ignored', 'maintenance'):
            continue
        if t.get('verdict') in ('bad-build', 'drift'):
            out['deploy:' + a['id']] = dict(asset=a['id'], title=f"{a['name']} runs an unexpected build", severity='medium', cause=t['text'], affected=[],
                                            evidence=[{'text': f"Running {t['running']['sha'][:12]} according to its {t['running']['from']}.", 'at': t['running']['at']}, {'text': f"Latest passing build: {(t.get('latest_passing') or 'none')[:12]}", 'at': l['checked_at'], 'url': t.get('build_url')}],
                                            fix={'text': 'Redeploy the latest passing build, or mark this version as pinned if it is intentional.'})
    for r in db.execute('SELECT * FROM repos WHERE archived=0'):
        refs = {r['default_branch']} | {ref for _, ref in linked.get(r['name'], []) if ref}
        used = [a['name'] for a, _ in linked.get(r['name'], [])]
        for ref in refs:
            rows = [dict(x) for x in db.execute("SELECT * FROM runs WHERE repo=? AND branch=? AND event!='pull_request' ORDER BY id DESC LIMIT 20", (r['name'], ref))]
            if not rows:
                continue
            tip = [x for x in rows if x['sha'] == rows[0]['sha']]
            short = r['name'].split('/')[1]
            if verdict_of(tip) == 'failed' and now - epoch(tip[0]['updated_at']) < 14 * 86400:
                bad = next(x for x in tip if x['conclusion'] in ('failure', 'timed_out', 'startup_failure', 'action_required'))
                out[f"ci:{r['name']}:{ref}"] = dict(asset=None, title=f'{short}: checks failing on {ref}', severity='medium' if used else 'low', cause=f"{bad['workflow']} failed for “{bad['title']}”.", affected=[],
                                                    evidence=[{'text': f"{bad['workflow']} · {bad['sha'][:7]} · {bad['conclusion']}", 'at': epoch(bad['updated_at']), 'url': bad['url']}] +
                                                    ([{'text': f"{', '.join(used)} keeps running the build it already has.", 'ok': True, 'at': now}] if used else []),
                                                    fix={'text': 'Open the run to see the failing step. Nothing new will be rolled out until a build passes.', 'url': bad['url']})
            for x in rows:
                if x['status'] in ('in_progress', 'queued', 'waiting', 'pending') and now - epoch(x['created_at']) > 5400:
                    out[f"stuck:{x['id']}"] = dict(asset=None, title=f'{short}: a GitHub job looks stuck', severity='low', cause=f"{x['workflow']} has been {x['status'].replace('_', ' ')} for {int((now - epoch(x['created_at'])) / 3600)} hours.", affected=[],
                                                   evidence=[{'text': x['title'], 'at': epoch(x['created_at']), 'url': x['url']}], fix={'text': 'Cancel and re-run it on GitHub.', 'url': x['url']})
    return out


# ---------------------------------------------------------------- incidents
CONFIRM = {'asset': 45, 'collector': 0}      # seconds a fault must last before it becomes an incident


def settle(db, faults, now):
    for key, f in faults.items():
        row = db.execute("SELECT * FROM incidents WHERE key=? AND state='open'", (key,)).fetchone()
        if row:
            old, new = json.loads(row['affected']), f['affected']
            worse = RANK[f['severity']] > RANK[row['severity']] or len(new) >= len(old) + 3 and len(new) >= 1.5 * len(old)
            if worse and now - row['changed_at'] > 600:
                db.execute('UPDATE incidents SET changes=changes+1,changed_at=? WHERE id=?', (now, row['id']))
                d.note(db, 'incident', row['id'], f"It got worse: {f['cause']}" + (f' {len(new)} services affected.' if new else ''), 'warning', now)
            elif not worse:
                f = f | {'severity': max(f['severity'], row['severity'], key=RANK.get)}
            db.execute('UPDATE incidents SET title=?,severity=?,cause=?,evidence=?,affected=?,fix=?,updated_at=?,clear_count=0 WHERE id=?',
                       (f['title'], f['severity'], f['cause'], json.dumps(f['evidence']), json.dumps(new), json.dumps(f['fix']), now, row['id']))
            continue
        p = db.execute('SELECT * FROM pending_faults WHERE key=?', (key,)).fetchone()
        if not p:
            db.execute('INSERT INTO pending_faults VALUES(?,?,1)', (key, now))
            p = {'first_at': now, 'count': 1}
        else:
            db.execute('UPDATE pending_faults SET count=count+1 WHERE key=?', (key,))
        if now - p['first_at'] < CONFIRM.get(key.split(':')[0], 0):
            continue
        db.execute('DELETE FROM pending_faults WHERE key=?', (key,))
        again = db.execute("SELECT * FROM incidents WHERE key=? AND state='resolved' AND resolved_at>? ORDER BY id DESC LIMIT 1", (key, now - 1800)).fetchone()
        if again:
            db.execute("UPDATE incidents SET state='open',resolved_at=NULL,episode=episode+1,episode_at=?,updated_at=?,cause=?,evidence=?,affected=?,fix=?,clear_count=0 WHERE id=?",
                       (now, now, f['cause'], json.dumps(f['evidence']), json.dumps(f['affected']), json.dumps(f['fix']), again['id']))
            d.note(db, 'incident', again['id'], 'It came back: ' + f['cause'], 'warning', now)
        else:
            cur = db.execute('INSERT INTO incidents(key,asset,title,severity,cause,evidence,affected,fix,opened_at,updated_at,episode_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                             (key, f['asset'], f['title'], f['severity'], f['cause'], json.dumps(f['evidence']), json.dumps(f['affected']), json.dumps(f['fix']), now, now, now))
            d.note(db, 'incident', cur.lastrowid, f"{f['title']}. {f['cause']}", 'warning' if f['severity'] in ('low', 'medium') else 'error', now)
    for r in db.execute('SELECT key FROM pending_faults').fetchall():
        if r['key'] not in faults:
            db.execute('DELETE FROM pending_faults WHERE key=?', (r['key'],))
    for r in db.execute("SELECT * FROM incidents WHERE state='open'").fetchall():
        if r['key'] in faults:
            continue
        a = db.execute('SELECT * FROM assets WHERE id=?', (r['asset'],)).fetchone() if r['key'].startswith('asset:') else None
        if a and not a['gone_at'] and a['status'] in ('stale', 'unknown', 'maintenance', 'affected'):
            continue                              # losing sight of something is not a recovery
        if r['clear_count'] + 1 < 2:
            db.execute('UPDATE incidents SET clear_count=clear_count+1 WHERE id=?', (r['id'],))
            continue
        why = 'It was removed.' if a and a['gone_at'] else 'You stopped it.' if a and a['status'] == 'stopped' else a['status_reason'] if a else 'The problem is gone.'
        db.execute("UPDATE incidents SET state='resolved',resolved_at=?,updated_at=?,snooze_until=NULL WHERE id=?", (now, now, r['id']))
        d.note(db, 'incident', r['id'], 'Recovered. ' + why, 'info', now)


def announce(now=None):
    """Queue each alert once: opened, materially worse, recovered. Snoozed and low-severity ones stay in the app."""
    from . import doctor
    from .notify import queue
    now = now or time.time()
    with d.connect(True) as db:
        start = d.get(db, 'installed_at') or now
        if now - start < BASELINE:
            return
        if not d.get(db, 'baseline_sent'):
            rows = db.execute("SELECT * FROM incidents WHERE state='open' ORDER BY severity").fetchall()
            for r in rows:
                queue(db, f"inc:{r['id']}:open:{r['episode']}", None)        # recorded as already told
            shown = [r for r in rows if r['severity'] != 'low']
            if rows:
                queue(db, 'baseline', {'title': f"DenOps is watching. {len(shown)} thing{'s' if len(shown) != 1 else ''} already need{'s' if len(shown) == 1 else ''} attention", 'text': '\n'.join('• ' + r['title'] for r in shown[:8]) or 'Only minor notes so far.', 'link': '#overview'})
            d.put(db, 'baseline_sent', True)
            return
        for r in db.execute("SELECT * FROM incidents WHERE state='open' AND severity!='low'").fetchall():
            if r['snooze_until'] and r['snooze_until'] > now or r['episode'] > 1 and now - r['episode_at'] < 300:
                continue
            hit = json.loads(r['affected'])
            said = db.execute('SELECT text FROM diagnoses WHERE incident=?', (r['id'],)).fetchone()
            if not said and r['asset'] and now - r['opened_at'] < 45 and doctor.ready(db):
                continue                              # a moment for the explanation, never more
            op = json.loads(r['fix']).get('action')
            body = {'fix': {'restart': 'Restart it', 'start': 'Turn it on'}.get(op), 'title': r['title'], 'text': r['cause'] + (f"\n{said['text']}" if said and said['text'] else '') + (f"\nAlso affected: {', '.join(hit[:6])}{f' and {len(hit) - 6} more' if len(hit) > 6 else ''}." if hit else ''), 'link': f"#incident/{r['id']}", 'incident': r['id'], 'severity': r['severity']}
            if r['snooze_until']:
                queue(db, f"inc:{r['id']}:snooze:{int(r['snooze_until'])}", body | {'title': 'Still happening: ' + r['title']})
            elif not queue(db, f"inc:{r['id']}:open:{r['episode']}", body) and r['changes']:
                queue(db, f"inc:{r['id']}:change:{r['changes']}", body | {'title': 'Worse: ' + r['title']})
        for r in db.execute("SELECT * FROM incidents WHERE state='resolved' AND resolved_at>?", (now - 3600,)).fetchall():
            if db.execute('SELECT 1 FROM outbox WHERE key LIKE ?', (f"inc:{r['id']}:open:{r['episode']}|%",)).fetchone():
                minutes = int((r['resolved_at'] - r['episode_at']) / 60)
                queue(db, f"inc:{r['id']}:ok:{r['episode']}", {'title': 'Recovered: ' + r['title'].replace(' is down', ''), 'text': f'It lasted {minutes} minute{"s" if minutes != 1 else ""}.', 'link': f"#incident/{r['id']}", 'incident': r['id'], 'severity': 'ok'})


def digest(db, now):
    """The optional morning summary; also the answer to 'what broke overnight?'."""
    since = now - 86400
    opened = [dict(r) for r in db.execute('SELECT * FROM incidents WHERE opened_at>? ORDER BY opened_at', (since,))]
    still = [dict(r) for r in db.execute("SELECT * FROM incidents WHERE state='open'")]
    return opened, still
