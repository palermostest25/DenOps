"""Plain-English questions and orders, shared by the Agent tab and Telegram.

Rules understand the common phrases. A model is only asked to turn an unusual sentence into one of the
same typed intents; it sees the sentence and service names, never logs, addresses, evidence or secrets,
and it cannot act. Every answer is written from measured data by this file.
"""
import difflib
import json
import re
import time
from . import config as c, db as d, engine, ops
from .engine import ago, local
from .net import client
from .security import redact, secret

INTENTS = {'status': 'overall health right now', 'broken': 'what is broken now', 'overnight': 'what broke recently or overnight', 'why': 'why is a service unhealthy, or details about one service (needs service)',
           'build': 'is a service running the latest passing build (needs service)', 'deploy': 'install an app from a GitHub repo, image or template (needs source, optional target)', 'restart': 'restart a service (needs service)',
           'rollback': 'go back to the previous version of a service (needs service)', 'snooze': 'silence a problem for some hours (needs hours)', 'pause': 'stop all automation', 'resume': 'resume automation',
           'approve': 'show plans waiting for approval', 'jobs': 'recent or running deployments', 'coverage': 'what is monitored and what is not', 'backups': 'state of backups', 'ci': 'failing GitHub checks', 'help': 'what can you do'}


def reply(text, actions=(), links=()):
    return {'text': redact(text), 'actions': list(actions), 'links': list(links)}


def find(db, word):
    """Best matching asset for a name typed by a person."""
    if not word:
        return None
    word = re.sub(r'^(the|my|our)\s+', '', word.strip(' ?.!“”"\'').lower())
    rows = [dict(r) for r in db.execute("SELECT * FROM assets WHERE gone_at IS NULL AND kind NOT IN ('metrics source','storage')")]
    rank = {'app': 0, 'container': 1, 'host': 0, 'docker host': 2}
    rows.sort(key=lambda r: (rank.get(r['kind'], 3), len(r['name'])))
    norm = lambda s: re.sub(r'[^a-z0-9]', '', s.lower())
    w = norm(word)
    if not w:
        return None
    for test in (lambda n: n == w, lambda n: n.startswith(w), lambda n: len(w) > 2 and w in n):
        hit = next((r for r in rows if test(norm(r['name']))), None)
        if hit:
            return hit
    near = difflib.get_close_matches(w, [norm(r['name']) for r in rows], 1, .8)
    return next((r for r in rows if near and norm(r['name']) == near[0]), None)


SOURCE = re.compile(r'(?:https?://)?github\.com/([\w.-]+/[\w.-]+)|\b((?:ghcr\.io|docker\.io|quay\.io|lscr\.io)/[\w./:@-]+)', re.I)


def parse(text):
    """Rules first: they work with no model and no internet."""
    t = text.strip()
    low = re.sub(r'\s+', ' ', t.lower())
    m = re.match(r'/(\w+)(?:@\w+)?\s*(.*)', t, re.S)
    if m:
        cmd, rest = m[1].lower(), m[2].strip()
        if cmd == 'why':
            return {'intent': 'why' if rest else 'broken', 'service': rest}
        if cmd == 'deploy':
            return deploy_words(rest)
        if cmd in ('rollback', 'restart'):
            return {'intent': cmd, 'service': rest}
        if cmd == 'start':
            return {'intent': 'help'}
        return {'intent': cmd if cmd in INTENTS else 'help'}
    hours = re.search(r'(\d+)\s*(h|hour|day|d\b)', low)
    if re.search(r'\b(snooze|silence|mute|quiet)\b', low):
        return {'intent': 'snooze', 'hours': int(hours[1]) * (24 if hours[2].startswith('d') else 1) if hours else 4}
    if re.search(r'\b(stop|pause|halt)\b.*\b(automation|everything|all|automatic)', low) or low in ('stop', 'pause'):
        return {'intent': 'pause'}
    if re.search(r'\bresume\b|\b(start|turn on|enable) automation', low):
        return {'intent': 'resume'}
    if re.search(r'\b(overnight|last night|while i (was )?(slept|asleep|sleeping)|since yesterday|today)\b', low) and re.search(r'brok|happen|wrong|fail|down|miss', low):
        return {'intent': 'overnight'}
    m = re.search(r'\bis (.+?) (?:actually )?(?:running|on|using) (?:my |the |its )?(?:latest|newest|current)', low) or re.search(r'\b(?:which|what) (?:build|version|commit) (?:is|does) (.+?)(?: running| run| on)?[?.!]*$', low) or re.search(r'\bis (.+?) (?:up to date|current|behind)\b', low)
    if m:
        return {'intent': 'build', 'service': m[1]}
    if re.search(r'^(please )?(can you )?(deploy|install|set up|spin up)\b', low):
        return deploy_words(re.sub(r'^(please )?(can you )?(deploy|install|set up|spin up)\s*', '', t, flags=re.I))
    m = re.search(r'\b(?:roll ?back|revert|undo)\s+(.+?)(?: to .*)?[?.!]*$', low)
    if m:
        return {'intent': 'rollback', 'service': m[1]}
    m = re.search(r'\brestart\s+(.+?)[?.!]*$', low)
    if m:
        return {'intent': 'restart', 'service': m[1]}
    if re.search(r'\bback-?ups?\b', low):
        return {'intent': 'backups'}
    if re.search(r'\b(ci|checks|actions|pipelines?|workflows?|builds)\b', low):
        return {'intent': 'ci'}
    if re.search(r'\b(coverage|not (being )?(watched|monitored)|unmonitored|can.?t you see|blind)\b', low):
        return {'intent': 'coverage'}
    if re.search(r'\b(approve|waiting for me|need(s)? (me|my))\b', low):
        return {'intent': 'approve'}
    if re.search(r'\b(what|whats|what.s|anything|something)\b.*\b(broken?|wrong|down|failing|problem|issues?)\b', low):
        return {'intent': 'broken'}
    m = re.search(r'\bwhy (?:is|are|did|does|was|won.?t) (.+?)(?: (?:down|broken|failing|slow|unhealthy|stop.*|fail.*|not .*|affected|stale|crash.*|start.*|offline))?[?.!]*$', low) or re.search(r'\b(?:how is|how.s|status of|tell me about|check|is) (.+?)(?: (?:ok|okay|up|down|healthy|alive|working|doing))?[?.!]*$', low)
    if m and m[1] not in ('everything', 'it', 'things', 'the lab', 'the rack', 'all'):
        return {'intent': 'why', 'service': m[1]}
    if re.search(r'\b(status|how.*(everything|things|lab|rack)|all good|everything ok|is everything)\b', low):
        return {'intent': 'status'}
    if re.search(r'\b(jobs?|deploys?|deployments?)\b', low):
        return {'intent': 'jobs'}
    return None


def deploy_words(rest):
    m = SOURCE.search(rest)
    target = re.search(r'\b(?:on|to|onto) (?:the )?([\w-]+)', rest)
    out = {'intent': 'deploy', 'target': target[1].lower() if target else None}
    if m:
        return out | ({'repo': m[1].removesuffix('.git')} if m[1] else {'image': m[2]})
    word = re.match(r'([\w./:@-]+)', rest)
    if word and word[1].lower() in ops.catalog():
        return out | {'template': word[1].lower()}
    if word and re.fullmatch(r'[\w-]+/[\w.-]+(:[\w.-]+)?', word[1]):
        return out | ({'image': word[1]} if ':' in word[1] else {'repo': word[1]})
    return out


async def ask_model(text):
    """Optional. Returns a validated intent or None; any failure just means the rules' answer stands."""
    with d.connect() as db:
        if not d.get(db, 'ai_enabled'):
            return None
        key, cfg = secret(db, 'ai-key'), c.lab().get('ai') or {}
        names = sorted({r[0] for r in db.execute("SELECT name FROM assets WHERE gone_at IS NULL AND kind IN ('app','container','host','docker host','container guest','virtual machine')")})
    if not key or not cfg.get('url'):
        return None
    prompt = ('Turn the message into one JSON object: {"intent": one of the listed intents, "service": exact name from the list or null, "repo": "owner/name" or null, "image": or null, "target": or null, "hours": number or null}. '
              'Answer with JSON only. If nothing fits use {"intent":"help"}.\nIntents:\n' + '\n'.join(f'{k}: {v}' for k, v in INTENTS.items()) + '\nServices: ' + ', '.join(names))
    try:
        async with client(timeout=25) as http:
            r = await http.post(cfg['url'].rstrip('/') + '/chat/completions', headers={'Authorization': 'Bearer ' + key}, json={'model': cfg['model'], 'max_tokens': 300, 'messages': [{'role': 'system', 'content': prompt}, {'role': 'user', 'content': redact(text)[:500]}]})
            r.raise_for_status()
        got = json.loads(re.search(r'\{.*\}', r.json()['choices'][0]['message']['content'], re.S)[0])
    except Exception:
        return None
    if got.get('intent') not in INTENTS:
        return None
    clean = {k: str(got[k])[:200] for k in ('service', 'repo', 'image', 'target') if got.get(k)}
    if isinstance(got.get('hours'), (int, float)):
        clean['hours'] = max(1, min(168, int(got['hours'])))
    return {'intent': got['intent'], 'guessed': True} | clean


def incident_links(rows):
    return [{'label': r['title'], 'href': f"#incident/{r['id']}"} for r in rows]


def line(r):
    hit = json.loads(r['affected'])
    return f"• {r['title']}. {r['cause']}" + (f' ({len(hit)} more affected)' if hit else '')


async def answer(text, channel, actor):
    intent = parse(text)
    if intent is None:
        intent = await ask_model(text) or {'intent': 'help', 'lost': True}
    try:
        out = await handle(intent, channel, actor)
    except ops.Refused as e:
        out = reply(str(e))
    with d.connect(True) as db:
        db.execute('INSERT INTO chat(at,channel,role,text) VALUES(?,?,?,?)', (time.time(), channel, 'you', redact(text)[:1000]))
        db.execute('INSERT INTO chat(at,channel,role,text,links) VALUES(?,?,?,?,?)', (time.time(), channel, 'denops', out['text'], json.dumps(out['links'] + [a for a in out['actions'] if a.get('href')])))
    return out


async def handle(i, channel, actor):
    now, kind = time.time(), i['intent']
    with d.connect() as db:
        open_ = [dict(r) for r in db.execute("SELECT * FROM incidents WHERE state='open' ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, opened_at DESC")]
        waiting = [dict(r) for r in db.execute("SELECT * FROM plans WHERE state='proposed' AND expires_at>? ORDER BY created_at DESC", (now,))]
        count = dict(db.execute("SELECT status,COUNT(*) FROM assets WHERE gone_at IS NULL AND ignored=0 AND kind NOT IN ('metrics source') GROUP BY status").fetchall())
        service = find(db, i.get('service')) if i.get('service') else None
        on = d.get(db, 'automation')
    serious = [r for r in open_ if r['severity'] != 'low' and not (r['snooze_until'] and r['snooze_until'] > now)]
    if kind in ('why', 'build', 'restart', 'rollback') and not service:
        return reply(f"I don’t know anything called “{i['service']}”." if i.get('service') else 'Which service? For example: /why photos')
    if kind in ('status', 'broken'):
        head = f"{len(serious)} thing{'s' if len(serious) != 1 else ''} need{'s' if len(serious) == 1 else ''} attention:" if serious else 'Nothing needs you right now.'
        rest = f"\n\n{count.get('ok', 0)} services proven working, {count.get('unverified', 0)} running but unproven" + (f", {count['stale'] + count.get('unknown', 0) if 'stale' in count else count.get('unknown', 0)} not visible" if count.get('stale') or count.get('unknown') else '') + (f", {count['maintenance']} asleep or in maintenance" if count.get('maintenance') else '') + '.'
        minor = len(open_) - len(serious)
        return reply(head + ''.join('\n' + line(r) for r in serious[:6]) + (rest if kind == 'status' or not serious else '') + (f'\n{minor} minor or snoozed.' if minor else '') + ('' if on else '\nAutomation is stopped.'), links=incident_links(serious[:4]))
    if kind == 'overnight':
        with d.connect() as db:
            new, _ = engine.digest(db, now)
        if not new:
            return reply('Nothing broke in the last 24 hours.')
        fixed = [r for r in new if r['state'] == 'resolved']
        return reply(f"In the last 24 hours, {len(new)} problem{'s' if len(new) != 1 else ''} started and {len(fixed)} recovered." + ''.join(f"\n• {local(r['opened_at'], '%a %H:%M')} {r['title']}" + (f", recovered after {max(1, int((r['resolved_at'] - r['opened_at']) / 60))} min" if r['state'] == 'resolved' else ', still open') for r in new[-10:]), links=incident_links([r for r in new if r['state'] == 'open'][:4]))
    if kind == 'why':
        with d.connect() as db:
            probes = db.execute('SELECT * FROM probes WHERE asset=?', (service['id'],)).fetchall()
            link = db.execute('SELECT * FROM links WHERE asset=?', (service['id'],)).fetchone()
        words = {'ok': 'is working', 'down': 'is down', 'warn': 'needs attention', 'unverified': 'is running, but I can’t prove it works', 'stopped': 'is stopped on purpose', 'affected': 'is affected by something else', 'maintenance': 'is in planned downtime', 'stale': 'has gone quiet: I can’t see it right now', 'unknown': 'is unknown to me', 'ignored': 'is ignored'}
        inc = next((r for r in open_ if r['asset'] == service['id'] or service['name'] in json.loads(r['affected'])), None)
        text = f"{service['name']} {words.get(service['status'], service['status'])}. {service['status_reason']}" + ''.join(f"\n• {p['kind'].upper()} check {ago(p['checked_at'])}: {p['detail']}" for p in probes[:3])
        if link:
            text += '\n• ' + json.loads(link['trace']).get('text', '')
        if inc:
            text += '\nWhat to do: ' + json.loads(inc['fix']).get('text', '')
        return reply(text, links=(incident_links([inc]) if inc else []) + [{'label': service['name'], 'href': '#service/' + service['id']}])
    if kind == 'build':
        with d.connect() as db:
            link = db.execute('SELECT * FROM links WHERE asset=?', (service['id'],)).fetchone()
            gh = db.execute("SELECT * FROM collectors WHERE name='github'").fetchone()
        if not link:
            return reply(f"I can’t tell. " + (gh['error'] if gh and gh['state'] != 'ok' else f"{service['name']} isn’t linked to one of your repositories."))
        t = json.loads(link['trace'])
        lead = {'current': 'Yes. ', 'current-no-ci': 'Yes. ', 'release-current': 'Yes. ', 'behind': 'No. ', 'drift': 'No. ', 'bad-build': 'No. ', 'pinned': 'Not by design. '}.get(t.get('verdict'), 'I can’t confirm it. ')
        health = {'ok': 'It is working right now.', 'down': 'It is down right now.'}.get(service['status'], service['status_reason'])
        return reply(f"{lead}{service['name']}: {t['text']}\n{health}\nChecked {ago(link['checked_at'])}.", links=[{'label': service['name'], 'href': '#service/' + service['id']}])
    if kind == 'deploy':
        source = {k: i[k] for k in ('repo', 'image', 'template') if i.get(k)}
        if not source:
            return reply('Tell me what to install, for example:\n/deploy https://github.com/owner/app on arcane\n/deploy ghcr.io/owner/app:1.2')
        target = i.get('target') or ops.place()
        name = re.sub(r'[^a-z0-9]+', '-', next(iter(source.values())).split('@')[0].rsplit('/', 1)[-1].split(':')[0].lower()).strip('-')[:30]
        return show_plan(await ops.build(source, target, name, actor), channel, actor)
    if kind in ('restart', 'rollback'):
        m = re.match(r'ct:([\w-]+)/(.+)', service['id'])
        attrs = json.loads(service['attrs'])
        if not m or not attrs.get('managed'):
            return reply(f"I didn’t install {service['name']}, so I won’t {'restart' if kind == 'restart' else 'roll back'} it. " + engine.suggest({**service, 'attrs': attrs})['text'])
        return show_plan(await ops.simple_plan(kind, m[1], attrs.get('project') or m[2], actor), channel, actor)
    if kind == 'approve':
        if not waiting:
            return reply('Nothing is waiting for you.')
        return show_plan(waiting[0]['id'], channel, actor, more=len(waiting) - 1)
    if kind in ('pause', 'resume'):
        got = await ops.automation(kind == 'resume', actor)
        missed = [a for a, ok in got.items() if not ok]
        return reply(('Automation is running again.' if kind == 'resume' else 'Stopped. Nothing will change on any host until you resume. I keep watching and alerting.') + (f" ({', '.join(missed)} could not be told directly, but nothing gets sent there.)" if missed and kind == 'pause' else ''),
                     [] if kind == 'resume' else [{'label': 'Resume automation', 'say': '/resume'}])
    if kind == 'snooze':
        if not serious:
            return reply('There is nothing to snooze.')
        hours = max(1, min(168, int(i.get('hours') or 4)))
        with d.connect(True) as db:
            for r in serious:
                db.execute('UPDATE incidents SET snooze_until=? WHERE id=?', (now + hours * 3600, r['id']))
                d.note(db, 'incident', r['id'], f'Snoozed until {local(now + hours * 3600)}.')
            d.audit(db, actor, 'incident.snooze', {'ids': [r['id'] for r in serious], 'hours': hours})
        return reply(f"Snoozed {len(serious)} open problem{'s' if len(serious) != 1 else ''} until {local(now + hours * 3600)}. New ones still come through.")
    if kind == 'jobs':
        with d.connect() as db:
            rows = db.execute('SELECT j.*,p.title FROM jobs j JOIN plans p ON p.id=j.plan ORDER BY j.created_at DESC LIMIT 6').fetchall()
        return reply('\n'.join(f"• {r['title']}: {r['state'].replace('-', ' ')}, {ago(r['created_at'])}" for r in rows) or 'No deployments yet.', links=[{'label': r['title'], 'href': '#job/' + r['id']} for r in rows[:3]])
    if kind == 'backups':
        with d.connect() as db:
            rows = db.execute("SELECT * FROM assets WHERE kind='backup job' AND gone_at IS NULL ORDER BY status DESC").fetchall()
        return reply('\n'.join(f"• {r['name']}: {r['status_reason']}" for r in rows) or 'I can’t see any backup jobs yet.', links=[{'label': 'All services', 'href': '#services'}])
    if kind == 'ci':
        rows = [r for r in open_ if r['key'].startswith(('ci:', 'stuck:'))]
        with d.connect() as db:
            gh = db.execute("SELECT * FROM collectors WHERE name='github'").fetchone()
        if not gh or gh['state'] != 'ok':
            return reply('I can’t read GitHub yet. ' + (gh['error'] if gh else ''))
        return reply('\n'.join(line(r) for r in rows[:8]) or 'No recent failing checks on your main or deployed branches.', links=incident_links(rows[:4]))
    if kind == 'coverage':
        with d.connect() as db:
            cols = db.execute("SELECT * FROM collectors WHERE state!='ok'").fetchall()
        total = sum(count.values())
        return reply(f"{total} things in the inventory. {count.get('ok', 0)} proven working, {count.get('unverified', 0)} running but not proven, {count.get('stopped', 0)} stopped on purpose, {count.get('stale', 0) + count.get('unknown', 0)} not visible." + ''.join(f"\n• {r['name']}: {r['error']}" for r in cols), links=[{'label': 'Coverage', 'href': '#settings'}])
    return reply(('I didn’t follow that. ' if i.get('lost') else '') + 'You can ask things like:\n• What broke overnight?\n• Why is the photo server down?\n• Is my app running the latest passing build?\n• Deploy github.com/owner/app on arcane\n\nCommands: /status /why /deploy /approve /rollback /pause /resume')


def show_plan(pid, channel, actor, more=0):
    """A short, complete summary with an approval that only works for this plan, once."""
    with d.connect(True) as db:
        p = dict(db.execute('SELECT * FROM plans WHERE id=?', (pid,)).fetchone())
        b = json.loads(p['body'])
        link = {'label': 'Full plan', 'href': '#plan/' + pid}
        if p['state'] == 'blocked':
            return reply(f"{p['title']} can’t go ahead on {b['host']}:" + ''.join('\n• ' + x for x in b['problems']), links=[link])
        f, lines = b.get('facts', {}), [f"{p['title']} on {b['host']}"]
        if p['action'] in ('install', 'update', 'rollback'):
            lines += [f"Image: {i['pinned'].split('@')[0]} @ {i['digest'][7:19]}" for i in b['images'][:3]]
            lines += [f"Uses up to {f.get('memory_mb', '?')} MB and {f.get('cpus', '?')} CPU, port {', '.join(str(x[0]) for x in b['ports'])}", f"Storage: {', '.join(f.get('volumes', []) + f.get('binds', [])) or 'none'}"]
        lines += ['Check: ' + b.get('url', ''), 'Backup: ' + b['backup'], 'If it fails: ' + b['undo']] + ['Note: ' + w for w in b['warnings']]
        actions = [{'label': 'Open to approve', 'href': '#plan/' + pid}] if p['risk'] == 'elevated' or channel != 'telegram' else [{'label': 'Approve', 'approve': pid, 'digest': p['digest'], 'token': ops.offer(db, p, actor, channel)}, {'label': 'Dismiss', 'dismiss': pid}]
    return reply('\n'.join(lines) + (f'\n\n{more} more waiting.' if more else ''), actions, [link])
