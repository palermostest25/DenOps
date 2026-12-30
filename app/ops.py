"""Plans, approvals and jobs. Every change goes: plan → approval (or an explicit rule) → job → proof."""
import asyncio
import difflib
import json
import re
import secrets
import time
from pathlib import Path
import httpx
import yaml
from . import collect, config as c, db as d, policy, probe, registry
from .net import client, executor
from .security import canonical, make_grant, redact, secret, sha

PLAN_TTL, APPROVAL_TTL = 86400, 600
RISKS = ('routine', 'normal', 'elevated')
DEFAULT_POLICY = {'auto_restart': False, 'auto_update': False, 'auto_install': False, 'auto_fix': False, 'max_per_day': 3, 'cooldown': 1800}
ACTIVE = ('queued', 'running', 'held')


class Refused(Exception):
    pass


def agents():
    return {a['id']: a for a in c.lab().get('agents', [])}


def place():
    """Where new services go unless you say otherwise: a real host before the sandbox."""
    return next((a['id'] for a in agents().values() if a.get('role') != 'sandbox'), None) or next(iter(agents()), '')


def catalog():
    return {x['id']: x for x in yaml.safe_load((Path(__file__).parent / 'catalog.yaml').read_text())}


def rules(db, target):
    return DEFAULT_POLICY | (d.get(db, 'policies').get(target) or {})


async def act(target, action, service, payload, job, timeout=900):
    """The only path from the core to a host."""
    cfg = agents().get(target)
    if not cfg:
        raise Refused(f'There is no executor called {target}.')
    with d.connect() as db:
        token = secret(db, f'agent-{target}-token')
    if not token:
        raise Refused('The executor for this host is not connected yet.')
    async with client(executor(cfg), base_url=cfg['url'], timeout=timeout, headers={'Authorization': 'Bearer ' + token}) as http:
        r = await http.post('/v1/action', content=json.dumps(make_grant(target, action, service, payload, job)))
    if r.status_code >= 400:
        try:
            detail = r.json()['detail']
        except Exception:
            detail = f'HTTP {r.status_code}'
        raise (Refused if r.status_code < 500 else RuntimeError)(redact(detail))
    return r.json()


# ---------------------------------------------------------------- building a plan
def compose_for(name, spec, pinned, port):
    s = {'image': pinned, 'container_name': name, 'restart': 'unless-stopped', 'mem_limit': spec.get('memory', '256m'), 'cpus': str(spec.get('cpus', '0.5')),
         'pids_limit': 512, 'security_opt': ['no-new-privileges:true'], 'environment': {'TZ': c.TZ} | (spec.get('environment') or {}),
         'ports': [f"{port}:{spec['port']}"]}
    doc = {'name': name, 'services': {name: s}}
    if spec.get('data'):
        s['volumes'] = [f"{name}-data:{spec['data']}"]
        doc['volumes'] = {f'{name}-data': {}}
    return doc


def interpolate(text, values):
    missing = set()

    def sub(m):
        if m[0] == '$$':
            return '$$'
        key, op, default = m[1] or m[2], m[3], m[4]
        if values.get(key) not in (None, ''):
            return str(values[key])
        if op in (':-', '-'):
            return default
        missing.add(key)
        return ''
    out = re.sub(r'\$\$|\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)(?:(:?[-?+])([^}]*))?\})', sub, text)
    if missing:
        raise Refused('This app needs values for: ' + ', '.join(sorted(missing)) + '.')
    return out


async def free_port(db, target, limits, avoid=()):
    used = set(avoid)
    for r in db.execute("SELECT attrs FROM assets WHERE gone_at IS NULL AND parent=?", ('docker:' + target,)):
        used |= set(json.loads(r[0]).get('ports') or [])
    for r in db.execute("SELECT body FROM plans WHERE target=? AND state IN ('proposed','approved','running')", (target,)):
        used |= {p[0] for p in json.loads(r[0]).get('ports', [])}
    lo, hi = limits['ports']
    port = next((p for p in range(lo, hi + 1) if p not in used), None)
    if not port:
        raise Refused('Every port in the allowed range is taken.')
    return port


async def github_compose(repo, ref):
    """Read a repo's compose file. Its contents are data: parsed, limited, never executed."""
    from .github import get, session
    from .collect import Missing
    try:
        http = session()
    except Missing:
        http = client(headers={'Accept': 'application/vnd.github+json'})
    async with http:
        info = await get(http, f'/repos/{repo}')
        if not info:
            raise Refused('That repository does not exist, or DenOps cannot read it.')
        ref = ref or info['default_branch']
        head = await get(http, f'/repos/{repo}/commits/{ref}')
        for path in ('compose.yaml', 'compose.yml', 'docker-compose.yml', 'docker-compose.yaml', 'deploy/compose.yaml'):
            f = await get(http, f'/repos/{repo}/contents/{path}', ref=head['sha'])
            if f and f.get('encoding') == 'base64':
                import base64
                return base64.b64decode(f['content']).decode(), head['sha'], ref
    return None, head['sha'], ref


async def build(source, target, name, origin, values=None, path='/', limits=None):
    """source: {'image'|'compose'|'repo'|'template'} -> stored plan id."""
    values = values or {}
    if target not in agents():
        raise Refused(f'DenOps cannot install on “{target}”. Available: {", ".join(agents()) or "none"}.')
    with d.connect() as db:
        limits = d.get(db, 'limits')
        port = await free_port(db, target, limits)
        known = db.execute('SELECT * FROM services WHERE id=? AND removed_at IS NULL', (f'{target}/{name}',)).fetchone()
        before = json.loads(db.execute('SELECT body FROM plans WHERE id=?', (known['good_plan'],)).fetchone()[0]) if known and known['good_plan'] else None
    if not policy.NAME.fullmatch(name):
        raise Refused('Pick a short name with lower-case letters, digits and dashes.')
    if before and before['ports']:
        port = before['ports'][0][0]
    images, warnings, expect, sha_, ref = [], [], {}, None, None
    doc = None
    if source.get('repo'):
        repo = re.sub(r'^https?://github\.com/', '', source['repo']).removesuffix('.git').strip('/')
        if not re.fullmatch(r'[\w.-]+/[\w.-]+', repo):
            raise Refused('That is not a GitHub repository address.')
        text, sha_, ref = await github_compose(repo, source.get('ref'))
        source = source | {'repo': repo, 'ref': ref, 'sha': sha_}
        if text:
            source['compose'] = text
        else:
            source['image'] = f'ghcr.io/{repo.lower()}:latest'
            warnings.append('The repository has no compose file, so this uses its published image.')
    if source.get('template'):
        spec = catalog().get(source['template'])
        if not spec:
            raise Refused('That template does not exist.')
        info = await registry.inspect(spec['image'])
        images.append(info)
        doc = compose_for(name, spec, info['pinned'], port)
        path, expect = spec['probe'].get('path', '/'), {k: v for k, v in spec['probe'].items() if k != 'path'}
    elif source.get('compose'):
        try:
            doc = yaml.safe_load(interpolate(source['compose'], values))
            assert isinstance(doc['services'], dict)
        except (yaml.YAMLError, AssertionError, KeyError, TypeError):
            raise Refused('The compose file could not be read.') from None
        doc.pop('version', None)
        doc['name'] = name
        first, taken = True, {port}
        for sname, s in doc['services'].items():
            if not isinstance(s, dict):
                raise Refused('The compose file could not be read.')
            if s.get('image'):
                try:
                    info = await registry.inspect(str(s['image']))
                except ValueError as e:
                    raise Refused(f"{s['image']}: {e}") from None
                images.append(info)
                s['image'] = info['pinned']
            s.setdefault('restart', 'unless-stopped')
            res = ((s.pop('deploy', None) or {}).get('resources') or {}).get('limits') or {}
            s.setdefault('mem_limit', res.get('memory', '256m'))
            s['cpus'] = str(s.get('cpus') or res.get('cpus', '0.5'))
            s.setdefault('security_opt', ['no-new-privileges:true'])
            moved = []
            for p in s.get('ports') or []:
                m = re.fullmatch(r'(?:\d+(?:\.\d+){3}:)?(?:(\d+):)?(\d+)(/udp|/tcp)?', str(p)) if not isinstance(p, dict) else None
                inner = int(p['target']) if isinstance(p, dict) else m and int(m[2])
                if not inner:
                    raise Refused(f'DenOps cannot use this port mapping: {p}.')
                asked = int(p.get('published') or 0) if isinstance(p, dict) else int(m[1] or 0)
                lo, hi = limits['ports']
                if first:
                    outer = port if before or not lo <= asked <= hi else asked
                else:
                    with d.connect() as db:
                        outer = await free_port(db, target, limits, taken)
                taken.add(outer)
                first = False
                if asked and outer != asked:
                    warnings.append(f'Port {asked} became {outer}, inside the range DenOps may use.')
                moved.append(f'{outer}:{inner}' + ('/udp' if m and m[3] == '/udp' else ''))
            if moved:
                s['ports'] = moved
    elif source.get('image'):
        try:
            info = await registry.inspect(source['image'])
        except ValueError as e:
            raise Refused(str(e)) from None
        images.append(info)
        inner = int(source.get('port') or 0) or next(iter(info['ports']), None)
        if not inner:
            raise Refused('The image does not say which port it uses. Add the port and try again.')
        doc = compose_for(name, {'port': inner, 'memory': source.get('memory', '256m'), 'cpus': source.get('cpus', '0.5'), 'environment': values, 'data': next(iter(info['volumes']), None)}, info['pinned'], port)
        if len(info['volumes']) > 1:
            warnings.append(f"The image has {len(info['volumes'])} data folders; only {info['volumes'][0]} is kept. Use a compose file to keep them all.")
    else:
        raise Refused('Give a repository, an image or a compose file.')
    if source.get('path'):
        path = source['path']
    text = yaml.safe_dump(doc, sort_keys=False)
    problems, facts = policy.check(text, name, limits)
    if not facts.get('ports'):
        problems.append('It publishes no web port, so there is nothing to check from outside.')
    return await store('update' if known else 'install', target, name, {
        'compose': text, 'images': images, 'source': {k: v for k, v in source.items() if k in ('repo', 'ref', 'sha', 'image', 'template', 'path')}, 'ports': facts.get('ports', []), 'facts': facts,
        'probe': {'path': path, 'expect': expect}, 'warnings': warnings, 'previous': known['good_plan'] if known else None,
        'diff': diff(before['compose'] if before else '', text)}, origin, problems)


SECRETISH = re.compile(r'(?i)^(\s*[\w.-]*(?:pass|secret|token|key|credential)[\w.-]*\s*[:=]\s*)\S.*$', re.M)


def visible(text):
    return redact(SECRETISH.sub(r'\1[hidden]', text))


def diff(a, b):
    return '\n'.join(list(difflib.unified_diff(visible(a).splitlines(), visible(b).splitlines(), 'running now' if a else 'nothing installed', 'this plan', lineterm='', n=2))[:220])


async def store(action, target, name, body, origin, problems=(), incident=None):
    """Dry-run on the target, then save the plan with a digest over everything that will happen."""
    problems = list(problems)
    body.setdefault('warnings', [])
    if action in ('install', 'update') and not problems:
        try:
            r = await act(target, 'validate', name, {'compose': body['compose']}, 'dry-' + secrets.token_hex(4), 30)
            problems += r['problems']
            body['facts'] |= {'disk_free': r['facts']['disk_free']}
        except Refused as e:
            problems.append(str(e))
        except httpx.HTTPError:
            problems.append('The target host did not answer the dry run.')
    has_data = bool(body.get('facts', {}).get('volumes') or body.get('facts', {}).get('binds'))
    risk = 'elevated' if action == 'remove' or action in ('update', 'rollback') and has_data else 'routine' if action == 'restart' else 'normal'
    host = agents().get(target, {})
    size = sum(i.get('size', 0) for i in body.get('images', []))
    body |= {'problems': sorted(set(problems)), 'has_data': has_data, 'host': host.get('name', target), 'address': host.get('address'), 'download_mb': round(size / 1e6),
             'backup': {'install': 'Nothing to back up yet: this is a new service.', 'update': 'Its folder and volumes are copied first; the last 5 copies are kept.', 'rollback': 'Its folder and volumes are copied first.', 'restart': 'Not needed: nothing changes.', 'remove': 'A copy is taken first, and its volumes are kept.'}[action],
             'undo': {'install': 'If the check fails, it is taken down again automatically.',
                      'update': 'If the check fails, the previous version is started again.' + (' Its data is not rolled back: if the new version changed the data format, DenOps stops and asks you.' if has_data else ''),
                      'rollback': 'You can redeploy the newer version from its history.', 'restart': 'Nothing to undo.', 'remove': 'Install it again with the same name; its volumes are still there.'}[action]}
    if body.get('ports'):
        body['url'] = f"http://{host.get('address')}:{body['ports'][0][0]}{body['probe']['path']}"
    title = {'install': f'Install {name}', 'update': f'Update {name}', 'rollback': f'Roll back {name}', 'restart': f'Restart {name}', 'remove': f'Remove {name}'}[action]
    return save(action, target, name, title, body, risk, origin, incident)


def save(action, target, name, title, body, risk, origin, incident=None):
    """Store a plan with a digest over everything that will happen. Problems make it impossible to approve."""
    digest, problems = sha(canonical([action, target, name, body])), body['problems']
    pid = secrets.token_hex(5)
    now = time.time()
    with d.connect(True) as db:
        db.execute("UPDATE plans SET state='replaced' WHERE target=? AND service=? AND state='proposed'", (target, name))
        db.execute('INSERT INTO plans VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)', (pid, digest, action, target, name, title, json.dumps(body), risk, origin, 'blocked' if problems else 'proposed', now, now + PLAN_TTL, incident))
        d.note(db, 'plan', pid, f"{title} on {body['host']}: " + ('cannot go ahead. ' + ' '.join(body['problems'])[:300] if problems else 'plan ready.'), 'warning' if problems else 'info')
        d.audit(db, origin, 'plan.create', {'plan': pid, 'digest': digest, 'action': action, 'target': target, 'service': name, 'problems': body['problems']})
    return pid


async def simple_plan(action, target, name, origin, incident=None, to=None):
    """restart / rollback / remove for something DenOps installed."""
    with d.connect() as db:
        svc = db.execute('SELECT * FROM services WHERE id=? AND removed_at IS NULL', (f'{target}/{name}',)).fetchone()
        if not svc:
            raise Refused(f'DenOps did not install “{name}”, so it cannot {action} it.')
        now_plan = db.execute('SELECT * FROM plans WHERE id=?', (svc['current_plan'],)).fetchone()
        body = json.loads(now_plan['body'])
        if action == 'rollback':
            old = db.execute("SELECT p.* FROM plans p JOIN jobs j ON j.plan=p.id WHERE p.target=? AND p.service=? AND p.action IN ('install','update') AND j.state='done' AND p.id!=? " + ('AND p.id=? ' if to else '') + 'ORDER BY j.finished_at DESC LIMIT 1',
                             (target, name, body.get('release') or svc['current_plan'], *([to] if to else []))).fetchone()
            if not old:
                raise Refused(f'There is no earlier working version of {name} to go back to.')
            was, body = body, json.loads(old['body'])
            body |= {'release': old['id'], 'diff': diff(was['compose'], body['compose']), 'warnings': ['Data written since then stays as it is.'] if body.get('has_data') else []}
        else:
            body |= {'release': body.get('release') or now_plan['id'], 'diff': '', 'warnings': []}
        body['previous'] = body.get('release') if action == 'restart' else svc['good_plan']
    return await store(action, target, name, body, origin, incident=incident)


async def fix(iid, origin):
    """The one fix DenOps offers for an open problem -> plan id."""
    from . import operate
    with d.connect() as db:
        r = db.execute("SELECT * FROM incidents WHERE id=? AND state='open'", (iid,)).fetchone()
        a = db.execute('SELECT * FROM assets WHERE id=?', (r['asset'],)).fetchone() if r else None
        op = json.loads(r['fix']).get('action') if r else None
    if not a or op not in ('restart', 'start'):
        raise Refused('That problem is over, or DenOps has no fix it is allowed to run for it.')
    attrs = json.loads(a['attrs'])
    if attrs.get('managed') and op == 'restart':
        return await simple_plan('restart', a['id'].split(':')[1].split('/')[0], attrs.get('project') or a['name'], origin, iid)
    return await operate.plan(op, a['id'], origin, iid)


# ---------------------------------------------------------------- approval
def offer(db, plan, owner, channel):
    """A single-use token bound to this exact plan, digest, target and owner."""
    token = secrets.token_urlsafe(18)
    db.execute('INSERT INTO approvals VALUES(?,?,?,?,?,?,?,NULL,?)', (secrets.token_hex(6), plan['id'], plan['digest'], plan['target'], owner, sha(token), time.time() + APPROVAL_TTL, channel))
    return token


def approve(db, plan_id, digest, token, owner, channel, elevated=False):
    now = time.time()
    a = db.execute('SELECT * FROM approvals WHERE token_hash=?', (sha(token or ''),)).fetchone()
    plan = db.execute('SELECT * FROM plans WHERE id=?', (plan_id,)).fetchone()
    why = None
    if not a or not plan or a['plan'] != plan_id or a['owner'] != owner or a['channel'] != channel:
        why = 'That approval is not valid for this plan.'
    elif a['used_at']:
        why = 'That approval was already used.'
    elif a['expires_at'] < now:
        why = 'That approval has expired. Open the plan again.'
    elif not (a['digest'] == digest == plan['digest'] and a['target'] == plan['target']):
        why = 'The plan changed after you opened it. Review it again.'
    elif plan['state'] != 'proposed':
        why = {'blocked': 'This plan has problems and cannot run.', 'replaced': 'A newer plan replaced this one.', 'dismissed': 'You dismissed this plan.'}.get(plan['state'], 'This plan was already approved.')
    elif plan['expires_at'] < now:
        why = 'This plan is more than a day old. Make a new one.'
    elif plan['risk'] == 'elevated' and not elevated:
        why = 'This one needs you to confirm it’s you in the app first.'
    elif sha(canonical([plan['action'], plan['target'], plan['service'], json.loads(plan['body'])])) != plan['digest']:
        why = 'The stored plan does not match its digest.'
    if why:
        d.audit(db, owner, 'approval.refused', {'plan': plan_id, 'why': why, 'channel': channel})
        return None, why
    db.execute('UPDATE approvals SET used_at=? WHERE id=?', (now, a['id']))
    db.execute('UPDATE approvals SET used_at=? WHERE plan=? AND used_at IS NULL', (now, plan_id))
    return enqueue(db, plan, f'{owner} via {channel}'), None


def who(db, authority):
    """Who approved it, in words the owner recognises. The audit trail keeps the exact identity."""
    kind, _, rest = authority.partition(' via ')[0].partition(':')
    if kind == 'device':
        row = db.execute('SELECT name FROM devices WHERE id=?', (rest,)).fetchone()
        return 'you, from ' + (row['name'] if row else 'a removed device')
    return {'telegram': 'you, on Telegram', 'rule': 'your rule'}.get(kind, authority)


def enqueue(db, plan, authority):
    jid, now = secrets.token_hex(5), time.time()
    db.execute("UPDATE plans SET state='approved' WHERE id=?", (plan['id'],))
    db.execute("INSERT INTO jobs(id,plan,lock,state,authority,created_at) VALUES(?,?,?,'queued',?,?)", (jid, plan['id'], f"{plan['target']}/{plan['service']}", authority, now))
    d.note(db, 'job', jid, f"{plan['title']} approved by {who(db, authority)}.", at=now)
    d.audit(db, authority, 'job.queue', {'job': jid, 'plan': plan['id'], 'digest': plan['digest'], 'target': plan['target']})
    return jid


# ---------------------------------------------------------------- running jobs
STEPS = {'install': ['check', 'trial', 'pull', 'deploy', 'verify'], 'update': ['check', 'trial', 'backup', 'pull', 'deploy', 'verify'],
         'rollback': ['backup', 'switch', 'verify'], 'restart': ['restart', 'verify'], 'remove': ['backup', 'remove'],
         'op:restart': ['operate', 'verify'], 'op:start': ['operate', 'verify'], 'op:stop': ['operate'], 'op:delete': ['operate']}
SAY = {'check': 'Checking the plan against the host again', 'trial': 'Trying it in the sandbox first', 'backup': 'Copying its data', 'pull': 'Downloading the exact image',
       'deploy': 'Starting it', 'verify': 'Checking over the network that it really works', 'switch': 'Starting the earlier version', 'restart': 'Restarting it', 'remove': 'Taking it down', 'operate': 'Doing it', 'undo': 'Putting things back'}
VERIFY = {'passes': 3, 'gap': 4, 'patience': 120}


class Held(Exception):
    pass


async def acceptance(url, expect, patience=None, kind='http'):
    """Three good answers in a row, measured by the core over the network."""
    end, streak, last = time.time() + (patience or VERIFY['patience']), 0, 'no answer'
    while time.time() < end:
        ok, last, _, _ = await probe.check(kind, url, expect or ({'status': 200} if kind == 'http' else {}))
        streak = streak + 1 if ok else 0
        if streak >= VERIFY['passes']:
            return True, last
        await asyncio.sleep(VERIFY['gap'])
    return False, last


def mark(jid, message, level='info', **fields):
    with d.connect(True) as db:
        if fields:
            db.execute('UPDATE jobs SET ' + ','.join(k + '=?' for k in fields) + ' WHERE id=?', (*fields.values(), jid))
        d.note(db, 'job', jid, redact(message), level)


async def trial(plan, body, jid):
    """Run the same image in the isolated sandbox before the real host sees it."""
    box = next((a for a in agents().values() if a.get('role') == 'sandbox'), None)
    if not box or box['id'] == plan['target']:
        return 'This is the sandbox host already.' if box else 'There is no sandbox, so this step was skipped.'
    name, doc = ('trial-' + plan['service'])[:39], yaml.safe_load(body['compose'])
    with d.connect() as db:
        port = await free_port(db, box['id'], d.get(db, 'limits'))
    doc['name'], shift = name, port
    for s in doc['services'].values():
        s.pop('container_name', None)
        ports = []
        for p in s.get('ports') or []:
            ports.append(f"{shift}:{policy.port(p)[1]}")
            shift += 1
        if ports:
            s['ports'] = ports
    doc['volumes'] = {k: {} for k in doc.get('volumes') or {}}
    text = yaml.safe_dump(doc, sort_keys=False)
    try:
        await act(box['id'], 'pull', name, {'images': [s['image'] for s in doc['services'].values()]}, jid + '-trial')
        await act(box['id'], 'deploy', name, {'compose': text, 'release': plan['id']}, jid + '-trial')
        ok, last = await acceptance(f"http://{box['address']}:{port}{body['probe']['path']}", body['probe']['expect'])
    finally:
        try:
            await act(box['id'], 'remove', name, {'attempt': time.time()}, jid + '-trial')
        except Exception:
            pass
    if not ok:
        raise Refused(f'It did not work in the sandbox ({last}). The real host was not touched.')
    return 'It worked in the sandbox: ' + last


async def step(name, plan, body, jid):
    t, s = plan['target'], plan['service']
    if name == 'check':
        r = await act(t, 'validate', s, {'compose': body['compose']}, jid)
        if r['problems']:
            raise Refused('Things changed since the plan was made: ' + ' '.join(r['problems']))
        return 'The plan still fits.'
    if name == 'trial':
        return await trial(plan, body, jid)
    if name == 'pull':
        await act(t, 'pull', s, {'images': [i['pinned'] for i in body['images']]}, jid)
        return f"Downloaded {', '.join(i['digest'][:19] for i in body['images'])}."
    if name == 'backup':
        r = await act(t, 'backup', s, {'release': jid}, jid)
        return f"Saved a {r['bytes'] / 1e6:.1f} MB copy."
    if name == 'deploy':
        await act(t, 'deploy', s, {'compose': body['compose'], 'release': plan['id']}, jid)
        return 'Docker started it.'
    if name == 'switch':
        await act(t, 'rollback', s, {'release': body['release']}, jid)
        return 'Docker started the earlier version.'
    if name in ('restart', 'remove'):
        await act(t, name, s, {}, jid)
        return 'Done.'
    if name == 'operate':
        from . import operate
        return await operate.run(plan, body, jid)
    if name == 'verify' and plan['action'].startswith('op:'):
        look = body.get('check')
        if not look:
            return 'It is running. Nothing checks more than that.'
        ok, last = await acceptance(look['target'], look['expect'], kind=look['kind'])
        if not ok:
            raise Refused(f'It is running again but still fails its check: {str(last).rstrip(".")}.')
        return f'Passed three checks in a row from DenOps: {last}.'
    if name == 'verify':
        ok, last = await acceptance(body['url'], body['probe']['expect'])
        if not ok:
            raise Refused(f'It started but did not pass its check: {str(last).rstrip(".")}.')
        return f"Passed three checks in a row from DenOps: {last}."


async def execute(jid):
    with d.connect(True) as db:
        job = dict(db.execute('SELECT * FROM jobs WHERE id=?', (jid,)).fetchone())
        plan = dict(db.execute('SELECT * FROM plans WHERE id=?', (job['plan'],)).fetchone())
        db.execute("UPDATE jobs SET state='running',started_at=COALESCE(started_at,?),attempts=attempts+1 WHERE id=?", (time.time(), jid))
        db.execute("UPDATE plans SET state='running' WHERE id=?", (plan['id'],))
    body, steps = json.loads(plan['body']), STEPS[plan['action']]
    data = json.loads(job['data'])
    if job['step'] == 'undo':
        return await undo(plan, body, jid, data.get('why', 'It failed.'), data)
    todo = steps[steps.index(job['step']):] if job['step'] in steps else steps
    for name in todo:
        with d.connect() as db:
            stopped = not d.get(db, 'automation')
        if stopped and name != 'verify':
            mark(jid, 'Stopped: automation is paused. It continues when you resume.', 'warning', state='held', step=name)
            return 'held'
        if name in ('deploy', 'switch', 'restart', 'remove', 'operate'):
            data['touched'] = True
        mark(jid, SAY[name] + '…', step=name, data=json.dumps(data))
        try:
            mark(jid, await step(name, plan, body, jid) or 'Done.')
        except (httpx.HTTPError, RuntimeError, OSError) as e:
            if job['attempts'] < 3:
                wait = 15 * 2 ** job['attempts']
                mark(jid, f"The host did not answer ({type(e).__name__}). Trying again in {wait} seconds.", 'warning', state='queued', not_before=time.time() + wait)
                return 'retry'
            return await undo(plan, body, jid, f'The host kept failing: {redact(e)}'[:300], data)
        except (Refused, ValueError) as e:
            return await undo(plan, body, jid, str(e), data)
    if plan['action'].startswith('op:'):
        from . import operate
        finish(plan, jid, 'done', operate.settled(plan, body, jid))
        return 'done'
    with d.connect(True) as db:
        sid, now = f"{plan['target']}/{plan['service']}", time.time()
        if plan['action'] == 'remove':
            db.execute('UPDATE services SET removed_at=? WHERE id=?', (now, sid))
            for a in db.execute("SELECT * FROM assets WHERE parent=? AND kind='container' AND gone_at IS NULL", ('docker:' + plan['target'],)).fetchall():
                attrs = json.loads(a['attrs'])
                if attrs.get('managed') and attrs.get('project') == plan['service']:
                    collect.retire(db, a, now)
        elif plan['action'] != 'restart':
            good = body.get('release') if plan['action'] == 'rollback' else plan['id']
            db.execute('INSERT INTO services VALUES(?,?,?,?,?,?,?,?,NULL) ON CONFLICT(id) DO UPDATE SET good_plan=excluded.good_plan,current_plan=excluded.current_plan,probe=excluded.probe,source=excluded.source,removed_at=NULL',
                       (sid, plan['target'], plan['service'], good, good, body['url'], json.dumps(body['source']), now))
    finish(plan, jid, 'done', f"{plan['title']}: done. " + ('Its volumes were kept.' if plan['action'] == 'remove' else f"It answers at {body['url']}"))
    return 'done'


async def undo(plan, body, jid, why, data):
    """Return to the last known good version, prove it, and never touch data."""
    if not data.get('touched') or plan['action'] in ('restart', 'remove') or plan['action'].startswith('op:'):
        if body.get('assets'):
            from . import operate
            operate.quiet(jid)
        finish(plan, jid, 'failed', f"{plan['title']} failed: {why}" + ('' if data.get('touched') else ' Nothing was changed.'))
        return 'failed'
    data['why'] = why
    mark(jid, f'{why} {SAY["undo"]}…', 'error', step='undo', data=json.dumps(data))
    t, s, back = plan['target'], plan['service'], body.get('previous')
    try:
        await act(t, 'rollback', s, {'release': back}, jid)
        if back:
            with d.connect() as db:
                old = json.loads(db.execute('SELECT body FROM plans WHERE id=?', (back,)).fetchone()[0])
            ok, last = await acceptance(old['url'], old['probe']['expect'])
            if not ok:
                raise Refused(f'The previous version does not pass its check either ({last}).' + (' The data may have been changed by the new version. A copy from before is on the host.' if body.get('has_data') else ''))
    except Exception as e:
        finish(plan, jid, 'needs-you', f"{plan['title']} failed and could not be undone: {redact(e)}")
        return 'needs-you'
    finish(plan, jid, 'rolled-back', f"{plan['title']} failed: {why} " + ('The previous version is running again and passes its check.' if back else 'It was taken down again.'))
    return 'rolled-back'


def finish(plan, jid, state, message):
    from .notify import queue
    message = redact(message)
    with d.connect(True) as db:
        db.execute('UPDATE jobs SET state=?,finished_at=?,error=? WHERE id=?', (state, time.time(), '' if state == 'done' else message, jid))
        db.execute('UPDATE plans SET state=? WHERE id=?', (state, plan['id']))
        d.note(db, 'job', jid, message, 'info' if state == 'done' else 'error')
        d.audit(db, 'denops', 'job.' + state, {'job': jid, 'plan': plan['id'], 'digest': plan['digest']})
        if not plan['service'].startswith('trial-'):
            body = json.loads(plan['body'])
            queue(db, 'job:' + jid, {'title': plan['title'] + {'done': ': done' if plan['action'].startswith('op:') else ' is done', 'failed': ' failed', 'rolled-back': ' was rolled back', 'needs-you': ' needs you'}[state], 'text': message, 'link': '#job/' + jid, 'job': jid, 'severity': 'ok' if state == 'done' else 'high',
                                     'actions': [{'label': 'Turn it back on', 'say': 'turn on ' + body.get('what', '')[:40]}] if plan['action'] == 'op:stop' and state == 'done' else []})


async def work():
    """Start every job whose service is free. Interrupted jobs continue from their recorded step."""
    with d.connect(True) as db:
        now, busy, ready = time.time(), {r[0] for r in db.execute("SELECT lock FROM jobs WHERE state='running'")}, []
        on = d.get(db, 'automation')
        for j in db.execute("SELECT * FROM jobs WHERE state IN ('queued','held') ORDER BY created_at").fetchall():
            if j['lock'] in busy or j['not_before'] > now or not on:
                continue
            busy.add(j['lock'])
            ready.append(j['id'])
            db.execute("UPDATE jobs SET state='running' WHERE id=?", (j['id'],))
    return ready


def recover():
    """At startup nothing can truly be running, so anything marked that way was interrupted."""
    with d.connect(True) as db:
        rows = db.execute("SELECT * FROM jobs WHERE state='running'").fetchall()
        for j in rows:
            db.execute("UPDATE jobs SET state='queued',not_before=0 WHERE id=?", (j['id'],))
            d.note(db, 'job', j['id'], f"DenOps restarted. Continuing from “{SAY.get(j['step'], 'the start')}”.", 'warning')
        return len(rows)


# ---------------------------------------------------------------- global stop
async def automation(on, actor):
    with d.connect(True) as db:
        d.put(db, 'automation', on)
        d.note(db, 'system', None, 'Automation resumed.' if on else 'All automation stopped.', 'info' if on else 'warning')
        d.audit(db, actor, 'automation.' + ('resume' if on else 'stop'), {})
    results = {}
    for a in agents():
        try:
            await act(a, 'stop', 'all', {'stopped': not on, 'attempt': time.time()}, 'stop-' + secrets.token_hex(4), 8)
            results[a] = True
        except Exception:
            results[a] = False             # the core already refuses to start anything, so this host is only not double-locked
    return results


# ---------------------------------------------------------------- acting within rules
def recent(db, target, service, action, seconds):
    return db.execute("SELECT COUNT(*),MAX(j.created_at) FROM jobs j JOIN plans p ON p.id=j.plan WHERE p.target=? AND p.service=? AND p.action=? AND j.created_at>?", (target, service, action, time.time() - seconds)).fetchone()


async def autopilot(memo):
    """Self-heal, roll out trusted builds and install approved templates, only where a rule says so."""
    with d.connect() as db:
        on, sleepy = d.get(db, 'automation'), None
        from .engine import sleeping
        sleepy = sleeping(db, time.time())
        services = [dict(r) for r in db.execute('SELECT * FROM services WHERE removed_at IS NULL')]
        policies = {t: rules(db, t) for t in agents()}
        busy = {r[0] for r in db.execute("SELECT lock FROM jobs WHERE state IN ('queued','running','held')")}
        rows = db.execute("SELECT id,status,parent,name,attrs FROM assets WHERE gone_at IS NULL AND kind='container'").fetchall()
        states = {r['id']: r['status'] for r in rows}
        owned = {r['id']: (r['parent'].split(':')[1], json.loads(r['attrs']).get('project') or r['name']) for r in rows if r['parent'] and json.loads(r['attrs']).get('managed')}
        open_inc = {r['asset']: r['id'] for r in db.execute("SELECT * FROM incidents WHERE state='open'")}
    if not on or sleepy:
        return
    from . import operate
    await operate.heal()
    for s in services:
        p = policies.get(s['target'], DEFAULT_POLICY)
        aid = next((a for a, project in owned.items() if project == (s['target'], s['name']) and states.get(a) == 'down' and a in open_inc), None)
        if s['id'] in busy:
            continue
        if aid:
            with d.connect() as db:
                n, last = recent(db, s['target'], s['name'], 'restart', 86400)
            if p['auto_restart'] and n < p['max_per_day'] and (not last or time.time() - last > p['cooldown']):
                await run_rule('restart', s, 'auto_restart', open_inc[aid])
        if memo.get('updates', 0) < time.time() - 1800:
            await look_for_update(s, p)
    if memo.get('updates', 0) < time.time() - 1800:
        memo['updates'] = time.time()
    if memo.get('ideas', 0) < time.time() - 6 * 3600:
        memo['ideas'] = time.time()
        if await ideas(policies) is False:
            memo['ideas'] -= 6 * 3600 - 300


async def run_rule(action, s, rule, incident=None, pid=None):
    pid = pid or await simple_plan(action, s['target'], s['name'], 'rule:' + rule, incident)
    with d.connect(True) as db:
        plan = db.execute('SELECT * FROM plans WHERE id=?', (pid,)).fetchone()
        if plan['state'] == 'proposed' and rules(db, s['target'])[rule] and d.get(db, 'automation'):
            return enqueue(db, plan, f"your {rule.replace('_', '-')} rule")


async def look_for_update(s, p):
    """New digest behind the same tag → plan. It only runs by itself if it is your own repo and that commit's checks passed."""
    from .github import verdict_of
    with d.connect() as db:
        body = json.loads(db.execute('SELECT body FROM plans WHERE id=?', (s['good_plan'],)).fetchone()[0])
        owner = c.lab().get('github', {}).get('owner', '')
    try:
        changed, trusted, wanted = False, True, []
        for i in body['images']:
            new = await registry.inspect(i['pinned'].split('@')[0])
            wanted.append(new['digest'])
            if new['digest'] != i['digest']:
                changed = True
                m = re.search(r'github\.com/([\w.-]+/[\w.-]+)', new['source'] or '')
                with d.connect() as db:
                    runs = [dict(r) for r in db.execute('SELECT * FROM runs WHERE sha=?', (new['revision'] or '-',))]
                trusted &= bool(owner and m and m[1].split('/')[0].lower() == owner.lower() and verdict_of(runs) == 'passed')
        if not changed:
            return
        with d.connect() as db:
            failed = db.execute("SELECT body FROM plans WHERE target=? AND service=? AND action='update' AND (state IN ('proposed','dismissed','rolled-back','failed','blocked','needs-you'))", (s['target'], s['name'])).fetchall()
        if any([x['digest'] for x in json.loads(f[0])['images']] == wanted for f in failed):
            return                                   # already offered, dismissed or proven bad: do not nag or retry
        src = body['source'] | ({} if body['source'].get('template') or body['source'].get('image') or body['source'].get('repo') else {'compose': body['compose']})
        pid = await build(src, s['target'], s['name'], 'rule:auto_update' if p['auto_update'] and trusted else 'denops')
        if p['auto_update'] and trusted:
            await run_rule('update', s, 'auto_update', pid=pid)
    except (Refused, ValueError, httpx.HTTPError):
        return


async def ideas(policies):
    """Suggest one useful service that nothing in the inventory already covers. Quietly: it appears under Deploys."""
    with d.connect() as db:
        names = ' '.join(r[0].lower() for r in db.execute("SELECT name FROM assets WHERE gone_at IS NULL"))
        seen = {json.loads(r[0])['source'].get('template') for r in db.execute("SELECT body FROM plans WHERE action='install' AND NOT (state='blocked' AND created_at<?)", (time.time() - 86400,))}
        ready = {r[0].removeprefix('docker-') for r in db.execute("SELECT name FROM collectors WHERE name LIKE 'docker-%' AND state='ok' AND last_ok>?", (time.time() - 300,))}
        approved, count = set(d.get(db, 'catalog_approved') or []), db.execute('SELECT COUNT(*) FROM services WHERE removed_at IS NULL').fetchone()[0]
        limit = d.get(db, 'limits')['max_installs']
    if count >= limit:
        return
    for t in catalog().values():
        if t['id'] in seen or t['id'] == 'canary' or any(x in names for x in t.get('covers', [])):
            continue
        target = next((a for a, p in policies.items() if p['auto_install'] and t['id'] in approved), None)
        if (target or place()) not in ready:
            return False                             # its host has not answered yet; try again in five minutes
        try:
            pid = await build({'template': t['id']}, target or place(), t['id'], 'rule:auto_install' if target else 'denops')
            if target:
                await run_rule('install', {'target': target, 'name': t['id']}, 'auto_install', pid=pid)
        except (Refused, ValueError, httpx.HTTPError):
            pass
        return
