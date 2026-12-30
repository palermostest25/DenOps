import contextlib
import json
import logging
import re
import secrets
import time
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from . import chat, collect, config as c, db as d, doctor, engine, loops, notify, operate, ops, projects, telegram
from .security import grant_public, keys, same, secret, sha, store_secret

STATIC = Path(__file__).parent / 'static'
COOKIE = '__Host-denops'
SECRETS = {'github-token': 'GitHub', 'proxmox-token': 'Proxmox', 'truenas-key': 'TrueNAS', 'rackpilot-token': 'RackPilot', 'telegram-token': 'Telegram bot', 'ai-key': 'AI gateway', 'ntfy-url': 'ntfy topic', 'ntfy-token': 'ntfy token', 'heartbeat-url': 'Outside observer'}
logging.getLogger('httpx').setLevel(logging.WARNING)          # request lines would contain the bot token


@contextlib.asynccontextmanager
async def lifespan(app):
    keys()
    d.init()
    tasks = await loops.start() if not getattr(app.state, 'no_loops', False) else []
    yield
    for t in tasks:
        t.cancel()

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.mount('/static', StaticFiles(directory=STATIC), name='static')
PUBLIC = {'/', '/healthz', '/ca.crt', '/manifest.webmanifest', '/sw.js', '/api/login', '/api/pair', '/api/hello'}
CSP = "default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"


@app.middleware('http')
async def guard(request: Request, call_next):
    path = request.url.path
    request.state.device = None
    bearer = request.headers.get('authorization', '')
    by_header = bearer.startswith('Bearer ')
    token = bearer[7:] if by_header else request.cookies.get(COOKIE, '')
    if token:
        with d.connect() as db:
            row = db.execute('SELECT * FROM devices WHERE token_hash=? AND revoked=0', (sha(token),)).fetchone()
        if row and (row['kind'] == 'app' or time.time() - (row['seen_at'] or 0) < 30 * 86400):
            request.state.device = dict(row)
            if time.time() - (row['seen_at'] or 0) > 60:
                with d.connect(True) as db:
                    db.execute('UPDATE devices SET seen_at=? WHERE id=?', (time.time(), row['id']))
    if path not in PUBLIC and not path.startswith('/static/'):
        if not request.state.device:
            return JSONResponse({'detail': 'Sign in to continue.'}, 401)
        if request.method not in ('GET', 'HEAD') and not by_header and not same(request.headers.get('x-csrf-token', ''), request.state.device['csrf']):
            return JSONResponse({'detail': 'Your session changed. Reload the page.'}, 403)
    if request.method not in ('GET', 'HEAD', 'OPTIONS'):
        origin = request.headers.get('origin')
        if origin and origin not in (c.PUBLIC_URL, str(request.base_url).rstrip('/')):
            return JSONResponse({'detail': 'That request came from another site.'}, 403)
        if int(request.headers.get('content-length') or 0) > 300_000:
            return JSONResponse({'detail': 'Too large.'}, 413)
    r = await call_next(request)
    r.headers.update({'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': CSP, 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()', 'Strict-Transport-Security': 'max-age=31536000'})
    if not path.startswith('/static/fonts'):
        r.headers['Cache-Control'] = 'no-cache' if path.startswith('/static/') or path in ('/', '/sw.js') else 'no-store'
    return r


@app.exception_handler(ops.Refused)
async def refused(_, e):
    return JSONResponse({'detail': str(e)}, 409)


def actor(request):
    return 'device:' + request.state.device['id']


def elevated(request):
    return request.state.device['elevated_until'] > time.time()


def need_elevated(request):
    if not elevated(request):
        raise HTTPException(428, 'Confirm it’s you first.')


# ---------------------------------------------------------------- pages and health
@app.get('/')
def index():
    return HTMLResponse((STATIC / 'index.html').read_text().replace('{{VERSION}}', c.VERSION).replace('{{REVISION}}', c.REVISION[:7]))


@app.get('/manifest.webmanifest')
def manifest():
    return FileResponse(STATIC / 'manifest.webmanifest', media_type='application/manifest+json')


@app.get('/sw.js')
def worker():
    return Response((STATIC / 'sw.js').read_text().replace('{{BUILD}}', c.VERSION + '-' + c.REVISION[:7]).replace('{{VERSION}}', c.VERSION), media_type='text/javascript')


@app.get('/ca.crt')
def ca():
    path = c.DATA / 'tls' / 'ca.crt'
    if not path.exists():
        raise HTTPException(404, 'This installation has no certificate of its own.')
    return FileResponse(path, media_type='application/x-x509-ca-cert', filename='DenOps.crt')


@app.get('/healthz')
def health():
    """Ready means the rules and checks are actually running, not that the web server answers."""
    try:
        with d.connect() as db:
            seen = d.get(db, 'sleep') or {}
    except Exception:
        return JSONResponse({'status': 'unavailable'}, 503)
    ok = loops.healthy()
    s = seen.get('status') or {}
    body = {'status': 'ok' if ok else 'starting' if loops.starting() else 'stalled', 'worker_alive': ok, 'version': c.VERSION, 'revision': c.REVISION, 'planned_sleep': {'from': engine._stamp(s.get('next_shutdown')), 'to': engine._stamp(s.get('next_start'))} if s.get('armed') and s.get('schedule_armed') else None}
    return JSONResponse(body, 200 if ok else 503)


# ---------------------------------------------------------------- signing in
def throttle(db, address):
    row = db.execute('SELECT * FROM login_attempts WHERE address=?', (address,)).fetchone()
    if row and row['since'] > time.time() - 900 and row['attempts'] >= 8:
        raise HTTPException(429, 'Too many attempts. Try again in 15 minutes.')


def miss(db, address):
    db.execute('INSERT INTO login_attempts VALUES(?,1,?) ON CONFLICT(address) DO UPDATE SET attempts=CASE WHEN since<? THEN 1 ELSE attempts+1 END,since=CASE WHEN since<? THEN excluded.since ELSE since END', (address, time.time(), time.time() - 900, time.time() - 900))


def new_device(db, name, kind):
    token, confirm, now = secrets.token_urlsafe(32), secrets.token_urlsafe(32), time.time()
    did = secrets.token_hex(5)
    db.execute('INSERT INTO devices(id,name,kind,token_hash,confirm_hash,created_at,seen_at,elevated_until,csrf) VALUES(?,?,?,?,?,?,?,?,?)',
               (did, re.sub(r'[^\w .\'’()-]', '', name)[:40] or 'Device', kind, sha(token), sha(confirm) if kind == 'app' else '', now, now, now + 300 if kind == 'web' else 0, secrets.token_urlsafe(18)))
    return did, token, confirm


@app.get('/api/hello')
def hello():
    return {'app': 'DenOps', 'version': c.VERSION}


@app.post('/api/login')
async def login(request: Request):
    body = await request.json()
    address, failed = request.client.host, False
    with d.connect(True) as db:
        throttle(db, address)
        if not same(str(body.get('password', ''))[:300], keys()['ADMIN_PASSWORD']):
            miss(db, address)
            d.audit(db, 'unknown', 'login.failed', {'address': address})
            failed = True
        else:
            db.execute('DELETE FROM login_attempts WHERE address=?', (address,))
            did, token, _ = new_device(db, str(body.get('name') or 'Browser'), 'web')
            d.audit(db, 'device:' + did, 'login', {'address': address})
    if failed:
        raise HTTPException(401, 'That password is not right.')
    r = JSONResponse({'ok': True})
    r.set_cookie(COOKIE, token, max_age=30 * 86400, secure=True, httponly=True, samesite='strict', path='/')
    return r


@app.post('/api/pair')
async def pair(request: Request):
    """Swap a one-time code from a signed-in screen for this phone's own revocable token."""
    body = await request.json()
    address, result = request.client.host, None
    with d.connect(True) as db:
        throttle(db, address)
        code = sha(re.sub(r'\W', '', str(body.get('code', ''))).upper())
        if db.execute("DELETE FROM pairings WHERE hash=? AND kind='device' AND expires_at>?", (code, time.time())).rowcount:
            did, token, confirm = new_device(db, str(body.get('name') or 'Phone'), 'app')
            d.audit(db, 'device:' + did, 'device.paired', {'address': address, 'name': body.get('name')})
            d.note(db, 'system', None, f"{str(body.get('name') or 'A phone')[:40]} was paired.")
            result = {'token': token, 'confirm': confirm}
        else:
            miss(db, address)
    if not result:
        raise HTTPException(401, 'That code is wrong or has expired.')
    return result


@app.post('/api/elevate')
async def elevate(request: Request):
    body, ok = await request.json(), False
    with d.connect(True) as db:
        throttle(db, request.client.host)
        dev = request.state.device
        ok = same(str(body.get('password', ''))[:300], keys()['ADMIN_PASSWORD']) if body.get('password') else bool(dev['confirm_hash']) and same(sha(str(body.get('confirm', ''))), dev['confirm_hash'])
        if ok:
            db.execute('UPDATE devices SET elevated_until=? WHERE id=?', (time.time() + 300, dev['id']))
        else:
            miss(db, request.client.host)
        d.audit(db, actor(request), 'elevate.' + ('ok' if ok else 'failed'), {})
    if not ok:
        raise HTTPException(401, 'That did not match.')
    return {'ok': True}


@app.post('/api/logout')
def logout(request: Request):
    with d.connect(True) as db:
        db.execute("UPDATE devices SET revoked=1,push='' WHERE id=?", (request.state.device['id'],))
    r = JSONResponse({'ok': True})
    r.delete_cookie(COOKIE, path='/', secure=True, httponly=True, samesite='strict')
    return r


# ---------------------------------------------------------------- reading
def shape(r, *fields):
    out = dict(r)
    for f in fields:
        out[f] = json.loads(out[f])
    return out


ORDER = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, opened_at DESC"


@app.get('/api/state')
def state(request: Request):
    now = time.time()
    with d.connect() as db:
        dev = request.state.device
        incidents = [shape(r, 'evidence', 'affected', 'fix') for r in db.execute(f"SELECT * FROM incidents WHERE state='open' ORDER BY {ORDER}")]
        counts = dict(db.execute("SELECT status,COUNT(*) FROM assets WHERE gone_at IS NULL AND kind!='metrics source' GROUP BY status").fetchall())
        plans = [plan_card(r) for r in db.execute("SELECT * FROM plans WHERE state='proposed' AND expires_at>? ORDER BY created_at DESC", (now,))]
        active = [dict(r) for r in db.execute("SELECT j.id,j.state,j.step,j.created_at,p.title,p.target FROM jobs j JOIN plans p ON p.id=j.plan WHERE j.state IN ('queued','running','held') ORDER BY j.created_at")]
        hosts = [shape(r, 'attrs') for r in db.execute("SELECT * FROM assets WHERE gone_at IS NULL AND kind IN ('host','docker host','gateway') ORDER BY kind DESC,name")]
        owner = d.get(db, 'telegram_owner')
        settings = {k: d.get(db, k) for k in ('automation', 'theme', 'digest', 'digest_hour', 'ai_enabled', 'limits')}
        scopes = operate.scopes(db)
        settings |= {'policies': {s['id']: ops.rules(db, s['id']) for s in scopes}, 'catalog_approved': d.get(db, 'catalog_approved') or []}
        return {'now': now, 'timezone': c.TZ, 'version': c.VERSION, 'csrf': dev['csrf'], 'device': {k: dev[k] for k in ('id', 'name', 'kind')} | {'push': bool(dev['push']), 'elevated': elevated(request)}, 'healthy': loops.healthy(),
                'incidents': incidents, 'counts': counts, 'plans': plans, 'jobs': active, 'hosts': hosts, 'settings': settings, 'sleep': engine.sleeping(db, now), 'collectors': [dict(r) for r in db.execute('SELECT * FROM collectors ORDER BY name')], 'scopes': scopes,
                'questions': [{k: q[k] for k in ('id', 'text', 'asked_at', 'project_title')} | {'options': [[o, projects.OPTIONS[o]] for o in q['options']]} for q in projects.waiting(db)],
                'projects': [{k: p[k] for k in ('id', 'kind', 'title', 'next_at')} | {'text': p['data'].get('text', ''), 'off': len(p['data'].get('off', [])), 'kept': len(p['data'].get('kept', []))} for p in projects.active(db)],
                'windows': [dict(r) for r in db.execute('SELECT * FROM windows WHERE end>? ORDER BY start', (now,))], 'telegram': {'token': bool(secret(db, 'telegram-token')), 'owner': owner, 'pending': telegram.pending(db)},
                'ai': doctor.ready(db), 'heartbeat': bool(secret(db, 'heartbeat-url')), 'agents': [{'id': a['id'], 'name': a.get('name', a['id']), 'role': a.get('role', ''), 'connected': bool(secret(db, f"agent-{a['id']}-token"))} for a in ops.agents().values()]}


def plan_card(r):
    b = json.loads(r['body'])
    return {k: r[k] for k in ('id', 'action', 'target', 'service', 'title', 'risk', 'origin', 'state', 'created_at', 'expires_at', 'incident')} | {'host': b['host'], 'images': [i['pinned'].split('@')[0] for i in b.get('images', [])], 'why': (ops.catalog().get(b['source'].get('template')) or {}).get('why', '')}


@app.get('/api/services')
def services():
    with d.connect() as db:
        links = {r['asset']: r for r in db.execute('SELECT * FROM links')}
        return [{'id': r['id'], 'kind': r['kind'], 'name': r['name'], 'parent': r['parent'], 'status': r['status'], 'reason': r['status_reason'], 'since': r['status_since'], 'observed_at': r['observed_at'],
                 'managed': json.loads(r['attrs']).get('managed', False), 'project': json.loads(r['attrs']).get('project'), 'verdict': json.loads(links[r['id']]['trace']).get('verdict') if r['id'] in links else None}
                for r in db.execute('SELECT * FROM assets WHERE gone_at IS NULL ORDER BY name COLLATE NOCASE')]


@app.get('/api/service/{aid:path}')
def service(aid: str):
    with d.connect() as db:
        r = db.execute('SELECT * FROM assets WHERE id=?', (aid,)).fetchone()
        if not r:
            raise HTTPException(404, 'That is no longer in the inventory.')
        link = db.execute('SELECT * FROM links WHERE asset=?', (aid,)).fetchone()
        parent = db.execute('SELECT id,name,status FROM assets WHERE id=?', (r['parent'],)).fetchone()
        u = operate.unit(db, r) if not r['gone_at'] else None
        can = [] if operate.refusal(db, u) else (['restart', 'stop'] if u['running'] else ['start'] + (['delete'] if u['kind'] == 'docker' else []))
        return shape(r, 'attrs') | {'can': can, 'unit': u and {'name': u['name'], 'members': u['members']}, 'probes': [shape(p, 'data', 'expect') for p in db.execute('SELECT * FROM probes WHERE asset=?', (aid,))], 'link': shape(link, 'trace') if link else None, 'parent_asset': dict(parent) if parent else None,
                                    'collector': next((dict(x) for x in db.execute('SELECT * FROM collectors WHERE name=?', (r['source'],))), None), 'children': [dict(x) for x in db.execute('SELECT id,name,status FROM assets WHERE parent=? AND gone_at IS NULL ORDER BY name', (aid,))],
                                    'incidents': [dict(x) for x in db.execute('SELECT id,title,state,opened_at,resolved_at FROM incidents WHERE asset=? ORDER BY id DESC LIMIT 6', (aid,))], 'timeline': [dict(x) for x in db.execute("SELECT * FROM timeline WHERE kind='asset' AND ref=? ORDER BY id DESC LIMIT 12", (aid,))]}


@app.get('/api/incident/{iid}')
def incident(iid: int):
    with d.connect() as db:
        r = db.execute('SELECT * FROM incidents WHERE id=?', (iid,)).fetchone()
        if not r:
            raise HTTPException(404, 'That incident does not exist.')
        plan = db.execute('SELECT * FROM plans WHERE incident=? ORDER BY created_at DESC LIMIT 1', (iid,)).fetchone()
        job = db.execute('SELECT id,state FROM jobs WHERE plan=?', (plan['id'],)).fetchone() if plan else None
        return shape(r, 'evidence', 'affected', 'fix') | {'diagnosis': (db.execute('SELECT text FROM diagnoses WHERE incident=?', (iid,)).fetchone() or [''])[0], 'timeline': [dict(x) for x in db.execute("SELECT * FROM timeline WHERE kind='incident' AND ref=? ORDER BY id", (str(iid),))], 'plan': plan_card(plan) if plan else None, 'job': dict(job) if job else None}


@app.get('/api/repos')
def repos():
    with d.connect() as db:
        links = {}
        for l in db.execute('SELECT l.*,a.name AS label,a.status FROM links l JOIN assets a ON a.id=l.asset WHERE a.gone_at IS NULL'):
            links.setdefault(l['repo'], []).append({'asset': l['asset'], 'name': l['label'], 'status': l['status'], 'verdict': json.loads(l['trace']).get('verdict'), 'text': json.loads(l['trace']).get('text')})
        out = []
        for r in db.execute('SELECT * FROM repos ORDER BY pushed_at DESC'):
            tip = db.execute("SELECT * FROM runs WHERE repo=? AND branch=? AND event!='pull_request' ORDER BY id DESC LIMIT 1", (r['name'], r['default_branch'])).fetchone()
            from .github import verdict_of
            runs = [dict(x) for x in db.execute('SELECT * FROM runs WHERE repo=? AND sha=?', (r['name'], tip['sha']))] if tip else []
            extra = json.loads(r['data'])
            out.append({'name': r['name'], 'private': bool(r['private']), 'archived': bool(r['archived']), 'branch': r['default_branch'], 'head': (r['head'] or '')[:7], 'release': r['release'], 'pushed_at': r['pushed_at'], 'checked_at': r['checked_at'], 'error': r['error'],
                        'ci': verdict_of(runs) if runs else ('none' if extra.get('ci') else 'absent') if r['checked_at'] else 'unchecked', 'ci_url': tip['url'] if tip else None, 'links': links.get(r['name'], [])})
        return out


@app.get('/api/deploys')
def deploys():
    with d.connect() as db:
        return {'plans': [plan_card(r) for r in db.execute("SELECT * FROM plans WHERE state IN ('proposed','blocked') AND expires_at>? ORDER BY created_at DESC LIMIT 20", (time.time(),))],
                'jobs': [dict(r) for r in db.execute('SELECT j.id,j.state,j.step,j.error,j.authority,j.created_at,j.finished_at,p.title,p.target,p.service FROM jobs j JOIN plans p ON p.id=j.plan ORDER BY j.created_at DESC LIMIT 40')],
                'services': [dict(r) for r in db.execute('SELECT * FROM services WHERE removed_at IS NULL ORDER BY name')], 'catalog': list(ops.catalog().values())}


@app.get('/api/plan/{pid}')
def plan(pid: str, request: Request):
    with d.connect(True) as db:
        r = db.execute('SELECT * FROM plans WHERE id=?', (pid,)).fetchone()
        if not r:
            raise HTTPException(404, 'That plan does not exist.')
        out, job = shape(r, 'body'), db.execute('SELECT id,state FROM jobs WHERE plan=?', (pid,)).fetchone()
        out['body']['compose'] = ops.visible(out['body'].get('compose', ''))
        if r['state'] == 'proposed' and r['expires_at'] > time.time():
            out['approval'] = ops.offer(db, r, actor(request), 'app')
        return out | {'job': dict(job) if job else None}


@app.get('/api/job/{jid}')
def job(jid: str):
    with d.connect() as db:
        r = db.execute('SELECT j.*,p.title,p.action,p.target,p.service,p.body FROM jobs j JOIN plans p ON p.id=j.plan WHERE j.id=?', (jid,)).fetchone()
        if not r:
            raise HTTPException(404, 'That job does not exist.')
        b = json.loads(r['body'])
        return {k: r[k] for k in r.keys() if k not in ('body', 'data')} | {'host': b['host'], 'approved_by': ops.who(db, r['authority']), 'url': b.get('url'), 'steps': [{'id': s, 'text': ops.SAY[s]} for s in ops.STEPS[r['action']]], 'timeline': [dict(x) for x in db.execute("SELECT * FROM timeline WHERE kind='job' AND ref=? ORDER BY id", (jid,))]}


@app.get('/api/activity')
def activity(view: str = 'all', before: int = 0):
    before = before or 1 << 60
    with d.connect() as db:
        if view == 'audit':
            return {'intact': d.audit_intact(db), 'rows': [dict(r) for r in db.execute('SELECT id,at,actor,action,detail FROM audit WHERE id<? ORDER BY id DESC LIMIT 50', (before,))]}
        if view == 'incidents':
            return {'rows': [shape(r, 'evidence', 'affected', 'fix') for r in db.execute('SELECT * FROM incidents WHERE id<? ORDER BY id DESC LIMIT 50', (before,))]}
        return {'rows': [dict(r) for r in db.execute('SELECT * FROM timeline WHERE id<? ORDER BY id DESC LIMIT 60', (before,))]}


# ---------------------------------------------------------------- acting
@app.post('/api/incident/{iid}/snooze')
async def snooze(iid: int, request: Request):
    hours = float((await request.json()).get('hours', 4))
    if not 0 <= hours <= 168:
        raise HTTPException(422, 'Choose up to a week.')
    with d.connect(True) as db:
        until = time.time() + hours * 3600 if hours else None
        if not db.execute("UPDATE incidents SET snooze_until=? WHERE id=? AND state='open'", (until, iid)).rowcount:
            raise HTTPException(409, 'That incident is already resolved.')
        d.note(db, 'incident', iid, f'Snoozed until {engine.local(until)}.' if until else 'Snooze ended.')
        d.audit(db, actor(request), 'incident.snooze', {'id': iid, 'hours': hours})
    return {'ok': True}


@app.post('/api/incident/{iid}/fix')
async def fix(iid: int, request: Request):
    return {'plan': await ops.fix(iid, actor(request))}


@app.post('/api/switch')
async def switch(request: Request):
    """Plan a restart, start, stop or removal of something that was already there."""
    b = await request.json()
    if b.get('op') not in operate.WORD:
        raise HTTPException(422, 'Choose restart, start, stop or remove.')
    return {'plan': await operate.plan(b['op'], str(b.get('id')), actor(request))}


@app.post('/api/question/{qid}')
async def answer(qid: str, request: Request):
    out = await projects.reply(qid, str((await request.json()).get('answer')), actor(request), 'app')
    return {k: out.get(k) for k in ('text', 'actions', 'job')}


@app.delete('/api/project/{pid}')
def end_project(pid: str, request: Request):
    if not projects.end(pid, actor(request)):
        raise HTTPException(409, 'That is not ongoing any more.')
    return {'ok': True}


@app.post('/api/service/ignore')
async def ignore(request: Request):
    b = await request.json()
    with d.connect(True) as db:
        db.execute('UPDATE assets SET ignored=? WHERE id=?', (int(bool(b['ignored'])), b['id']))
        d.audit(db, actor(request), 'asset.ignore', b)
    return {'ok': True}


@app.post('/api/windows')
async def window(request: Request):
    b, now = await request.json(), time.time()
    hours = float(b.get('hours', 1))
    if not 0 < hours <= 168:
        raise HTTPException(422, 'Choose up to a week.')
    with d.connect(True) as db:
        scope = str(b.get('scope') or 'all')
        row = db.execute('SELECT name FROM assets WHERE id=?', (scope,)).fetchone()
        if scope != 'all' and not row:
            raise HTTPException(404, 'That is not in the inventory.')
        db.execute("INSERT INTO windows(scope,start,end,reason,origin) VALUES(?,?,?,?,'owner')", (scope, now, now + hours * 3600, f'Planned maintenance until {engine.local(now + hours * 3600)}.'))
        d.note(db, 'system', None, f"Maintenance started for {row['name'] if row else 'everything'}.")
        d.audit(db, actor(request), 'window.create', {'scope': scope, 'hours': hours})
    return {'ok': True}


@app.delete('/api/windows/{wid}')
def end_window(wid: int, request: Request):
    with d.connect(True) as db:
        db.execute('UPDATE windows SET end=? WHERE id=?', (time.time(), wid))
        d.audit(db, actor(request), 'window.end', {'id': wid})
    return {'ok': True}


@app.post('/api/plans')
async def make_plan(request: Request):
    b = await request.json()
    if b.get('action') in ('restart', 'rollback', 'remove'):
        return {'plan': await ops.simple_plan(b['action'], str(b['target']), str(b['service']), actor(request), to=b.get('to'))}
    source = {k: b[k] for k in ('repo', 'image', 'compose', 'template', 'port', 'path', 'ref') if b.get(k)}
    values = {str(k)[:80]: str(v)[:2000] for k, v in (b.get('values') or {}).items()}
    return {'plan': await ops.build(source, str(b.get('target', '')), str(b.get('name', '')).strip().lower(), actor(request), values)}


@app.post('/api/plan/{pid}/approve')
async def approve(pid: str, request: Request):
    b = await request.json()
    with d.connect(True) as db:
        r = db.execute('SELECT risk FROM plans WHERE id=?', (pid,)).fetchone()
        if r and r['risk'] == 'elevated' and not elevated(request):
            raise HTTPException(428, 'Confirm it’s you first.')
        jid, why = ops.approve(db, pid, str(b.get('digest', '')), str(b.get('token', '')), actor(request), 'app', elevated(request))
    if not jid:
        raise HTTPException(409, why)
    return {'job': jid}


@app.post('/api/plan/{pid}/dismiss')
def dismiss(pid: str, request: Request):
    with d.connect(True) as db:
        db.execute("UPDATE plans SET state='dismissed' WHERE id=? AND state IN ('proposed','blocked')", (pid,))
        d.audit(db, actor(request), 'plan.dismiss', {'plan': pid})
    return {'ok': True}


@app.post('/api/automation')
async def automation(request: Request):
    on = bool((await request.json())['on'])
    return {'hosts': await ops.automation(on, actor(request)), 'on': on}


@app.get('/api/chat')
def history():
    with d.connect() as db:
        return [shape(r, 'links') for r in db.execute('SELECT * FROM (SELECT * FROM chat ORDER BY id DESC LIMIT 60) ORDER BY id')]


@app.post('/api/chat')
async def talk(request: Request):
    text = str((await request.json()).get('text', '')).strip()[:1500]
    if not text:
        raise HTTPException(422, 'Type a question first.')
    return await chat.answer(text, 'app', actor(request))


# ---------------------------------------------------------------- settings
@app.patch('/api/settings')
async def settings(request: Request):
    b = await request.json()
    checks = {'theme': lambda v: v in ('studio', 'paper'), 'digest': lambda v: isinstance(v, bool), 'digest_hour': lambda v: isinstance(v, int) and 0 <= v <= 23, 'ai_enabled': lambda v: isinstance(v, bool)}
    with d.connect() as db:
        old = {s['id']: ops.rules(db, s['id']) for s in operate.scopes(db)}
        approved = set(d.get(db, 'catalog_approved') or [])
    if 'policy' in b:
        t, p = b['policy']['target'], b['policy']['rules']
        if t not in old or not isinstance(p, dict) or any(k not in ('auto_restart', 'auto_update', 'auto_install', 'auto_fix') or not isinstance(v, bool) for k, v in p.items()):
            raise HTTPException(422, 'That rule is not valid.')
        if any(v and not old[t][k] for k, v in p.items()):
            need_elevated(request)
    if 'catalog_approved' in b:
        if not set(b['catalog_approved']) <= set(ops.catalog()):
            raise HTTPException(422, 'Unknown template.')
        if set(b['catalog_approved']) - approved:
            need_elevated(request)
    with d.connect(True) as db:
        for k, v in b.items():
            if k in checks:
                if not checks[k](v):
                    raise HTTPException(422, 'That setting is not valid.')
                d.put(db, k, v)
        if 'policy' in b:
            d.put(db, 'policies', (d.get(db, 'policies') or {}) | {t: old[t] | p})
        if 'catalog_approved' in b:
            d.put(db, 'catalog_approved', sorted(b['catalog_approved']))
        if set(b) - {'theme'}:
            d.audit(db, actor(request), 'settings.change', b)
    return {'ok': True}


@app.get('/api/connections')
def connections():
    with d.connect() as db:
        at = {r['name']: r['set_at'] for r in db.execute('SELECT name,set_at FROM secrets')}
        return [{'name': k, 'label': v, 'set': bool(secret(db, k)), 'set_at': at.get(k), 'file': bool(c.file_secret(k))} for k, v in SECRETS.items()]


@app.post('/api/connections')
async def connect(request: Request):
    """Write-only: a saved value can be replaced or removed, never read back."""
    need_elevated(request)
    b = await request.json()
    name, value = str(b.get('name')), str(b.get('value', '')).strip()
    if name not in SECRETS or len(value) > 4000 or re.search(r'\s', value):
        raise HTTPException(422, 'That value does not look right.')
    if name in ('heartbeat-url', 'ntfy-url') and value and not value.startswith('https://'):
        raise HTTPException(422, 'Use an https:// address.')
    with d.connect(True) as db:
        store_secret(db, name, value)
        if name == 'telegram-token':
            d.put(db, 'telegram_owner', None)
            d.put(db, 'telegram_offset', 0)
        d.audit(db, actor(request), 'connection.' + ('set' if value else 'remove'), {'name': name})
    test = None
    if value and name == 'telegram-token':
        try:
            test = 'Connected to @' + (await telegram.call('getMe'))['username']
        except RuntimeError as e:
            test = str(e)
    return {'ok': True, 'test': test}


@app.post('/api/telegram/pair')
def tg_pair(request: Request):
    need_elevated(request)
    with d.connect(True) as db:
        if not secret(db, 'telegram-token'):
            raise HTTPException(409, 'Add the bot token first.')
        return {'code': telegram.start_pairing(db)}


@app.post('/api/telegram/confirm')
async def tg_confirm(request: Request):
    need_elevated(request)
    b = await request.json()
    with d.connect(True) as db:
        p = telegram.pending(db)
        if not p or p.get('user') != b.get('user'):
            raise HTTPException(409, 'That request has expired. Start pairing again.')
        d.put(db, 'telegram_owner', {k: p[k] for k in ('user', 'chat', 'name')})
        db.execute("DELETE FROM pairings WHERE kind='telegram'")
        d.audit(db, actor(request), 'telegram.paired', {'user': p['user']})
    await telegram.send(p['chat'], {'text': 'Paired. Only you can use this bot. Try: What’s broken?'})
    return {'ok': True}


@app.delete('/api/telegram')
def tg_unpair(request: Request):
    with d.connect(True) as db:
        d.put(db, 'telegram_owner', None)
        d.audit(db, actor(request), 'telegram.unpaired', {})
    return {'ok': True}


@app.get('/api/devices')
def devices(request: Request):
    with d.connect() as db:
        return [dict(r) | {'me': r['id'] == request.state.device['id']} for r in db.execute('SELECT id,name,kind,created_at,seen_at FROM devices WHERE revoked=0 ORDER BY seen_at DESC')]


@app.post('/api/devices/code')
def device_code(request: Request):
    need_elevated(request)
    code = ''.join(secrets.choice('ABCDEFGHJKMNPQRSTUVWXYZ23456789') for _ in range(10))
    with d.connect(True) as db:
        db.execute("INSERT INTO pairings VALUES(?,'device',?,'{}')", (sha(code), time.time() + 600))
        d.audit(db, actor(request), 'device.code', {})
    from urllib.parse import urlencode
    import segno
    link = 'denops://pair?' + urlencode({'url': c.PUBLIC_URL, 'code': code, 'pin': ca_pin()})
    return {'code': code[:5] + '-' + code[5:], 'url': c.PUBLIC_URL, 'pin': ca_pin(), 'link': link, 'qr': segno.make(link, error='m').svg_inline(scale=5, border=2, dark='#000', light='#fff')}


def ca_pin():
    import hashlib
    import ssl
    path = c.DATA / 'tls' / 'ca.crt'
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(path.read_text())).hexdigest() if path.exists() else ''


@app.delete('/api/devices/{did}')
def revoke(did: str, request: Request):
    with d.connect(True) as db:
        db.execute("UPDATE devices SET revoked=1,push='' WHERE id=?", (did,))
        d.audit(db, actor(request), 'device.revoke', {'device': did})
    return {'ok': True}


@app.get('/api/push/key')
def push_key():
    return {'key': notify.vapid()[1]}


@app.post('/api/push')
async def push(request: Request):
    b = await request.json()
    sub = b.get('subscription')
    if sub:
        from urllib.parse import urlparse
        host = urlparse(str(sub.get('endpoint'))).hostname or ''
        if not str(sub['endpoint']).startswith('https://') or not host.endswith(('.push.apple.com', '.googleapis.com', '.mozilla.com', '.mozaws.net', '.windows.com')):
            raise HTTPException(422, 'That push service is not supported.')
    with d.connect(True) as db:
        db.execute('UPDATE devices SET push=? WHERE id=?', (json.dumps(sub) if sub else '', request.state.device['id']))
        if sub:
            notify.queue(db, 'push-test:' + secrets.token_hex(4), {'title': 'Notifications are on', 'text': 'DenOps alerts will appear here.', 'link': '#overview', 'severity': 'ok'})
    return {'ok': True}


@app.get('/api/alerts')
def alerts(after: int | None = None):
    """What the phone apps check in the background. The same alerts as every other channel, in order."""
    with d.connect() as db:
        if after is None:
            return {'last': db.execute('SELECT COALESCE(MAX(id),0) FROM outbox').fetchone()[0], 'alerts': []}
        rows = db.execute("SELECT id,body,created_at FROM outbox WHERE id>? AND channel='none' AND body!='{}' ORDER BY id LIMIT 20", (after,)).fetchall()
        return {'last': rows[-1]['id'] if rows else after, 'alerts': [{'id': r['id'], 'at': r['created_at']} | {k: json.loads(r['body']).get(k) for k in ('title', 'text', 'link', 'severity')} for r in rows]}


@app.post('/api/alerts/test')
def test_alert(request: Request):
    with d.connect(True) as db:
        to = notify.channels(db) + [r['id'] for r in db.execute("SELECT id FROM devices WHERE kind='app' AND revoked=0")]
        if not to:
            raise HTTPException(409, 'No alert channel is set up yet.')
        notify.queue(db, 'test:' + secrets.token_hex(4), {'title': 'Test alert', 'text': 'If you can read this, DenOps can reach you.', 'link': '#overview', 'severity': 'ok'})
    return {'channels': len(to)}
