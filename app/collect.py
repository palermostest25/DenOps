"""Read-only collectors. Each returns what it saw; reconcile() turns that into inventory.

A collector that fails changes nothing except its own freshness, so its assets go stale instead of
silently staying green or being reported as down.
"""
import json
import re
import time
from . import config as c, db as d
from .net import client, executor
from .security import redact, secret


class Missing(Exception):
    """The integration has no credential yet. Not an error: it is listed as missing access."""


def asset(id, kind, name, state, parent=None, reason='', **attrs):
    return {'id': id, 'kind': kind, 'name': name, 'state': state, 'parent': parent, 'reason': reason, 'attrs': attrs}


# ------------------------------------------------------------------ Proxmox
def stopped_on_purpose(tasks, vmid):
    """Proxmox logs who stopped a guest. A stop task means somebody chose it; no stop task means it died."""
    for t in tasks:                                        # newest first
        if str(t.get('id')) == str(vmid) and t.get('type') in ('vzstop', 'vzshutdown', 'qmstop', 'qmshutdown', 'vzstart', 'qmstart', 'vzsuspend', 'qmsuspend'):
            if 'start' in t['type']:
                return None
            return t.get('user', 'unknown')
    return None


async def proxmox(ctx):
    cfg = c.lab().get('proxmox')
    if not cfg:
        raise Missing('Not configured.')
    token = ctx['secret']('proxmox-token')
    if not token:
        raise Missing('Needs a Proxmox API token with the PVEAuditor role.')
    out = []
    async with client(cfg.get('cert'), base_url=cfg['url'] + '/api2/json', headers={'Authorization': 'PVEAPIToken=' + token}) as http:
        async def get(path, **params):
            r = await http.get(path, params=params)
            r.raise_for_status()
            return r.json()['data']
        resources = await get('/cluster/resources')
        jobs = await get('/cluster/backup')
        configs = ctx['memo'].setdefault('pve_configs', {})
        tasks, vzdump = {}, {}
        for n in [r for r in resources if r['type'] == 'node']:
            node, online = n['node'], n.get('status') == 'online'
            out.append(asset('host:' + node, 'host', cfg.get('names', {}).get(node, node), 'running' if online else 'down',
                             reason='' if online else 'The Proxmox cluster reports this node offline.', address=cfg.get('address'),
                             cpu=round(n.get('cpu', 0) * 100, 1), mem_used=n.get('mem'), mem_total=n.get('maxmem'),
                             disk_used=n.get('disk'), disk_total=n.get('maxdisk'), uptime=n.get('uptime')))
            if online:
                tasks[node] = await get(f'/nodes/{node}/tasks', limit=400, source='all')
                vzdump[node] = await get(f'/nodes/{node}/tasks', limit=60, typefilter='vzdump')
        for r in resources:
            if r['type'] in ('lxc', 'qemu') and not c.excluded(r.get('name'), f"pve:{r['type']}/{r['vmid']}"):
                key = r['type'] + '/' + str(r['vmid'])
                memo = configs.get(key)
                if not memo or memo[0] < time.time() - 3600:
                    try:
                        conf = await get(f"/nodes/{r['node']}/{key}/config")
                        ip = next((m[1] for k, v in conf.items() if re.match(r'net\d+$', k) or k.startswith('ipconfig')
                                   for m in [re.search(r'ip=(\d+\.\d+\.\d+\.\d+)', str(v))] if m), None)
                        configs[key] = (time.time(), {'onboot': bool(conf.get('onboot')), 'ip': ip, 'template': bool(conf.get('template'))})
                    except Exception:
                        configs[key] = (time.time() - 3000, {'onboot': None, 'ip': None})
                conf = configs[key][1]
                running = r.get('status') == 'running'
                by = None if running else stopped_on_purpose(tasks.get(r['node'], []), r['vmid'])
                out.append(asset('pve:' + key, 'container guest' if r['type'] == 'lxc' else 'virtual machine', r.get('name') or key,
                                 'running' if running else 'stopped', 'host:' + r['node'], reason=f'Stopped by {by}.' if by else '',
                                 vmid=r['vmid'], intentional=bool(by) or conf.get('onboot') is False, stopped_by=by, address=conf.get('ip'), onboot=conf.get('onboot'),
                                 cpu=round(r.get('cpu', 0) * 100, 1), mem_used=r.get('mem'), mem_total=r.get('maxmem'),
                                 disk_used=r.get('disk') or None, disk_total=r.get('maxdisk'), uptime=r.get('uptime')))
            elif r['type'] == 'storage':
                full = (r.get('disk') or 0) / r['maxdisk'] if r.get('maxdisk') else 0
                out.append(asset('store:' + r['node'] + '/' + r['storage'], 'storage', r['storage'], 'running' if r.get('status') == 'available' else 'down',
                                 'host:' + r['node'], disk_used=r.get('disk'), disk_total=r.get('maxdisk'), used_pct=round(full * 100, 1), plugin=r.get('plugintype')))
        for j in jobs:
            if not j.get('enabled', 1):
                continue
            node = j.get('node') or next(iter(vzdump), None)
            runs = [t for t in vzdump.get(node, []) if not t.get('id')]           # whole-job tasks have no guest id
            last = next((t for t in runs if t.get('endtime')), None)
            good = next((t for t in runs if t.get('status') == 'OK'), None)
            out.append(asset('backup:' + j['id'], 'backup job', f"Guest backups to {j.get('storage', '?')}", 'running', 'host:' + node if node else None,
                             schedule=j.get('schedule'), next_run=j.get('next-run'), last_status=last and last.get('status'), last_run=last and last.get('endtime'),
                             last_good=good and good.get('endtime'), max_age_days=9, excludes=j.get('exclude'), known=bool(runs)))
    return out


# ------------------------------------------------------------------ TrueNAS (JSON-RPC over WebSocket; REST is being removed)
async def truenas(ctx):
    cfg = c.lab().get('truenas')
    if not cfg:
        raise Missing('Not configured.')
    key = ctx['secret']('truenas-key')
    if not key:
        raise Missing('Needs an API key for a user with the Read-only Administrator role.')
    import websockets
    from .net import pinned
    host = 'host:' + cfg['id']
    async with websockets.connect(cfg['url'].replace('http', 'ws', 1) + '/api/current', ssl=pinned(cfg.get('cert')), max_size=20_000_000, open_timeout=10) as ws:
        seq = 0

        async def call(method, *params):
            nonlocal seq
            seq += 1
            await ws.send(json.dumps({'jsonrpc': '2.0', 'id': seq, 'method': method, 'params': list(params)}))
            while True:
                m = json.loads(await ws.recv())
                if m.get('id') == seq:
                    if 'error' in m:
                        raise RuntimeError(method + ': ' + str(m['error'].get('message', 'failed')))
                    return m['result']
        login = await call('auth.login_ex', {'mechanism': 'API_KEY_PLAIN', 'username': cfg['user'], 'api_key': key})
        if login.get('response_type') != 'SUCCESS':
            raise RuntimeError('TrueNAS refused the API key.')
        info = await call('system.info')
        out = [asset(host, 'host', cfg.get('name', 'TrueNAS'), 'running', address=cfg.get('address'), version=info.get('version'), uptime=info.get('uptime_seconds'),
                     mem_total=info.get('physmem'))]
        for a in await call('app.query'):
            state = a['state']
            work = a.get('active_workloads') or {}
            ports = sorted({h['host_port'] for p in work.get('used_ports', []) if p.get('protocol') == 'tcp' for h in p.get('host_ports', [])})
            out.append(asset('tn:' + a['name'], 'app', a['name'], {'RUNNING': 'running', 'STOPPED': 'stopped', 'CRASHED': 'down'}.get(state, 'starting'), host,
                             reason='' if state in ('RUNNING', 'STOPPED') else 'TrueNAS reports ' + state.lower() + '.', intentional=state == 'STOPPED',
                             address=cfg.get('address'), ports=ports, images=(work.get('images') or [])[:8], version=a.get('human_version') or a.get('version'),
                             custom=a.get('custom_app'), containers=work.get('containers')))
        for p in await call('pool.query'):
            size, used = p.get('size') or 0, p.get('allocated') or 0
            scan = p.get('scan') or {}
            out.append(asset('pool:' + p['name'], 'pool', p['name'], 'running' if p.get('healthy') and p.get('status') == 'ONLINE' else 'degraded', host,
                             reason='' if p.get('healthy') else f"Pool status is {p.get('status')}. {p.get('status_detail') or ''}".strip(), disk_used=used, disk_total=size,
                             used_pct=round(used / size * 100, 1) if size else None, last_scrub=((scan.get('end_time') or {}).get('$date') or 0) / 1000 or None))
        for t in await call('replication.query'):
            st = t.get('state') or {}
            when = (st.get('datetime') or {}).get('$date')
            out.append(asset('repl:' + str(t['id']), 'backup job', t['name'], {'FINISHED': 'running', 'ERROR': 'degraded'}.get(st.get('state'), 'unknown'), host,
                             reason=redact(st.get('error') or '')[:300], schedule='automatic' if t.get('auto') else 'manual only', last_run=when and when / 1000,
                             last_good=when / 1000 if when and st.get('state') == 'FINISHED' else None, max_age_days=9 if t.get('auto') else None, known=bool(when)))
        for t in await call('pool.snapshottask.query'):
            st = t.get('state') or {}
            when = (st.get('datetime') or {}).get('$date')
            if t.get('enabled'):
                out.append(asset('snap:' + str(t['id']), 'backup job', 'Snapshots of ' + t['dataset'], 'degraded' if st.get('state') == 'ERROR' else 'running', host,
                                 reason=redact(st.get('error') or '')[:300], last_run=when and when / 1000, last_good=when / 1000 if when and st.get('state') == 'FINISHED' else None, max_age_days=9, known=bool(when)))
        alerts = [{'level': a['level'], 'klass': a['klass'], 'text': redact(re.sub(r'<[^>]+>', ' ', a.get('formatted') or ''))[:300], 'at': a['datetime']['$date'] / 1000, 'uuid': a['uuid']}
                  for a in await call('alert.list') if not a.get('dismissed')]
        out[0]['attrs']['alerts'] = alerts
        return out


# ------------------------------------------------------------------ Docker hosts, through the DenOps executor's sanitised inventory
async def docker_agent(ctx, cfg):
    token = ctx['secret']('agent-' + cfg['id'] + '-token')
    if not token:
        raise Missing('The DenOps executor is not installed on this host.')
    async with client(executor(cfg), base_url=cfg['url'], headers={'Authorization': 'Bearer ' + token}) as http:
        r = await http.get('/v1/inventory')
        r.raise_for_status()
        seen = r.json()
    out = [asset('docker:' + cfg['id'], 'docker host', cfg.get('name', cfg['id']), 'running', cfg.get('parent'), version=seen['docker'], address=cfg.get('address'),
                 disk_used=seen['disk']['used'], disk_total=seen['disk']['total'], used_pct=round(seen['disk']['used'] / seen['disk']['total'] * 100, 1),
                 mem_used=seen['memory']['used'], mem_total=seen['memory']['total'], executor=seen['agent'])]
    for x in seen['containers']:
        run = x['state'] == 'running'
        # Docker always restarts an unless-stopped/always container that crashes. If one is sitting exited, somebody stopped it.
        chosen = x['state'] in ('exited', 'created', 'paused') and (x['restart'] in ('unless-stopped', 'always') or x['exit_code'] in (0, 137, 143))
        state = 'running' if run else 'looping' if x['state'] == 'restarting' else 'stopped' if chosen else 'down'
        out.append(asset('ct:' + cfg['id'] + '/' + x['name'], 'container', x['name'], state, 'docker:' + cfg['id'],
                         reason='' if run or chosen else f"Exited with code {x['exit_code']}.", intentional=chosen, address=cfg.get('address'),
                         image=x['image'], digest=x['digest'], health=x['health'], restarts=x['restarts'], started_at=x['started_at'], ports=x['ports'],
                         project=x['project'], revision=x['revision'], source=x['source'], version=x['version'], managed=x['managed'], restart_policy=x['restart']))
    return out


# ------------------------------------------------------------------ RackPilot: power decisions stay there, DenOps only reads the schedule
async def rackpilot(ctx):
    cfg = c.lab().get('rackpilot')
    if not cfg:
        raise Missing('Not configured.')
    token = ctx['secret']('rackpilot-token')
    if not token:
        raise Missing('Needs a RackPilot service token (home-assistant scope) to read sleep and wake times.')
    async with client(cfg.get('cert'), headers={'Authorization': 'Bearer ' + token}) as http:
        r = await http.get(cfg['url'] + '/api/v1/status')
        r.raise_for_status()
        s = schedule(r.json())
    with d.connect(True) as db:
        d.put(db, 'sleep', {'at': time.time(), 'status': s})
    return [asset('app:rackpilot', 'controller', 'RackPilot', 'running', cfg.get('parent'), version=s['version'], activity=s['activity'])]


def schedule(s):
    """RackPilot's status -> the few facts DenOps keeps."""
    routine, job, asleep = s.get('routine') or {}, s.get('job') or {}, s.get('asleep') or {}
    coming = routine.get('next') or {}
    return {'activity': (job['kind'] if job.get('kind') in ('shutdown', 'startup') else 'other') if job else 'asleep' if asleep else 'idle', 'armed': bool(s.get('armed')),
            'schedule_armed': bool(routine.get('armed')), 'next_shutdown': coming.get('at'), 'next_start': asleep.get('wake_at') or coming.get('wake_at'), 'version': s.get('version')}


# ------------------------------------------------------------------ Prometheus
async def prometheus(ctx):
    cfg = c.lab().get('prometheus')
    if not cfg:
        raise Missing('Not configured.')
    async with client() as http:
        r = await http.get(cfg['url'] + '/api/v1/targets', params={'state': 'active'})
        r.raise_for_status()
    out = []
    for t in r.json()['data']['activeTargets']:
        name = t['labels'].get('job', '?') + ' ' + t['labels'].get('instance', '?')
        up = t['health'] == 'up'
        out.append(asset('scrape:' + name.replace(' ', '/'), 'metrics source', name, 'running' if up else 'degraded', cfg.get('asset'),
                         reason='' if up else 'Prometheus cannot scrape it: ' + redact(t.get('lastError', ''))[-160:], quiet=True))
    return out


async def static(ctx):
    """Assets listed by hand; their health comes only from probes. A source that reports the same ID itself takes over."""
    listed = [asset(a['id'], a.get('kind', 'device'), a['name'], a.get('state', 'running'), a.get('parent'), address=a.get('address'), ports=a.get('ports') or [], declared=True, note=a.get('note', ''))
              for a in c.lab().get('assets', [])]
    with d.connect() as db:
        taken = {r['id'] for r in db.execute("SELECT id FROM assets WHERE source!='static' AND gone_at IS NULL AND observed_at>?", (time.time() - 3600,))}
    return [a for a in listed if a['id'] not in taken]


def registry():
    """name -> (function, interval seconds)"""
    out = {'static': (static, 300), 'proxmox': (proxmox, 60), 'truenas': (truenas, 60), 'rackpilot': (rackpilot, 60), 'prometheus': (prometheus, 120)}
    for a in c.lab().get('agents', []):
        out['docker-' + a['id']] = (lambda ctx, a=a: docker_agent(ctx, a), 45)
    return out


MISSING_AFTER = 900      # an asset absent from this many seconds of successful sweeps is recorded as removed


def reconcile(db, source, seen, now=None):
    """Store one successful sweep. Records state changes and removals; never deletes history."""
    now = now or time.time()
    out = {a['id'] for a in seen if c.excluded(a['id'], a['name'], a['attrs'].get('project'), a['attrs'].get('image'), a['attrs'].get('address'))}
    seen = [a for a in seen if a['id'] not in out and a['parent'] not in out]
    for r in db.execute('SELECT id,name FROM assets WHERE source=?', (source,)).fetchall():
        if c.excluded(r['id'], r['name']):                 # excluded after it was first seen: forget it completely
            for sql in ('DELETE FROM assets WHERE id=?', 'DELETE FROM probes WHERE asset=?', 'DELETE FROM links WHERE asset=?', "DELETE FROM timeline WHERE kind='asset' AND ref=?"):
                db.execute(sql, (r['id'],))
    for a in seen:
        old = db.execute('SELECT * FROM assets WHERE id=?', (a['id'],)).fetchone()
        attrs = json.dumps(a['attrs'])
        if old is None:
            first = not db.execute('SELECT 1 FROM assets WHERE source=? LIMIT 1', (source,)).fetchone()
            db.execute('INSERT INTO assets(id,kind,name,parent,source,state,reason,attrs,observed_at,first_seen,state_since) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                       (a['id'], a['kind'], a['name'], a['parent'], source, a['state'], a['reason'], attrs, now, now, now))
            if not first and not a['attrs'].get('quiet'):
                d.note(db, 'asset', a['id'], f"New {a['kind']} found: {a['name']}.", at=now)
            continue
        since = old['state_since']
        if old['state'] != a['state']:
            since = now
            if not a['attrs'].get('quiet'):
                d.note(db, 'asset', a['id'], f"{a['name']}: {old['state']} → {a['state']}. {a['reason']}".strip(), 'warning' if a['state'] in ('down', 'degraded', 'looping') else 'info', now)
        if old['gone_at']:
            d.note(db, 'asset', a['id'], f"{a['name']} is back.", at=now)
        prev = json.loads(old['attrs'])
        if a['kind'] == 'container' and prev.get('digest') and a['attrs'].get('digest') and prev['digest'] != a['attrs']['digest']:
            d.note(db, 'asset', a['id'], f"{a['name']} now runs a different image ({a['attrs']['digest'][:19]}).", at=now)
        db.execute('UPDATE assets SET kind=?,name=?,parent=?,source=?,state=?,reason=?,attrs=?,observed_at=?,state_since=?,gone_at=NULL WHERE id=?',
                   (a['kind'], a['name'], a['parent'], source, a['state'], a['reason'], attrs, now, since, a['id']))
    ids = {a['id'] for a in seen}
    for r in db.execute('SELECT * FROM assets WHERE source=? AND gone_at IS NULL', (source,)).fetchall():
        if r['id'] not in ids and ((r['observed_at'] or 0) < now - MISSING_AFTER or replaced(db, r)):
            retire(db, r, now)


def replaced(db, a):
    """DenOps itself removed or replaced this container since it was last seen, so its absence is expected."""
    attrs = json.loads(a['attrs'])
    return bool(attrs.get('managed')) and db.execute('SELECT 1 FROM jobs j JOIN plans p ON p.id=j.plan WHERE p.target=? AND p.service=? AND j.finished_at>=?',
                                                     ((a['parent'] or '').removeprefix('docker:'), attrs.get('project'), a['observed_at'] or 0)).fetchone() is not None


def retire(db, a, now):
    db.execute('UPDATE assets SET gone_at=? WHERE id=?', (now, a['id']))
    db.execute('DELETE FROM probes WHERE asset=? AND origin=?', (a['id'], 'auto'))
    d.note(db, 'asset', a['id'], f"{a['name']} was removed.", at=now)


async def run(name, fn, interval, memo):
    """One collector pass with its freshness recorded honestly."""
    now = time.time()

    def read_secret(key):
        with d.connect() as db:
            return secret(db, key)
    try:
        seen = await fn({'secret': read_secret, 'memo': memo})
    except Missing as e:
        state, error, seen = 'missing', str(e), None
    except Exception as e:
        state, error, seen = 'error', redact(f'{type(e).__name__}: {e}')[:300], None
    with d.connect(True) as db:
        db.execute('INSERT OR IGNORE INTO collectors(name) VALUES(?)', (name,))
        if seen is None:
            db.execute('UPDATE collectors SET last_try=?,error=?,state=?,interval=? WHERE name=?', (now, error, state, interval, name))
        else:
            reconcile(db, name, seen)
            db.execute("UPDATE collectors SET last_try=?,last_ok=?,error='',state='ok',interval=?,assets=? WHERE name=?", (now, time.time(), interval, len(seen), name))
    return seen
