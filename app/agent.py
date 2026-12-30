"""DenOps executor. Runs next to one Docker daemon and is the only part that can reach its socket.

It has no shell endpoint. It accepts a handful of typed actions, each signed by the core for this exact
target and payload, each usable once, and re-checks its own limits before doing anything.
"""
import asyncio
import datetime
import json
import os
import re
import shutil
import socket
import tarfile
import time
from fnmatch import fnmatch
from pathlib import Path
import httpx
from fastapi import FastAPI, HTTPException, Request
from . import config as c, policy
from .security import canonical, check_grant, redact, same, sha



def joined():
    """What `python -m app.enroll` printed for this host."""
    try:
        return json.loads(c.file_secret('join.json') or '{}')
    except ValueError:
        return {}


ID = os.getenv('AGENT_ID') or joined().get('id', 'sandbox')
STACKS = Path(os.getenv('STACKS_DIR', '/opt/denops/stacks'))
STATE = Path(os.getenv('AGENT_STATE', '/var/lib/denops-agent'))
SOCKET = os.getenv('DOCKER_SOCKET', '/var/run/docker.sock')
LIMITS = json.loads(os.getenv('AGENT_LIMITS', '{"memory_mb":1024,"cpus":2,"ports":[18000,18999]}'))
MAX_SERVICES = int(os.getenv('AGENT_MAX_SERVICES', '8'))
MARK = '.denops.json'
EXCLUDE = [x.strip().lower() for x in os.getenv('AGENT_EXCLUDE', '').split(',') if x.strip()]
HANDS_OFF = [x.strip().lower() for x in os.getenv('AGENT_HANDS_OFF', '').split(',') if x.strip()]
OPERATE = os.getenv('AGENT_OPERATE', '') == '1'          # may it start and stop what DenOps did not install?
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
lock = asyncio.Lock()


def load(name, default):
    try:
        return json.loads((STATE / name).read_text())
    except (OSError, ValueError):
        return default


def save(name, value):
    STATE.mkdir(parents=True, exist_ok=True)
    tmp = STATE / (name + '.tmp')
    tmp.write_text(json.dumps(value))
    os.replace(tmp, STATE / name)


def setting(name):
    return c.file_secret(name) or joined().get(name, '')


@app.middleware('http')
async def auth(request: Request, call_next):
    from fastapi.responses import JSONResponse
    if request.url.path != '/healthz':
        if int(request.headers.get('content-length') or 0) > 512_000:
            return JSONResponse({'detail': 'Too large.'}, 413)
        token = setting('agent-token')
        if not token or not same(request.headers.get('authorization', ''), 'Bearer ' + token):
            return JSONResponse({'detail': 'Not allowed.'}, 401)
    return await call_next(request)


async def docker(method, path, **kw):
    async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=SOCKET), base_url='http://docker', timeout=30) as http:
        r = await http.request(method, path, **kw)
        r.raise_for_status()
        return r.json() if r.content else None


@app.get('/healthz')
async def health():
    try:
        v = await docker('GET', '/version')
        return {'status': 'ok', 'agent': ID, 'docker': v['Version'], 'version': c.VERSION, 'revision': c.REVISION}
    except Exception:
        from fastapi.responses import JSONResponse
        return JSONResponse({'status': 'unavailable'}, 503)


_images = {}


def names(x):
    return x['Names'][0].lstrip('/'), x['Labels'].get('com.docker.compose.project') or '', x['Image']


def hidden(*texts):
    """Things this host never mentions, inspects or touches."""
    return c.excluded(*texts) or any(fnmatch(str(t).lower(), e) for t in texts if t for e in EXCLUDE)


def off_limits(*texts):
    """Things that may be watched but never changed."""
    rules = HANDS_OFF + [str(x).lower() for x in c.lab().get('hands_off', [])]
    return hidden(*texts) or any(fnmatch(str(t).lower(), r) for t in texts if t for r in rules)


def operates():
    """What this executor may start and stop beyond what DenOps installed. Each needs its own credential, kept only here."""
    lab = c.lab()
    return {'docker': OPERATE, 'proxmox': bool(lab.get('proxmox') and setting('proxmox-act')), 'truenas': bool(lab.get('truenas') and setting('truenas-act'))}


@app.get('/v1/inventory')
async def inventory():
    """No environment, mounts, commands or arbitrary labels: those often hold secrets."""
    listed = await docker('GET', '/containers/json', params={'all': 'true'})
    listed = [x for x in listed if not hidden(*names(x))]
    out, gate, own = [], asyncio.Semaphore(12), set(mine())

    async def one(x):
        async with gate:
            try:
                i = await docker('GET', f"/containers/{x['Id']}/json")
            except httpx.HTTPStatusError:
                return
            img = _images.get(x['ImageID'])
            if img is None:
                try:
                    raw = await docker('GET', f"/images/{x['ImageID']}/json")
                except httpx.HTTPStatusError:
                    raw = {}
                img = _images[x['ImageID']] = {'digests': raw.get('RepoDigests') or [], 'labels': (raw.get('Config') or {}).get('Labels') or {}}
        lab, st = img['labels'], i['State']
        started = st.get('StartedAt') or ''
        out.append({'name': i['Name'].lstrip('/'), 'image': i['Config']['Image'], 'digest': (img['digests'][0].split('@')[1] if img['digests'] else None),
                    'state': st['Status'], 'exit_code': st.get('ExitCode'), 'health': (st.get('Health') or {}).get('Status'), 'restarts': i.get('RestartCount', 0),
                    'restart': i['HostConfig']['RestartPolicy']['Name'], 'started_at': started[:19] + 'Z' if started else None,
                    'ports': sorted({p['PublicPort'] for p in x.get('Ports', []) if p.get('PublicPort') and p.get('Type') == 'tcp' and p.get('IP') not in ('127.0.0.1', '::1')}),
                    'project': x['Labels'].get('com.docker.compose.project'), 'managed': x['Labels'].get('com.docker.compose.project') in own,
                    'revision': lab.get('org.opencontainers.image.revision'), 'source': lab.get('org.opencontainers.image.source'), 'version': lab.get('org.opencontainers.image.version')})
    await asyncio.gather(*(one(x) for x in listed))
    disk = shutil.disk_usage(STACKS if STACKS.exists() else '/')
    mem = {}
    for line in Path('/proc/meminfo').read_text().splitlines():
        k, v = line.split(':')
        mem[k] = int(v.split()[0]) * 1024
    # Docker inside an LXC guest sees the memory of the whole physical machine here. No number is better than a wrong one.
    own_mem = abs((await docker('GET', '/info'))['MemTotal'] - mem['MemTotal']) < mem['MemTotal'] * 0.05
    return {'agent': {'id': ID, 'version': c.VERSION, 'stopped': (STATE / 'STOP').exists(), 'limits': LIMITS, 'services': mine(), 'operates': operates()}, 'docker': (await docker('GET', '/version'))['Version'],
            'disk': {'total': disk.total, 'used': disk.used, 'free': disk.free}, 'memory': {'total': mem['MemTotal'], 'used': mem['MemTotal'] - mem['MemAvailable']} if own_mem else {'total': None, 'used': None}, 'containers': sorted(out, key=lambda x: x['name'])}


def mine():
    return sorted(p.parent.name for p in STACKS.glob('*/' + MARK)) if STACKS.exists() else []


async def compose(name, *args, timeout=600):
    folder = STACKS / name
    # A blank environment: a compose file cannot read this process's variables or a stray .env file.
    proc = await asyncio.create_subprocess_exec('docker', 'compose', '--project-name', name, '--env-file', '/dev/null', '-f', str(folder / 'compose.yaml'), *args,
                                                cwd=folder, env={'PATH': os.environ['PATH'], 'HOME': '/tmp', 'DOCKER_HOST': 'unix://' + SOCKET, 'DOCKER_CONFIG': str(STATE / 'docker')},
                                                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout)
    except asyncio.TimeoutError:
        proc.kill()
        raise HTTPException(504, 'Docker took too long.') from None
    text = redact(out.decode(errors='replace'))[-3000:]
    if proc.returncode:
        raise HTTPException(422, 'Docker refused: ' + text.strip()[-600:])
    return text


def owned(name):
    if not policy.NAME.fullmatch(name):
        raise HTTPException(422, 'Bad service name.')
    if not (STACKS / name / MARK).is_file():
        raise HTTPException(403, 'DenOps did not install this service, so it will not touch it.')
    return json.loads((STACKS / name / MARK).read_text())


async def preflight(name, text):
    problems, facts = policy.check(text, name, LIMITS)
    folder = STACKS / name
    new = not (folder / MARK).exists()
    if new and folder.exists():
        problems.append(f'A stack called {name} already exists on this host and DenOps does not own it.')
    for b in facts.get('binds', []):              # a container could plant a symlink inside its own data folder
        if not (folder / b).resolve().is_relative_to(folder.resolve()):
            problems.append(f'`{b}` leads outside the service folder.')
    if new and len(mine()) >= MAX_SERVICES:
        problems.append(f'This host already has {MAX_SERVICES} services installed by DenOps, which is its limit.')
    listed = await docker('GET', '/containers/json', params={'all': 'true'})
    for x in listed:
        project = x['Labels'].get('com.docker.compose.project')
        if project == name and new:
            problems.append(f'A project called {name} is already running here.')
        if project != name:
            for p in x.get('Ports', []):
                for want in facts.get('ports', []):
                    if p.get('PublicPort') == want[0] and p.get('Type') == want[2]:
                        problems.append(f"Port {want[0]} is already used by {x['Names'][0].lstrip('/')}.")
    free = shutil.disk_usage(STACKS).free
    if free < 5e9:
        problems.append('Less than 5 GB of disk is free.')
    return sorted(set(problems)), facts | {'new': new, 'disk_free': free}


async def do_validate(name, p):
    problems, facts = await preflight(name, p['compose'])
    return {'problems': problems, 'facts': facts}


async def do_pull(name, p):
    pulled = []
    for image in p['images']:
        if not policy.PINNED.fullmatch(image):
            raise HTTPException(422, 'Only images pinned to a digest can be pulled.')
        ref, digest = image.split('@')
        repo = ref.rsplit(':', 1)[0] if ':' in ref.rsplit('/', 1)[-1] else ref
        async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=SOCKET), base_url='http://docker', timeout=900) as http:
            r = await http.post('/images/create', params={'fromImage': repo, 'tag': digest})
            last = [json.loads(x) for x in r.text.splitlines() if x.strip()]
            err = next((x['error'] for x in last if 'error' in x), None)
            if r.status_code != 200 or err:
                raise HTTPException(422, 'The image could not be downloaded: ' + redact(err or r.text)[:300])
        pulled.append(image)
    return {'pulled': pulled}


async def do_backup(name, p):
    """Copy this service's own data before changing it. The service is paused for consistency, never deleted."""
    owned(name)
    folder, target = STACKS / name, STATE / 'backups' / name
    target.mkdir(parents=True, exist_ok=True)
    out = target / f"{p['release']}.tar.gz"
    vols = [v['Name'] for v in (await docker('GET', '/volumes', params={'filters': json.dumps({'label': ['com.docker.compose.project=' + name]})})).get('Volumes') or []]
    running = await docker('GET', '/containers/json', params={'filters': json.dumps({'label': ['com.docker.compose.project=' + name]})})
    for x in running:
        await docker('POST', f"/containers/{x['Id']}/pause")
    try:
        with tarfile.open(out, 'w:gz') as tar:
            tar.add(folder, arcname='stack')
            for v in vols:
                path = Path(os.getenv('VOLUMES_DIR', '/var/lib/docker/volumes')) / v / '_data'
                if not path.exists():
                    raise HTTPException(422, f'Volume {v} cannot be read, so it cannot be backed up.')
                tar.add(path, arcname='volumes/' + v)
    finally:
        for x in running:
            await docker('POST', f"/containers/{x['Id']}/unpause")
    os.chmod(out, 0o600)
    for old in sorted(target.glob('*.tar.gz'), key=lambda f: f.stat().st_mtime)[:-5]:
        old.unlink()
    return {'backup': str(out), 'bytes': out.stat().st_size, 'volumes': vols}


async def do_deploy(name, p):
    text, release = p['compose'], p['release']
    problems, facts = await preflight(name, text)
    if problems:
        raise HTTPException(422, 'Refused: ' + ' '.join(problems))
    folder = STACKS / name
    (folder / 'data').mkdir(parents=True, exist_ok=True)
    (folder / '.releases').mkdir(exist_ok=True)
    mark = json.loads((folder / MARK).read_text()) if (folder / MARK).exists() else {'history': []}
    (folder / '.releases' / (release + '.yaml')).write_text(text)
    (folder / 'compose.yaml').write_text(text)
    mark |= {'by': 'denops', 'agent': ID, 'release': release, 'at': time.time(), 'history': [h for h in mark['history'] if h != release][-9:] + [release]}
    (folder / MARK).write_text(json.dumps(mark))
    log = await compose(name, 'up', '-d', '--remove-orphans', '--pull', 'never')
    return {'log': log, 'release': release}


async def do_rollback(name, p):
    if p['release'] is None:                      # a new install that failed: take it down, park its files
        return await do_remove(name, p) | {'release': None}
    mark = owned(name)
    saved = STACKS / name / '.releases' / (sha_name(p['release']) + '.yaml')
    if not saved.is_file():
        raise HTTPException(404, 'That earlier version is not stored here.')
    text = saved.read_text()
    problems, _ = await preflight(name, text)
    if problems:
        raise HTTPException(422, 'Refused: ' + ' '.join(problems))
    (STACKS / name / 'compose.yaml').write_text(text)
    (STACKS / name / MARK).write_text(json.dumps(mark | {'release': p['release'], 'at': time.time()}))
    return {'log': await compose(name, 'up', '-d', '--remove-orphans'), 'release': p['release']}


def sha_name(v):
    if not re.fullmatch(r'[a-z0-9-]{4,64}', str(v)):
        raise HTTPException(422, 'Bad version name.')
    return v


async def do_restart(name, p):
    owned(name)
    return {'log': await compose(name, 'restart', '-t', '20')}


async def do_remove(name, p):
    """Takes the service down and parks its folder. Volumes and data are kept."""
    if policy.NAME.fullmatch(name) and not (STACKS / name).exists():
        return {'log': 'It was already gone.', 'kept': None}          # a repeat after a crash
    owned(name)
    log = await compose(name, 'down', '--remove-orphans')
    parked = STATE / 'removed' / f"{name}-{datetime.datetime.now(datetime.timezone.utc):%Y%m%d%H%M%S}"
    parked.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(STACKS / name, parked)
    return {'log': log, 'kept': str(parked)}


# ---------------------------------------------------------------- starting and stopping what was already there
async def do_operate(name, p):
    """Typed power actions only: no commands, no files, no settings."""
    kind, op = p.get('kind'), p.get('op')
    if op not in {'docker': ('restart', 'start', 'stop', 'delete'), 'app': ('restart', 'start', 'stop'), 'guest': ('restart', 'start', 'stop')}.get(kind, ()):
        raise HTTPException(403, 'That is not something DenOps can do.')
    return await {'docker': operate_docker, 'app': operate_app, 'guest': operate_guest}[kind](op, p)


async def container(method, cid, path='', body=None, **params):
    async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=SOCKET), base_url='http://docker', timeout=90) as http:
        r = await http.request(method, f'/containers/{cid}{path}', params=params, json=body)
    if r.status_code >= 400:
        raise HTTPException(422, 'Docker refused: ' + redact(r.text)[:300])


def in_order(group):
    """Whatever a container depends on comes before it."""
    service = lambda x: x['Labels'].get('com.docker.compose.service') or names(x)[0]
    needs = {service(x): {n.split(':')[0] for n in (x['Labels'].get('com.docker.compose.depends_on') or '').split(',') if n} for x in group}
    out, by = [], {service(x): x for x in group}

    def visit(s, path=()):
        if s in by and by[s] not in out and s not in path:
            for n in sorted(needs[s]):
                visit(n, (*path, s))
            out.append(by[s])
    for s in sorted(by):
        visit(s)
    return out


async def operate_docker(op, p):
    project, single = p.get('project'), p.get('container')
    if not OPERATE and project not in mine():
        raise HTTPException(403, 'This host only lets DenOps change what DenOps installed.')
    listed = await docker('GET', '/containers/json', params={'all': 'true'})
    group = [x for x in listed if (names(x)[1] == project if project else names(x)[0] == single and not names(x)[1])]
    if not group:
        raise HTTPException(404, 'It is not on this host any more.')
    for x in group:
        if off_limits(*names(x)):
            raise HTTPException(403, f'{names(x)[0]} is on the hands-off list.')
        if x['Id'].startswith(socket.gethostname()) or names(x)[0] in ('denops', 'denops-executor'):
            raise HTTPException(403, 'DenOps does not switch itself off.')
    info = {x['Id']: await docker('GET', f"/containers/{x['Id']}/json") for x in group}
    policy_of = lambda x: info[x['Id']]['HostConfig']['RestartPolicy']['Name']
    running = lambda x: info[x['Id']]['State']['Status'] in ('running', 'restarting', 'paused')
    if op == 'delete':
        if any(running(x) for x in group):
            raise HTTPException(409, 'Turn it off first.')
        for x in group:
            await container('DELETE', x['Id'], v='false')                 # volumes, folders and the compose file stay
        return {'removed': [names(x)[0] for x in group]}
    if op == 'stop':
        was = [names(x)[0] for x in group if running(x)]
        for x in reversed(in_order(group)):
            if policy_of(x) == 'always':                                  # or Docker starts it again at the next reboot
                await container('POST', x['Id'], '/update', body={'RestartPolicy': {'Name': 'unless-stopped'}})
            if running(x):
                await container('POST', x['Id'], '/stop', t='30')
        return {'stopped': was}
    # One-shot helpers that already finished their work are left alone.
    todo = [x for x in in_order(group) if running(x) or policy_of(x) not in ('no', '') or info[x['Id']]['State'].get('ExitCode')]
    if p.get('only'):
        todo = [x for x in todo if names(x)[0] in p['only']] or todo
    for x in todo:
        if op == 'restart' or not running(x):
            await container('POST', x['Id'], '/restart' if op == 'restart' else '/start', **({'t': '20'} if op == 'restart' else {}))
    return {'running': await steady(todo)}


async def steady(todo, patience=90):
    """Up, staying up, and past their own health check's start-up phase."""
    end, good = time.time() + patience, 0
    while True:
        busy = []
        for x in todo:
            i = await docker('GET', f"/containers/{x['Id']}/json")
            st = i['State']
            if st['Status'] in ('exited', 'dead') and st.get('ExitCode'):
                raise HTTPException(422, f"{names(x)[0]} stopped again straight away with code {st['ExitCode']}.")
            if st['Status'] == 'restarting' or (st.get('Health') or {}).get('Status') == 'starting':
                busy.append(names(x)[0])
        good = 0 if busy else good + 1
        if good >= 3:
            return [names(x)[0] for x in todo]
        if time.time() > end:
            raise HTTPException(422, f"{', '.join(busy) or 'It'} did not settle within {patience} seconds.")
        await asyncio.sleep(2)


async def operate_app(op, p):
    cfg, key, app_name = c.lab().get('truenas'), setting('truenas-act'), str(p.get('name'))
    if not cfg or not key:
        raise HTTPException(403, 'DenOps has no access to change TrueNAS apps.')
    if off_limits(app_name, 'tn:' + app_name):
        raise HTTPException(403, f'{app_name} is on the hands-off list.')
    from .net import truenas
    try:
        async with truenas(cfg, cfg.get('act_user', cfg['user']), key) as call:
            async def state():
                got = await call('app.query', [['name', '=', app_name]])
                if not got:
                    raise HTTPException(404, 'That app is not on TrueNAS any more.')
                return got[0]['state']

            async def until(want, patience=180):
                end = time.time() + patience
                while (now := await state()) != want:
                    if time.time() > end:
                        raise HTTPException(422, f'TrueNAS says it is {now.lower()} after {patience} seconds.')
                    await asyncio.sleep(3)
            if op in ('stop', 'restart') and await state() != 'STOPPED':
                await call('app.stop', app_name)
                await until('STOPPED')
            if op in ('start', 'restart'):
                await call('app.start', app_name)
                await until('RUNNING')
            return {'state': await state()}
    except RuntimeError as e:
        raise HTTPException(422, redact(str(e))[:300]) from None


async def operate_guest(op, p):
    from .net import client
    cfg, key = c.lab().get('proxmox'), setting('proxmox-act')
    if not cfg or not key:
        raise HTTPException(403, 'DenOps has no access to change Proxmox guests.')
    m = re.fullmatch(r'pve:(lxc|qemu)/(\d+)', str(p.get('id')))
    if not m or not re.fullmatch(r'[\w.-]+', str(p.get('node'))):
        raise HTTPException(422, 'Bad guest.')
    async with client(cfg.get('cert'), base_url=cfg['url'] + '/api2/json', headers={'Authorization': 'PVEAPIToken=' + key}, timeout=30) as http:
        async def ask(method, path, **kw):
            r = await http.request(method, f"/nodes/{p['node']}{path}", **kw)
            if r.status_code >= 400:
                raise HTTPException(422, 'Proxmox refused: ' + redact(r.reason_phrase)[:200])
            return r.json()['data']
        base = f'/{m[1]}/{m[2]}/status/'
        now = await ask('GET', base + 'current')
        if off_limits(now.get('name'), p['id']):
            raise HTTPException(403, f"{now.get('name')} is on the hands-off list.")
        if (op == 'start') == (now['status'] == 'running') and op != 'restart':
            return {'state': now['status']}
        verb = {'start': 'start', 'stop': 'shutdown', 'restart': 'reboot'}[op] if now['status'] == 'running' or op != 'restart' else 'start'
        task = await ask('POST', base + verb, data={} if verb == 'start' else {'timeout': 120})
        end = time.time() + 180
        while (got := await ask('GET', f"/tasks/{task}/status"))['status'] != 'stopped':
            if time.time() > end:
                raise HTTPException(422, 'Proxmox is still working on it after three minutes.')
            await asyncio.sleep(2)
        if not str(got.get('exitstatus')).startswith(('OK', 'WARNINGS')):          # it did it, with a remark
            raise HTTPException(422, 'Proxmox says: ' + redact(got.get('exitstatus'))[:200])
        return {'state': (await ask('GET', base + 'current'))['status']}


@app.get('/v1/usage')
async def usage():
    """Memory and traffic per container, to help decide what is worth keeping."""
    out, gate = {}, asyncio.Semaphore(12)

    async def one(x):
        async with gate:
            try:
                s = await docker('GET', f"/containers/{x['Id']}/stats", params={'stream': 'false', 'one-shot': 'true'})
            except httpx.HTTPError:
                return
        mem, net = s.get('memory_stats') or {}, (s.get('networks') or {}).values()
        out[names(x)[0]] = {'memory': max(0, (mem.get('usage') or 0) - ((mem.get('stats') or {}).get('inactive_file') or 0)), 'traffic': sum(n['rx_bytes'] + n['tx_bytes'] for n in net)}
    await asyncio.gather(*(one(x) for x in await docker('GET', '/containers/json') if not hidden(*names(x))))
    return out


@app.get('/v1/logs/{name}')
async def logs(name: str):
    """The last lines of one container, with secrets removed. Used to explain a failure, never stored."""
    x = next((x for x in await docker('GET', '/containers/json', params={'all': 'true'}) if names(x)[0] == name), None)
    if not x or off_limits(*names(x)):
        raise HTTPException(404, 'No such container.')
    async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=SOCKET), base_url='http://docker', timeout=20) as http:
        raw = (await http.get(f"/containers/{x['Id']}/logs", params={'stdout': '1', 'stderr': '1', 'tail': '60'})).content
    return {'lines': unframe(raw)}


def unframe(raw):
    """Docker prefixes each chunk with eight bytes unless the container has a terminal."""
    out, i = b'', 0
    while i + 8 <= len(raw) and raw[i] in (0, 1, 2) and raw[i + 1:i + 4] == b'\0\0\0':
        n = int.from_bytes(raw[i + 4:i + 8], 'big')
        out += raw[i + 8:i + 8 + n]
        i += 8 + n
    text = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', (out or raw).decode(errors='replace'))
    return [redact(line)[:300] for line in text.splitlines() if line.strip()][-60:]


async def do_stop(name, p):
    STATE.mkdir(parents=True, exist_ok=True)
    (STATE / 'STOP').touch() if p['stopped'] else (STATE / 'STOP').unlink(missing_ok=True)
    return {'stopped': p['stopped']}


ACTIONS = {'validate': do_validate, 'pull': do_pull, 'backup': do_backup, 'deploy': do_deploy, 'rollback': do_rollback, 'restart': do_restart, 'remove': do_remove, 'stop': do_stop, 'operate': do_operate}
CHANGES = {'deploy', 'restart', 'remove', 'pull', 'backup', 'operate'}          # rollback stays possible while stopped


@app.post('/v1/action')
async def action(request: Request):
    message = await request.json()
    try:
        g = check_grant(setting('grant-public'), message, ID)
    except (ValueError, KeyError, TypeError) as e:
        raise HTTPException(403, str(e)) from None
    name, p = g['service'], message['payload']
    if g['action'] not in ACTIONS:
        raise HTTPException(403, 'Unknown action.')
    if g['action'] not in ('stop', 'operate') and not policy.NAME.fullmatch(name):
        raise HTTPException(422, 'Bad service name.')
    async with lock:                                          # one change at a time on this host
        used = {k: v for k, v in load('nonces.json', {}).items() if v > time.time()}
        if g['nonce'] in used:
            raise HTTPException(409, 'This grant was already used.')
        used[g['nonce']] = g['exp'] + 60
        save('nonces.json', used)
        if g['action'] in CHANGES and (STATE / 'STOP').exists():
            raise HTTPException(423, 'Automation is stopped on this host.')
        done = load('done.json', {})
        key = sha(canonical([g['job'], g['action'], g['payload_sha'], p.get('attempt', 0)]))
        if key in done and g['action'] in CHANGES:
            return done[key]['result'] | {'repeated': True}   # a retried request after a crash is not a second change
        result = await ACTIONS[g['action']](name, p)
        done[key] = {'at': time.time(), 'result': result}
        save('done.json', dict(sorted(done.items(), key=lambda kv: kv[1]['at'])[-200:]))
        with (STATE / 'actions.log').open('a') as f:
            f.write(json.dumps({'at': time.time(), 'job': g['job'], 'action': g['action'], 'service': name, 'payload': g['payload_sha'][:16]}) + '\n')
        return result


def tls(folder, name):
    """Self-signed certificate that the core pins. Generated once."""
    cert, key = folder / 'tls.crt', folder / 'tls.key'
    if not cert.exists():
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        folder.mkdir(parents=True, exist_ok=True)
        k = ec.generate_private_key(ec.SECP256R1())
        who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.datetime.now(datetime.timezone.utc)
        x = x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650)).add_extension(x509.BasicConstraints(ca=False, path_length=None), True).sign(k, hashes.SHA256())
        key.touch(mode=0o600)
        key.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        cert.write_bytes(x.public_bytes(serialization.Encoding.PEM))
    return str(cert), str(key)


if __name__ == '__main__':
    import uvicorn
    STATE.mkdir(parents=True, exist_ok=True)
    STACKS.mkdir(parents=True, exist_ok=True)
    crt, key = STATE / 'tls.crt', STATE / 'tls.key'
    while not setting('agent-token'):             # started before it was enrolled
        print('Waiting for join.json. Make one with: denops enroll ' + ID, flush=True)
        time.sleep(15)
    if joined().get('key'):
        key.touch(mode=0o600)
        key.write_text(joined()['key'])
        crt.write_text(joined()['cert'])
    else:
        tls(STATE, 'denops-executor-' + ID)
    ID = joined().get('id', ID)
    uvicorn.run(app, host='0.0.0.0', port=int(os.getenv('AGENT_PORT', '8788')), ssl_certfile=str(crt), ssl_keyfile=str(key), access_log=False)
