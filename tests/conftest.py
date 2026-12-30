import asyncio
import base64
import json
import os
import tempfile
import time
from pathlib import Path
import httpx
import pytest
import yaml

os.environ.setdefault('SECRETS_DIR', tempfile.mkdtemp())
from app import agent, collect, config as c, db as d, engine, main, net, notify, ops, policy, probe, registry, security, telegram   # noqa: E402

DIGEST = {v: 'sha256:' + str(i) * 64 for i, v in enumerate(('v1', 'v2', 'v3'), 1)}


class World:
    """A pretend Docker host: remembers what runs, and whether each image works."""
    def __init__(self):
        self.up, self.broken, self.log, self.tag, self.crash = {}, set(), [], 'v1', None
        self.memory = 1

    async def docker(self, method, path, **kw):
        if path == '/version':
            return {'Version': '29.0'}
        if path == '/info':
            return {'MemTotal': self.memory}
        if path == '/containers/json':
            want = json.loads((kw.get('params') or {}).get('filters', '{}')).get('label', [''])[0].partition('project=')[2]
            return [{'Id': n, 'Names': ['/' + n], 'ImageID': x['image'], 'Image': x['image'], 'Labels': {'com.docker.compose.project': n}, 'Ports': [{'PublicPort': x['port'], 'Type': 'tcp', 'IP': '0.0.0.0'}]}
                    for n, x in self.up.items() if not want or n == want]
        if path == '/volumes':
            return {'Volumes': []}
        if path.startswith('/containers/') and path.endswith('/json'):
            n = path.split('/')[2]
            return {'Name': '/' + n, 'Config': {'Image': self.up[n]['image'], 'Env': ['PASSWORD=hunter2']}, 'State': {'Status': 'running', 'ExitCode': 0, 'StartedAt': '2026-01-01T00:00:00Z'},
                    'HostConfig': {'RestartPolicy': {'Name': 'unless-stopped'}}, 'RestartCount': 0}
        if path.startswith('/images/'):
            image = path[8:-5]
            return {'RepoDigests': [image], 'Config': {'Labels': {}}}

    async def compose(self, name, *args, timeout=600):
        self.log.append((name, args[0]))
        if self.crash == args[0]:
            self.crash = None
            raise httpx.ConnectError('gone')
        if args[0] == 'up':
            doc = yaml.safe_load((agent.STACKS / name / 'compose.yaml').read_text())
            s = next(iter(doc['services'].values()))
            self.up[name] = {'image': s['image'], 'port': int(s['ports'][0].split(':')[0])}
        if args[0] == 'down':
            self.up.pop(name, None)
        return 'ok'

    async def pull(self, name, p):
        self.log.append((name, 'pull'))
        return {'pulled': p['images']}

    async def check(self, kind, target, expect):
        port = int(target.split(':')[2].split('/')[0])
        hit = next((x for x in self.up.values() if x['port'] == port), None)
        ok = bool(hit) and hit['image'].split('@')[1] not in self.broken
        return ok, 'HTTP 200' if ok else 'Connection refused', 3.0, {}


@pytest.fixture
def run():
    return lambda coro: asyncio.run(coro)


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """A fresh installation with one real-looking host and one sandbox, both pretend."""
    data, folder = tmp_path / 'data', tmp_path / 'lab'
    folder.mkdir()
    conf = {'agents': [{'id': 'box', 'name': 'Box', 'url': 'https://box', 'address': '10.0.0.5'}], 'github': {'owner': 'me'}}
    (folder / 'lab.yaml').write_text(yaml.safe_dump(conf))
    monkeypatch.setenv('LAB_DIR', str(folder))
    monkeypatch.setattr(c, 'DATA', data)
    monkeypatch.setattr(c, 'DB', data / 'denops.sqlite3')
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://testserver')
    monkeypatch.setattr(c, 'SECRETS_DIR', tmp_path / 'secrets')
    (tmp_path / 'secrets').mkdir()
    security.keys()
    d.init()
    w = World()
    monkeypatch.setattr(agent, 'ID', 'box')
    monkeypatch.setattr(agent, 'STACKS', tmp_path / 'stacks')
    monkeypatch.setattr(agent, 'STATE', tmp_path / 'state')
    monkeypatch.setattr(agent, 'EXCLUDE', [])
    (tmp_path / 'stacks').mkdir()
    (tmp_path / 'secrets' / 'agent-token').write_text('agent-secret')
    (tmp_path / 'secrets' / 'agent-box-token').write_text('agent-secret')
    (tmp_path / 'secrets' / 'grant-public').write_text(security.grant_public())
    monkeypatch.setattr(agent, 'docker', w.docker)
    monkeypatch.setattr(agent, 'compose', w.compose)
    monkeypatch.setitem(agent.ACTIONS, 'pull', w.pull)
    monkeypatch.setattr(agent, 'lock', asyncio.Lock())
    monkeypatch.setattr(agent, '_images', {})

    def client(cert=None, timeout=15, **kw):
        return httpx.AsyncClient(transport=httpx.ASGITransport(agent.app, raise_app_exceptions=False), timeout=timeout, **kw)
    monkeypatch.setattr(ops, 'client', client)
    monkeypatch.setattr(collect, 'client', client)
    monkeypatch.setattr(probe, 'check', w.check)
    monkeypatch.setattr(ops, 'VERIFY', {'passes': 2, 'gap': 0, 'patience': .3})

    async def inspect(image, **kw):
        name = image.split('@')[0]
        v = next((v for v in DIGEST if name.endswith(':' + v)), w.tag)
        return {'pinned': f'{name}@{DIGEST[v]}', 'digest': DIGEST[v], 'size': 5_000_000, 'ports': [80], 'volumes': [], 'revision': 'a' * 40, 'source': 'https://github.com/me/app', 'version': v, 'created': None}
    monkeypatch.setattr(registry, 'inspect', inspect)
    monkeypatch.setattr(agent.shutil, 'disk_usage', lambda p: type('U', (), {'total': 100e9, 'used': 50e9, 'free': 50e9}))
    w.dir, w.conf = tmp_path, conf
    w.relab = lambda **kw: (conf.update(kw), (folder / 'lab.yaml').write_text(yaml.safe_dump(conf)), c._lab.clear())
    c._lab.clear()
    return w


@pytest.fixture
def web(lab):
    """The API without its background loops, signed in as the owner."""
    from starlette.testclient import TestClient
    main.app.state.no_loops = True
    with TestClient(main.app, base_url='https://testserver') as http:
        assert http.post('/api/login', json={'password': security.keys()['ADMIN_PASSWORD'], 'name': 'Test'}).status_code == 200
        http.headers['x-csrf-token'] = http.get('/api/state').json()['csrf']
        yield http


def approve(pid, owner='device:x', channel='app', elevated=True):
    with d.connect(True) as db:
        p = db.execute('SELECT * FROM plans WHERE id=?', (pid,)).fetchone()
        token = ops.offer(db, p, owner, channel)
        jid, why = ops.approve(db, pid, p['digest'], token, owner, channel, elevated)
        assert jid, why
        return jid


async def install(tag='v1', name='app', **kw):
    pid = await ops.build({'image': 'ghcr.io/me/app:' + tag}, 'box', name, 'device:x', **kw)
    jid = approve(pid)
    return await ops.execute(jid), pid, jid


def one(sql, *args):
    with d.connect() as db:
        row = db.execute(sql, args).fetchone()
        return dict(row) if row else None


def put_asset(id='ct:box/web', kind='container', name='web', state='running', parent='docker:box', source='docker-box', at=None, **attrs):
    at = at or time.time()
    with d.connect(True) as db:
        db.execute("INSERT OR IGNORE INTO collectors(name) VALUES(?)", (source,))
        db.execute("UPDATE collectors SET last_ok=?,last_try=?,state='ok',interval=60 WHERE name=?", (at, at, source))
        db.execute('INSERT INTO assets(id,kind,name,parent,source,state,attrs,observed_at,first_seen,state_since) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET state=excluded.state,observed_at=excluded.observed_at,attrs=excluded.attrs',
                   (id, kind, name, parent, source, state, json.dumps(attrs), at, at, at))


def put_probe(asset, ok, at=None, fails=0, ever=1, answered=None):
    with d.connect(True) as db:
        db.execute('INSERT OR REPLACE INTO probes(id,asset,kind,target,ok,detail,checked_at,ok_at,fails,ever_ok,latency_ms) VALUES(?,?,?,?,?,?,?,?,?,?,5)',
                   ('p:' + asset, asset, 'http', 'http://10.0.0.5/', int(ok), 'HTTP 200' if ok else 'Connection refused', at or time.time(), time.time() if ok else answered or at or time.time(), fails, ever))
