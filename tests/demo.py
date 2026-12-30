"""A pretend lab with the real app around it, for looking at the interface: python -m tests.demo [port] [--tls HOST]

With --tls it serves HTTPS like a real installation and prints a pairing link for a phone or simulator.

Nothing here touches Docker, a network or an account. The rules, plans, approvals and jobs are the real ones.
"""
import asyncio
import json
import os
import random
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode

root = Path(tempfile.mkdtemp(prefix='denops-demo-'))
for name in ('data', 'lab', 'secrets', 'stacks'):
    (root / name).mkdir()
os.environ.update(DATA_DIR=str(root / 'data'), LAB_DIR=str(root / 'lab'), SECRETS_DIR=str(root / 'secrets'), AGENT_ID='box', DENOPS_VERSION='demo', DENOPS_REVISION='d' * 40)
(root / 'secrets' / 'admin-password').write_text('demo-password')
(root / 'lab' / 'lab.yaml').write_text(json.dumps({'agents': [{'id': 'box', 'name': 'Docker box', 'url': 'https://box', 'address': '10.0.0.5'}], 'github': {'owner': 'example'}}))

import httpx   # noqa: E402
import uvicorn   # noqa: E402
from app import agent, collect, db as d, engine, launch, loops, main, operate, ops, probe, projects, registry, security   # noqa: E402
from tests.conftest import DIGEST, World, put_asset, put_probe   # noqa: E402

GB = 10 ** 9


def fill():
    now = time.time()
    put_asset('pve:node/pve', 'host', 'pve', 'running', None, 'proxmox', cpu=31, mem_used=81 * GB, mem_total=128 * GB, disk_used=310 * GB, disk_total=500 * GB, address='10.0.0.3', version='9.3')
    put_asset('nas:system', 'host', 'nas', 'running', None, 'truenas', cpu=12, mem_used=44 * GB, mem_total=64 * GB, disk_used=37e12, disk_total=40e12, address='10.0.0.2')
    put_asset('pve:101', 'container guest', 'docker', 'running', 'pve:node/pve', 'proxmox', vmid=101, uptime=9e5)
    put_asset('docker:box', 'docker host', 'Docker box', 'running', 'pve:101', 'docker-box', address='10.0.0.5', cpu=22, mem_used=9 * GB, mem_total=16 * GB, executor={'operates': {'docker': True}}, disk_used=71 * GB, disk_total=120 * GB)
    put_asset('docker:edge', 'docker host', 'Edge box', 'offline', 'pve:node/pve', 'docker-edge', address='10.0.0.6')
    for n, ok, why in (('photos', 1, ''), ('recipes', 1, ''), ('dashboard', 1, ''), ('music', 1, ''), ('documents', 0, ''), ('notes', 1, '')):
        put_asset('ct:box/' + n, 'container', n, 'running', 'docker:box', 'docker-box', image=f'ghcr.io/example/{n}:latest', digest='sha256:' + 'ab' * 32, project=n, ports=[random.randint(8000, 9000)], restarts=0 if ok else 7)
        put_probe('ct:box/' + n, ok, fails=0 if ok else 9, answered=now - 2400)
    put_asset('ct:box/redis', 'container', 'redis', 'running', 'docker:box', 'docker-box', image='redis:8')
    put_asset('ct:box/old-wiki', 'container', 'old-wiki', 'stopped', 'docker:box', 'docker-box', image='wiki:2', intentional=True)
    for n in ('proxy', 'dns', 'vpn', 'status-page'):
        put_asset('ct:edge/' + n, 'container', n, 'running', 'docker:edge', 'docker-edge', image=n + ':1')
        put_probe('ct:edge/' + n, 0, fails=9, answered=now - 2400)
    put_probe('docker:edge', 0, fails=9, answered=now - 2400)
    put_asset('nas:pool/tank', 'pool', 'tank', 'running', 'nas:system', 'truenas', disk_used=37e12, disk_total=40e12)
    put_asset('nas:repl/offsite', 'backup job', 'Offsite copy', 'running', 'nas:system', 'truenas', last_good=now - 9 * 3600, schedule='Daily 02:00', max_age_days=2)
    with d.connect(True) as db:
        db.execute("INSERT OR REPLACE INTO collectors(name,state,error,interval) VALUES('rackpilot','missing','Add a RackPilot service token so planned sleep is not reported as an outage.',60)")
        db.execute('UPDATE collectors SET assets=(SELECT COUNT(*) FROM assets WHERE source=collectors.name)')
        db.execute("INSERT OR IGNORE INTO collectors(name,state,last_ok,last_try,assets) VALUES('github','ok',?,?,3)", (now, now))
        for i, (repo, ci) in enumerate((('photos', 'success'), ('dashboard', 'success'), ('recipes', 'failure'), ('dotfiles', None))):
            sha = str(i + 1) * 40
            db.execute('INSERT OR REPLACE INTO repos VALUES(?,?,0,0,?,?,?,?,?,?,?)', ('example/' + repo, int(repo == 'recipes'), 'main', f'2026-01-0{9 - i}', sha, 'v2.1.0' if ci else None, json.dumps({'ci': bool(ci)}), now, ''))
            if ci:
                stamp = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now - 4000 * (i + 1)))
                db.execute('INSERT OR REPLACE INTO runs VALUES(?,?,?,?,?,?,?,?,?,?,?,?)', (100 + i, 'example/' + repo, 'Tests', 'main', sha, 'push', 'completed', ci, stamp, stamp, 'https://github.com/example/' + repo, 'Resize large pictures'))
                behind = repo == 'dashboard'
                t = {'verdict': 'behind' if behind else 'current', 'text': 'Runs 9f31c02, 4 commits behind the latest passing build 2222222 on main.' if behind else f'Runs {sha[:7]}, the latest passing build on main.',
                     'ref': 'main', 'ref_inferred': True, 'running': {'sha': '9f31c02' + 'a' * 33 if behind else sha, 'from': 'health page', 'at': now - 40}, 'build': 'passed', 'build_url': 'https://github.com/example/' + repo, 'latest_passing': sha, 'release': 'v2.1.0'}
                db.execute('INSERT OR REPLACE INTO links VALUES(?,?,?,?,?,?,?)', ('ct:box/' + repo, 'example/' + repo, 'main', 'track', 'image', json.dumps(t), now))


async def main_():
    args = sys.argv[1:]
    host = args.pop(args.index('--tls') + 1) if '--tls' in args else None
    port = int(next((a for a in args if a.isdigit()), 18443))
    main.c.PUBLIC_URL = f'https://{host}:{port}' if host else f'http://localhost:{port}'
    extra = dict(zip(('ssl_certfile', 'ssl_keyfile'), launch.tls(root / 'data' / 'tls', [host]))) if host else {}
    security.keys()
    d.init()
    (root / 'secrets' / 'agent-token').write_text('agent-secret')
    (root / 'secrets' / 'agent-box-token').write_text('agent-secret')
    (root / 'secrets' / 'grant-public').write_text(security.grant_public())
    w = World()
    agent.ID, agent.STACKS, agent.STATE = 'box', root / 'stacks', root / 'state'

    async def compose(name, *args, timeout=600):
        await asyncio.sleep(2)
        return await World.compose(w, name, *args, timeout=timeout)

    async def pull(name, p):
        await asyncio.sleep(3)
        return await w.pull(name, p)
    agent.docker, agent.compose, agent.ACTIONS['pull'] = w.docker, compose, pull

    def client(cert=None, timeout=15, **kw):
        return httpx.AsyncClient(transport=httpx.ASGITransport(agent.app, raise_app_exceptions=False), timeout=timeout, **kw)
    ops.client = client
    collect.registry = lambda: {}
    probe.check = w.check

    async def sweep():
        return None
    probe.sweep = sweep

    async def inspect(image, **kw):
        if 'missing' in image:
            raise ops.Refused('That image does not exist, or it is private.')
        base, _, tag = image.split('@')[0].rpartition(':')
        v = tag if tag in DIGEST else 'v1'
        return {'pinned': f"{base or image}:{tag if base else 'latest'}@{DIGEST[v]}", 'digest': DIGEST[v], 'size': 48_000_000, 'ports': [80], 'volumes': [], 'revision': None, 'source': '', 'version': v, 'created': None}
    registry.inspect = inspect

    async def github(memo):
        return None
    loops.github_once = github
    fill()
    fill()
    with d.connect() as db:
        u = operate.unit(db, db.execute("SELECT * FROM assets WHERE id='ct:box/music'").fetchone())
    pid = projects.create('winddown', 'Wind down Docker box', {'host': 'docker:box', 'kept': ['box/notes'], 'later': {}, 'off': ['box/old-wiki']}, 'device:demo', first=time.time() + 86400)
    with d.connect(True) as db:
        projects.pose(db, projects.shape(db.execute('SELECT * FROM projects WHERE id=?', (pid,)).fetchone()), 'music (a streaming server for your own files) uses 312 MB of memory and moves about 2 MB a day. You also have a newer one.\n\nTurn it off? Its data stays, and you can turn it back on any time.\n\n1 off, 1 kept, 5 to go.',
                      ['off', 'keep', 'later', 'stop'], {'asset': 'ct:box/music', 'key': u['key'], 'members': u['members']})
    start = time.time()
    engine.evaluate(start - 120)
    for back in (60, 0):
        fill()
        engine.evaluate(start - back)

    async def refresh():
        while True:
            await asyncio.sleep(20)
            fill()
    asyncio.create_task(refresh())
    if host:
        with d.connect(True) as db:
            for n in range(5):
                db.execute("INSERT INTO pairings VALUES(?,'device',?,'{}')", (security.sha(f'DEMO23456{n + 2}'), time.time() + 86400))
        for n in range(5):
            print('PAIR denops://pair?' + urlencode({'url': main.c.PUBLIC_URL, 'code': f'DEMO23456{n + 2}', 'pin': main.ca_pin()}))
    print(f'{main.c.PUBLIC_URL}  password: demo-password', flush=True)
    await uvicorn.Server(uvicorn.Config(main.app, host='127.0.0.1', port=port, log_level='warning', **extra)).serve()


if __name__ == '__main__':
    asyncio.run(main_())
