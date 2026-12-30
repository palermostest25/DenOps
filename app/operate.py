"""Starting, stopping and restarting what was already there: containers, TrueNAS apps and Proxmox guests.

The core only names a thing and a verb. The executor that holds the credential decides again whether that is allowed.
"""
import json
import re
import time
from fnmatch import fnmatch
from . import collect, config as c, db as d, engine, ops

WORD = {'restart': 'Restart', 'start': 'Turn on', 'stop': 'Turn off', 'delete': 'Remove'}
DID = {'restart': 'It was restarted.', 'start': 'It is on again.', 'stop': 'It is off. Its data is untouched.', 'delete': 'Its containers are gone. Its volumes, folders and compose file are still there.'}
# Things others usually lean on. They can still be turned off, but only if you name them.
LEANED_ON = ('*pihole*', '*adguard*', '*technitium*', '*unbound*', '*traefik*', '*cloudflared*', '*twingate*', '*tailscale*', '*wg-easy*', '*wireguard*', '*authentik*', '*authelia*', 'arcane', '*portainer*', '*dockge*',
             '*prometheus*', '*ntfy*', '*gotify*', '*cli-proxy*', '*litellm*', '*step-ca*', '*vault*', 'denops*', '*fan-control*', '*rackpilot*', '*home*assistant*', '*nut*', '*mqtt*', '*postgres*', '*mysql*', '*mariadb*', '*redis*')


def matches(rules, *texts):
    return any(fnmatch(str(t).lower(), str(r).lower()) for t in texts if t for r in rules)


def powers(db):
    """{'docker': {agent ids}, 'proxmox': agent id, 'truenas': agent id}, as the executors themselves report it."""
    out = {'docker': set(), 'proxmox': None, 'truenas': None}
    for r in db.execute("SELECT id,attrs FROM assets WHERE kind='docker host' AND gone_at IS NULL"):
        got, agent = (json.loads(r['attrs']).get('executor') or {}).get('operates') or {}, r['id'].removeprefix('docker:')
        if got.get('docker'):
            out['docker'].add(agent)
        for k in ('proxmox', 'truenas'):
            if got.get(k):
                out[k] = agent
    return out


def scopes(db):
    """Everywhere a rule can apply: each Docker host, plus TrueNAS and Proxmox once DenOps may act there."""
    can = powers(db)
    return [{'id': a['id'], 'name': a.get('name', a['id']), 'installs': True, 'fixes': a['id'] in can['docker']} for a in ops.agents().values()] + \
           [{'id': k, 'name': n, 'installs': False, 'fixes': True} for k, n in (('truenas', 'TrueNAS apps'), ('proxmox', 'Proxmox guests')) if can[k]]


def unit(db, asset):
    """The smallest thing it makes sense to switch: a whole compose project, an app or a guest."""
    a = dict(asset)
    attrs = a['attrs'] if isinstance(a['attrs'], dict) else json.loads(a['attrs'])
    if a['kind'] == 'container' and (a['parent'] or '').startswith('docker:'):
        agent, project = a['parent'].removeprefix('docker:'), attrs.get('project')
        rows = [r for r in db.execute("SELECT * FROM assets WHERE parent=? AND kind='container' AND gone_at IS NULL ORDER BY name", (a['parent'],))
                if (json.loads(r['attrs']).get('project') == project if project else r['id'] == a['id'])]
        return {'key': f"{agent}/{project or a['name']}", 'scope': agent, 'target': agent, 'name': project or a['name'], 'kind': 'docker', 'assets': [r['id'] for r in rows], 'members': [r['name'] for r in rows],
                'payload': {'kind': 'docker', **({'project': project} if project else {'container': a['name']})}, 'managed': bool(attrs.get('managed')), 'host': a['parent'],
                'images': [json.loads(r['attrs']).get('image') for r in rows], 'running': any(r['state'] in ('running', 'looping') for r in rows)}
    if a['kind'] == 'app' and a['id'].startswith('tn:'):
        return {'key': a['id'], 'scope': 'truenas', 'target': powers(db)['truenas'], 'name': a['name'], 'kind': 'app', 'assets': [a['id']], 'members': [a['name']], 'payload': {'kind': 'app', 'name': a['id'][3:]},
                'managed': False, 'host': a['parent'], 'images': attrs.get('images') or [], 'running': a['state'] == 'running'}
    if re.fullmatch(r'pve:(lxc|qemu)/\d+', a['id']) and (a['parent'] or '').startswith('host:'):
        return {'key': a['id'], 'scope': 'proxmox', 'target': powers(db)['proxmox'], 'name': a['name'], 'kind': 'guest', 'assets': [a['id']], 'members': [a['name']], 'payload': {'kind': 'guest', 'id': a['id'], 'node': a['parent'][5:]},
                'managed': False, 'host': a['parent'], 'images': [], 'running': a['state'] == 'running'}
    return None


def refusal(db, u):
    """Why DenOps may not touch this, or None."""
    if not u:
        return 'DenOps can only switch containers, TrueNAS apps and Proxmox guests.'
    own = {a.get('parent') for a in ops.agents().values() if a.get('role') == 'sandbox'} | {c.lab().get('self')}
    if u['key'] in own or u['kind'] == 'docker' and set(u['members']) & {'denops', 'denops-executor'}:
        return 'DenOps runs there, so it cannot switch it off or on.'
    if matches(c.lab().get('hands_off', []), u['name'], u['key'], *u['members'], *u['assets']):
        return f"You told DenOps to leave {u['name']} alone."
    can = powers(db)
    if u['kind'] == 'docker' and not (u['target'] in can['docker'] or u['managed']) or u['kind'] != 'docker' and not u['target']:
        return {'docker': 'The executor on that host may only change what DenOps installed.', 'app': 'DenOps has no access to change TrueNAS apps yet.', 'guest': 'DenOps has no access to change Proxmox guests yet.'}[u['kind']]
    return None


def leaned_on(u):
    return matches(LEANED_ON, u['name'])


async def plan(op, asset_id, origin, incident=None):
    """-> plan id. The plan names every container, app or guest it will touch."""
    with d.connect() as db:
        asset = db.execute('SELECT * FROM assets WHERE id=? AND gone_at IS NULL', (asset_id,)).fetchone()
        u = unit(db, asset) if asset else None
        why = refusal(db, u)
        if why:
            raise ops.Refused(why)
        if op == 'delete' and u['kind'] != 'docker':
            raise ops.Refused('DenOps only removes containers. Remove apps and guests in TrueNAS or Proxmox yourself.')
        marks = ','.join('?' * len(u['assets']))
        look = db.execute(f"SELECT * FROM probes WHERE asset IN ({marks}) AND enabled=1 AND ever_ok=1 AND kind IN ('http','tcp') ORDER BY kind LIMIT 1", u['assets']).fetchone()
        host = db.execute('SELECT name FROM assets WHERE id=?', (u['host'],)).fetchone()
        inside = [r[0] for r in db.execute(f"SELECT name FROM assets WHERE gone_at IS NULL AND parent IN ({marks})", u['assets'])]
        parked = d.get(db, 'parked') or {}
    warnings = []
    if op in ('stop', 'restart', 'delete') and leaned_on(u):
        warnings.append('Other services probably rely on this one.')
    if op in ('stop', 'restart') and inside:
        warnings.append(f"Everything inside it goes down too: {', '.join(inside[:6])}.")
    if op == 'delete':
        warnings.append('Anything it saved only inside its containers, not in a volume or folder, is lost.')
    body = {'operate': {'op': op, **u['payload']}, 'what': u['name'], 'unit': u['key'], 'assets': u['assets'], 'members': u['members'], 'host': host['name'] if host else u['scope'], 'address': None,
            'images': [], 'source': {}, 'facts': {}, 'ports': [], 'has_data': False, 'diff': '', 'previous': None, 'download_mb': 0, 'warnings': warnings, 'problems': [],
            'check': {'kind': look['kind'], 'target': look['target'], 'expect': json.loads(look['expect'])} if look and op in ('start', 'restart') else None,
            'backup': 'Not needed: its data stays where it is.' if op != 'delete' else 'Its volumes, folders and compose file are kept.',
            'undo': {'stop': 'Turn it back on at any time.', 'delete': 'Deploy it again from its compose file; its data is still there.'}.get(op, 'DenOps tells you and changes nothing else.')}
    if op == 'start' and (was := (parked.get(u['assets'][0]) or {}).get('was')):
        body['operate']['only'] = was
    if look and look['kind'] == 'http':
        body['url'] = look['target']
    risk = 'elevated' if op == 'delete' or u['kind'] == 'guest' and op != 'start' else 'normal' if op == 'stop' else 'routine'
    return ops.save('op:' + op, u['target'], u['key'], f"{WORD[op]} {u['name']}", body, risk, origin, incident)


async def run(plan_, body, jid):
    op = body['operate']['op']
    with d.connect(True) as db:
        now = time.time()
        if op in ('start', 'restart') and engine.sleeping(db, now):
            raise ops.Refused('The rack is in its planned sleep, and DenOps never wakes things.')
        row = db.execute('SELECT * FROM assets WHERE id=? AND gone_at IS NULL', (body['assets'][0],)).fetchone()
        u = unit(db, row) if row else None
        why = refusal(db, u) or (None if u and u['key'] == body['unit'] else 'It changed since the plan was made.')
        if why:
            raise ops.Refused(why)
        if sorted(u['members']) != sorted(body['members']):
            raise ops.Refused('Its containers changed since the plan was made. Make a new plan.')
        for a in body['assets']:                         # what DenOps does on purpose is not an outage
            if not db.execute('SELECT 1 FROM windows WHERE origin=? AND scope=?', ('job:' + jid, a)).fetchone():
                db.execute('INSERT INTO windows(scope,start,end,reason,origin) VALUES(?,?,?,?,?)', (a, now, now + 600, 'DenOps is working on it.', 'job:' + jid))
    got = await ops.act(plan_['target'], 'operate', plan_['service'], body['operate'], jid)
    if op == 'stop':
        with d.connect(True) as db:
            d.put(db, 'parked', (d.get(db, 'parked') or {}) | {a: {'at': time.time(), 'was': got.get('stopped') or []} for a in body['assets']})
    return DID[op]


def quiet(jid):
    with d.connect(True) as db:
        db.execute('UPDATE windows SET end=? WHERE origin=? AND end>?', (time.time(), 'job:' + jid, time.time()))


def settled(plan_, body, jid):
    """After success: remember what was turned off on purpose, and forget what is gone."""
    op, now = body['operate']['op'], time.time()
    with d.connect(True) as db:
        if op != 'stop':
            d.put(db, 'parked', {k: v for k, v in (d.get(db, 'parked') or {}).items() if k not in body['assets']})
        # Its next observation may still be a minute away.
        db.execute('UPDATE windows SET end=? WHERE origin=?', (now + (60 if op in ('start', 'restart') else 0), 'job:' + jid))
        if op == 'delete':
            for a in body['assets']:
                row = db.execute('SELECT * FROM assets WHERE id=? AND gone_at IS NULL', (a,)).fetchone()
                if row:
                    collect.retire(db, row, now)
    return f"{body['what']} on {body['host']}: {DID[op]}" + (f" It answers at {body['url']}" if body.get('url') and op in ('start', 'restart') else '')


def fix_for(db, a):
    """The one switch that could help with this problem, or None. Used for buttons and for the auto-fix rule."""
    if a['kind'] not in ('container', 'app', 'container guest', 'virtual machine'):
        return None
    attrs = a['attrs'] if isinstance(a['attrs'], dict) else json.loads(a['attrs'])
    status = a.get('new') or a['status']
    if not (status == 'down' or status == 'warn' and attrs.get('health') == 'unhealthy') or a['state'] == 'looping':
        return None                                      # restarting something that already restarts itself does not help
    if refusal(db, unit(db, a)):
        return None
    return 'restart' if a['state'] == 'running' else 'start'


async def heal():
    """The auto-fix rule: one try at a time, a few a day, never during planned sleep, never on something you turned off."""
    with d.connect() as db:
        if not d.get(db, 'automation') or engine.sleeping(db, time.time()):
            return
        todo, busy = [], db.execute("SELECT COUNT(*) FROM jobs WHERE state IN ('queued','running','held')").fetchone()[0]
        for r in db.execute("SELECT i.id AS incident,i.opened_at,a.* FROM incidents i JOIN assets a ON a.id=i.asset WHERE i.state='open' AND i.key LIKE 'asset:%' AND a.status='down' AND a.gone_at IS NULL ORDER BY i.id").fetchall():
            u = unit(db, r)
            op = fix_for(db, dict(r))
            if not op or u['managed'] or u['kind'] == 'guest' and op != 'start' or time.time() - r['opened_at'] < 60:
                continue
            rule = ops.rules(db, u['scope'])
            n, last = db.execute("SELECT COUNT(*),MAX(j.created_at) FROM jobs j JOIN plans p ON p.id=j.plan WHERE p.target=? AND p.service=? AND p.action IN ('op:restart','op:start') AND j.created_at>?", (u['target'], u['key'], time.time() - 86400)).fetchone()
            if rule['auto_fix'] and n < rule['max_per_day'] and (not last or time.time() - last > rule['cooldown']):
                todo.append((op, r['id'], r['incident'], u))
    if busy:
        return
    for op, asset, incident, u in todo[:1]:
        try:
            pid = await plan(op, asset, 'rule:auto_fix', incident)
        except ops.Refused:
            continue
        with d.connect(True) as db:
            row = db.execute('SELECT * FROM plans WHERE id=?', (pid,)).fetchone()
            if row['state'] == 'proposed' and ops.rules(db, u['scope'])['auto_fix'] and d.get(db, 'automation'):
                ops.enqueue(db, row, 'your auto-fix rule')
