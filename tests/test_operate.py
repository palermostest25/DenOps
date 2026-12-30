"""Switching things DenOps did not install, healing them by rule, and jobs that ask you every day."""
import json
import time
import pytest
from app import agent, chat, collect, db as d, doctor, engine, net, notify, operate, ops, probe, projects, telegram
from tests.conftest import approve, one, put_asset, put_probe


class Host:
    """Containers somebody else installed on the pretend host."""
    def __init__(self):
        self.all, self.calls = {}, []

    def add(self, name, project=None, state='running', policy='unless-stopped', needs='', code=0):
        self.all[name] = {'project': project, 'state': state, 'policy': policy, 'needs': needs, 'code': code}

    async def docker(self, method, path, **kw):
        if path == '/version':
            return {'Version': '29.0'}
        if path == '/info':
            return {'MemTotal': 1}
        if path == '/containers/json':
            return [{'Id': n, 'Names': ['/' + n], 'ImageID': 'i', 'Image': 'img/' + n, 'Ports': [], 'State': x['state'],
                     'Labels': {'com.docker.compose.service': n, 'com.docker.compose.depends_on': x['needs']} | ({'com.docker.compose.project': x['project']} if x['project'] else {})} for n, x in self.all.items()]
        name = path.split('/')[2]
        if path.endswith('/stats'):
            return {'memory_stats': {'usage': 50e6}, 'networks': {'eth0': {'rx_bytes': 1e6, 'tx_bytes': 1e6}}}
        if path.startswith('/images/'):
            return {}
        x = self.all[name]
        return {'Name': '/' + name, 'Config': {'Image': 'img/' + name}, 'State': {'Status': x['state'], 'ExitCode': x['code'], 'StartedAt': '2026-01-01T00:00:00Z'}, 'HostConfig': {'RestartPolicy': {'Name': x['policy']}}, 'RestartCount': 0}

    async def container(self, method, cid, path='', body=None, **params):
        self.calls.append((method, cid, path))
        if method == 'DELETE':
            assert params == {'v': 'false'}               # never the volumes
            self.all.pop(cid)
        elif path == '/update':
            self.all[cid]['policy'] = body['RestartPolicy']['Name']
        else:
            self.all[cid]['state'] = 'exited' if path == '/stop' else 'running'


@pytest.fixture
def host(lab, monkeypatch, run):
    h = Host()
    h.add('wiki-db', 'wiki')
    h.add('wiki-app', 'wiki', policy='always', needs='wiki-db:service_started:false')
    h.add('notes')
    h.add('traefik')
    h.add('film-app')
    monkeypatch.setattr(agent, 'docker', h.docker)
    monkeypatch.setattr(agent, 'container', h.container)
    monkeypatch.setattr(agent, 'OPERATE', True)
    real = agent.steady
    monkeypatch.setattr(agent.asyncio, 'sleep', lambda s, _r=agent.asyncio.sleep: _r(0))
    monkeypatch.setattr(agent, 'steady', real)
    lab.relab(hands_off=['film*'])

    async def check(*a):
        return False, 'Connection refused', 1.0, {}
    monkeypatch.setattr(probe, 'check', check)
    h.lab = lab

    async def sweep():
        name, (fn, every) = next((n, v) for n, v in collect.registry().items() if n == 'docker-box')
        assert await collect.run(name, fn, every, {}) is not None
        engine.evaluate()
    h.sweep = lambda: run(sweep())
    h.sweep()
    return h


def switch(run, op, asset='ct:box/wiki-app', **kw):
    return run(ops.execute(approve(run(operate.plan(op, asset, 'device:x')), **kw)))


def status(id):
    return one('SELECT status,status_reason FROM assets WHERE id=?', id)


def test_turning_a_project_off_and_on(host, run):
    assert switch(run, 'stop') == 'done'
    assert [c[1:] for c in host.calls] == [('wiki-app', '/update'), ('wiki-app', '/stop'), ('wiki-db', '/stop')]      # what needs the database stops first
    host.all['wiki-app']['code'] = 1                      # a messy exit is still on purpose
    host.sweep()
    assert status('ct:box/wiki-app')['status'] == 'stopped' and 'You turned it off' in status('ct:box/wiki-app')['status_reason']
    assert not one("SELECT * FROM incidents WHERE state='open'") and not one('SELECT * FROM pending_faults')
    host.calls.clear()
    assert switch(run, 'start') == 'done'
    assert [c[1:] for c in host.calls] == [('wiki-db', '/start'), ('wiki-app', '/start')]
    host.sweep()
    assert status('ct:box/wiki-app')['status'] != 'stopped'
    assert one("SELECT value FROM settings WHERE key='parked'")['value'] == '{}'


def test_removal_needs_it_off_and_keeps_volumes(host, run):
    with pytest.raises(AssertionError, match='confirm it’s you'):
        approve(run(operate.plan('delete', 'ct:box/notes', 'device:x')), elevated=False)
    assert switch(run, 'delete', 'ct:box/notes') == 'failed' and 'notes' in host.all
    switch(run, 'stop', 'ct:box/notes')
    assert switch(run, 'delete', 'ct:box/notes') == 'done' and 'notes' not in host.all
    assert one("SELECT gone_at FROM assets WHERE id='ct:box/notes'")['gone_at']


def test_hands_off_is_enforced_twice(host, run, monkeypatch):
    with pytest.raises(ops.Refused, match='leave film-app alone'):
        run(operate.plan('stop', 'ct:box/film-app', 'device:x'))
    with pytest.raises(ops.Refused, match='hands-off'):    # even if the core asked anyway
        run(ops.act('box', 'operate', 'box/film-app', {'kind': 'docker', 'op': 'stop', 'container': 'film-app'}, 'j1'))
    with pytest.raises(ops.Refused, match='not something'):
        run(ops.act('box', 'operate', 'box/notes', {'kind': 'docker', 'op': 'exec', 'container': 'notes'}, 'j2'))
    monkeypatch.setattr(agent, 'OPERATE', False)
    with pytest.raises(ops.Refused, match='only lets DenOps change'):
        run(ops.act('box', 'operate', 'box/notes', {'kind': 'docker', 'op': 'stop', 'container': 'notes'}, 'j3'))
    assert not host.calls


def test_a_service_that_dies_again_is_reported(host, run, monkeypatch):
    async def dies(method, cid, path='', body=None, **params):
        host.all[cid] |= {'state': 'exited', 'code': 3}
    monkeypatch.setattr(agent, 'container', dies)
    assert switch(run, 'restart', 'ct:box/notes') == 'failed'
    assert 'straight away with code 3' in one('SELECT error FROM jobs ORDER BY created_at DESC')['error']


def broken(host, name='notes', ago=100):
    put_probe('ct:box/' + name, False, fails=3)
    engine.evaluate(time.time() - ago)
    engine.evaluate(time.time() - ago + 50)


def test_auto_fix_needs_its_rule_and_gives_up(host, run):
    broken(host)
    assert json.loads(one("SELECT fix FROM incidents WHERE state='open'")['fix'])['action'] == 'restart'
    with d.connect(True) as db:
        db.execute('UPDATE incidents SET opened_at=opened_at-100')
    run(operate.heal())
    assert not one('SELECT * FROM jobs')
    with d.connect(True) as db:
        d.put(db, 'policies', {'box': {'auto_fix': True, 'cooldown': 0}})
    for _ in range(5):
        run(operate.heal())
        for j in run(ops.work()):
            run(ops.execute(j))
        host.sweep()
    assert one('SELECT COUNT(*) AS n FROM jobs')['n'] == 3 and one('SELECT authority FROM jobs')['authority'] == 'your auto-fix rule'
    assert host.calls == [('POST', 'notes', '/restart')] * 3


def test_auto_fix_leaves_crash_loops_and_sleep_alone(host, run, monkeypatch):
    with d.connect(True) as db:
        d.put(db, 'policies', {'box': {'auto_fix': True}})
    host.all['notes']['state'] = 'restarting'
    host.sweep()
    a = one("SELECT * FROM assets WHERE id='ct:box/notes'")
    with d.connect() as db:
        assert operate.fix_for(db, a) is None
    monkeypatch.setattr(engine, 'sleeping', lambda db, now: 'asleep')
    host.all['notes']['state'] = 'running'
    broken(host)
    run(operate.heal())
    assert not one('SELECT * FROM jobs')
    assert switch(run, 'restart', 'ct:box/notes') == 'failed' and not host.calls


# ---------------------------------------------------------------- ongoing jobs
def ask(run, text, channel='app'):
    return run(chat.answer(text, channel, 'telegram:7' if channel == 'telegram' else 'device:x'))


def finish_jobs(run):
    for j in run(ops.work()):
        run(ops.execute(j))


def due(kind):
    with d.connect(True) as db:
        db.execute('UPDATE projects SET next_at=1 WHERE kind=?', (kind,))


def test_winding_down_a_host_one_a_day(host, run):
    out = ask(run, 'hey, I want to slowly turn stuff off on Box, each day ask me about one')
    assert '2 things on Box' in out['text'] and 'leave traefik alone' in out['text'] and 'film-app' not in out['text']
    assert [a['label'] for a in out['actions']] == ['Turn it off', 'Keep it', 'Ask me later', 'Stop asking']
    first = projects_open()['data']['key']
    assert 'Turning it off now' in ask(run, 'yeah')['text']
    finish_jobs(run)
    host.sweep()
    assert not host.all[{'box/wiki': 'wiki-app', 'box/notes': 'notes'}[first]]['state'] == 'running'
    run(projects.tick())
    assert projects_open() is None                        # one a day means one a day
    due('winddown')
    run(projects.tick())
    q = projects_open()
    assert q['data']['key'] != first and '1 off, 0 kept' in q['text']
    ask(run, 'keep it')
    due('winddown')
    run(projects.tick())
    assert one('SELECT state FROM projects')['state'] == 'done' and '1 turned off, 1 kept' in one('SELECT text FROM chat ORDER BY id DESC')['text']


def projects_open():
    with d.connect() as db:
        return next(iter(projects.waiting(db)), None)


def test_phasing_out_waits_a_week_then_asks(host, run):
    assert 'ask you whether to remove it' in ask(run, 'I want to phase out notes')['text']
    ask(run, 'yes')
    finish_jobs(run)
    host.sweep()
    due('phaseout')
    run(projects.tick())
    p = one('SELECT * FROM projects')
    assert p['next_at'] - time.time() > 5.9 * 86400 and projects_open() is None
    data = json.loads(p['data']) | {'since': time.time() - 7 * 86400}
    with d.connect(True) as db:
        db.execute('UPDATE projects SET next_at=1,data=?', (json.dumps(data),))
    run(projects.tick())
    q = projects_open()
    assert q['options'] == ['remove', 'leave', 'on'] and 'off for 7 days' in q['text']
    out = ask(run, 'remove it')
    assert out['actions'][0]['href'].startswith('#plan/') and 'notes' in host.all       # removal always needs the app


def test_a_question_works_once_and_only_for_what_it_named(host, run):
    ask(run, 'phase out wiki')
    q = projects_open()
    host.add('wiki-extra', 'wiki')
    host.sweep()
    assert 'changed since I asked' in run(projects.reply(q['id'], 'off', 'device:x', 'app'))['text'] and not host.calls
    host.all.pop('wiki-extra')
    with d.connect(True) as db:
        db.execute("DELETE FROM assets WHERE id='ct:box/wiki-extra'")
    assert 'job' in run(projects.reply(q['id'], 'off', 'device:x', 'app'))
    assert 'already answered' in run(projects.reply(q['id'], 'off', 'device:x', 'app'))['text']
    assert one('SELECT COUNT(*) AS n FROM jobs')['n'] == 1


def test_daily_questions_and_updates(host, run):
    assert 'Every day at 8 pm' in ask(run, 'every day at 8pm ask me to rotate the backup disk')['text']
    due('routine')
    run(projects.tick())
    q = projects_open()
    assert q['text'] == 'Rotate the backup disk' and run(projects.reply(q['id'], 'done', 'device:x', 'app'))['text'] == 'Noted.'
    ask(run, 'every morning tell me what’s broken')
    due('routine')
    before = len(host.calls)
    run(projects.tick())
    assert one("SELECT COUNT(*) AS n FROM outbox WHERE key LIKE 'project:%'")['n'] == 1 and len(host.calls) == before


def test_a_scheduled_message_can_never_act(host, run):
    run(chat.answer('restart notes', 'routine', 'device:x', act=False))
    run(chat.answer('stop all automation', 'routine', 'device:x', act=False))
    assert not one('SELECT * FROM plans')
    with d.connect() as db:
        assert d.get(db, 'automation') is True


@pytest.mark.parametrize('text,want', [
    ('hey, I want to slowly turn stuff off on arcane, each day ask me', {'intent': 'winddown', 'target': 'arcane', 'hour': 9}),
    ('gradually shut down things on the arcane server at 7pm', {'intent': 'winddown', 'target': 'arcane', 'hour': 19}),
    ('hey I want to phase this out', {'intent': 'phaseout', 'service': 'this'}),
    ('phase out open webui', {'intent': 'phaseout', 'service': 'open webui'}),
    ('turn off dumbpad', {'intent': 'stop', 'service': 'dumbpad'}),
    ('turn dumbpad back on', {'intent': 'start', 'service': 'dumbpad'}),
    ('stop everything', {'intent': 'pause'}),
    ('every week, remind me to check the ups', {'intent': 'routine', 'mode': 'ask', 'text': 'check the ups', 'every': 'week', 'hour': 9}),
    ('every night at 9 ask me if the garage is shut', {'intent': 'routine', 'mode': 'ask', 'text': 'Did you check: the garage is shut', 'every': 'day', 'hour': 21}),
    ('hey, I want to deploy this: https://github.com/example/app on arcane', {'intent': 'deploy', 'target': 'arcane', 'repo': 'example/app'}),
    ('can you deploy ghcr.io/example/app:1', {'intent': 'deploy', 'target': None, 'image': 'ghcr.io/example/app:1'}),
    ('what are you working on?', {'intent': 'projects'}),
    ('cancel the project ab12', {'intent': 'cancel', 'text': 'ab12'}),
])
def test_understanding_ongoing_jobs(text, want):
    assert chat.parse(text) == want


# ---------------------------------------------------------------- AI and Telegram
def test_ai_words_answers_but_cannot_act(host, run, monkeypatch):
    seen = []

    def says(**got):
        async def ask_(system, messages, *a, **k):
            seen.append(system + json.dumps(messages))
            return got
        monkeypatch.setattr(doctor, 'ask', ask_)
        monkeypatch.setattr(doctor, 'ready', lambda db: True)
    says(intent='talk', say='You have two wikis. See https://evil.example now')
    out = ask(run, 'do I have doubles?')
    assert out['text'].startswith('You have two wikis') and 'http' not in out['text'] and 'wiki-app' in seen[-1]
    says(intent='stop', service='notes')
    out = ask(run, 'I am so done with that notes thing')
    assert out['actions'][0]['href'].startswith('#plan/') and not host.calls and not one('SELECT * FROM jobs')
    says(intent='answer', choice='off')
    assert 'don’t have a question' in ask(run, 'go on then, bin that one')['text']


def test_one_alert_carries_the_explanation_and_the_button(host, run, monkeypatch):
    async def because(*a, **k):
        return {'cause': 'It cannot reach its database', 'next': 'Restart it', 'sure': False}
    monkeypatch.setattr(doctor, 'ask', because)
    monkeypatch.setattr(doctor, 'ready', lambda db: True)
    with d.connect(True) as db:
        d.put(db, 'installed_at', 1)
        d.put(db, 'baseline_sent', True)
    broken(host, ago=60)
    engine.announce()
    assert not one("SELECT * FROM outbox WHERE key LIKE 'inc:%'")
    run(doctor.explain())
    engine.announce()
    body = json.loads(one("SELECT body FROM outbox WHERE key LIKE 'inc:%'")['body'])
    assert 'Best guess: It cannot reach its database' in body['text'] and body['fix'] == 'Restart it'
    n = one('SELECT COUNT(*) AS n FROM outbox')['n']
    engine.announce()
    assert one('SELECT COUNT(*) AS n FROM outbox')['n'] == n


def test_buttons_in_telegram(host, run, monkeypatch):
    sent = []

    async def call(method, **kw):
        sent.append((method, kw))
        return {'message_id': len(sent)}
    monkeypatch.setattr(telegram, 'call', call)
    with d.connect(True) as db:
        d.put(db, 'telegram_owner', {'user': 7, 'chat': 7, 'name': 'O'})
    msg = lambda text: {'message': {'chat': {'id': 7, 'type': 'private'}, 'from': {'id': 7}, 'text': text}}
    tap = lambda data: {'callback_query': {'id': '1', 'data': data, 'from': {'id': 7}, 'message': {'message_id': 1, 'chat': {'id': 7, 'type': 'private'}}}}
    run(telegram.update(msg('phase out notes')))
    keys = [b for row in sent[-1][1]['reply_markup']['inline_keyboard'] for b in row if 'callback_data' in b]
    assert keys[0]['text'] == 'Turn it off' and all(len(b['callback_data'].encode()) <= 64 for b in keys)
    run(telegram.update(tap(keys[0]['callback_data'])))
    assert one('SELECT authority FROM jobs')['authority'] == 'telegram:7 via telegram'
    run(telegram.update(tap(keys[0]['callback_data'])))
    assert one('SELECT COUNT(*) AS n FROM jobs')['n'] == 1
    broken(host, 'traefik')
    run(telegram.update(tap(f"fx:{one('SELECT id FROM incidents')['id']}")))
    assert one("SELECT COUNT(*) AS n FROM jobs j JOIN plans p ON p.id=j.plan WHERE p.action='op:restart'")['n'] == 1


# ---------------------------------------------------------------- TrueNAS and Proxmox through the executor
def test_truenas_apps_are_switched_by_name_only(host, run, monkeypatch):
    import contextlib
    log, state = [], {'tv': 'RUNNING'}

    @contextlib.asynccontextmanager
    async def session(cfg, user, key):
        async def call(method, *p):
            log.append((method, *p))
            if method == 'app.query':
                n = p[0][0][2]
                return [{'state': state[n]}] if n in state else []
            state[p[0]] = {'app.stop': 'STOPPED', 'app.start': 'RUNNING'}[method]
        yield call
    monkeypatch.setattr(net, 'truenas', session)
    host.lab.relab(truenas={'id': 'nas', 'url': 'https://nas', 'user': 'denops', 'act_user': 'denops-apps'})
    act = lambda **p: run(ops.act('box', 'operate', 'tn:tv', {'kind': 'app', **p}, 'j' + str(time.time())))
    with pytest.raises(ops.Refused, match='no access'):
        act(op='restart', name='tv')
    (host.lab.dir / 'secrets' / 'truenas-act').write_text('k')
    assert act(op='restart', name='tv') == {'state': 'RUNNING'}
    assert {m[0] for m in log} == {'app.query', 'app.stop', 'app.start'}
    with pytest.raises(ops.Refused, match='hands-off'):
        act(op='stop', name='film-server')
    with pytest.raises(ops.Refused, match='not something'):
        act(op='delete', name='tv')
    host.sweep()
    put_asset('tn:tv', 'app', 'tv', 'running', 'host:nas', 'truenas')
    assert switch(run, 'stop', 'tn:tv') == 'done' and state['tv'] == 'STOPPED'


def test_proxmox_finishing_with_a_remark_is_still_finished(host, run, monkeypatch):
    import httpx
    end = {'exitstatus': 'WARNINGS: 1'}
    state = {'status': 'stopped', 'name': 'box9'}

    def reply(req):
        path = req.url.path
        if req.method == 'POST':
            state['status'] = 'running' if path.endswith('/start') else 'stopped'
            return httpx.Response(200, json={'data': 'UPID:1'})
        return httpx.Response(200, json={'data': {'status': 'stopped', **end} if '/tasks/' in path else state})
    monkeypatch.setattr(net, 'client', lambda cert, **kw: httpx.AsyncClient(transport=httpx.MockTransport(reply), **kw))
    host.lab.relab(proxmox={'url': 'https://pve'})
    (host.lab.dir / 'secrets' / 'proxmox-act').write_text('k')
    act = lambda op: run(ops.act('box', 'operate', 'pve:lxc/9', {'kind': 'guest', 'op': op, 'id': 'pve:lxc/9', 'node': 'n'}, 'j' + str(time.time())))
    assert act('start') == {'state': 'running'}
    end['exitstatus'] = 'unable to stop'
    with pytest.raises(ops.Refused, match='unable to stop'):
        act('stop')
