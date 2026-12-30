import json
import time
import httpx
import pytest
from app import collect, config as c, db as d, engine, github, loops, notify, probe
from conftest import one, put_asset, put_probe

NOW = time.time()


def installed(ago=7200):
    with d.connect(True) as db:
        d.put(db, 'installed_at', time.time() - ago)
        d.put(db, 'baseline_sent', True)
        d.put(db, 'telegram_owner', {'user': 1, 'chat': 1, 'name': 'x'})
    (c.SECRETS_DIR / 'telegram-token').write_text('1:x')


def status(id='ct:box/web'):
    return one('SELECT * FROM assets WHERE id=?', id)['status']


def alerts():
    with d.connect() as db:
        return [json.loads(r[0])['title'] for r in db.execute("SELECT body FROM outbox WHERE channel='telegram' ORDER BY id")]


def tick(at):
    engine.evaluate(at)
    engine.announce(at)


def refresh(at, ok, id='ct:box/web', fails=5, **kw):
    put_asset(id, at=at, **kw)
    put_probe(id, ok, at=at, fails=0 if ok else fails)


def test_running_is_not_healthy_until_it_answers(lab):
    put_asset()
    engine.evaluate()
    assert status() == 'unverified'
    put_probe('ct:box/web', True)
    engine.evaluate()
    assert status() == 'ok'


def test_one_alert_for_one_problem_then_one_recovery(lab):
    installed()
    t = time.time()
    refresh(t, True)
    tick(t)
    for i in range(1, 12):                                     # eleven failing rounds
        refresh(t + i * 30, False)
        tick(t + i * 30)
    assert alerts() == ['web is down']
    for i in range(12, 16):
        refresh(t + i * 30, True)
        tick(t + i * 30)
    assert alerts() == ['web is down', 'Recovered: web']
    # A flap inside half an hour reopens the same incident instead of a new one.
    for i in range(16, 20):
        refresh(t + i * 30, False)
        tick(t + i * 30)
    assert one('SELECT COUNT(*) AS n FROM incidents')['n'] == 1 and one('SELECT * FROM incidents')['episode'] == 2
    assert len(alerts()) == 2


def test_single_blip_is_not_an_incident(lab):
    installed()
    t = time.time()
    refresh(t, True)
    tick(t)
    refresh(t + 30, False, fails=1)
    tick(t + 30)
    assert status() == 'ok' and alerts() == []


def test_host_outage_is_one_incident_with_its_services(lab):
    installed()
    t = time.time()
    put_asset('docker:box', 'docker host', 'Box', parent=None, at=t)
    for n in range(8):
        refresh(t, True, f'ct:box/s{n}', name=f's{n}')
    tick(t)
    for i in range(1, 6):
        put_asset('docker:box', 'docker host', 'Box', parent=None, at=t + i * 30)
        for n in range(8):
            refresh(t + i * 30, False, f'ct:box/s{n}', name=f's{n}')
        tick(t + i * 30)
    assert alerts() == ['Box is down']
    row = one('SELECT * FROM incidents')
    assert row['severity'] == 'critical' and len(json.loads(row['affected'])) == 8 and status('ct:box/s1') == 'affected'


def test_planned_sleep_is_silent_and_a_late_wake_is_not(lab):
    installed()
    t = time.time()
    refresh(t, True)
    tick(t)
    with d.connect(True) as db:
        d.put(db, 'sleep', {'at': t, 'status': {'armed': True, 'schedule_armed': True, 'next_shutdown': t + 60, 'next_start': t + 3600, 'activity': 'idle'}})
    for i in range(3, 20):
        refresh(t + i * 60, False)
        tick(t + i * 60)
    assert status() == 'maintenance' and alerts() == []
    late = t + 3600 + engine.SETTLE + 60
    for i in range(3):
        refresh(late + i * 30, False)
        tick(late + i * 30)
    assert alerts() == ['web is down']


def test_owner_window_silences_only_its_scope(lab):
    installed()
    t = time.time()
    for x in ('web', 'db'):
        refresh(t, True, 'ct:box/' + x, name=x)
    tick(t)
    with d.connect(True) as db:
        db.execute("INSERT INTO windows(scope,start,end,reason,origin) VALUES('ct:box/web',?,?,'Planned','owner')", (t, t + 9999))
    for i in range(1, 5):
        for x in ('web', 'db'):
            refresh(t + i * 30, False, 'ct:box/' + x, name=x)
        tick(t + i * 30)
    assert alerts() == ['db is down'] and status() == 'maintenance'


def test_stale_collector_is_not_green_and_not_down(lab):
    installed()
    t = time.time()
    put_asset(at=t)
    with d.connect(True) as db:
        db.execute("UPDATE collectors SET state='error',error='timed out'")
    for i in range(0, 5):
        tick(t + 1000 + i * 30)
    assert status() == 'stale' and alerts() == ['DenOps lost its view of docker-box']


def test_missing_access_reads_as_unknown(lab, run):
    put_asset('tn:x', 'app', 'x', source='truenas', parent=None, at=time.time() - 9999)

    async def none(ctx):
        raise collect.Missing('Needs a key.')
    run(collect.run('truenas', none, 60, {}))
    engine.evaluate()
    assert status('tn:x') == 'unknown' and one("SELECT * FROM collectors WHERE name='truenas'")['state'] == 'missing'


def test_losing_sight_does_not_close_an_incident(lab):
    installed()
    t = time.time()
    refresh(t, True)
    tick(t)
    for i in range(1, 5):
        refresh(t + i * 30, False)
        tick(t + i * 30)
    for i in range(5):
        tick(t + 5000 + i * 30)                                 # nothing observed for over an hour
    assert one('SELECT * FROM incidents WHERE asset IS NOT NULL')['state'] == 'open' and 'Recovered: web' not in alerts()


def test_intentional_stop_is_respected(lab):
    put_asset(state='stopped', intentional=True)
    engine.evaluate()
    assert status() == 'stopped'
    put_asset(state='stopped', intentional=False)
    engine.evaluate()
    assert status() == 'down'


@pytest.mark.parametrize('attrs,want', [(dict(last_good=NOW - 86400, max_age_days=9, last_status='OK'), 'ok'), (dict(last_good=NOW - 20 * 86400, max_age_days=9, last_status='OK'), 'warn'),
                                        (dict(last_good=NOW - 86400, max_age_days=9, last_status='job errors'), 'warn'), (dict(known=False), 'unknown')])
def test_backup_age(lab, attrs, want):
    put_asset('backup:1', 'backup job', 'Backups', **attrs)
    engine.evaluate()
    assert status('backup:1') == want


def test_full_pool_warns(lab):
    put_asset('pool:a', 'pool', 'a', used_pct=93)
    engine.evaluate()
    assert status('pool:a') == 'warn'


def test_first_minutes_give_one_summary(lab):
    installed()
    with d.connect(True) as db:
        d.put(db, 'baseline_sent', False)
        d.put(db, 'installed_at', time.time())
    t = time.time()
    for n in range(5):
        put_asset(f'ct:box/x{n}', name=f'x{n}', state='down', parent=None, at=t)
    for i in range(3):
        tick(t + 60 * i)
    assert alerts() == []
    for n in range(5):
        put_asset(f'ct:box/x{n}', name=f'x{n}', state='down', parent=None, at=t + 1000)
    tick(t + 1000)
    tick(t + 1015)
    assert alerts() == ['DenOps is watching. 5 things already need attention']


def test_excluded_things_are_never_stored_or_probed(lab, run):
    put_asset('ct:box/old-secret', name='old-secret')
    lab.relab(exclude=['*secret*'])
    seen = [collect.asset('ct:box/secret-app', 'container', 'secret-app', 'running'), collect.asset('ct:box/child', 'container', 'child', 'running', 'ct:box/secret-app'), collect.asset('ct:box/fine', 'container', 'fine', 'running', address='10.0.0.5', ports=[80])]
    with d.connect(True) as db:
        collect.reconcile(db, 'docker-box', seen)
        probe.ensure(db)
        assert [r[0] for r in db.execute('SELECT id FROM assets')] == ['ct:box/fine']
        assert [r[0] for r in db.execute('SELECT asset FROM probes')] == ['ct:box/fine']


def test_inventory_never_includes_environment(lab, run):
    lab.up['web'] = {'image': 'x@sha256:' + '1' * 64, 'port': 8080}
    seen = run(collect.docker_agent({'secret': lambda k: 'agent-secret', 'memo': {}}, c.lab()['agents'][0]))
    assert seen[1]['name'] == 'web' and 'hunter2' not in json.dumps(seen)


def test_rackpilot_schedule_shape():
    s = collect.schedule({'version': '0.9', 'armed': True, 'routine': {'armed': True, 'next': {'at': '2026-12-30T22:00:00+08:00', 'wake_at': '2026-12-31T07:00:00+08:00'}}})
    assert s['activity'] == 'idle' and s['schedule_armed'] and engine._stamp(s['next_start']) - engine._stamp(s['next_shutdown']) == 9 * 3600
    assert collect.schedule({'asleep': {'wake_at': 'x'}})['activity'] == 'asleep' and collect.schedule({'job': {'kind': 'shutdown'}})['activity'] == 'shutdown'


# ---- GitHub
def fake_github(monkeypatch, commits, compare):
    async def get(http, path, **kw):
        if '/compare/' in path:
            return compare.get(path.rsplit('/', 1)[1])
        if '/commits/' in path:
            return {'sha': commits[path.rsplit('/', 1)[1]]}
        return {'workflow_runs': []}
    monkeypatch.setattr(github, 'get', get)


def runs(*rows):
    with d.connect(True) as db:
        db.execute("INSERT OR REPLACE INTO repos(name,private,default_branch,data) VALUES('me/app',1,'main','{\"ci\":true}')")
        for i, (sha, branch, conclusion) in enumerate(rows, 1):
            db.execute("INSERT INTO runs VALUES(?,'me/app','ci',?,?,'push',?,?,?,?,'https://x','t')", (i, branch, sha, 'completed' if conclusion else 'in_progress', conclusion, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'))


A, B, C_ = 'a' * 40, 'b' * 40, 'c' * 40


@pytest.mark.parametrize('rows,compare,verdict', [
    ([(A, 'main', 'success')], {}, 'current'),
    ([(A, 'main', 'success'), (B, 'main', 'success')], {f'{A}...{B}': {'status': 'ahead', 'ahead_by': 3, 'behind_by': 0}}, 'behind'),
    ([(A, 'main', 'success'), (B, 'main', 'failure')], {}, 'current'),                          # a red newer build is GitHub's problem, not the service's
    ([(A, 'main', 'failure')], {}, 'bad-build'),
    ([(B, 'main', 'success')], {f'{A}...{B}': {'status': 'diverged', 'ahead_by': 1, 'behind_by': 1}}, 'drift')])
def test_trace_verdicts(lab, run, monkeypatch, rows, compare, verdict):
    runs(*rows)
    fake_github(monkeypatch, {'main': rows[-1][0]}, compare)
    put_asset(revision=A)
    assert run(github.trace(None, one("SELECT * FROM assets WHERE id='ct:box/web'"), 'me/app', None, 'track'))['verdict'] == verdict


def test_trace_follows_the_branch_it_was_built_from(lab, run, monkeypatch):
    runs((B, 'main', 'success'), (A, 'next', 'success'))
    fake_github(monkeypatch, {'next': A, 'main': B}, {f'main...{A}': {'status': 'ahead', 'ahead_by': 30, 'behind_by': 0}})
    put_asset(revision=A)
    t = run(github.trace(None, one("SELECT * FROM assets WHERE id='ct:box/web'"), 'me/app', None, 'track'))
    assert t['verdict'] == 'current' and t['ref'] == 'next' and t['ref_inferred'] and '30 commits ahead of main' in t['text']


def test_health_endpoint_beats_image_label(lab):
    put_asset(revision=B)
    put_probe('ct:box/web', True)
    with d.connect(True) as db:
        db.execute('UPDATE probes SET data=?', (json.dumps({'revision': A}),))
        got = github.running_revision(db, db.execute('SELECT * FROM assets').fetchone())
    assert got['sha'] == A and got['from'] == 'health endpoint'


# ---- outside observer
def test_silence_message_is_pushed_back_and_respects_sleep(lab, run, monkeypatch):
    sent = []

    def client(cert=None, **kw):
        return httpx.AsyncClient(transport=httpx.MockTransport(lambda r: sent.append(r) or httpx.Response(200)))
    monkeypatch.setattr(loops, 'client', client)
    monkeypatch.setattr(loops, 'healthy', lambda now=None: True)
    monkeypatch.setattr(loops, 'switch_at', 0)
    (c.SECRETS_DIR / 'heartbeat-url').write_text('https://ntfy.sh/topic')
    run(loops.dead_man())
    run(loops.dead_man())
    assert len(sent) == 1 and 1400 < int(sent[0].headers['at']) - time.time() < 1600
    with d.connect(True) as db:
        d.put(db, 'sleep', {'at': time.time(), 'status': {'armed': True, 'schedule_armed': True, 'next_shutdown': time.time() + 600, 'next_start': time.time() + 36000}})
    monkeypatch.setattr(loops, 'switch_at', 0)
    run(loops.dead_man())
    assert int(sent[1].headers['at']) - time.time() > 36000
    monkeypatch.setattr(loops, 'healthy', lambda now=None: False)
    monkeypatch.setattr(loops, 'switch_at', 0)
    run(loops.dead_man())
    assert len(sent) == 2                                        # a stalled DenOps does not claim to be alive


def test_backup_is_a_readable_copy(lab):
    import sqlite3
    put_asset()
    copy = loops.backup()
    assert sqlite3.connect(copy).execute('SELECT COUNT(*) FROM assets').fetchone()[0] == 1 and copy.stat().st_mode & 0o77 == 0


def test_alert_is_not_sent_twice_after_a_crash(lab, run, monkeypatch):
    installed()
    n = []

    async def deliver(ch, body):
        n.append(ch)
        raise SystemExit
    with d.connect(True) as db:
        assert notify.queue(db, 'k', {'title': 't', 'text': 'token=abcdefghijk'}) and not notify.queue(db, 'k', {'title': 't', 'text': ''})
    assert 'abcdefghijk' not in one("SELECT body FROM outbox WHERE channel='telegram'")['body']
    monkeypatch.setattr(notify, 'deliver', deliver)
    with pytest.raises(SystemExit):
        run(notify.flush())
    assert run(notify.flush()) == 0


def test_a_live_source_takes_over_a_listed_item(lab, run):
    lab.relab(assets=[{'id': 'ct:box/web', 'kind': 'container', 'name': 'web', 'address': '10.0.0.5', 'ports': [80]}, {'id': 'net:router', 'kind': 'gateway', 'name': 'Router', 'address': '10.0.0.1'}])
    run(collect.run('static', collect.static, 300, {}))
    assert one("SELECT source FROM assets WHERE id='ct:box/web'")['source'] == 'static'
    with d.connect(True) as db:
        probe.ensure(db)
    assert one("SELECT target FROM probes WHERE asset='ct:box/web'")['target'] == '10.0.0.5:80'
    put_asset()
    with d.connect(True) as db:
        db.execute("UPDATE assets SET source='docker-box' WHERE id='ct:box/web'")
    run(collect.run('static', collect.static, 300, {}))
    assert one("SELECT source FROM assets WHERE id='ct:box/web'")['source'] == 'docker-box' and one("SELECT gone_at FROM assets WHERE id='ct:box/web'")['gone_at'] is None


def test_a_stuck_shutdown_does_not_mute_everything():
    from app.collect import schedule
    job = {'kind': 'shutdown', 'state': 'blocked', 'dismissible': True}
    assert schedule({'job': job})['activity'] == 'idle'
    assert schedule({'job': {'kind': 'shutdown', 'state': 'running'}})['activity'] == 'shutdown'
