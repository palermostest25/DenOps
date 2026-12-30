import asyncio
import json
import time
import pytest
from app import agent, collect, config as c, db as d, engine, ops, policy, security
from conftest import DIGEST, approve, install, one, put_asset


def test_install_update_and_history(lab, run):
    async def go():
        assert (await install('v1'))[0] == 'done'
        assert lab.up['app']['image'].endswith(DIGEST['v1'])
        state, pid, _ = await install('v2')
        assert state == 'done' and one('SELECT * FROM plans WHERE id=?', pid)['action'] == 'update'
        assert lab.up['app']['image'].endswith(DIGEST['v2'])
        rb = await ops.simple_plan('rollback', 'box', 'app', 'device:x')
        assert await ops.execute(approve(rb)) == 'done'
        assert lab.up['app']['image'].endswith(DIGEST['v1'])
    run(go())
    with d.connect() as db:
        assert d.audit_intact(db)
        assert one('SELECT good_plan=current_plan AS same FROM services')['same']


def test_failed_update_rolls_back_to_known_good(lab, run):
    async def go():
        await install('v1')
        lab.broken.add(DIGEST['v2'])
        state, _, jid = await install('v2')
        assert state == 'rolled-back'
        assert lab.up['app']['image'].endswith(DIGEST['v1'])
        assert 'previous version is running again' in one('SELECT error FROM jobs WHERE id=?', jid)['error']
    run(go())


def test_failed_new_install_is_taken_down(lab, run):
    async def go():
        lab.broken.add(DIGEST['v1'])
        assert (await install('v1'))[0] == 'rolled-back'
        assert 'app' not in lab.up and agent.mine() == []
        assert not one('SELECT * FROM services')
        lab.broken.clear()
        assert (await install('v1'))[0] == 'done'          # the name is free again
    run(go())


def test_undo_that_cannot_be_proven_asks_for_you(lab, run):
    async def go():
        await install('v1')
        lab.broken |= {DIGEST['v1'], DIGEST['v2']}
        assert (await install('v2'))[0] == 'needs-you'
    run(go())


def test_restart_during_a_job_continues_without_repeating(lab, run):
    async def go():
        pid = await ops.build({'image': 'ghcr.io/me/app:v1'}, 'box', 'app', 'device:x')
        jid = approve(pid)
        real = ops.acceptance

        async def die(*a, **k):
            raise asyncio.CancelledError
        ops.acceptance = die
        try:
            with pytest.raises(asyncio.CancelledError):
                await ops.execute(jid)
        finally:
            ops.acceptance = real
        assert one('SELECT * FROM jobs')['state'] == 'running'
        assert ops.recover() == 1
        assert await ops.work() == [jid]
        assert await ops.execute(jid) == 'done'
        assert [x for x in lab.log if x == ('app', 'up')] == [('app', 'up')]
    run(go())


def test_repeated_deploy_request_is_one_change(lab, run):
    async def go():
        body = {'compose': json.loads(one('SELECT body FROM plans WHERE id=?', await ops.build({'image': 'ghcr.io/me/app:v1'}, 'box', 'app', 'x'))['body'])['compose'], 'release': 'rel-1'}
        await ops.act('box', 'deploy', 'app', body, 'job1')
        assert (await ops.act('box', 'deploy', 'app', body, 'job1'))['repeated']
        assert lab.log.count(('app', 'up')) == 1
    run(go())


def test_host_trouble_is_retried_then_undone(lab, run):
    async def go():
        lab.crash = 'up'
        state, _, jid = await install('v1')
        assert state == 'retry'
        with d.connect(True) as db:
            db.execute('UPDATE jobs SET not_before=0')
        assert await ops.work() == [jid]
        assert await ops.execute(jid) == 'done'
    run(go())


@pytest.mark.parametrize('spoil,why', [
    (dict(used=1), 'already used'), (dict(expired=1), 'expired'), (dict(owner='telegram:9'), 'not valid'), (dict(channel='telegram'), 'not valid'),
    (dict(digest='0' * 64), 'changed'), (dict(body='{}'), 'does not match'), (dict(plan='zzz'), 'not valid'), (dict(target='elsewhere'), 'changed')])
def test_approval_only_fits_its_own_plan(lab, run, spoil, why):
    pid = run(ops.build({'image': 'ghcr.io/me/app:v1'}, 'box', 'app', 'device:x'))
    with d.connect(True) as db:
        p = db.execute('SELECT * FROM plans WHERE id=?', (pid,)).fetchone()
        token = ops.offer(db, p, 'device:x', 'app')
        if 'expired' in spoil:
            db.execute('UPDATE approvals SET expires_at=1')
        if 'used' in spoil:
            assert ops.approve(db, pid, p['digest'], token, 'device:x', 'app')[0]
        if 'body' in spoil:
            db.execute('UPDATE plans SET body=?', (spoil['body'],))
        if 'target' in spoil:
            db.execute('UPDATE plans SET target=?', (spoil['target'],))
        jid, text = ops.approve(db, spoil.get('plan', pid), spoil.get('digest', p['digest']), token, spoil.get('owner', 'device:x'), spoil.get('channel', 'app'))
        assert jid is None and why in text


def test_removal_needs_elevation(lab, run):
    async def go():
        await install('v1')
        return await ops.simple_plan('remove', 'box', 'app', 'device:x')
    pid = run(go())
    with d.connect(True) as db:
        p = db.execute('SELECT * FROM plans WHERE id=?', (pid,)).fetchone()
        token = ops.offer(db, p, 'device:x', 'app')
        assert 'confirm' in ops.approve(db, pid, p['digest'], token, 'device:x', 'app', False)[1]
        assert ops.approve(db, pid, p['digest'], token, 'device:x', 'app', True)[0]


def test_removal_is_safe_to_repeat(lab, run):
    async def go():
        await install('v1')
        assert (await ops.act('box', 'remove', 'app', {}, 'j1'))['kept']
        assert (await ops.act('box', 'remove', 'app', {'attempt': 2}, 'j1'))['kept'] is None
    run(go())


def test_what_denops_removed_is_not_reported_down(lab, run):
    async def look():
        seen = await collect.docker_agent({'secret': lambda k: 'agent-secret', 'memo': {}}, c.lab()['agents'][0])
        with d.connect(True) as db:
            collect.reconcile(db, 'docker-box', seen)
            return seen, {r[0] for r in db.execute("SELECT id FROM assets WHERE kind='container' AND gone_at IS NULL")}

    async def go():
        await install('v1')
        lab.up['other'] = {'image': 'x@sha256:' + '1' * 64, 'port': 8080}
        seen, there = await look()
        assert there == {'ct:box/app', 'ct:box/other'}
        assert seen[0]['attrs'].get('mem_total') is None            # the whole machine's memory, seen from a guest, is not this host's
        del lab.up['other']
        jid = approve(await ops.simple_plan('remove', 'box', 'app', 'device:x'))
        assert await ops.work() == [jid] and await ops.execute(jid) == 'done'
        with d.connect() as db:
            assert [r[0] for r in db.execute("SELECT id FROM assets WHERE kind='container' AND gone_at IS NULL")] == ['ct:box/other']
        assert (await look())[1] == {'ct:box/other'}                # somebody else removed this one, so it still counts for a while
    run(go())


def test_two_jobs_for_one_service_never_overlap(lab, run):
    async def go():
        a = approve(await ops.build({'image': 'ghcr.io/me/app:v1'}, 'box', 'app', 'x'))
        with d.connect(True) as db:
            db.execute("UPDATE plans SET state='done'")
        approve(await ops.build({'image': 'ghcr.io/me/app:v2'}, 'box', 'app', 'x'))
        other = approve(await ops.build({'image': 'ghcr.io/me/app:v1'}, 'box', 'other', 'x'))
        assert await ops.work() == [a, other]
        assert await ops.work() == []
    run(go())


def test_global_stop_blocks_core_and_executor(lab, run):
    async def go():
        jid = approve(await ops.build({'image': 'ghcr.io/me/app:v1'}, 'box', 'app', 'x'))
        assert (await ops.automation(False, 'device:x')) == {'box': True}
        assert await ops.work() == []
        assert await ops.execute(jid) == 'held'
        with pytest.raises(ops.Refused, match='stopped'):
            await ops.act('box', 'restart', 'app', {}, 'sneaky')
        await ops.automation(True, 'device:x')
        assert await ops.work() == [jid]
        assert await ops.execute(jid) == 'done'
    run(go())


def test_executor_refuses_bad_grants(lab, run):
    async def post(msg):
        async with ops.client(base_url='https://box', headers={'Authorization': 'Bearer agent-secret'}) as http:
            return await http.post('/v1/action', json=msg)

    async def go():
        good = security.make_grant('box', 'stop', 'all', {'stopped': False}, 'j')
        assert (await post(good)).status_code == 200
        assert (await post(good)).status_code == 409                                             # replay
        assert (await post(security.make_grant('other', 'stop', 'all', {}, 'j'))).status_code == 403
        assert (await post(security.make_grant('box', 'stop', 'all', {}, 'j', ttl=-60))).status_code == 403
        forged = security.make_grant('box', 'restart', 'app', {}, 'j')
        forged['payload'] = {'x': 1}
        assert (await post(forged)).status_code == 403
        assert (await post(security.make_grant('box', 'shell', 'app', {}, 'j'))).status_code == 403
        async with ops.client(base_url='https://box') as http:
            assert (await http.get('/v1/inventory')).status_code == 401
    run(go())


def test_executor_only_touches_its_own_stacks(lab, run):
    (agent.STACKS / 'precious').mkdir()
    (agent.STACKS / 'precious' / 'compose.yaml').write_text('services: {}')
    lab.up['precious'] = {'image': 'x@' + DIGEST['v1'], 'port': 80}

    async def go():
        for action, body in (('restart', {}), ('remove', {}), ('rollback', {'release': 'abcd'}), ('rollback', {'release': None}), ('backup', {'release': 'abcd'})):
            with pytest.raises(ops.Refused, match='did not install'):
                await ops.act('box', action, 'precious', body, 'j')
        pid = await ops.build({'image': 'ghcr.io/me/app:v1'}, 'box', 'precious', 'x')
        assert one('SELECT * FROM plans WHERE id=?', pid)['state'] == 'blocked'
    run(go())
    assert 'precious' in lab.up


LIMITS = {'ports': [18000, 18999], 'memory_mb': 512, 'cpus': 1}
IMG = 'ghcr.io/me/app@' + DIGEST['v1']


def compose(**extra):
    return json.dumps({'services': {'a': {'image': IMG, 'mem_limit': '64m', 'cpus': '0.1', 'ports': ['18000:80']} | extra}})


@pytest.mark.parametrize('extra,why', [
    ({'privileged': True}, 'full control'), ({'volumes': ['/var/run/docker.sock:/x']}, 'from the host'), ({'volumes': ['./data/../../..:/x']}, 'from the host'), ({'network_mode': 'host'}, 'network'),
    ({'image': 'nginx:latest'}, 'exact image digest'), ({'ports': ['80:80']}, 'outside the allowed range'), ({'ports': ['80']}, 'pin down'), ({'mem_limit': '2g'}, 'limit is'), ({'mem_limit': ''}, 'no memory'),
    ({'cap_add': ['SYS_ADMIN']}, 'kernel'), ({'security_opt': ['apparmor:unconfined']}, 'weakens'), ({'devices': ['/dev/sda']}, 'hardware'), ({'env_file': '/etc/passwd'}, 'cannot see'), ({'userns_mode': 'host'}, 'does not allow'),
    ({'volumes': [{'type': 'bind', 'source': '/etc', 'target': '/x'}]}, 'from the host')])
def test_policy_refuses(extra, why):
    bad, _ = policy.check(compose(**extra), 'app', LIMITS)
    assert any(why in b for b in bad), bad


def test_policy_accepts_plain_service_and_refuses_foreign_volumes():
    assert policy.check(compose(volumes=['./data:/data', 'app-data:/x']), 'app', LIMITS)[0] == []
    doc = json.loads(compose())
    for spec in ({'external': True}, {'driver_opts': {'device': '/etc', 'o': 'bind', 'type': 'none'}}, {'name': 'someone_else'}):
        assert policy.check(json.dumps(doc | {'volumes': {'v': spec}}), 'app', LIMITS)[0]
    assert policy.check(json.dumps(doc | {'networks': {'n': {'external': True}}}), 'app', LIMITS)[0]
    assert policy.check(json.dumps(doc | {'include': ['/x']}), 'app', LIMITS)[0]
    assert policy.check('!!python/object/apply:os.system [id]', 'app', LIMITS)[0]


def test_plan_hides_secrets_and_moves_ports(lab, run):
    text = 'services:\n  a:\n    image: ghcr.io/me/app:v1\n    environment:\n      - DB_PASSWORD=${PW}\n    ports: ["8080:80"]\n'
    pid = run(ops.build({'compose': text}, 'box', 'app', 'x', {'PW': 'hunter2-secret'}))
    p = one('SELECT * FROM plans WHERE id=?', pid)
    b = json.loads(p['body'])
    assert p['state'] == 'proposed', b['problems']
    assert 'hunter2' not in b['diff'] and 'hunter2' not in ops.visible(b['compose']) and 'Port 8080 became 18000' in b['warnings'][0]
    with pytest.raises(ops.Refused, match='PW'):
        run(ops.build({'compose': text}, 'box', 'app', 'x'))


# ---- rules
def fail_service(lab):
    put_asset('ct:box/app', name='app', managed=True, project='app', state='running')
    with d.connect(True) as db:
        db.execute("UPDATE assets SET status='down' WHERE id='ct:box/app'")
        db.execute("INSERT INTO incidents(key,asset,title,severity,opened_at,updated_at) VALUES('asset:ct:box/app','ct:box/app','app is down','high',1,1)")


def rule(**kw):
    with d.connect(True) as db:
        d.put(db, 'policies', {'box': kw})


def test_self_heal_needs_a_rule_and_respects_cooldown(lab, run):
    async def go():
        await install('v1')
        fail_service(lab)
        memo = {'ideas': time.time(), 'updates': time.time()}
        n = lambda: one("SELECT COUNT(*) AS n FROM plans WHERE action='restart'")['n']
        await ops.autopilot(memo)
        assert n() == 0                                           # no rule, no action
        rule(auto_restart=True)
        await ops.autopilot(memo)
        assert n() == 1
        for j in await ops.work():
            await ops.execute(j)
        await ops.autopilot(memo)
        assert n() == 1                                           # cooling down
        rule(auto_restart=True, cooldown=0, max_per_day=1)
        await ops.autopilot(memo)
        assert n() == 1                                           # daily limit
        rule(auto_restart=True, cooldown=0, max_per_day=5)
        await ops.automation(False, 'x')
        await ops.autopilot(memo)
        assert n() == 1                                           # global stop
    run(go())


def test_trusted_update_rolls_out_only_with_passing_checks(lab, run):
    def ci(conclusion):
        with d.connect(True) as db:
            db.execute("INSERT OR REPLACE INTO runs VALUES(1,'me/app','ci','main',?,'push','completed',?,'','','','')", ('a' * 40, conclusion))

    async def go():
        pid = await ops.build({'image': 'ghcr.io/me/app:latest'}, 'box', 'app', 'x')
        await ops.execute(approve(pid))
        rule(auto_update=True)
        ci('failure')
        lab.tag = 'v2'
        svc = one('SELECT * FROM services')
        await ops.look_for_update(svc, ops.DEFAULT_POLICY | {'auto_update': True})
        assert one("SELECT * FROM plans WHERE action='update'")['state'] == 'proposed'      # waits for the owner
        with d.connect(True) as db:
            db.execute("DELETE FROM plans WHERE action='update'")
        ci('success')
        await ops.look_for_update(svc, ops.DEFAULT_POLICY | {'auto_update': True})
        for j in await ops.work():
            assert await ops.execute(j) == 'done'
        assert lab.up['app']['image'].endswith(DIGEST['v2'])
        lab.tag = 'v3'
        lab.broken.add(DIGEST['v3'])
        await ops.look_for_update(one('SELECT * FROM services'), ops.DEFAULT_POLICY | {'auto_update': True})
        for j in await ops.work():
            assert await ops.execute(j) == 'rolled-back'
        before = one('SELECT COUNT(*) AS n FROM plans')['n']
        await ops.look_for_update(one('SELECT * FROM services'), ops.DEFAULT_POLICY | {'auto_update': True})
        assert one('SELECT COUNT(*) AS n FROM plans')['n'] == before                          # a proven-bad build is not retried
    run(go())


def test_new_services_install_themselves_only_when_approved(lab, run):
    async def go():
        policies = {'box': ops.DEFAULT_POLICY | {'auto_install': True}}
        assert await ops.ideas(policies) is False and one('SELECT * FROM plans') is None      # the host has not answered yet
        with d.connect(True) as db:
            db.execute("INSERT INTO collectors(name,last_try,last_ok,error,state,interval,assets) VALUES('docker-box',?,?,'','ok',45,1)", (time.time(), time.time()))
        await ops.ideas(policies)
        p = one("SELECT * FROM plans WHERE action='install'")
        assert p['state'] == 'proposed' and p['origin'] == 'denops' and not lab.up             # proposed, not approved in the catalogue
        with d.connect(True) as db:
            d.put(db, 'catalog_approved', ['myspeed'])
        rule(auto_install=True)
        await ops.ideas(policies)
        jobs = await ops.work()
        assert len(jobs) == 1 and await ops.execute(jobs[0]) == 'done' and 'myspeed' in lab.up
    run(go())
