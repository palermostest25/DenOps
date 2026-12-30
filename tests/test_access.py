import json
import re
import time
import pytest
from app import chat, config as c, db as d, doctor, main, ops, security, telegram
from conftest import install, one, put_asset, put_probe


# ---- web
def test_everything_private_needs_sign_in(lab):
    from starlette.testclient import TestClient
    main.app.state.no_loops = True
    with TestClient(main.app, base_url='https://testserver') as http:
        for r in main.app.routes:
            path = re.sub(r'\{[^}]+\}', '1', getattr(r, 'path', ''))
            for m in getattr(r, 'methods', None) or []:
                if m != 'HEAD' and path not in main.PUBLIC and not path.startswith('/static'):
                    assert http.request(m, path).status_code == 401, (m, path)
        for _ in range(8):
            assert http.post('/api/login', json={'password': 'no'}).status_code == 401
        assert http.post('/api/login', json={'password': 'no'}).status_code == 429


def test_requests_need_csrf_and_same_origin(web):
    good = web.headers.pop('x-csrf-token')
    assert web.post('/api/automation', json={'on': False}).status_code == 403
    assert web.post('/api/automation', json={'on': False}, headers={'authorization': 'Basic x'}).status_code == 403
    web.headers['x-csrf-token'] = good
    assert web.post('/api/automation', json={'on': False}, headers={'origin': 'https://evil.example'}).status_code == 403
    assert web.post('/api/automation', json={'on': False}).json() == {'hosts': {'box': True}, 'on': False}


def age(web):
    with d.connect(True) as db:
        db.execute('UPDATE devices SET elevated_until=0')


def test_sensitive_changes_need_confirmation(web):
    age(web)
    assert web.post('/api/connections', json={'name': 'github-token', 'value': 'x'}).status_code == 428
    assert web.patch('/api/settings', json={'policy': {'target': 'box', 'rules': {'auto_install': True}}}).status_code == 428
    assert web.patch('/api/settings', json={'policy': {'target': 'box', 'rules': {'auto_install': False}}}).status_code == 200      # turning off is always easy
    assert web.post('/api/devices/code').status_code == 428
    assert web.post('/api/elevate', json={'password': 'no'}).status_code == 401
    assert web.post('/api/elevate', json={'password': security.keys()['ADMIN_PASSWORD']}).status_code == 200
    assert web.post('/api/connections', json={'name': 'github-token', 'value': 'ghp_' + 'x' * 30}).status_code == 200


def test_saved_secrets_never_come_back(web):
    web.post('/api/connections', json={'name': 'github-token', 'value': 'ghp_' + 'Z' * 30})
    everything = ''.join(web.get(p).text for p in ('/api/state', '/api/connections', '/api/activity?view=audit', '/api/activity', '/api/repos'))
    assert 'ZZZZ' not in everything and next(x for x in web.get('/api/connections').json() if x['name'] == 'github-token')['set']
    with d.connect() as db:
        assert security.secret(db, 'github-token').endswith('ZZZ') and 'ZZZ' not in db.execute('SELECT value FROM secrets').fetchone()[0]


def test_phone_pairing_is_single_use_and_revocable(web):
    from starlette.testclient import TestClient
    got = web.post('/api/devices/code').json()
    assert got['link'].startswith('denops://pair?') and '<svg' in got['qr']
    phone = TestClient(main.app, base_url='https://testserver')
    keys = phone.post('/api/pair', json={'code': got['code'].lower(), 'name': 'iPhone'}).json()
    assert phone.post('/api/pair', json={'code': got['code'], 'name': 'x'}).status_code == 401
    phone.headers['authorization'] = 'Bearer ' + keys['token']
    assert phone.get('/api/state').json()['device'] | {'id': 0} == {'id': 0, 'name': 'iPhone', 'kind': 'app', 'push': False, 'elevated': False}
    assert phone.post('/api/elevate', json={'confirm': 'wrong'}).status_code == 401
    assert phone.post('/api/elevate', json={'confirm': keys['confirm']}).status_code == 200
    assert phone.get('/api/alerts').json()['alerts'] == []
    assert phone.get('/api/alerts').json()['last'] == 0 and phone.post('/api/alerts/test').status_code == 200
    assert [a['title'] for a in phone.get('/api/alerts?after=0').json()['alerts']] == ['Test alert']
    did = next(x['id'] for x in web.get('/api/devices').json() if x['kind'] == 'app')
    web.delete('/api/devices/' + did)
    assert phone.get('/api/state').status_code == 401


def test_plan_to_approval_over_the_api(web, lab):
    pid = web.post('/api/plans', json={'image': 'ghcr.io/me/app:v1', 'target': 'box', 'name': 'app'}).json()['plan']
    p = web.get('/api/plan/' + pid).json()
    assert p['state'] == 'proposed' and p['body']['probe'] and p['body']['undo'] and p['body']['backup']
    r = web.post(f'/api/plan/{pid}/approve', json={'digest': p['digest'], 'token': p['approval']})
    assert r.status_code == 200
    assert web.post(f'/api/plan/{pid}/approve', json={'digest': p['digest'], 'token': p['approval']}).status_code == 409
    assert [s['id'] for s in web.get('/api/job/' + r.json()['job']).json()['steps']] == ops.STEPS['install']


def test_reads_work_with_real_shapes(web, lab, run):
    put_asset(revision='a' * 40, managed=False)
    put_probe('ct:box/web', True)
    for p in ('/api/state', '/api/services', '/api/service/ct:box/web', '/api/repos', '/api/deploys', '/api/activity?view=incidents', '/api/chat'):
        assert web.get(p).status_code == 200, p
    assert web.get('/api/incident/99').status_code == 404


def test_healthz_is_honest(web):
    assert web.get('/healthz').status_code == 503               # no loops are running in this test
    assert web.get('/healthz').json()['status'] == 'starting'
    from app import loops
    loops.born -= 301
    assert web.get('/healthz').json()['status'] == 'stalled'


# ---- redaction
@pytest.mark.parametrize('text', ['Authorization: Bearer abcdefghijklmnop', 'ghp_' + 'a' * 36, 'password=hunter22', '{"api_key": "hunter22"}', 'https://me:hunter22@host/x', '1234567890:' + 'A' * 35, 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abc'])
def test_redaction(text):
    out = security.redact(text)
    assert '[redacted]' in out and 'hunter22' not in out and 'abcdefghijklmnop' not in out


# ---- Telegram
class Bot:
    def __init__(self, monkeypatch):
        self.sent = []

        async def call(method, timeout=20, **kw):
            self.sent.append((method, kw))
            return {'message_id': len(self.sent), 'username': 'bot'}
        monkeypatch.setattr(telegram, 'call', call)

    def texts(self):
        return [k['text'] for m, k in self.sent if m == 'sendMessage']


def msg(text, user=7, chat=7, kind='private'):
    return {'message': {'text': text, 'from': {'id': user, 'first_name': 'Sam', 'username': 'sam'}, 'chat': {'id': chat, 'type': kind}}}


@pytest.fixture
def bot(lab, monkeypatch):
    (c.SECRETS_DIR / 'telegram-token').write_text('1:x')
    return Bot(monkeypatch)


def own():
    with d.connect(True) as db:
        d.put(db, 'telegram_owner', {'user': 7, 'chat': 7, 'name': 'Sam'})


def test_strangers_and_groups_get_silence(bot, run):
    own()
    for u in (msg('/status', user=8, chat=8), msg('/status', kind='group', chat=-5), msg('/status', chat=9), {'message': msg('/status')['message'] | {'from': {'id': 7, 'is_bot': True}}},
              {'callback_query': {'id': '1', 'data': 'ok:x:y', 'from': {'id': 8}, 'message': {'chat': {'id': 7, 'type': 'private'}, 'message_id': 1}}}):
        assert run(telegram.update(u)) == 'denied'
    assert bot.sent == [] and one("SELECT COUNT(*) AS n FROM audit WHERE action='denied'")['n'] == 5


def test_pairing_needs_the_code_and_the_owner(bot, run):
    with d.connect(True) as db:
        code = telegram.start_pairing(db)
    assert run(telegram.update(msg('/pair WRONG'))) == 'denied'
    assert run(telegram.update(msg('/pair ' + code, kind='group', chat=-1))) == 'denied'
    assert run(telegram.update(msg('/pair ' + code))) == 'pairing'
    with d.connect() as db:
        assert telegram.pending(db)['user'] == 7 and d.get(db, 'telegram_owner') is None      # still needs a yes in the app
    assert run(telegram.update(msg('/status'))) == 'denied'
    assert run(telegram.update(msg('/pair ' + code, user=8, chat=8))) == 'denied'


def test_guessing_the_code_is_limited(bot, run):
    with d.connect(True) as db:
        code = telegram.start_pairing(db)
    for _ in range(5):
        run(telegram.update(msg('/pair 00000000')))
    assert run(telegram.update(msg('/pair ' + code))) == 'denied'


def test_approving_from_telegram(bot, run, lab):
    own()
    run(telegram.update(msg('/deploy ghcr.io/me/app:v1 on box')))
    keys = [b for row in bot.sent[-1][1]['reply_markup']['inline_keyboard'] for b in row]
    ok = next(b['callback_data'] for b in keys if b['text'] == 'Approve')
    assert len(ok) <= 64
    press = {'callback_query': {'id': '1', 'data': ok, 'from': {'id': 7}, 'message': {'chat': {'id': 7, 'type': 'private'}, 'message_id': 3}}}
    run(telegram.update(press))
    assert one('SELECT * FROM jobs')['authority'] == 'telegram:7 via telegram'
    run(telegram.update(press))
    assert one('SELECT COUNT(*) AS n FROM jobs')['n'] == 1 and 'already' in bot.sent[-2][1]['text']
    run(telegram.progress())
    assert any(m == 'editMessageText' for m, _ in bot.sent)


def test_elevated_plans_cannot_be_approved_in_telegram(bot, run, lab):
    own()

    async def go():
        await install('v1')
        pid = await ops.simple_plan('remove', 'box', 'app', 'x')
        return chat.show_plan(pid, 'telegram', 'telegram:7')
    out = run(go())
    assert not any(a.get('approve') for a in out['actions'])


# ---- plain English
@pytest.mark.parametrize('text,want', [
    ('What broke overnight?', {'intent': 'overnight'}), ('what’s broken?', {'intent': 'broken'}), ('Is Photos actually running my latest passing build?', {'intent': 'build', 'service': 'photos'}),
    ('why is jellyfin down', {'intent': 'why', 'service': 'jellyfin'}), ('is everything ok?', {'intent': 'status'}), ('/pause', {'intent': 'pause'}), ('stop all automation', {'intent': 'pause'}), ('resume', {'intent': 'resume'}),
    ('snooze for 2 hours', {'intent': 'snooze', 'hours': 2}), ('mute this for 3 days', {'intent': 'snooze', 'hours': 72}), ('roll back the wiki', {'intent': 'rollback', 'service': 'the wiki'}), ('restart web', {'intent': 'restart', 'service': 'web'}),
    ('how are my backups', {'intent': 'backups'}), ('/why web', {'intent': 'why', 'service': 'web'}), ('/approve', {'intent': 'approve'}), ('which commit is web running?', {'intent': 'build', 'service': 'web'}),
    ('Deploy https://github.com/me/app on Arcane and tell me when it’s healthy.', {'intent': 'deploy', 'repo': 'me/app', 'target': 'arcane'}), ('install ghcr.io/me/app:v1 on box', {'intent': 'deploy', 'image': 'ghcr.io/me/app:v1', 'target': 'box'}),
    ('sing me a song', None)])
def test_understanding(text, want):
    assert chat.parse(text) == want


def test_answers_come_from_measurements(lab, run):
    put_asset()
    put_probe('ct:box/web', True)
    from app import engine
    engine.evaluate()
    assert 'web is working' in run(chat.answer('why is web down', 'app', 'x'))['text']
    assert 'don’t know anything called' in run(chat.answer('why is nothingness down', 'app', 'x'))['text']
    assert 'isn’t linked' in run(chat.answer('is web running my latest build', 'app', 'x'))['text']
    assert 'may only change what DenOps installed' in run(chat.answer('restart web', 'app', 'x'))['text']
    assert 'didn’t follow' in run(chat.answer('sing me a song', 'app', 'x'))['text']


def test_model_can_only_pick_an_intent(lab, run, monkeypatch):
    import httpx
    lab.relab(ai={'url': 'https://ai', 'model': 'm'})
    (c.SECRETS_DIR / 'ai-key').write_text('k')
    asked = []

    def answer(content):
        def handler(r):
            asked.append(r.content.decode())
            return httpx.Response(200, json={'choices': [{'message': {'content': content}}]})
        monkeypatch.setattr(doctor, 'client', lambda cert=None, **kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    put_asset(address='10.9.8.7')
    answer('{"intent":"run_shell","service":"rm -rf"}')
    assert run(chat.ask_model('do something odd')) is None
    answer('{"intent":"why","service":"web","shell":"id"}')
    assert run(chat.ask_model('is web poorly, password=hunter22')) == {'intent': 'why', 'guessed': True, 'service': 'web'}
    assert '10.9.8.7' not in asked[-1] and 'hunter22' not in asked[-1]
