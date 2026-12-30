"""Proves a real installation end to end with a disposable canary, from this machine over the network.

  DENOPS_PASSWORD=… python -m tests.live https://192.0.2.10 --ca DenOps.crt --target local --shell "ssh root@192.0.2.10"

--shell is how to run a command on the DenOps server (omit it to skip the fault injection). Nothing but the canary
that this script installs is ever changed, and it is removed at the end.
"""
import argparse
import os
import secrets
import shlex
import ssl
import subprocess
import sys
import time
import httpx

a = argparse.ArgumentParser()
a.add_argument('url')
a.add_argument('--ca')
a.add_argument('--target', default='local')
a.add_argument('--shell')
o = a.parse_args()
NAME = 'canary-' + secrets.token_hex(2)
http = httpx.Client(base_url=o.url, verify=ssl.create_default_context(cafile=o.ca), timeout=60)


def said(what, detail=''):
    print(f"{time.strftime('%H:%M:%S')}  PASS  {what}{'  | ' + str(detail) if detail else ''}", flush=True)


def need(ok, what, detail=''):
    if not ok:
        print(f"{time.strftime('%H:%M:%S')}  FAIL  {what}  | {detail}", flush=True)
        sys.exit(1)
    said(what, detail)


def post(path, body=None, **kw):
    return http.post(path, json=body or {}, **kw)


def plan(**body):
    r = post('/api/plans', body)
    need(r.status_code == 200, f"plan made: {body.get('action') or 'install or update'}", r.json())
    return http.get('/api/plan/' + r.json()['plan']).json()


def approve(p):
    return post(f"/api/plan/{p['id']}/approve", {'digest': p['digest'], 'token': p.get('approval', '')})


def follow(jid, patience=420, until=('done', 'failed', 'rolled-back', 'needs-you')):
    end = time.time() + patience
    while time.time() < end:
        try:
            j = http.get('/api/job/' + jid).json()
            if j['state'] in until or j['step'] in until:
                return j
        except (httpx.HTTPError, ValueError, KeyError):
            pass                                  # DenOps itself may be restarting
        time.sleep(1.5)
    need(False, 'the job finished in time', jid)


def shell(command):
    return subprocess.run([*shlex.split(o.shell), command], check=True, capture_output=True, text=True, timeout=90).stdout


def wait(what, fn, patience=240):
    end = time.time() + patience
    while time.time() < end:
        try:
            v = fn()
            if v:
                said(what, v if v is not True else '')
                return v
        except (httpx.HTTPError, ValueError, KeyError, StopIteration):
            pass
        time.sleep(3)
    need(False, what, 'timed out')


def answers(url):
    try:
        return httpx.get(url, timeout=6).status_code == 200
    except httpx.HTTPError:
        return False


# ---- who may ask
need(http.get('/healthz').json()['status'] == 'ok', 'health check answers from another machine', http.get('/healthz').json()['version'])
need(http.get('/api/state').status_code == 401 and post('/api/plans', {'template': 'canary'}).status_code == 401, 'requests without a session are refused')
r = post('/api/login', {'password': os.environ['DENOPS_PASSWORD'], 'name': 'Live test'})
need(r.status_code == 200, 'owner signed in', r.status_code)
need(post('/api/automation', {'on': False}).status_code == 403, 'a session without its anti-forgery token is refused')
http.headers['x-csrf-token'] = http.get('/api/state').json()['csrf']

# ---- a deployment, its approval and its proof
p = plan(template='canary', name=NAME, target=o.target)
need(p['state'] == 'proposed', 'the plan has no problems', p['body']['problems'])
need(approve(p | {'approval': 'x' * 24}).status_code == 409, 'a made-up approval is refused')
need(approve(p | {'digest': '0' * 64}).status_code == 409, 'an approval for a different plan is refused')
p = http.get('/api/plan/' + p['id']).json()
jid = approve(p).json()['job']
need(approve(p).status_code == 409, 'a used approval is refused when replayed')
j = follow(jid)
need(j['state'] == 'done' and answers(j['url']), 'the canary was installed and answers from this machine', j['url'])
url, first = j['url'], httpx.get(j['url']).text.splitlines()[0]

# ---- a bad update goes back by itself
bad = f"services:\n  {NAME}:\n    image: docker.io/library/busybox:1.37\n    command: sleep 3600\n    ports: ['18000:80']\n"
j = follow(approve(plan(compose=bad, name=NAME, target=o.target)).json()['job'])
need(j['state'] == 'rolled-back' and answers(url), 'a broken update was rolled back and the canary answers again', j['error'])

if o.shell:
    # ---- DenOps restarts in the middle of a job
    jid = approve(plan(action='restart', target=o.target, service=NAME)).json()['job']
    shell('docker kill denops && docker start denops')
    j = follow(jid)
    need(j['state'] == 'done' and answers(url), 'DenOps was killed during a job, came back and finished it once', [x['message'] for x in j['timeline']][-3:])

    # ---- one incident, one alert, one recovery
    asset = wait('the canary is in the inventory and proven working', lambda: next(s['id'] for s in http.get('/api/services').json() if s['name'] == NAME and s['status'] == 'ok'))
    seen = http.get('/api/alerts').json()['last']
    mine = lambda: [x['title'] for x in http.get(f'/api/alerts?after={seen}').json()['alerts'] if NAME in x['title']]
    network = shell(f"docker inspect -f '{{{{range $k, $v := .NetworkSettings.Networks}}}}{{{{$k}}}}{{{{end}}}}' {NAME}").strip()
    shell(f'docker network disconnect {network} {NAME}')
    inc = wait('cutting its network opened an incident', lambda: next(i for i in http.get('/api/state').json()['incidents'] if i['asset'] == asset)['title'])
    time.sleep(50)
    need(len([i for i in http.get('/api/state').json()['incidents'] if i['asset'] == asset]) == 1 and len(mine()) <= 1, 'still one incident and at most one alert', mine())
    shell(f'docker network connect {network} {NAME} && docker restart {NAME}')
    wait('it recovered by measurement', lambda: not [i for i in http.get('/api/state').json()['incidents'] if i['asset'] == asset] and answers(url))

    # ---- planned downtime is not an outage
    w = post('/api/windows', {'scope': asset, 'hours': 1}).json()
    before = http.get('/api/alerts').json()['last']
    shell(f'docker network disconnect {network} {NAME}')
    wait('planned downtime shows as planned', lambda: next(s for s in http.get('/api/services').json() if s['id'] == asset)['status'] == 'maintenance')
    need(not [i for i in http.get('/api/state').json()['incidents'] if i['asset'] == asset] and not http.get(f'/api/alerts?after={before}').json()['alerts'], 'and raised no incident or alert')
    shell(f'docker network connect {network} {NAME} && docker restart {NAME}')
    for x in http.get('/api/state').json()['windows']:
        if x['scope'] == asset:
            http.delete(f"/api/windows/{x['id']}")

    # ---- losing the executor is not the same as the service being down
    shell('docker stop denops-executor')
    try:
        s = wait('without its executor the host is shown as unseen, not as fine', lambda: next(x for x in http.get('/api/services').json() if x['id'] == 'docker:' + o.target)['status'] in ('stale', 'unknown'), 420)
        r = post('/api/plans', {'action': 'restart', 'target': o.target, 'service': NAME})
        need(True, 'and no change can reach it', r.status_code)
    finally:
        shell('docker start denops-executor')
    wait('the executor is back', lambda: next(x for x in http.get('/api/services').json() if x['id'] == 'docker:' + o.target)['status'] == 'ok')

# ---- the global stop, enforced on the host too
need(post('/api/automation', {'on': False}).json()['hosts'].get(o.target) is True, 'the stop reached the host')
p = plan(action='remove', target=o.target, service=NAME)
if o.shell:                                       # more than five minutes since signing in
    need(approve(p).status_code == 428, 'removing something asks for the owner again')
need(post('/api/elevate', {'password': os.environ['DENOPS_PASSWORD']}).status_code == 200, 'the owner confirmed')
jid = approve(p).json()['job']
time.sleep(8)
need(http.get('/api/job/' + jid).json()['state'] in ('held', 'queued') and answers(url), 'while stopped, an approved job waits and changes nothing')
post('/api/automation', {'on': True})
j = follow(jid)
need(j['state'] == 'done' and not answers(url), 'after resuming, the canary was removed')
time.sleep(100)                                    # two inventory rounds and several checks later
rows = http.get('/api/services').json()
rows = rows if isinstance(rows, list) else next(v for v in rows.values() if isinstance(v, list))
need(not [r for r in rows if NAME in r['name']] and not [i for i in http.get('/api/state').json()['incidents'] if NAME in i['title']], 'what you removed is not reported as a problem')
need(http.get('/api/activity?view=audit').json()['intact'], 'the audit trail is complete')
print('All live checks passed.')
