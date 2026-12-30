"""GitHub state, kept separate from runtime state, and the trace that joins the two."""
import json
import re
import time
from . import config as c, db as d
from .net import client
from .security import redact, secret
from .collect import Missing

API = 'https://api.github.com'
_etag = {}
GOOD, BAD = ('success', 'neutral', 'skipped'), ('failure', 'timed_out', 'startup_failure', 'action_required')


async def get(http, path, **params):
    key = path + json.dumps(params, sort_keys=True)
    old = _etag.get(key)
    r = await http.get(API + path, params=params, headers={'If-None-Match': old[0]} if old else {})
    if r.status_code == 304:
        return old[1]
    if r.status_code in (404, 409, 422):
        return None
    if r.status_code in (403, 429) and r.headers.get('x-ratelimit-remaining') == '0':
        raise RuntimeError('GitHub rate limit reached; it resets by itself.')
    r.raise_for_status()
    if r.headers.get('etag'):
        if len(_etag) > 3000:
            _etag.clear()
        _etag[key] = (r.headers['etag'], r.json())
    return r.json()


def session():
    with d.connect() as db:
        token = secret(db, 'github-token')
    if not token:
        raise Missing('Needs a fine-grained token with read access to Contents, Actions and Metadata.')
    return client(headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'}, timeout=20)


def save_runs(db, repo, runs):
    for r in runs or []:
        db.execute('INSERT OR REPLACE INTO runs VALUES(?,?,?,?,?,?,?,?,?,?,?,?)', (r['id'], repo, r['name'], r['head_branch'], r['head_sha'], r['event'], r['status'],
                   r['conclusion'], r['created_at'], r['updated_at'], r['html_url'], redact(r.get('display_title') or '')[:160]))


def epoch(iso):
    import calendar
    return calendar.timegm(time.strptime(iso, '%Y-%m-%dT%H:%M:%SZ')) if iso else 0


async def sync(memo):
    owner = c.lab().get('github', {}).get('owner')
    async with session() as http:
        now, repos, page = time.time(), [], 1
        while True:
            batch = await get(http, '/user/repos', affiliation='owner', per_page=100, page=page, sort='pushed')
            repos += batch or []
            if not batch or len(batch) < 100:
                break
            page += 1
        repos = [r for r in repos if (not owner or r['owner']['login'] == owner) and not c.excluded(r['name'], r['full_name'])]
        with d.connect(True) as db:
            linked = {r[0] for r in db.execute('SELECT repo FROM links WHERE repo IS NOT NULL')}
            known = {r['name']: r for r in db.execute('SELECT * FROM repos')}
            for r in repos:
                db.execute('''INSERT INTO repos(name,private,archived,fork,default_branch,pushed_at) VALUES(?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET
                    private=excluded.private,archived=excluded.archived,fork=excluded.fork,default_branch=excluded.default_branch,pushed_at=excluded.pushed_at''',
                           (r['full_name'], r['private'], r['archived'], r['fork'], r['default_branch'], r['pushed_at']))
        for r in repos:
            name = r['full_name']
            recent = now - epoch(r['pushed_at']) < 45 * 86400 or name in linked
            checked = known[name]['checked_at'] if name in known else None
            if r['archived'] or (checked and now - checked < (150 if recent else 86400)):
                continue
            try:
                runs = (await get(http, f'/repos/{name}/actions/runs', per_page=40) or {}).get('workflow_runs')
                flows = (await get(http, f'/repos/{name}/actions/workflows', per_page=50) or {}).get('workflows') or []
                rel = await get(http, f'/repos/{name}/releases/latest')
                head = await get(http, f"/repos/{name}/commits/{r['default_branch']}")
                with d.connect(True) as db:
                    save_runs(db, name, runs)
                    db.execute("UPDATE repos SET head=?,release=?,data=?,checked_at=?,error='' WHERE name=?", (head and head['sha'], rel and rel['tag_name'],
                               json.dumps({'ci': bool([f for f in flows if f['state'] == 'active']), 'release_at': rel and rel['published_at'], 'release_url': rel and rel['html_url']}), now, name))
            except Exception as e:
                with d.connect(True) as db:
                    db.execute('UPDATE repos SET error=? WHERE name=?', (redact(str(e))[:200], name))
        with d.connect() as db:
            traced = [dict(r) for r in db.execute('SELECT * FROM assets WHERE gone_at IS NULL')]
        n = await trace_all(http, traced)
    return [None] * n


def verdict_of(runs):
    """Every run for one commit -> passed / failed / running / none."""
    if not runs:
        return 'none'
    latest = {}
    for r in sorted(runs, key=lambda r: r['id']):
        latest[r['workflow']] = r
    runs = list(latest.values())
    if any(r['conclusion'] in BAD for r in runs):
        return 'failed'
    if any(r['status'] != 'completed' for r in runs):
        return 'running'
    return 'passed' if any(r['conclusion'] == 'success' for r in runs) and all(r['conclusion'] in GOOD for r in runs) else 'none'


def running_revision(db, asset):
    """What is really running: the app's own health endpoint first, then the image's build label."""
    attrs = json.loads(asset['attrs'])
    for p in db.execute('SELECT * FROM probes WHERE asset=? AND ok=1 AND checked_at>?', (asset['id'], time.time() - 300)):
        data = json.loads(p['data'])
        if re.fullmatch(r'[0-9a-f]{7,40}', str(data.get('revision') or '')):
            return {'sha': data['revision'], 'version': data.get('version'), 'from': 'health endpoint', 'url': p['target'], 'at': p['checked_at']}
    if re.fullmatch(r'[0-9a-f]{40}', attrs.get('revision') or '') and asset['state'] == 'running':
        return {'sha': attrs['revision'], 'version': attrs.get('version'), 'from': 'image label', 'at': asset['observed_at'], 'digest': attrs.get('digest')}
    return {'sha': None, 'version': attrs.get('version'), 'from': None, 'at': asset['observed_at'], 'digest': attrs.get('digest')}


def guess_repo(attrs, names):
    source = str(attrs.get('source') or '')
    m = re.search(r'github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?/?$', source)
    found = [m[1]] if m else []
    for image in [attrs.get('image') or '', *(attrs.get('images') or [])]:
        m = re.match(r'ghcr\.io/([\w.-]+/[\w.-]+)', image)
        found += [m[1]] if m else []
    lower = {n.lower(): n for n in names}
    return next((lower[f.lower()] for f in found if f.lower() in lower), None)


async def trace_all(http, assets):
    declared = {x['asset']: x for x in c.lab().get('links', [])}
    with d.connect() as db:
        names = [r[0] for r in db.execute('SELECT name FROM repos')]
    n = 0
    for a in assets:
        if a['kind'] not in ('container', 'app'):
            continue
        link = declared.get(a['id'], {})
        repo = link.get('repo') or guess_repo(json.loads(a['attrs']), names)
        if not repo:
            continue
        try:
            result = await trace(http, a, repo, link.get('ref'), link.get('mode', 'track'))
        except Exception as e:
            result = {'verdict': 'error', 'text': 'GitHub could not be checked: ' + redact(str(e))[:160]}
        with d.connect(True) as db:
            db.execute('INSERT INTO links VALUES(?,?,?,?,?,?,?) ON CONFLICT(asset) DO UPDATE SET repo=excluded.repo,ref=excluded.ref,mode=excluded.mode,origin=excluded.origin,trace=excluded.trace,checked_at=excluded.checked_at',
                       (a['id'], repo, result.get('ref'), link.get('mode', 'track'), 'declared' if link else 'image', json.dumps(result), time.time()))
        n += 1
    return n


async def trace(http, asset, repo, ref, mode):
    with d.connect() as db:
        run = running_revision(db, asset)
        info = db.execute('SELECT * FROM repos WHERE name=?', (repo,)).fetchone()
        local = [dict(r) for r in db.execute('SELECT * FROM runs WHERE repo=?', (repo,))]
    ci = json.loads(info['data']).get('ci') if info else None
    out = {'repo': repo, 'running': run, 'mode': mode, 'ci': ci, 'release': info and info['release'], 'default_branch': info and info['default_branch'], 'checked_at': time.time()}
    sha = run['sha']
    if not sha:
        rel, ver = (info and info['release'] or '').lstrip('v'), str(run['version'] or '').lstrip('v')
        same = bool(rel) and rel == ver
        return out | {'verdict': 'release-current' if same else 'no-revision', 'ref': ref,
                      'text': f'Runs {ver}, the latest release. The image does not say which commit it was built from.' if same else
                      'The running app does not report which commit it was built from, so it cannot be matched to a build.'}
    mine = [r for r in local if r['sha'].startswith(sha)]
    if not mine:
        fetched = (await get(http, f'/repos/{repo}/actions/runs', head_sha=sha, per_page=30) or {}).get('workflow_runs') or []
        with d.connect(True) as db:
            save_runs(db, repo, fetched)
        mine = [{'id': r['id'], 'workflow': r['name'], 'branch': r['head_branch'], 'sha': r['head_sha'], 'status': r['status'], 'conclusion': r['conclusion'], 'url': r['html_url'], 'event': r['event']} for r in fetched]
    built_on = next((r['branch'] for r in sorted(mine, key=lambda r: -r['id']) if r['event'] != 'pull_request'), None)
    inferred = not ref
    ref = ref or built_on or out['default_branch']
    state = verdict_of(mine)
    out |= {'ref': ref, 'ref_inferred': inferred, 'build': state, 'build_url': mine[0]['url'] if mine else None, 'built_on': built_on}
    by_sha = {}
    for r in sorted((r for r in local if r['branch'] == ref and r['event'] != 'pull_request'), key=lambda r: -r['id']):
        by_sha.setdefault(r['sha'], []).append(r)
    good = next((s for s, rs in by_sha.items() if verdict_of(rs) == 'passed'), None)
    head = await get(http, f'/repos/{repo}/commits/{ref}')
    out |= {'head': head and head['sha'], 'latest_passing': good, 'head_build': verdict_of(by_sha.get(head['sha'], [])) if head else None}
    if ref != out['default_branch']:
        cmp = await get(http, f"/repos/{repo}/compare/{out['default_branch']}...{sha}")
        out['off_default'] = cmp and {'ahead': cmp['ahead_by'], 'behind': cmp['behind_by']}
    branch = f"{ref}" + (f", {out['off_default']['ahead']} commits ahead of {out['default_branch']}" if out.get('off_default') else '')
    if mode == 'pinned':
        return out | {'verdict': 'pinned', 'text': f'Pinned on purpose at {sha[:7]}.'}
    if state == 'failed':
        return out | {'verdict': 'bad-build', 'text': f'Runs {sha[:7]}, whose checks failed.'}
    target = good or (out['head'] if not ci else None)
    if target and target.startswith(sha):
        return out | {'verdict': 'current' if ci else 'current-no-ci', 'text': f'Runs {sha[:7]}, the latest {"passing build" if ci else "commit"} on {branch}.' + ('' if ci else ' This repository has no checks.')}
    if target:
        cmp = await get(http, f'/repos/{repo}/compare/{sha}...{target}')
        if cmp and cmp['status'] == 'ahead':
            return out | {'verdict': 'behind', 'behind': cmp['ahead_by'], 'text': f"Runs {sha[:7]}, {cmp['ahead_by']} commit{'s' if cmp['ahead_by'] != 1 else ''} behind the latest passing build {target[:7]} on {branch}."}
        if cmp and cmp['status'] in ('diverged', 'behind'):
            return out | {'verdict': 'drift', 'text': f'Runs {sha[:7]}, which is not on the path to the latest passing build of {branch}.'}
    return out | {'verdict': 'unverified', 'text': f'Runs {sha[:7]}, but no passing build was found for it.'}
