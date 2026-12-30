"""Resolve an image name to an exact digest and read its build labels, without pulling it."""
import re
import httpx

ACCEPT = 'application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'


def split(image):
    image = image.strip()
    if not re.fullmatch(r'[a-z0-9][\w./:-]*(@sha256:[0-9a-f]{64})?', image, re.I):
        raise ValueError('That is not a valid image name.')
    name, _, digest = image.partition('@')
    head, _, last = name.rpartition('/')
    last, _, tag = last.partition(':')
    name = (head + '/' if head else '') + last
    first = name.split('/')[0]
    if '/' in name and ('.' in first or ':' in first or first == 'localhost'):
        host, repo = name.split('/', 1)
    else:
        host, repo = 'docker.io', name if '/' in name else 'library/' + name
    return host, repo, tag or ('' if digest else 'latest'), digest


async def inspect(image, platform='amd64', transport=None):
    host, repo, tag, digest = split(image)
    api = 'https://' + ('registry-1.docker.io' if host == 'docker.io' else host)
    async with httpx.AsyncClient(timeout=20, follow_redirects=True, transport=transport) as http:
        head = {'Accept': ACCEPT}

        async def get(path):
            r = await http.get(f'{api}/v2/{repo}/{path}', headers=head)
            if r.status_code == 401 and 'Authorization' not in head:
                want = dict(re.findall(r'(\w+)="([^"]*)"', r.headers.get('www-authenticate', '')))
                if not want.get('realm', '').startswith('https://'):
                    raise ValueError('That registry needs a sign-in DenOps does not have.')
                t = await http.get(want['realm'], params={'service': want.get('service', ''), 'scope': f'repository:{repo}:pull'})
                if t.status_code != 200:
                    raise ValueError('That image is private or does not exist.')
                head['Authorization'] = 'Bearer ' + (t.json().get('token') or t.json().get('access_token', ''))
                r = await http.get(f'{api}/v2/{repo}/{path}', headers=head)
            if r.status_code in (401, 403, 404):
                raise ValueError('That image is private or does not exist.')
            r.raise_for_status()
            return r
        r = await get('manifests/' + (digest or tag))
        got = r.headers.get('docker-content-digest') or digest
        body = r.json()
        if 'manifests' in body:
            one = next((m for m in body['manifests'] if m.get('platform', {}).get('architecture') == platform and m['platform'].get('os') == 'linux'), None)
            if not one:
                raise ValueError(f'That image has no Linux {platform} build.')
            body = (await get('manifests/' + one['digest'])).json()
        size = sum(x.get('size', 0) for x in body.get('layers', []))
        conf = (await get('blobs/' + body['config']['digest'])).json()
    c = conf.get('config') or {}
    labels = c.get('Labels') or {}
    name = f'{host}/{repo}' + (f':{tag}' if tag else '')
    return {'pinned': f'{name}@{got}', 'digest': got, 'size': size, 'ports': sorted(int(p.split('/')[0]) for p in (c.get('ExposedPorts') or {}) if p.endswith('tcp')),
            'volumes': sorted(c.get('Volumes') or {}), 'revision': labels.get('org.opencontainers.image.revision'), 'source': labels.get('org.opencontainers.image.source'),
            'version': labels.get('org.opencontainers.image.version'), 'created': conf.get('created')}
