"""What a compose file is allowed to do. The executor enforces this itself; the core only uses it to explain a plan early."""
import re
import yaml

NAME = re.compile(r'[a-z0-9][a-z0-9-]{1,38}')
PINNED = re.compile(r'[\w./:-]+@sha256:[0-9a-f]{64}')
TOP = {'name', 'services', 'volumes', 'networks'}
SERVICE = {'image', 'container_name', 'command', 'entrypoint', 'environment', 'ports', 'expose', 'volumes', 'restart', 'depends_on', 'networks', 'labels', 'user',
           'working_dir', 'mem_limit', 'cpus', 'pids_limit', 'read_only', 'tmpfs', 'cap_drop', 'security_opt', 'init', 'stop_grace_period', 'stop_signal', 'hostname', 'shm_size', 'healthcheck', 'logging', 'pull_policy', 'platform', 'group_add', 'ulimits'}
EXPLAIN = {'privileged': 'full control of the host', 'devices': 'direct hardware access', 'cap_add': 'extra kernel privileges', 'pid': 'the host’s process list', 'ipc': 'the host’s shared memory',
           'network_mode': 'the host’s network', 'build': 'building unreviewed source code', 'env_file': 'a file DenOps cannot see', 'extends': 'another file DenOps cannot see', 'volumes_from': 'another container’s data', 'secrets': 'external secrets', 'configs': 'external configs'}


def megabytes(v):
    m = re.fullmatch(r'(\d+(?:\.\d+)?)\s*([bkmg]?)b?', str(v).strip().lower())
    return float(m[1]) * {'': 1 / 1048576, 'b': 1 / 1048576, 'k': 1 / 1024, 'm': 1, 'g': 1024}[m[2]] if m else None


def port(p):
    """-> (host port, container port, proto) or None if it is not one fixed port."""
    if isinstance(p, dict):
        try:
            return int(p['published']), int(p['target']), p.get('protocol', 'tcp')
        except (KeyError, ValueError, TypeError):
            return None
    m = re.fullmatch(r'(\d+):(\d+)(?:/(tcp|udp))?', str(p))
    return (int(m[1]), int(m[2]), m[3] or 'tcp') if m else None


def check(text, name, limits):
    """-> (problems, facts). Any problem means the file is refused."""
    bad = []
    try:
        doc = yaml.safe_load(text)
        services = doc['services']
        assert isinstance(services, dict) and services
    except Exception:
        return ['This is not a readable compose file with services in it.'], {}
    if not NAME.fullmatch(name):
        bad.append('The service name may only use lower-case letters, digits and dashes.')
    bad += [f'Top-level `{k}` is not allowed.' for k in doc if k not in TOP]
    ports, binds, vols, images, mem, cpus = [], [], [], [], 0, 0
    for sname, s in services.items():
        if not isinstance(s, dict):
            bad.append(f'`{sname}` is not a service definition.')
            continue
        for k in s:
            if k in EXPLAIN:
                bad.append(f'`{sname}` asks for {EXPLAIN[k]} (`{k}`).')
            elif k not in SERVICE:
                bad.append(f'`{sname}` uses `{k}`, which DenOps does not allow.')
        image = str(s.get('image', ''))
        images.append(image)
        if not PINNED.fullmatch(image):
            bad.append(f'`{sname}` is not pinned to an exact image digest.')
        for o in s.get('security_opt') or []:
            if str(o) not in ('no-new-privileges:true', 'no-new-privileges'):
                bad.append(f'`{sname}` weakens container security ({o}).')
        for p in s.get('ports') or []:
            got = port(p)
            if not got:
                bad.append(f'`{sname}` publishes a port DenOps cannot pin down ({p}).')
                continue
            lo, hi = limits['ports']
            if not lo <= got[0] <= hi:
                bad.append(f'Port {got[0]} is outside the allowed range {lo}–{hi}.')
            ports.append(got)
        for v in s.get('volumes') or []:
            src = v.get('source', '') if isinstance(v, dict) else str(v).split(':')[0]
            if isinstance(v, dict) and v.get('type') not in ('volume', 'bind', None):
                continue
            if '/' in str(src) or str(src).startswith('.') or str(src).startswith('~'):
                if not str(src).startswith('./data') or '..' in str(src):
                    bad.append(f'`{sname}` mounts `{src}` from the host. Only ./data inside its own folder is allowed.')
                binds.append(src)
            elif src:
                vols.append(src)
        m, cpu = megabytes(s.get('mem_limit', '')), s.get('cpus')
        if not m or not cpu:
            bad.append(f'`{sname}` has no memory or CPU limit.')
        mem += m or 0
        cpus += float(cpu or 0)
    for v, spec in (doc.get('volumes') or {}).items():
        if spec and (set(spec) - {'name'} or spec.get('name', '').split('_')[0] != name and spec.get('name')):
            bad.append(f'Volume `{v}` points outside this service.')
    for n, spec in (doc.get('networks') or {}).items():
        if spec and set(spec) - {'internal'}:
            bad.append(f'Network `{n}` joins something outside this service.')
    if mem > limits['memory_mb']:
        bad.append(f"It wants {mem:.0f} MB of memory; the limit is {limits['memory_mb']} MB.")
    if cpus > limits['cpus']:
        bad.append(f"It wants {cpus:g} CPUs; the limit is {limits['cpus']:g}.")
    return bad, {'images': images, 'ports': ports, 'binds': sorted(set(binds)), 'volumes': sorted(set(vols)), 'memory_mb': round(mem), 'cpus': round(cpus, 2), 'services': list(services)}
