"""Fresh measurements. A running container proves nothing; an answer does."""
import asyncio
import json
import os
import socket
import ssl
import struct
import time
import httpx
from . import config as c, db as d
from .security import redact

EVERY, RETRY, LIMIT = 60, 20, 24


def lab_probe_id(p):
    return p.get('id') or p['kind'] + ':' + p['target']


def ensure(db):
    """Declared probes from lab.yaml, plus simple ones derived from published ports and fixed addresses."""
    declared = {lab_probe_id(p): p for p in c.lab().get('probes', [])}
    covered = {p['asset'] for p in declared.values()}
    skip = set(c.lab().get('no_auto_probe', []))
    want = {k: (p['asset'], p['kind'], p['target'], json.dumps(p.get('expect', {})), 'lab') for k, p in declared.items()}
    for a in db.execute("SELECT * FROM assets WHERE gone_at IS NULL AND ignored=0 AND state='running'"):
        attrs = json.loads(a['attrs'])
        host = attrs.get('address')
        if not host or a['id'] in covered or a['id'] in skip:
            continue
        if a['kind'] in ('container', 'app'):
            for port in (attrs.get('ports') or [])[:1]:
                want[f'auto:{a["id"]}:{port}'] = (a['id'], 'web', f'{host}:{port}', '{}', 'auto')
        elif a['kind'] in ('container guest', 'virtual machine', 'host', 'device', 'gateway'):
            want['auto:ping:' + a['id']] = (a['id'], 'ping', host, '{}', 'auto')
    for r in db.execute('SELECT id,origin,asset FROM probes').fetchall():
        if r['id'] not in want and (r['origin'] == 'lab' or r['origin'] == 'auto' and r['asset'] in covered):
            db.execute('DELETE FROM probes WHERE id=?', (r['id'],))
    for k, v in want.items():
        db.execute('''INSERT INTO probes(id,asset,kind,target,expect,origin) VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
            asset=excluded.asset,kind=excluded.kind,target=excluded.target,expect=excluded.expect,origin=excluded.origin''', (k, *v))


async def http_check(url, expect, cert=None):
    from .net import pinned
    verify = pinned(cert) if cert else False      # health is judged by the answer; certificates have their own probe
    async with httpx.AsyncClient(verify=verify, timeout=10, follow_redirects=False) as http:
        async with http.stream(expect.get('method', 'GET'), url) as r:
            body = b''
            async for chunk in r.aiter_bytes():
                body += chunk
                if len(body) > 65536:
                    break
            code = r.status_code
    data = {}
    if 'json' in r.headers.get('content-type', ''):
        try:
            value = json.loads(body)
            data = {k: v for k, v in value.items() if isinstance(v, (str, int, float, bool)) and k in ('status', 'revision', 'version', 'worker_alive', 'ok', 'healthy', 'ready')} if isinstance(value, dict) else {}
            for k, want in (expect.get('json') or {}).items():
                if value.get(k) != want:
                    return False, f'{k} is {redact(json.dumps(value.get(k)))[:60]}, expected {json.dumps(want)}', data
        except ValueError:
            if expect.get('json'):
                return False, 'The answer was not valid JSON.', {}
    elif expect.get('json'):
        return False, f'HTTP {code}, but not the expected JSON.', {}
    if 'status' in expect:
        ok = code == expect['status']
    else:
        ok = code < 500
    if ok and expect.get('contains') and expect['contains'].encode() not in body:
        return False, 'The page does not contain the expected text.', data
    return ok, f'HTTP {code}' + (' with the expected answer' if ok and (expect.get('json') or expect.get('contains')) else ''), data


async def tcp_check(target):
    host, port = target.rsplit(':', 1)
    _, w = await asyncio.wait_for(asyncio.open_connection(host, int(port)), 6)
    w.close()
    return True, f'Port {port} accepts connections', {}


async def ping_check(host):
    """Unprivileged ICMP echo."""
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as s:
        s.setblocking(False)
        for seq in range(3):
            data = os.urandom(16)
            head = struct.pack('!BBHHH', 8, 0, 0, 0, seq)
            raw = head + data
            total = sum(struct.unpack('!%dH' % (len(raw) // 2), raw))
            total = (total >> 16) + (total & 0xffff)
            total += total >> 16
            await loop.sock_sendto(s, struct.pack('!BBHHH', 8, 0, ~total & 0xffff, 0, seq) + data, (host, 0))
            try:
                while True:
                    answer = await asyncio.wait_for(loop.sock_recv(s, 1500), 2)
                    if data in answer:
                        return True, 'Answers ping', {}
            except asyncio.TimeoutError:
                continue
    return False, 'No answer to three pings', {}


async def tls_check(target, expect):
    host, port = target.rsplit(':', 1)
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    _, w = await asyncio.wait_for(asyncio.open_connection(host, int(port), ssl=ctx, server_hostname=expect.get('name') or None), 8)
    der = w.get_extra_info('ssl_object').getpeercert(True)
    w.close()
    from cryptography import x509
    end = x509.load_der_x509_certificate(der).not_valid_after_utc.timestamp()
    days = int((end - time.time()) / 86400)
    return days > expect.get('days', 14), f'Certificate expires in {days} days' if days >= 0 else f'Certificate expired {-days} days ago', {'cert_days': days}


async def check(kind, target, expect):
    began = time.monotonic()
    try:
        async with asyncio.timeout(15):
            if kind == 'web':                       # unknown protocol: try plain, then TLS, then settle for an open port
                for scheme in ('http', 'https'):
                    try:
                        ok, detail, data = await http_check(f'{scheme}://{target}/', expect)
                        if ok and not (scheme == 'http' and detail == 'HTTP 400'):
                            break
                    except (httpx.HTTPError, ssl.SSLError):
                        continue
                else:
                    ok, detail, data = await tcp_check(target)
                    detail += ', but it does not speak HTTP'
            elif kind == 'http':
                ok, detail, data = await http_check(target, expect)
            elif kind == 'tcp':
                ok, detail, data = await tcp_check(target)
            elif kind == 'ping':
                ok, detail, data = await ping_check(target)
            elif kind == 'tls':
                ok, detail, data = await tls_check(target, expect)
            else:
                ok, detail, data = False, 'Unknown probe type.', {}
    except Exception as e:
        reason = {'ConnectError': 'Connection refused or unreachable', 'ConnectionRefusedError': 'Connection refused', 'PermissionError': 'this server does not let DenOps ping', 'TimeoutError': 'Timed out', 'ConnectTimeout': 'Timed out', 'ReadTimeout': 'Connected, but no answer in 10 seconds', 'RemoteProtocolError': 'Connected, but it closed without answering', 'ReadError': 'Connected, but it closed without answering'}
        ok, detail, data = False, reason.get(type(e).__name__, redact(f'{type(e).__name__}: {e}')[:140]), {}
    return ok, detail, round((time.monotonic() - began) * 1000, 1), data


async def sweep(force=None):
    now = time.time()
    with d.connect(True) as db:
        ensure(db)
        due = [dict(r) for r in db.execute('SELECT p.* FROM probes p JOIN assets a ON a.id=p.asset WHERE p.enabled=1 AND a.gone_at IS NULL') if
               (force and r['asset'] in force) or not r['checked_at'] or now - r['checked_at'] >= (RETRY if r['ok'] == 0 and r['ever_ok'] else 900 if r['kind'] == 'tls' else EVERY)]
    gate = asyncio.Semaphore(LIMIT)

    async def one(p):
        async with gate:
            return p, await check(p['kind'], p['target'], json.loads(p['expect']))
    results = await asyncio.gather(*(one(p) for p in due))
    at = time.time()
    with d.connect(True) as db:
        for p, (ok, detail, ms, data) in results:
            db.execute('UPDATE probes SET ok=?,detail=?,latency_ms=?,checked_at=?,ok_at=CASE WHEN ? THEN ? ELSE ok_at END,ever_ok=MAX(ever_ok,?),fails=CASE WHEN ? THEN 0 ELSE fails+1 END,passes=CASE WHEN ? THEN passes+1 ELSE 0 END,data=? WHERE id=?',
                       (int(ok), detail, ms, at, ok, at, int(ok), ok, ok, json.dumps(data), p['id']))
    return len(results)
