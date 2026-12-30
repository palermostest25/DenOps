"""HTTP clients with certificate pinning for the lab's self-signed endpoints."""
import contextlib
import json
import ssl
from functools import lru_cache
import httpx
from . import config as c


def pinned(cert):
    """Trust exactly the certificate(s) in this file. Host names are not checked: the pin is stronger."""
    if not cert:
        return _context(None, 0)
    path = c.lab_dir() / cert                     # an absolute path stays as it is
    return _context(path, path.stat().st_mtime_ns)


@lru_cache(maxsize=64)
def _context(path, stamp):
    if not path:
        return ssl.create_default_context()
    ctx = ssl.create_default_context(cafile=str(path))
    ctx.check_hostname = False
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


def executor(cfg):
    """The certificate saved when this executor was enrolled, unless lab.yaml names another."""
    return cfg.get('cert') or str((c.DATA / 'executors' / (cfg['id'] + '.crt')).resolve())


def client(cert=None, timeout=15, **kw):
    return httpx.AsyncClient(verify=pinned(cert), timeout=timeout, **kw)


@contextlib.asynccontextmanager
async def truenas(cfg, user, key):
    """A signed-in TrueNAS session (JSON-RPC over WebSocket; REST is being removed) -> call(method, *params)."""
    import websockets
    async with websockets.connect(cfg['url'].replace('http', 'ws', 1) + '/api/current', ssl=pinned(cfg.get('cert')), max_size=20_000_000, open_timeout=10) as ws:
        seq = 0

        async def call(method, *params):
            nonlocal seq
            seq += 1
            await ws.send(json.dumps({'jsonrpc': '2.0', 'id': seq, 'method': method, 'params': list(params)}))
            while True:
                m = json.loads(await ws.recv())
                if m.get('id') == seq:
                    if 'error' in m:
                        raise RuntimeError(method + ': ' + str((m['error'].get('data') or {}).get('reason') or m['error'].get('message', 'failed')))
                    return m['result']
        login = await call('auth.login_ex', {'mechanism': 'API_KEY_PLAIN', 'username': user, 'api_key': key})
        if login.get('response_type') != 'SUCCESS':
            raise RuntimeError('TrueNAS refused the API key.')
        yield call
