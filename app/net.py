"""HTTP clients with certificate pinning for the lab's self-signed endpoints."""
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
