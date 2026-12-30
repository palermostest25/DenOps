"""Runtime configuration. Secrets come from files or the encrypted store, never from the UI's responses."""
import base64
import fcntl
import json
import os
import secrets
from pathlib import Path

DATA = Path(os.getenv('DATA_DIR', './data'))
DB = DATA / 'denops.sqlite3'
VERSION = os.getenv('DENOPS_VERSION', 'dev')
REVISION = os.getenv('DENOPS_REVISION', 'unknown')
TZ = os.getenv('TZ', 'Australia/Perth')
PUBLIC_URL = os.getenv('PUBLIC_URL', '').rstrip('/')
SECRETS_DIR = Path(os.getenv('SECRETS_DIR', '/run/denops-secrets'))

_KEYS = {
    'APP_SECRET': lambda: secrets.token_urlsafe(48),
    'STORE_KEY': lambda: base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
    'ADMIN_PASSWORD': lambda: secrets.token_urlsafe(18),
    'GRANT_KEY': lambda: base64.b64encode(secrets.token_bytes(32)).decode(),
}


def file_secret(name):
    """Provisioned secrets are mounted as files so they never sit in `docker inspect`."""
    try:
        return (SECRETS_DIR / name).read_text().strip()
    except OSError:
        return ''


def keys():
    """Installation keys: generated once inside the data volume, then only ever read back."""
    DATA.mkdir(parents=True, exist_ok=True)
    target = DATA / '.runtime.json'
    with (DATA / '.runtime.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            saved = json.loads(target.read_text()) if target.exists() else {}
        except ValueError:
            raise RuntimeError('Installation keys are unreadable. Restore /data/.runtime.json from backup.') from None
        if DB.exists() and DB.stat().st_size and not saved.get('STORE_KEY'):
            raise RuntimeError('The database exists but its key file is missing. Restore /data/.runtime.json from backup.')
        result = {k: (file_secret('admin-password') if k == 'ADMIN_PASSWORD' else '') or saved.get(k) or make()
                  for k, make in _KEYS.items()}
        if result != saved:
            tmp = target.with_suffix('.tmp')
            tmp.touch(mode=0o600)
            tmp.write_text(json.dumps(result))
            os.replace(tmp, target)
        os.chmod(target, 0o600)
        return result


def lab_dir():
    return Path(os.getenv('LAB_DIR', './deploy/lab'))


_lab = {}


def lab():
    """Declarative description of what to watch; re-read when the file changes."""
    import yaml
    path = lab_dir() / 'lab.yaml'
    try:
        stamp = path.stat().st_mtime_ns
    except OSError:
        return {}
    if _lab.get('stamp') != (str(path), stamp):
        _lab.update(stamp=(str(path), stamp), value={k: v for k, v in (yaml.safe_load(path.read_text()) or {}).items() if v is not None})
    return _lab['value']


def excluded(*texts):
    """Things the owner told DenOps to stay away from. They are dropped before anything is stored, inspected or probed."""
    from fnmatch import fnmatch
    rules = [str(x).lower() for x in lab().get('exclude', [])]
    return any(fnmatch(str(t).lower(), r) for t in texts if t for r in rules)
