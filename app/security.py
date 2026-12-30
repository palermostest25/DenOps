import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from . import config as c

_cache = {}


def keys():
    if _cache.get('dir') != c.DATA:
        _cache.update(dir=c.DATA, keys=c.keys())
    return _cache['keys']


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def same(a, b):
    return hmac.compare_digest(sha(a or ''), sha(b or ''))


# ---- redaction: everything that reaches logs, the audit trail, Telegram or a model goes through here
_PATTERNS = [
    re.compile(r'(?i)\b(bearer|basic)\s+[a-z0-9._~+/=-]{8,}'),
    re.compile(r'\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|sk-[\w-]{16,}|xox[baprs]-[\w-]{10,}|AKIA[0-9A-Z]{16})\b'),
    re.compile(r'\b\d{8,10}:[A-Za-z0-9_-]{30,}\b'),
    re.compile(r'\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]*'),
    re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)', re.S),
    re.compile(r'(?<=://)[^/\s:@]+:[^/\s@]+(?=@)'),
]
_ASSIGN = re.compile(r'(?i)(["\']?[\w.-]*(?:passw(?:or)?d|secret|token|api[_-]?key|apikey|credential|private[_-]?key)[\w.-]*["\']?\s*[:=]\s*)("[^"]*"|\'[^\']*\'|[^\s,;}&]+)')


def redact(text):
    text = str(text)
    for p in _PATTERNS:
        text = p.sub('[redacted]', text)
    return _ASSIGN.sub(lambda m: m[1] + '"[redacted]"' if m[2][:1] == '"' else m[1] + '[redacted]', text)


# ---- encrypted secret store
def store_secret(db, name, value):
    if value:
        db.execute('INSERT INTO secrets VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,set_at=excluded.set_at',
                   (name, Fernet(keys()['STORE_KEY'].encode()).encrypt(value.encode()).decode(), time.time()))
    else:
        db.execute('DELETE FROM secrets WHERE name=?', (name,))


def secret(db, name):
    value = c.file_secret(name)
    if value:
        return value
    row = db.execute('SELECT value FROM secrets WHERE name=?', (name,)).fetchone()
    return Fernet(keys()['STORE_KEY'].encode()).decrypt(row[0].encode()).decode() if row else ''


# ---- signed grants: the only thing an executor accepts
def _private():
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(keys()['GRANT_KEY']))


def grant_public():
    return base64.b64encode(_private().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def make_grant(target, action, service, payload, job, ttl=120):
    body = {'v': 1, 'target': target, 'action': action, 'service': service, 'payload_sha': sha(canonical(payload)),
            'job': job, 'nonce': secrets.token_hex(16), 'iat': time.time(), 'exp': time.time() + ttl}
    return {'grant': body, 'sig': base64.b64encode(_private().sign(canonical(body).encode())).decode(), 'payload': payload}


def check_grant(public, message, target):
    """Raises ValueError unless the grant is authentic, current, for this target and for exactly this payload."""
    try:
        body = message['grant']
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public)).verify(base64.b64decode(message['sig']), canonical(body).encode())
    except Exception:
        raise ValueError('The grant signature is not valid.') from None
    now = time.time()
    if body.get('v') != 1 or body['target'] != target:
        raise ValueError('The grant is for a different target.')
    if not body['iat'] - 30 <= now <= body['exp'] or body['exp'] - body['iat'] > 900:
        raise ValueError('The grant has expired.')
    if body['payload_sha'] != sha(canonical(message['payload'])):
        raise ValueError('The payload does not match the grant.')
    return body
