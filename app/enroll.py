"""Connect an executor: python -m app.enroll ID > join.json

Prints everything one executor needs (its token, its certificate and the public key that proves orders come from
this DenOps). The file is a secret: put it on that host, readable by root only. Enrolling the same ID again
replaces the old one, which then stops working.
"""
import json
import secrets
import sys
import tempfile
from pathlib import Path
from . import config as c, db as d, policy
from .agent import tls
from .security import grant_public, keys, store_secret


def enroll(name):
    if not policy.NAME.fullmatch(name):
        raise SystemExit('Use lowercase letters, digits and dashes for the executor ID.')
    keys()
    d.init()
    token = secrets.token_urlsafe(32)
    with tempfile.TemporaryDirectory() as tmp:
        cert, key = (Path(p).read_text() for p in tls(Path(tmp), 'denops-executor-' + name))
    folder = c.DATA / 'executors'
    folder.mkdir(mode=0o700, exist_ok=True)
    (folder / (name + '.crt')).write_text(cert)
    with d.connect(True) as db:
        store_secret(db, f'agent-{name}-token', token)
        d.audit(db, 'server console', 'executor.enrolled', {'executor': name})
    return {'id': name, 'agent-token': token, 'grant-public': grant_public(), 'cert': cert, 'key': key}


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    print(json.dumps(enroll(sys.argv[1])))
