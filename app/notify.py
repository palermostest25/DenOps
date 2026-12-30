"""Outgoing alerts. One row per message and channel, so a restart or retry cannot send it twice."""
import asyncio
import base64
import json
import time
from . import config as c, db as d
from .net import client
from .security import redact, secret


def channels(db):
    out = []
    if d.get(db, 'telegram_owner') and secret(db, 'telegram-token'):
        out.append('telegram')
    if secret(db, 'ntfy-url'):
        out.append('ntfy')
    out += ['push:' + r['id'] for r in db.execute("SELECT id FROM devices WHERE push!='' AND revoked=0")]
    return out


def queue(db, key, body):
    """True the first time a key is seen. body=None marks it as already told."""
    if db.execute('SELECT 1 FROM outbox WHERE key LIKE ? LIMIT 1', (key.replace('%', '') + '|%',)).fetchone():
        return False
    now, safe = time.time(), {k: redact(v) if isinstance(v, str) else v for k, v in (body or {}).items()}
    db.execute("INSERT INTO outbox(key,channel,body,created_at,sent_at) VALUES(?,'none',?,?,?)", (key + '|log', json.dumps(safe), now, now))
    for ch in channels(db) if body else []:
        db.execute('INSERT INTO outbox(key,channel,body,created_at) VALUES(?,?,?,?)', (key + '|' + ch, ch, json.dumps(safe), now))
    return True


def vapid():
    """Web Push identity, derived once from the installation key so backups restore it."""
    import hashlib
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from .security import keys
    n = int.from_bytes(hashlib.sha512(b'vapid' + keys()['APP_SECRET'].encode()).digest(), 'big') % (0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551 - 1) + 1
    k = ec.derive_private_key(n, ec.SECP256R1())
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b'=').decode()
    return b64(n.to_bytes(32, 'big')), b64(k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))


async def deliver(channel, body):
    if channel == 'telegram':
        from . import telegram
        return await telegram.alert(body)
    if channel == 'ntfy':
        with d.connect() as db:
            url, token = secret(db, 'ntfy-url'), secret(db, 'ntfy-token')
        head = {'Title': body['title'].encode('ascii', 'ignore').decode(), 'Priority': '5' if body.get('severity') == 'critical' else '3'}
        if c.PUBLIC_URL:
            head['Click'] = c.PUBLIC_URL + '/' + body.get('link', '')
        async with client(headers={'Authorization': 'Bearer ' + token} if token else {}) as http:
            (await http.post(url, content=body['text'].encode(), headers=head)).raise_for_status()
    if channel.startswith('push:'):
        from pywebpush import WebPushException, webpush
        with d.connect() as db:
            row = db.execute('SELECT push FROM devices WHERE id=? AND revoked=0', (channel[5:],)).fetchone()
        if not row or not row[0]:
            return
        try:
            await asyncio.to_thread(webpush, json.loads(row[0]), json.dumps({k: body.get(k) for k in ('title', 'text', 'link')}), vapid_private_key=vapid()[0], vapid_claims={'sub': c.PUBLIC_URL if c.PUBLIC_URL.startswith('https') else 'mailto:owner@denops.invalid'}, ttl=86400, timeout=15)
        except WebPushException as e:
            if e.response is not None and e.response.status_code in (404, 410):
                with d.connect(True) as db:
                    db.execute("UPDATE devices SET push='' WHERE id=?", (channel[5:],))
                return
            raise


async def flush():
    now = time.time()
    with d.connect(True) as db:
        db.execute("UPDATE outbox SET sent_at=?,error='expired' WHERE sent_at IS NULL AND created_at<?", (now, now - 43200))
        rows = [dict(r) for r in db.execute('SELECT * FROM outbox WHERE sent_at IS NULL AND next_at<=? ORDER BY id LIMIT 20', (now,))]
        # Reserve before sending: after a crash an alert is lost at worst, never repeated.
        for r in rows:
            db.execute('UPDATE outbox SET attempts=attempts+1,next_at=? WHERE id=?', (now + min(1800, 20 * 2 ** r['attempts']), r['id']))
    for r in rows:
        try:
            await deliver(r['channel'], json.loads(r['body']))
            error, sent = '', time.time()
        except Exception as e:
            error, sent = redact(f'{type(e).__name__}: {e}')[:200], time.time() if r['attempts'] >= 8 else None
        with d.connect(True) as db:
            db.execute('UPDATE outbox SET sent_at=?,error=? WHERE id=?', (sent, error, r['id']))
    return len(rows)
