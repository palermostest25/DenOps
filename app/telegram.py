"""Private Telegram bot. Outbound long polling only; one verified person in one private chat."""
import json
import re
import secrets
import time
from . import config as c, db as d, ops
from .net import client
from .security import redact, secret, sha

live = {}                         # job id -> {message, text}: progress is edited in place


async def call(method, timeout=20, **params):
    with d.connect() as db:
        token = secret(db, 'telegram-token')
    try:
        async with client(timeout=timeout) as http:
            r = (await http.post(f'https://api.telegram.org/bot{token}/{method}', json=params)).json()
    except Exception as e:
        raise RuntimeError('Telegram could not be reached: ' + type(e).__name__) from None      # the URL holds the token
    if not r.get('ok'):
        raise RuntimeError('Telegram: ' + redact(r.get('description', 'refused')))
    return r['result']


def button(a):
    if a.get('href') or a.get('url'):
        url = a.get('url') or (c.PUBLIC_URL + '/' + a['href'] if c.PUBLIC_URL else '')
        return {'text': a['label'][:40], 'url': url} if url.startswith('https://') else None
    if a.get('approve'):
        return {'text': a['label'], 'callback_data': 'ok:' + a['approve'] + ':' + a['token']}
    if a.get('dismiss'):
        return {'text': a['label'], 'callback_data': 'no:' + a['dismiss']}
    if a.get('answer'):
        return {'text': a['label'], 'callback_data': 'an:' + a['answer']}
    if a.get('fix'):
        return {'text': a['label'], 'callback_data': f"fx:{a['fix']}"}
    if a.get('snooze'):
        return {'text': a['label'], 'callback_data': f"zz:{a['snooze']}:{a['hours']}"}
    return {'text': a['label'], 'callback_data': 'say:' + a['say'][:50]} if a.get('say') else None


async def send(chat, out, silent=False):
    keys = [b for b in map(button, out.get('actions', []) + out.get('links', [])) if b]
    base = {'chat_id': chat, 'text': out['text'][:3900], 'disable_notification': silent, 'link_preview_options': {'is_disabled': True}}
    for some in (keys, [k for k in keys if 'url' not in k]):       # if Telegram dislikes a LAN link, the message still goes out
        try:
            return await call('sendMessage', **base, **({'reply_markup': {'inline_keyboard': [some[i:i + 2] for i in range(0, len(some), 2)]}} if some else {}))
        except RuntimeError as e:
            if 'could not be reached' in str(e) or not any('url' in k for k in some):
                raise


async def alert(body):
    with d.connect() as db:
        owner = d.get(db, 'telegram_owner')
    if not owner:
        return
    if body.get('question'):
        from .projects import OPTIONS
        with d.connect() as db:
            if not db.execute("SELECT 1 FROM questions WHERE id=? AND state='open'", (body['question'],)).fetchone():
                return                              # answered in the app before this went out
        return await send(owner['chat'], {'text': f"{body['title']}\n\n{body['text']}", 'actions': [{'label': OPTIONS[o], 'answer': body['question'] + ':' + o} for o in body['options']]})
    icon = {'ok': '✅', 'critical': '🔴', 'high': '🔴', 'medium': '🟠'}.get(body.get('severity'), 'ℹ️')
    actions = [{'label': body['fix'], 'fix': body['incident']}] if body.get('fix') else []
    actions += (body.get('actions') or []) + ([{'label': 'Open', 'href': body['link']}] if body.get('link') else [])
    if body.get('incident') and body.get('severity') != 'ok':
        actions += [{'label': 'Snooze 4 h', 'snooze': body['incident'], 'hours': 4}]
    await send(owner['chat'], {'text': f"{icon} {body['title']}\n{body['text']}", 'actions': actions}, body.get('severity') == 'ok')


def start_pairing(db):
    code = secrets.token_hex(4).upper()
    db.execute("DELETE FROM pairings WHERE kind='telegram'")
    db.execute("INSERT INTO pairings VALUES(?,'telegram',?,'{}')", (sha(code), time.time() + 600))
    return code


def pending(db):
    row = db.execute("SELECT * FROM pairings WHERE kind='telegram' AND expires_at>?", (time.time(),)).fetchone()
    return json.loads(row['data']) if row else None


def allowed(owner, message, sender):
    """Both numeric IDs must match, in a private chat. A user name is never trusted."""
    chat = message.get('chat') or {}
    return bool(owner and chat.get('type') == 'private' and sender.get('id') == owner['user'] and chat.get('id') == owner['chat'] and not sender.get('is_bot'))


async def update(u):
    cb = u.get('callback_query')
    message = (cb or {}).get('message') or u.get('message') or {}
    sender = (cb or message).get('from') or {}
    chat = message.get('chat') or {}
    with d.connect() as db:
        owner = d.get(db, 'telegram_owner')
    text = '' if cb else str(message.get('text') or '')
    if not allowed(owner, message, sender):
        text = re.sub(r'^/start (?=[0-9A-Fa-f]{8}$)', '/pair ', text)          # t.me/bot?start=CODE sends this
        if text.startswith('/pair ') and chat.get('type') == 'private' and not sender.get('is_bot'):
            with d.connect(True) as db:
                row = db.execute("SELECT * FROM pairings WHERE kind='telegram' AND expires_at>?", (time.time(),)).fetchone()
                tries = json.loads(row['data']).get('tries', 0) if row else 0
                if row and row['hash'] == sha(text[6:].strip().upper()) and tries < 5 and 'user' not in json.loads(row['data']):
                    db.execute('UPDATE pairings SET data=? WHERE hash=?', (json.dumps({'user': sender['id'], 'chat': chat['id'], 'name': str(sender.get('first_name', ''))[:40], 'username': str(sender.get('username', ''))[:40]}), row['hash']))
                    d.audit(db, 'telegram', 'pair.requested', {'user': sender['id']})
                    ok = True
                else:
                    if row:
                        db.execute('UPDATE pairings SET data=? WHERE hash=?', (json.dumps(json.loads(row['data']) | {'tries': tries + 1}), row['hash']))
                    ok = False
            if ok:
                await send(chat['id'], {'text': f"Almost done. Open DenOps → Settings → Telegram and confirm that your ID is {sender['id']}."})
                return 'pairing'
        with d.connect(True) as db:
            d.audit(db, 'telegram', 'denied', {'user': sender.get('id'), 'chat_type': chat.get('type')})
        return 'denied'                       # and stay silent: strangers learn nothing
    from . import chat as brain
    who = f"telegram:{owner['user']}"
    if cb:
        kind, _, rest = str(cb.get('data', '')).partition(':')
        note, gone = 'Done.', True
        if kind == 'ok':
            pid, _, token = rest.partition(':')
            with d.connect(True) as db:
                plan = db.execute('SELECT * FROM plans WHERE id=?', (pid,)).fetchone()
                jid, why = ops.approve(db, pid, plan['digest'] if plan else '', token, who, 'telegram')
            note = why or 'Approved.'
            if jid:
                m = await send(chat['id'], {'text': f"{plan['title']}: starting…", 'links': [{'label': 'Live timeline', 'href': '#job/' + jid}]})
                live[jid] = {'message': m['message_id'], 'chat': chat['id'], 'text': ''}
        elif kind == 'an':
            from . import projects
            qid, _, option = rest.partition(':')
            out = await projects.reply(qid, option, who, 'telegram')
            gone = not any(a.get('href', '').startswith('#plan/') for a in out['actions'])
            m = await send(chat['id'], out)
            if out.get('job'):
                live[out['job']] = {'message': m['message_id'], 'chat': chat['id'], 'text': ''}
        elif kind == 'fx':
            try:
                pid = await ops.fix(int(rest), who)
                with d.connect(True) as db:
                    plan = db.execute('SELECT * FROM plans WHERE id=?', (pid,)).fetchone()
                    # The button named one routine action on one thing, so pressing it is the approval.
                    jid = ops.approve(db, pid, plan['digest'], ops.offer(db, plan, who, 'telegram'), who, 'telegram')[0] if plan['state'] == 'proposed' and plan['risk'] == 'routine' else None
                if jid:
                    m = await send(chat['id'], {'text': f"{plan['title']}: starting…", 'links': [{'label': 'Live timeline', 'href': '#job/' + jid}]})
                    live[jid] = {'message': m['message_id'], 'chat': chat['id'], 'text': ''}
                else:
                    await send(chat['id'], brain.show_plan(pid, 'telegram', who))
            except ops.Refused as e:
                note = str(e)
        elif kind == 'no':
            with d.connect(True) as db:
                db.execute("UPDATE plans SET state='dismissed' WHERE id=? AND state='proposed'", (rest,))
                d.audit(db, who, 'plan.dismiss', {'plan': rest})
            note = 'Dismissed.'
        elif kind == 'zz':
            iid, _, hours = rest.partition(':')
            with d.connect(True) as db:
                until = time.time() + min(168, max(1, int(hours))) * 3600
                db.execute("UPDATE incidents SET snooze_until=? WHERE id=? AND state='open'", (until, int(iid)))
                d.note(db, 'incident', iid, f'Snoozed for {int(hours)} hours.')
                d.audit(db, who, 'incident.snooze', {'id': int(iid), 'hours': int(hours)})
            note = f'Snoozed for {int(hours)} hours.'
        elif kind == 'say':
            gone = rest.startswith(('cancel the project', 'next one'))
            await send(chat['id'], await brain.answer(rest, 'telegram', who))
        await call('answerCallbackQuery', callback_query_id=cb['id'], text=note[:190], show_alert=note not in ('Done.', 'Approved.', 'Dismissed.'))
        if gone:
            await call('editMessageReplyMarkup', chat_id=chat['id'], message_id=message['message_id'])
        return 'callback'
    if text:
        await call('sendChatAction', chat_id=chat['id'], action='typing')
        await send(chat['id'], await brain.answer(text[:1500], 'telegram', who))
        return 'answered'


async def progress():
    """Edit one message per job instead of sending many."""
    for jid, m in list(live.items()):
        with d.connect() as db:
            j = db.execute('SELECT j.*,p.title FROM jobs j JOIN plans p ON p.id=j.plan WHERE j.id=?', (jid,)).fetchone()
        if not j:
            live.pop(jid)
            continue
        text = f"{j['title']}: " + (ops.SAY.get(j['step'], 'Waiting') + '…' if j['state'] in ops.ACTIVE else j['state'].replace('-', ' ') + '.')
        if text != m['text']:
            m['text'] = text
            try:
                await call('editMessageText', chat_id=m['chat'], message_id=m['message'], text=text)
            except RuntimeError:
                pass
        if j['state'] not in ops.ACTIVE:
            live.pop(jid)


async def poll():
    with d.connect() as db:
        if not secret(db, 'telegram-token') or not (d.get(db, 'telegram_owner') or pending(db) is not None):
            return False
        offset = d.get(db, 'telegram_offset')
    for u in await get_updates(offset):
        with d.connect(True) as db:                       # moved on first: a crash cannot replay an approval
            d.put(db, 'telegram_offset', u['update_id'] + 1)
        try:
            await update(u)
        except Exception as e:
            with d.connect(True) as db:
                d.note(db, 'system', None, 'A Telegram message could not be handled: ' + redact(f'{type(e).__name__}: {e}')[:200], 'warning')
    return True


async def get_updates(offset):
    with d.connect() as db:
        token = secret(db, 'telegram-token')
    try:
        async with client(timeout=40) as http:
            r = (await http.post(f'https://api.telegram.org/bot{token}/getUpdates', json={'offset': offset, 'timeout': 25, 'allowed_updates': ['message', 'callback_query']})).json()
    except Exception as e:
        raise RuntimeError('Telegram could not be reached: ' + type(e).__name__) from None
    if not r.get('ok'):
        raise RuntimeError('Telegram: ' + redact(r.get('description', 'refused')))
    return r['result']
