import contextlib
import hashlib
import json
import sqlite3
import time
from . import config as c

SCHEMA = '''
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, set_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS collectors (
 name TEXT PRIMARY KEY, last_try REAL, last_ok REAL, error TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT 'pending',
 interval REAL NOT NULL DEFAULT 60, assets INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS assets (
 id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, parent TEXT, source TEXT NOT NULL,
 state TEXT NOT NULL DEFAULT 'unknown', reason TEXT NOT NULL DEFAULT '', attrs TEXT NOT NULL DEFAULT '{}',
 observed_at REAL, first_seen REAL NOT NULL, state_since REAL NOT NULL, gone_at REAL, ignored INTEGER NOT NULL DEFAULT 0,
 status TEXT NOT NULL DEFAULT 'unknown', status_reason TEXT NOT NULL DEFAULT '', status_since REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS assets_parent ON assets(parent);
CREATE TABLE IF NOT EXISTS probes (
 id TEXT PRIMARY KEY, asset TEXT NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL, expect TEXT NOT NULL DEFAULT '{}',
 origin TEXT NOT NULL DEFAULT 'auto', enabled INTEGER NOT NULL DEFAULT 1, ok INTEGER, detail TEXT NOT NULL DEFAULT '',
 latency_ms REAL, checked_at REAL, ok_at REAL, fails INTEGER NOT NULL DEFAULT 0, passes INTEGER NOT NULL DEFAULT 0, ever_ok INTEGER NOT NULL DEFAULT 0,
 data TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS probes_asset ON probes(asset);
CREATE TABLE IF NOT EXISTS incidents (
 id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, asset TEXT, title TEXT NOT NULL, severity TEXT NOT NULL,
 state TEXT NOT NULL DEFAULT 'open', cause TEXT NOT NULL DEFAULT '', evidence TEXT NOT NULL DEFAULT '[]', affected TEXT NOT NULL DEFAULT '[]',
 fix TEXT NOT NULL DEFAULT '{}', opened_at REAL NOT NULL, updated_at REAL NOT NULL, resolved_at REAL, snooze_until REAL,
 clear_count INTEGER NOT NULL DEFAULT 0, episode INTEGER NOT NULL DEFAULT 1, episode_at REAL NOT NULL DEFAULT 0, changes INTEGER NOT NULL DEFAULT 0, changed_at REAL NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS incident_open ON incidents(key) WHERE state='open';
CREATE TABLE IF NOT EXISTS pending_faults (key TEXT PRIMARY KEY, first_at REAL NOT NULL, count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS timeline (
 id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, kind TEXT NOT NULL, ref TEXT, level TEXT NOT NULL DEFAULT 'info', message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS timeline_ref ON timeline(kind,ref);
CREATE TABLE IF NOT EXISTS repos (
 name TEXT PRIMARY KEY, private INTEGER NOT NULL, archived INTEGER NOT NULL DEFAULT 0, fork INTEGER NOT NULL DEFAULT 0, default_branch TEXT NOT NULL, pushed_at TEXT,
 head TEXT, release TEXT, data TEXT NOT NULL DEFAULT '{}', checked_at REAL, error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS runs (
 id INTEGER PRIMARY KEY, repo TEXT NOT NULL, workflow TEXT, branch TEXT, sha TEXT, event TEXT, status TEXT, conclusion TEXT,
 created_at TEXT, updated_at TEXT, url TEXT, title TEXT
);
CREATE INDEX IF NOT EXISTS runs_repo ON runs(repo,created_at DESC);
CREATE INDEX IF NOT EXISTS runs_sha ON runs(sha);
CREATE TABLE IF NOT EXISTS links (
 asset TEXT PRIMARY KEY, repo TEXT, ref TEXT, mode TEXT NOT NULL DEFAULT 'track', origin TEXT NOT NULL DEFAULT 'auto', trace TEXT NOT NULL DEFAULT '{}', checked_at REAL
);
CREATE TABLE IF NOT EXISTS plans (
 id TEXT PRIMARY KEY, digest TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, service TEXT NOT NULL, title TEXT NOT NULL,
 body TEXT NOT NULL, risk TEXT NOT NULL, origin TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'proposed', created_at REAL NOT NULL, expires_at REAL NOT NULL, incident INTEGER
);
CREATE TABLE IF NOT EXISTS approvals (
 id TEXT PRIMARY KEY, plan TEXT NOT NULL, digest TEXT NOT NULL, target TEXT NOT NULL, owner TEXT NOT NULL, token_hash TEXT NOT NULL,
 expires_at REAL NOT NULL, used_at REAL, channel TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
 id TEXT PRIMARY KEY, plan TEXT NOT NULL, lock TEXT NOT NULL, state TEXT NOT NULL, step TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0,
 not_before REAL NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '', data TEXT NOT NULL DEFAULT '{}', authority TEXT NOT NULL, created_at REAL NOT NULL, started_at REAL, finished_at REAL
);
CREATE UNIQUE INDEX IF NOT EXISTS job_plan ON jobs(plan);
CREATE TABLE IF NOT EXISTS services (
 id TEXT PRIMARY KEY, target TEXT NOT NULL, name TEXT NOT NULL, good_plan TEXT, current_plan TEXT, probe TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '{}', installed_at REAL, removed_at REAL
);
CREATE TABLE IF NOT EXISTS audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
 id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT UNIQUE NOT NULL, channel TEXT NOT NULL, body TEXT NOT NULL, created_at REAL NOT NULL,
 sent_at REAL, attempts INTEGER NOT NULL DEFAULT 0, next_at REAL NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS devices (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, token_hash TEXT NOT NULL, confirm_hash TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, seen_at REAL, elevated_until REAL NOT NULL DEFAULT 0, csrf TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, push TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS pairings (hash TEXT PRIMARY KEY, kind TEXT NOT NULL, expires_at REAL NOT NULL, data TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS login_attempts (address TEXT PRIMARY KEY, attempts INTEGER NOT NULL, since REAL NOT NULL);
CREATE TABLE IF NOT EXISTS windows (id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL, start REAL NOT NULL, end REAL NOT NULL, reason TEXT NOT NULL, origin TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS chat (id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, channel TEXT NOT NULL, role TEXT NOT NULL, text TEXT NOT NULL, links TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS diagnoses (incident INTEGER PRIMARY KEY, at REAL NOT NULL, text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS projects (
 id TEXT PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'active', hour INTEGER NOT NULL DEFAULT 9, data TEXT NOT NULL DEFAULT '{}', actor TEXT NOT NULL, created_at REAL NOT NULL, next_at REAL
);
CREATE TABLE IF NOT EXISTS questions (
 id TEXT PRIMARY KEY, project TEXT NOT NULL, text TEXT NOT NULL, options TEXT NOT NULL, data TEXT NOT NULL DEFAULT '{}', state TEXT NOT NULL DEFAULT 'open', answer TEXT NOT NULL DEFAULT '', asked_at REAL NOT NULL, answered_at REAL
);
CREATE INDEX IF NOT EXISTS questions_open ON questions(state,asked_at);
'''


@contextlib.contextmanager
def connect(write=False):
    db = sqlite3.connect(str(c.DB), timeout=30, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA busy_timeout=30000')
    db.execute('PRAGMA synchronous=NORMAL')
    db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
    try:
        yield db
        db.execute('COMMIT')
    except BaseException:
        db.execute('ROLLBACK')
        raise
    finally:
        db.close()


def init():
    c.DATA.mkdir(parents=True, exist_ok=True)
    raw = sqlite3.connect(str(c.DB))
    raw.execute('PRAGMA journal_mode=WAL')
    raw.executescript(SCHEMA)
    raw.close()


DEFAULTS = {
    'automation': True,            # False = global stop
    'theme': 'studio',
    'digest': False, 'digest_hour': 8,
    'quiet': True,
    'telegram_owner': None,        # {"user": int, "chat": int, "name": str}
    'telegram_offset': 0,
    'ai_enabled': True,
    'heartbeat_url': '',
    'policies': {},                # target id -> policy
    'limits': {'max_installs': 6, 'memory_mb': 1024, 'cpus': 2.0, 'ports': [18000, 18999]},
    'parked': {},                  # asset id -> when DenOps turned it off for you, and which containers were running
    'sleep': None,                 # RackPilot's last known schedule
}


def get(db, key):
    row = db.execute('SELECT value FROM settings WHERE key=?', (key,)).fetchone()
    return json.loads(row[0]) if row else DEFAULTS.get(key)


def put(db, key, value):
    db.execute('INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (key, json.dumps(value)))


def note(db, kind, ref, message, level='info', at=None):
    db.execute('INSERT INTO timeline(at,kind,ref,level,message) VALUES(?,?,?,?,?)', (at or time.time(), kind, None if ref is None else str(ref), level, message))


def audit(db, actor, action, detail):
    """Append-only and hash-chained, so a removed or edited row is detectable."""
    from .security import redact
    at = time.time()
    text = redact(json.dumps(detail, sort_keys=True, default=str))
    row = db.execute('SELECT hash FROM audit ORDER BY id DESC LIMIT 1').fetchone()
    prev = row[0] if row else ''
    digest = hashlib.sha256('|'.join([prev, repr(at), actor, action, text]).encode()).hexdigest()
    db.execute('INSERT INTO audit(at,actor,action,detail,prev,hash) VALUES(?,?,?,?,?,?)', (at, actor, action, text, prev, digest))


def audit_intact(db):
    prev = ''
    for r in db.execute('SELECT * FROM audit ORDER BY id'):
        if r['prev'] != prev or r['hash'] != hashlib.sha256('|'.join([prev, repr(r['at']), r['actor'], r['action'], r['detail']]).encode()).hexdigest():
            return False
        prev = r['hash']
    return True
