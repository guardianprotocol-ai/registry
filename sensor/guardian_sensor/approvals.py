"""Host-owned, single-use approvals for a dedicated structured tool gateway.

The database and caller context are trusted inputs, never agent arguments.
No Kubernetes credentials are issued here. See docs/DELEGATED_APPROVALS.md.
"""
import hashlib
import json
import math
import sqlite3
import stat
import time
import uuid
import os
from contextlib import closing


def fingerprint(subject, agent, audience, tool, arguments, *, user_requests=False):
    if not all(isinstance(v, str) and v for v in (subject, agent, audience, tool)):
        raise ValueError('trusted identity and tool are required')
    if not isinstance(arguments, dict):
        raise ValueError('arguments must be an object')
    # The two uses must never redeem each other's grants, even in the same DB.
    domain = 'user-request-v1' if user_requests else 1
    body = json.dumps([domain, subject, agent, audience, tool, arguments],
                      sort_keys=True, separators=(',', ':'), allow_nan=False)
    return hashlib.sha256(body.encode()).hexdigest()


class ApprovalStore:
    def __init__(self, path, *, user_requests=False):
        # Existing database only: a typo must not silently create an empty policy.
        from pathlib import Path
        self.uri = Path(path).resolve().as_uri() + '?mode=rw'
        self.user_requests = user_requests

    @staticmethod
    def initialize(path):
        # Never follow or overwrite an existing file; owner-only from creation.
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript('''
                CREATE TABLE approvals (
                    id TEXT PRIMARY KEY, digest TEXT NOT NULL,
                    approver TEXT NOT NULL, expires REAL NOT NULL,
                    consumed REAL, revoked INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE audit (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    approval_id TEXT NOT NULL, digest TEXT NOT NULL,
                    event TEXT NOT NULL, timestamp REAL NOT NULL);
            ''')

    def grant(self, subject, agent, audience, tool, arguments, approver, expires):
        digest = fingerprint(subject, agent, audience, tool, arguments,
                             user_requests=self.user_requests)
        if not isinstance(approver, str) or not approver:
            raise ValueError('authenticated approver required')
        if self.user_requests and approver != subject:
            raise ValueError('the requesting user must confirm the action')
        if not math.isfinite(expires) or expires <= time.time():
            raise ValueError('approval must expire in the future')
        aid = str(uuid.uuid4())
        with closing(sqlite3.connect(self.uri, uri=True)) as db, db:
            db.execute('INSERT INTO approvals(id,digest,approver,expires) VALUES(?,?,?,?)',
                       (aid, digest, approver, expires))
            db.execute('INSERT INTO audit(approval_id,digest,event,timestamp) VALUES(?,?,?,?)',
                       (aid, digest, 'granted', time.time()))
        return aid

    def revoke(self, aid):
        with closing(sqlite3.connect(self.uri, uri=True)) as db, db:
            db.execute('UPDATE approvals SET revoked=1 WHERE id=?', (aid,))
            db.execute("INSERT INTO audit(approval_id,digest,event,timestamp) "
                       "SELECT id,digest,'revoked',? FROM approvals WHERE id=?", (time.time(), aid))

    def consume(self, aid, subject, agent, audience, tool, arguments):
        digest = fingerprint(subject, agent, audience, tool, arguments,
                             user_requests=self.user_requests)
        with closing(sqlite3.connect(self.uri, uri=True, timeout=5)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            now = time.time()
            updated = db.execute('UPDATE approvals SET consumed=? WHERE id=? AND digest=? '
                                 'AND expires>? AND consumed IS NULL AND revoked=0',
                                 (now, aid, digest, now)).rowcount
            # Authorization and the durable audit receipt commit together.
            db.execute('INSERT INTO audit(approval_id,digest,event,timestamp) VALUES(?,?,?,?)',
                       (aid, digest, 'consumed' if updated else 'denied', now))
        return updated == 1


def request_pattern(args):
    """Only two context-dependent rules accept an exact original request."""
    if not isinstance(args, dict) or len(args) != 1:
        return None
    key, value = next(iter(args.items()))
    if isinstance(value, str) and value:
        return {'url': 'GP-0001', 'command': 'GP-0005'}.get(key)
    return None


def exact_request(msg):
    # Extra fields could affect execution without being bound to the grant.
    if (set(msg) != {'jsonrpc', 'id', 'method', 'params'} or msg['jsonrpc'] != '2.0' or
            type(msg['id']) not in (str, int) or msg['method'] != 'tools/call' or
            not isinstance(msg['params'], dict) or set(msg['params']) != {'name', 'arguments'}):
        return None
    return request_pattern(msg['params']['arguments'])


def confirmed_request(policy, msg, hits):
    """Only a host grant can establish who requested this exact, single action."""
    if (not isinstance(policy, dict) or
            set(policy) != {'database', 'approval_id', 'subject', 'agent', 'audience'} or
            not all(isinstance(value, str) and value for value in policy.values()) or
            not os.path.isabs(policy['database'])):
        return False
    pattern = exact_request(msg)
    if not pattern:
        return False
    args = msg['params']['arguments']
    try:
        # Consume on first exact use even if clean, or blocked for another reason.
        spent = ApprovalStore(policy['database'], user_requests=True).consume(
            policy['approval_id'], policy['subject'], policy['agent'], policy['audience'],
            msg['params']['name'], args)
    except (OSError, ValueError, sqlite3.Error):
        return False
    return spent and hits == [pattern]


def spend_task(path, job, earliest, expires, clock):
    """One receipt per host job, shared by all local processes and restarts."""
    try:
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except FileExistsError:
            mode = os.lstat(path).st_mode
            if not stat.S_ISREG(mode) or mode & 0o077:
                return False
        with closing(sqlite3.connect(path)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            now = clock()
            if not earliest <= now < expires:
                return False
            db.execute('CREATE TABLE IF NOT EXISTS task_uses '
                       '(job TEXT PRIMARY KEY, consumed REAL NOT NULL)')
            spent = db.execute('INSERT OR IGNORE INTO task_uses VALUES (?, ?)',
                               (job, now)).rowcount
        return spent == 1
    except (OSError, ValueError, sqlite3.Error):
        return False
