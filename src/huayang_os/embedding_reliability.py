"""Atomic, bounded embedding admission; no provider retries or payload storage."""
import asyncio
from contextlib import contextmanager
import hashlib
import math
from pathlib import Path
import sqlite3
import time
from uuid import uuid4

EMBEDDING_CALLS=frozenset(('embedding','aembedding','embeddings'))
LEASE_FIELD='huayang_embedding_lease'
REQUEST_FIELD='huayang_embedding_request'


class GateError(Exception):
    def __init__(self, code, status=429):
        self.code=code;self.status=status
        super().__init__('嵌入请求被安全门槛停止：'+code)


def token_upper_bound(value):
    # UTF-8 byte count bounds byte-tokenizer text tokens conservatively; token
    # ID inputs are counted directly. No input or model names enter the ledger.
    if isinstance(value,str):return max(1,len(value.encode('utf8')))
    if not isinstance(value,list) or not value:raise GateError('invalid_embedding_input',400)
    if all(type(x) is int and x>=0 for x in value):return len(value)
    if all(isinstance(x,str) for x in value):return sum(token_upper_bound(x) for x in value)
    if all(isinstance(x,list) and x and all(type(t) is int and t>=0 for t in x) for x in value):return sum(map(len,value))
    raise GateError('invalid_embedding_input',400)


def actual_policy(auth, model):
    def get(name):return auth.get(name) if isinstance(auth,dict) else getattr(auth,name,None)
    key=get('api_key')
    if not isinstance(key,str) or not key or get('blocked') is True:raise GateError('embedding_identity_unavailable',503)
    policy={}
    for field,output,ceiling in (('rpm_limit','rpm',12),('tpm_limit','tpm',120000),('max_parallel_requests','parallel',4)):
        value=get(field)
        if type(value) is not int or value<=0:raise GateError('embedding_limits_unavailable',503)
        policy[output]=min(value,ceiling)
    for field,out in (('rpm_limit_per_model','rpm'),('tpm_limit_per_model','tpm')):
        values=get(field)
        if values is not None:
            if not isinstance(values,dict):raise GateError('embedding_limits_unavailable',503)
            value=values.get(model)
            if value is not None:
                if type(value) is not int or value<=0:raise GateError('embedding_limits_unavailable',503)
                policy[out]=min(policy[out],value)
    return hashlib.sha256(key.encode()).hexdigest(),policy


class EmbeddingGate:
    def __init__(self,path,*,now=time.time,sleep=asyncio.sleep):
        self.path=Path(path)
        if not self.path.is_absolute():raise GateError('embedding_state_unavailable',503)
        self.now=now;self.sleep=sleep
        try:
            self.path.parent.mkdir(parents=True,exist_ok=True)
            with self._db() as db:
                db.execute('CREATE TABLE IF NOT EXISTS scopes (scope TEXT PRIMARY KEY, code TEXT, status INTEGER, opened REAL)')
                db.execute('CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, scope TEXT, at REAL, tokens INTEGER)')
                db.execute('CREATE INDEX IF NOT EXISTS events_scope ON events(scope,at)')
                db.execute('CREATE TABLE IF NOT EXISTS leases (id TEXT PRIMARY KEY, scope TEXT, expires REAL)')
                columns={row[1] for row in db.execute('PRAGMA table_info(leases)')}
                if 'request_id' not in columns:db.execute('ALTER TABLE leases ADD COLUMN request_id TEXT')
                if 'claimed' not in columns:db.execute('ALTER TABLE leases ADD COLUMN claimed INTEGER NOT NULL DEFAULT 0')
                db.execute('CREATE TABLE IF NOT EXISTS clock (id INTEGER PRIMARY KEY, at REAL)')
        except (OSError,sqlite3.Error):raise GateError('embedding_state_unavailable',503) from None

    @contextmanager
    def _db(self):
        db=None
        try:
            db=sqlite3.connect(self.path,timeout=.2)
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        except (sqlite3.Error,OSError):
            if db:db.rollback()
            raise GateError('embedding_state_unavailable',503) from None
        finally:
            if db:db.close()

    def _try_acquire(self,scope,tokens,policy,request_id):
        now=self.now()
        if not math.isfinite(now):raise GateError('clock_unavailable',503)
        with self._db() as db:
            previous=db.execute('SELECT at FROM clock WHERE id=1').fetchone()
            if previous and now<previous[0]:raise GateError('clock_rollback',503)
            db.execute('INSERT INTO clock VALUES (1,?) ON CONFLICT(id) DO UPDATE SET at=excluded.at',(now,))
            blocked=db.execute('SELECT code,status FROM scopes WHERE scope=?',(scope,)).fetchone()
            if blocked:raise GateError(blocked[0],blocked[1])
            db.execute('DELETE FROM events WHERE at<=?',(now-60,))
            db.execute('DELETE FROM leases WHERE expires<=?',(now,))
            count,total,earliest=db.execute('SELECT COUNT(*),COALESCE(SUM(tokens),0),MIN(at) FROM events WHERE scope=?',(scope,)).fetchone()
            active=db.execute('SELECT COUNT(*) FROM leases WHERE scope=?',(scope,)).fetchone()[0]
            if count>=policy['rpm'] or total+tokens>policy['tpm']:
                return None,max(.001,earliest+60-now),'window'
            if active>=policy['parallel']:return None,.05,'parallel'
            lease=uuid4().hex
            db.execute('INSERT INTO events VALUES (?,?,?,?)',(lease,scope,now,tokens))
            db.execute('INSERT INTO leases(id,scope,expires,request_id,claimed) VALUES (?,?,?,?,0)',(lease,scope,now+120,request_id))
            return lease,0,None

    async def acquire(self,scope,tokens,policy,*,max_wait=10,request_id=None):
        if (not isinstance(scope,str) or len(scope)!=64 or any(c not in '0123456789abcdef' for c in scope)
                or type(tokens) is not int or tokens<=0
                or not isinstance(policy,dict) or set(policy)!={'rpm','tpm','parallel'}
                or any(type(policy[k]) is not int or not 0<policy[k]<=v for k,v in (('rpm',12),('tpm',120000),('parallel',4)))
                or type(max_wait) not in (int,float) or not math.isfinite(max_wait) or not 0<=max_wait<=10):
            raise GateError('invalid_embedding_policy',503)
        if tokens>policy['tpm']:raise GateError('request_exceeds_token_window',429)
        request_id=request_id or uuid4().hex
        if not isinstance(request_id,str) or not request_id:raise GateError('invalid_embedding_request',503)
        started=self.now()
        while True:
            lease,wait,reason=self._try_acquire(scope,tokens,policy,request_id)
            if lease:return lease
            remaining=max_wait-(self.now()-started)
            if remaining<=0 or (reason=='window' and wait>remaining):raise GateError('window_exceeds_wait',429)
            await self.sleep(min(wait,remaining))

    def claim(self,lease,scope,request_id):
        # Each admission permits exactly one deployment, never a retry/fallback.
        with self._db() as db:
            changed=db.execute('UPDATE leases SET claimed=1 WHERE id=? AND scope=? AND request_id=? '
                'AND expires>? AND claimed=0',(lease,scope,request_id,self.now())).rowcount
            if changed!=1:raise GateError('embedding_admission_invalid',503)

    async def release(self,lease,*,request_id=None):
        with self._db() as db:
            if request_id is None:db.execute('DELETE FROM leases WHERE id=?',(lease,))
            else:db.execute('DELETE FROM leases WHERE id=? AND request_id=?',(lease,request_id))

    async def fail(self,lease,*,status=None,code=None,request_id=None):
        permanent=code=='AllocationQuota.FreeTierOnly' or status in (401,403)
        with self._db() as db:
            row=db.execute('SELECT scope FROM leases WHERE id=? AND expires>? '
                'AND (? IS NULL OR request_id=?)',(lease,self.now(),request_id,request_id)).fetchone()
            if row and permanent:
                safe_code=code if code=='AllocationQuota.FreeTierOnly' else 'provider_auth_rejected'
                safe_status=400 if code=='AllocationQuota.FreeTierOnly' else status
                db.execute('INSERT OR IGNORE INTO scopes VALUES (?,?,?,?)',(row[0],safe_code,safe_status,self.now()))
            if row:db.execute('DELETE FROM leases WHERE id=?',(lease,))

    def reset(self,scope):
        # Caller must authorize this explicitly. Reset never clears usage/leases
        # and never sends a paid half-open test request.
        if not isinstance(scope,str) or len(scope)!=64:raise GateError('invalid_embedding_identity',400)
        with self._db() as db:db.execute('DELETE FROM scopes WHERE scope=?',(scope,))
