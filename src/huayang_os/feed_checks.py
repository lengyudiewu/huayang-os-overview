"""Foreground-only shared daily observation receipts; no network or sync work.

Success records a caller-confirmed fixed cloud observation, never successful
knowledge consumption. Short leases fence concurrent callers across sessions;
no lock remains held while the caller uses its authorized connector.
"""
from datetime import datetime, timedelta, timezone
import json
import math
import re
from uuid import uuid4

from .flow_state import FlowError, canonical, redact
from .locking import file_lock, LockBusy


KEY = 'feed-checks:research-results'
BEIJING = timezone(timedelta(hours=8), name='Asia/Shanghai')


class FeedChecks:
    def __init__(self, state, *, clock=None, lease_seconds=120):
        if type(lease_seconds) not in (int, float) or not math.isfinite(lease_seconds) or not 1 <= lease_seconds <= 3600:
            raise FlowError('目录检查租约须为1至3600秒')
        self.state = state
        self.clock = clock if clock is not None else state.clock
        self.lease_seconds = lease_seconds

    @staticmethod
    def _session(session):
        if not isinstance(session, str) or not session.strip() or len(session) > 200:
            raise FlowError('目录检查需要真实非空会话ID')

    @staticmethod
    def _load(db):
        row = db.execute('SELECT value FROM meta WHERE key=?', (KEY,)).fetchone()
        return json.loads(row[0]) if row else {}

    @staticmethod
    def _save(db, value):
        db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                   (KEY, canonical(value)))

    def _view(self, value, now):
        day = datetime.fromtimestamp(now, BEIJING).date().isoformat()
        result = {'day': day, 'timezone': 'Asia/Shanghai', 'network_performed': False,
                  'model_calls': 0, 'success': value.get('success')}
        if value.get('success', {}).get('checked_day') == day:
            result['decision'] = 'already_checked_today'
        elif value.get('lease', {}).get('expires_at', 0) > now:
            result.update(decision='in_progress', expires_at=value['lease']['expires_at'])
        else:
            result['decision'] = 'check_required'
        return result

    def status(self, session):
        self._session(session)
        with self.state.db() as db:
            return self._view(self._load(db), self.clock())

    def claim(self, session):
        self._session(session)
        try:
            with file_lock(self.state.directory/'writer.lock'), self.state.db() as db:
                db.execute('BEGIN IMMEDIATE')
                now = self.clock()
                value = self._load(db)
                result = self._view(value, now)
                if result['decision'] != 'check_required':
                    return result
                lease = {'session': session, 'nonce': uuid4().hex,
                         'claimed_at': now, 'expires_at': now+self.lease_seconds}
                value['lease'] = lease
                self._save(db, value)
                return dict(result, decision='claimed', nonce=lease['nonce'], expires_at=lease['expires_at'])
        except (LockBusy, PermissionError) as error:
            # An unrelated writer is also a reason to defer, never to race it.
            return {'decision': 'in_progress', 'reason': 'writer_busy' if isinstance(error, LockBusy) else 'writer_unavailable', 'network_performed': False,
                    'model_calls': 0, 'day': datetime.fromtimestamp(self.clock(), BEIJING).date().isoformat(),
                    'timezone': 'Asia/Shanghai'}

    @staticmethod
    def _owner(value, session, nonce, now):
        lease = value.get('lease', {})
        if (not isinstance(nonce, str) or not nonce or lease.get('session') != session or
                lease.get('nonce') != nonce or lease.get('expires_at', 0) <= now):
            raise FlowError('目录检查租约已过期或不属于当前调用；不得提交旧结果')

    def complete(self, session, nonce, commit, catalog_sha256, *, validator=None):
        self._session(session)
        if not isinstance(commit, str) or not re.fullmatch('[0-9a-f]{40}', commit):
            raise FlowError('目录检查完成需要固定40位commit')
        if not isinstance(catalog_sha256, str) or not re.fullmatch('[0-9a-f]{64}', catalog_sha256):
            raise FlowError('目录检查完成需要64位catalog摘要')
        if validator is not None and not callable(validator):
            raise FlowError('目录检查内部校验器无效')
        with file_lock(self.state.directory/'writer.lock'), self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            now = self.clock()
            value = self._load(db)
            self._owner(value, session, nonce, now)
            if validator is not None:
                validator(db, dict(value['lease']))
                now = self.clock()
                self._owner(value, session, nonce, now)
            value['success'] = {'checked_day': datetime.fromtimestamp(now, BEIJING).date().isoformat(),
                                'checked_at': now, 'commit': commit, 'catalog_sha256': catalog_sha256}
            value.pop('lease', None)
            value.pop('last_failure', None)
            self._save(db, value)
            return dict(self._view(value, now), decision='completed')

    def fail(self, session, nonce, reason):
        self._session(session)
        if not isinstance(reason, str) or not reason.strip():
            raise FlowError('目录检查失败需要简短原因')
        with file_lock(self.state.directory/'writer.lock'), self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            now = self.clock()
            value = self._load(db)
            self._owner(value, session, nonce, now)
            value.pop('lease', None)
            value['last_failure'] = {'failed_at': now, 'reason': redact(reason)[:512]}
            self._save(db, value)
            return dict(self._view(value, now), decision='failed')
