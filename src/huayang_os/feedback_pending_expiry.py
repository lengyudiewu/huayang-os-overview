"""Retire bounded, never-dispatched local feedback selections."""

from contextlib import ExitStack
import json
import math
import re
import stat

from .display_snapshot import readonly_display_source
from .flow_state import DAY, canonical, fingerprint
from .knowledge_lock import writer_lock
from .locking import LockBusy
from .policy_event_retention import current_event_ids


PREFIX = 'feedback-selection-ended:v1:'
ACTIVE = 'feedback-fallback:'
CURSOR = 'feedback-selection-expiry:cursor'
REASON = 'expired_local_selection_not_sent'
_EVENT = re.compile(r'evt-[a-f0-9]{32}')
_REFERENCED_ID = re.compile(r'(?:evt|job)-([a-f0-9]{32})(?![a-zA-Z0-9])')
_ATTEMPT = re.compile(r'(?:feedback-[a-f0-9]{64}(?:-r[0-9]+)?|r[0-9]+-[a-f0-9]{64})')
_HISTORY_PREFIXES = (PREFIX, 'hook-ingress:', 'background-conclusions:retained:',
                     'background-conclusions:scan:', 'background-conclusions:page:',
                     'feedback-fallback-cursor:', 'feedback-fallback-recovery-cursor:')


def _ordinary(info):
    return not (getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or stat.S_ISLNK(info.st_mode))


def _stamp(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not _ordinary(info):
        raise ValueError('redirected feedback receipt')
    return info.st_mtime_ns, info.st_size


class FeedbackPendingExpiry:
    """Share one native identity inventory across all bounded local pages."""

    def __init__(self, state):
        self.state = state
        self.native = state.directory.parent / 'cli-worker' / 'feedback-native'
        self._native_snapshot = None

    def _native_owners(self):
        stamp = _stamp(self.native)
        if stamp is None:
            return set()
        if self._native_snapshot:
            prior, owners, provisional = self._native_snapshot
            if stamp == prior and all(_stamp(folder) == before for folder, before in provisional):
                return owners
        owners, provisional = set(), []
        for index, folder in enumerate(self.native.iterdir()):
            if index >= 20000:
                raise ValueError('feedback identity inventory exceeds bound')
            if not _ATTEMPT.fullmatch(folder.name):
                continue
            before = _stamp(folder)
            if before is None or not folder.is_dir():
                raise ValueError('unverified feedback attempt directory')
            path = folder / 'request.json'
            request_stamp = _stamp(path)
            if request_stamp is None:
                if any(_stamp(folder / receipt) is not None for receipt in (
                    'classify-started.json', 'classify-exit.json', 'classify-result.json',
                    'classify-execution.json', 'recovery.json', 'recovery-reservation.json')):
                    raise ValueError('feedback receipt with unknown event identity')
                provisional.append((folder, before))
                continue
            if request_stamp[1] > 262144 or not path.is_file():
                raise ValueError('invalid bounded feedback request')
            with path.open('rb') as stream:
                request = json.loads(stream.read(262145).decode('utf-8-sig'))
            identity = request.get('id') if isinstance(request, dict) else None
            if not isinstance(identity, str) or not _EVENT.fullmatch(identity):
                raise ValueError('feedback request lacks original event identity')
            owners.add(identity)
        if _stamp(self.native) != stamp or any(_stamp(folder) != before for folder, before in provisional):
            raise ValueError('feedback identity inventory changed during read')
        self._native_snapshot = (stamp, owners, provisional)
        return owners

    @staticmethod
    def _candidates(db, now, limit, *, after='', offset=0):
        return db.execute("SELECT marker.key,marker.value,event.id AS event_id,event.kind,event.state,event.session,event.turn,"
            "event.created,event.updated,event.excerpt='' AS empty_excerpt "
            "FROM meta marker LEFT JOIN events event ON event.id=substr(marker.key,?) "
            "WHERE marker.key>=? AND marker.key<? AND marker.key>? AND length(marker.key)=? "
            "AND CASE WHEN json_valid(marker.value) THEN json_extract(marker.value,'$.state')='pending_local' "
            "AND json_type(marker.value,'$.checked_at') IN ('integer','real') "
            "AND (SELECT count(*) FROM json_each(marker.value))=3 "
            "AND json_extract(marker.value,'$.checked_at')<? END ORDER BY marker.key LIMIT ? OFFSET ?",
            (len(ACTIVE)+1, ACTIVE + 'evt-', ACTIVE + 'evt.', after, len(ACTIVE)+36, now-7*DAY, limit+1, offset)).fetchall()

    @staticmethod
    def _dependencies(db, candidates):
        direct, scopes = set(), set()
        selected = {row['key'][len(ACTIVE)+4:] for row in candidates}
        plan_prefix = 'retained-closure:plan:evt-'
        direct.update(key[len(plan_prefix):] for key, in db.execute(
            'SELECT key FROM meta WHERE key IN (SELECT value FROM json_each(?))',
            (canonical([plan_prefix + identity for identity in sorted(selected)]),)))
        if direct == selected:
            return direct, scopes
        for row in db.execute("SELECT j.id,j.event_id,j.session,j.turn,j.closed FROM jobs j WHERE j.closed IS NULL "
                              "OR EXISTS (SELECT 1 FROM proposals p WHERE p.job_id=j.id "
                              "AND p.state NOT IN ('verified','cancelled','obsolete'))"):
            for identity in (row['id'], row['event_id'] or ''):
                direct.update(selected.intersection(_REFERENCED_ID.findall(identity)))
            if row['closed'] is None:
                scopes.add((row['session'], row['turn']))
        direct.update(row['key'][len(ACTIVE)+4:] for row in candidates
                      if (row['session'], row['turn']) in scopes)
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_tasks'").fetchone():
            direct.update(selected.intersection(event_id[4:] for event_id, in db.execute('SELECT event_id FROM system_tasks')))
        if direct == selected:
            return direct, scopes
        for query in ("SELECT data FROM methods", "SELECT evidence FROM jobs WHERE closed IS NULL",
                      "SELECT evidence FROM uses WHERE outcome IN ('unobserved','regression','unknown')"):
            for raw, in db.execute(query):
                direct.update(selected.intersection(_REFERENCED_ID.findall(raw)))
        if direct == selected:
            return direct, scopes
        # Filter known history using the existing primary-key index before
        # loading payload pages. Remaining keys may still own an original receipt.
        history = ' AND '.join('key NOT GLOB ?' for _ in _HISTORY_PREFIXES)
        original_keys = canonical([row['key'] for row in candidates])
        for key, value in db.execute('SELECT key,value FROM meta INDEXED BY sqlite_autoindex_meta_1 WHERE '
                + history + ' AND key NOT IN (SELECT value FROM json_each(?))',
                (*[prefix + '*' for prefix in _HISTORY_PREFIXES], original_keys)):
            direct.update(selected.intersection(_REFERENCED_ID.findall(key)))
            direct.update(selected.intersection(_REFERENCED_ID.findall(value)))
            if direct == selected:
                break
        return direct, scopes

    @staticmethod
    def _category(row, now, protected, scopes):
        event_id = row['key'][len(ACTIVE):]
        raw = row['value']
        marker = json.loads(raw)
        checked = marker.get('checked_at') if isinstance(marker, dict) else None
        if (not _EVENT.fullmatch(event_id) or event_id in protected or event_id[4:] in protected
                or not isinstance(marker, dict) or set(marker) != {'event_id', 'state', 'checked_at'}
                or marker['state'] != 'pending_local' or marker['event_id'] != event_id
                or type(checked) not in (int, float) or not math.isfinite(checked) or not 0 < checked < now - 7*DAY):
            return None
        if row['event_id'] is None:
            return 'missing_event'
        # Retention can remove Stop witnesses and the excerpt on different
        # schedules. An old unchanged capture with only a selection marker has
        # no classifiable input. This ends the selection, not the user turn.
        if (row['kind'] == 'UserPromptSubmit' and row['state'] == 'captured' and row['empty_excerpt'] == 1
                and (row['session'], row['turn']) not in scopes and row['session'] and row['turn']
                and type(row['created']) in (int,float) and 0 < row['created'] <= checked
                and type(row['updated']) in (int,float) and 0 < row['updated'] <= checked):
            return 'expired_fragment'
        return None

    @staticmethod
    def _renewed(db, limit, native=()):
        return db.execute("""SELECT m.key,m.value,e.id AS event_id,a.value AS audit
            FROM meta m JOIN events e ON e.id=substr(m.key,?)
            JOIN meta a ON a.key=json_extract(CASE WHEN json_valid(m.value) THEN m.value END,'$.expiry_audit')
            WHERE m.key>=? AND m.key<? AND e.kind='UserPromptSubmit'
            AND CASE WHEN json_valid(m.value) THEN json_extract(m.value,'$.state')='needs_evidence'
            AND json_extract(m.value,'$.reason')=? END
            AND json_valid(a.value)
            AND e.id NOT IN (SELECT value FROM json_each(?))
            AND ((e.state='captured' AND e.evidence_complete=1 AND trim(e.excerpt)<>'')
                OR (e.state='work' AND EXISTS (SELECT 1 FROM jobs j WHERE j.event_id=e.id
                    AND j.closed IS NULL AND j.summary<>'' AND j.current_proposal IS NULL
                    AND j.stage IN ('awaiting_analysis','needs_evidence'))))
            ORDER BY m.key LIMIT ?""", (len(ACTIVE)+1, ACTIVE+'evt-', ACTIVE+'evt.', REASON, canonical(sorted(native)), limit)).fetchall()

    @staticmethod
    def _reopen(db, renewed, native):
        count = 0
        for row in renewed:
            event_id = row['event_id']
            terminal, audit = json.loads(row['value']), json.loads(row['audit'])
            if (event_id in native or not isinstance(audit, dict) or audit.get('schema_version') != 1
                    or audit.get('event_id') != event_id or audit.get('reason') != REASON
                    or audit.get('outcome') != 'ended_without_classification' or audit.get('disposition') != 'expired_fragment'
                    or terminal.get('event_id') != event_id or terminal.get('checked_at') != audit.get('ended_at')
                    or not isinstance(audit.get('original_marker'), str)
                    or fingerprint(audit['original_marker']) != audit.get('original_sha256')
                    or terminal.get('expiry_audit') != PREFIX + event_id + ':' + str(audit.get('original_sha256'))):
                continue
            count += db.execute('DELETE FROM meta WHERE key=? AND value=?', (row['key'], row['value'])).rowcount
        return count

    def _page(self, db, native, now, limit, *, after='', offset=0):
        rows = self._candidates(db, now, limit, after=after, offset=offset)
        protected = native | current_event_ids(self.state.directory, now)
        candidates = [row for row in rows[:limit] if self._category(row, now, protected, set())]
        dependencies, scopes = self._dependencies(db, candidates) if candidates else (set(), set())
        protected |= dependencies
        choices = [(row, self._category(row, now, protected, scopes)) for row in rows[:limit]]
        return choices, len(rows) > limit

    @staticmethod
    def _summary(choices, more):
        return {'examined': len(choices), 'missing_event': sum(kind == 'missing_event' for _,kind in choices),
                'expired_fragment': sum(kind == 'expired_fragment' for _,kind in choices), 'has_more': more}

    def preview(self, *, offset=0, limit=100):
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('invalid read-only feedback page')
        native = self._native_owners()
        with readonly_display_source(self.state.path) as db:
            choices, more = self._page(db, native, self.state.clock(), limit, offset=offset)
        return self._summary(choices, more)

    def apply(self, *, limit=100, authorization_event_id=None):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('invalid feedback expiry batch size')
        now = self.state.clock()
        with self.state.db() as db:
            after = self._cursor(db)
            candidates = self._candidates(db, now, limit, after=after)[:limit]
            renewed = self._renewed(db, limit)
        if not candidates and not after and not renewed:
            return self._summary([], False) | {'closed': 0, 'reopened': 0}
        native = self._native_owners() if candidates or renewed else set()
        with ExitStack() as locks:
            owned = set()
            for row in candidates:
                event_id = row['key'][len(ACTIVE):]
                if not _EVENT.fullmatch(event_id) or event_id in native:
                    continue
                lock = self.state.directory/'feedback-fallback'/('event-' + fingerprint(event_id) + '.lock')
                try:
                    locks.enter_context(writer_lock(lock))
                    owned.add(row['key'])
                except (LockBusy, OSError):
                    continue
            with self.state.db() as db:
                db.execute('BEGIN IMMEDIATE')
                if db.execute("SELECT 1 FROM meta WHERE key='library-maintenance'").fetchone():
                    return {'closed': 0, 'has_more': False}
                if authorization_event_id is not None:
                    from .engineering_rsi import _running
                    if not _running(db, authorization_event_id):
                        return {'closed': 0, 'has_more': False}
                if self._cursor(db) != after:
                    return {'closed': 0, 'has_more': True}
                reopened = self._reopen(db, self._renewed(db, limit, native), native) if renewed else 0
                choices, more = self._page(db, native, now, limit, after=after)
                closed = 0
                for row, category in choices:
                    if category is None:
                        continue
                    if row['key'] not in owned:
                        more = True
                        continue
                    self._close(db, row, category, row['key'][len(ACTIVE):], now)
                    closed += 1
                tail = choices[-1][0]['key'] if more and choices else ''
                if tail != after:
                    db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', (CURSOR, canonical(tail)))
        return self._summary(choices, more or reopened >= limit) | {'closed': closed, 'reopened': reopened}

    @staticmethod
    def _cursor(db):
        value = db.execute('SELECT value FROM meta WHERE key=?', (CURSOR,)).fetchone()
        return json.loads(value[0]) if value else ''

    @staticmethod
    def _close(db, row, category, event_id, now):
        raw = row['value']
        digest = fingerprint(raw)
        audit_key = PREFIX + event_id + ':' + digest
        audit = {'schema_version': 1, 'event_id': event_id, 'outcome': 'ended_without_classification',
                 'disposition': category, 'reason': REASON, 'ended_at': now,
                 'original_marker': raw, 'original_sha256': digest}
        db.execute('INSERT OR IGNORE INTO meta VALUES (?,?)', (audit_key, canonical(audit)))
        if category == 'missing_event':
            db.execute('DELETE FROM meta WHERE key=? AND value=?', (row['key'], raw))
        else:
            terminal = {'event_id': event_id, 'state': 'needs_evidence', 'checked_at': now,
                        'reason': REASON, 'expiry_audit': audit_key}
            db.execute('UPDATE meta SET value=? WHERE key=? AND value=?', (canonical(terminal), row['key'], raw))
