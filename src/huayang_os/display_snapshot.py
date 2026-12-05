"""Bounded local metadata snapshot for display only, never an operation guard.

Every source connection remains under the host/container database gate. Only
the fixed metadata columns below are captured; event excerpts and the job
summary/evidence columns are omitted. Receipt, manifest and engineering JSON
can retain nested metadata required by the existing validators. These rows
remain local and ephemeral. Projection CPU work runs against a query-only
memory database after the source gate is released.
"""
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3
import time

from .knowledge_lock import shared_database_lock

MAX_ROWS = 10000
MAX_BYTES = 32 * 1024 * 1024
_META_KEYS = ('service', 'published-units:registry', 'background-maintenance:control',
              'feed-checks:research-results', 'engineering-rsi:discovery:v1',
              'engineering-rsi:requests')
_META_PREFIXES = ('execution-binding:', 'background-model:', 'source-upload:', 'background-maintenance:session:',
                  'knowledge-health:selection:', 'engineering-rsi:model-input:',
                  'engineering-rsi:analysis-ended:', 'knowledge-organization:analysis-ended:',
                  'knowledge-organization:cycle:', 'knowledge-organization:selection-ended:',
                  'knowledge-lifecycle:', 'research-absorption:ended:',
                  'saved-conclusion:analysis-ended:', 'maintenance-analysis:ended:', 'model-provider:failure:')
_META_FILTER = 'SELECT key FROM meta WHERE key IN (' + ','.join('?' for _ in _META_KEYS) + ')' + (
    ' UNION ALL SELECT key FROM meta WHERE key >= ? COLLATE BINARY AND key < ? COLLATE BINARY' * len(_META_PREFIXES)) + (
    ' UNION SELECT key FROM meta WHERE key != lower(key) AND (' + ' OR '.join('key LIKE ?' for _ in _META_PREFIXES) + ')')
_META_PARAMETERS = _META_KEYS + tuple(bound for prefix in _META_PREFIXES
                                      for bound in (prefix, prefix[:-1]+';')) + tuple(prefix+'%' for prefix in _META_PREFIXES)
_MAINTENANCE_AUDITS = """SELECT CASE WHEN json_valid(value) THEN value ELSE '{}' END AS audit
    FROM meta WHERE key>='maintenance-analysis:ended:' COLLATE BINARY
    AND key<'maintenance-analysis:ended;' COLLATE BINARY"""
_MAINTENANCE_SUPPORT_KEYS = f"""WITH scopes AS (
    SELECT json_extract(audit,'$.outcome') AS outcome, json_extract(audit,'$.proof.consumer.scope') AS scope
    FROM ({_MAINTENANCE_AUDITS})
)
SELECT 'research-native-resolution:' || scope FROM scopes WHERE outcome='unknown'
UNION ALL SELECT 'research-adoption:' || scope FROM scopes WHERE outcome='unknown'
UNION ALL SELECT 'weknora-upgrade-assessment-input:' || scope FROM scopes WHERE outcome='response_invalid'
UNION ALL SELECT 'weknora-upgrade-assessment:' || scope FROM scopes WHERE outcome='response_invalid'"""
_SPECS = (
    ('meta', ('key', 'value'), 'key IN (' + _META_FILTER + ') OR key IN (' + _MAINTENANCE_SUPPORT_KEYS + ')',
        _META_PARAMETERS),
    ('jobs', ('id', 'session', 'stage', 'current_proposal', 'created', 'updated', 'closed'), '', ()),
    ('proposals', ('id', 'job_id', 'state', 'manifest', 'result', 'created', 'updated'), '', ()),
    ('system_task_runs', ('run_id', 'task_id', 'queue_key', 'payload', 'result', 'status', 'created', 'receipt_updated', 'updated'),
        "task_id IN ('engineering-rsi','knowledge-organization') OR "
        "(task_id IN ('research-disposition','weknora-upgrade') AND run_id IN "
        f"(SELECT json_extract(audit,'$.proof.consumer.run_id') FROM ({_MAINTENANCE_AUDITS})))", ()),
    ('system_tasks', ('task_id', 'event_payload', 'active_run_id'), '', ()),
)


class DisplaySnapshotLimit(ValueError):
    pass


class DisplayConnection(sqlite3.Connection):
    """Query-only memory connection with caller-captured local display metadata."""


def capture_display_rows(db):
    """Caller must hold the source gate and one read-only transaction.

    This internal fixed projection cannot be used to evaluate write authority.
    Count and size are checked as part of the same read, before materializing
    oversized individual values in Python.
    """
    if not db.in_transaction or db.execute('PRAGMA query_only').fetchone()[0] != 1:
        raise ValueError('display_readonly_transaction_required')
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    captured = []
    total_rows = total_bytes = 0
    for table, allowed, where, parameters in _SPECS:
        if table not in tables:
            continue
        types = {row[1]:row[2] for row in db.execute('PRAGMA table_info(' + table + ')')}
        columns = [name for name in allowed if name in types]
        if not columns:
            continue
        size = '+'.join('coalesce(length(CAST(' + name + ' AS BLOB)),0)' for name in columns)
        selection = 'SELECT rowid,' + size + ' AS snapshot_bytes,' + ','.join(columns) + ' FROM ' + table
        if where:
            selection += ' WHERE ' + where
        # Avoid a full separate count/size scan on the shared mount. The
        # projection also keeps each oversize row inside SQLite.
        selected_values = ','.join('CASE WHEN snapshot_bytes<=? THEN ' + name + ' END' for name in columns)
        rows = []
        for row_id, row_bytes, *values in db.execute('SELECT rowid,snapshot_bytes,' + selected_values +
                ' FROM (' + selection + ') LIMIT ?',
                (MAX_BYTES,)*len(columns) + parameters + (MAX_ROWS-total_rows+1,)):
            total_rows += 1
            total_bytes += row_bytes
            if total_rows > MAX_ROWS or total_bytes > MAX_BYTES:
                raise DisplaySnapshotLimit('display_snapshot_limit_exceeded')
            rows.append((row_id, *values))
        captured.append((table, [(name,types[name]) for name in columns], rows))
    if 'meta' not in tables:
        raise ValueError('display_metadata_unavailable')
    return captured


@contextmanager
def readonly_display_source(path, *, lock=shared_database_lock, timeout=2):
    """Open one query-only transaction with the cross-platform source gate."""
    path = Path(path).resolve()
    with lock(path.with_suffix('.access.lock'), timeout=timeout):
        with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=2)) as source:
            source.row_factory = sqlite3.Row
            source.execute('PRAGMA query_only=ON')
            source.execute('BEGIN')
            yield source


@contextmanager
def display_snapshot(path, *, lock=shared_database_lock, capture=None):
    """Display-only fixed snapshot, with the original two-second source gate."""
    with readonly_display_source(path, lock=lock) as source:
        captured = capture_display_rows(source)
        display_metadata = capture(source) if capture is not None else None
        observed_at = time.time()
    with closing(sqlite3.connect(':memory:', factory=DisplayConnection)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA temp_store=MEMORY')
        for table, fields, rows in captured:
            # Column names are fixed above. Source affinities retain numeric
            # ordering and NULL behavior, while indexes keep exact lookups fast.
            if any(kind.upper() not in ('', 'TEXT', 'REAL', 'INTEGER', 'BLOB', 'NUMERIC') for _,kind in fields):
                raise ValueError('display_metadata_schema_unavailable')
            db.execute('CREATE TABLE ' + table + ' (' + ','.join(
                name + ' ' + kind + (' PRIMARY KEY' if offset == 0 else '')
                for offset,(name,kind) in enumerate(fields)) + ')')
            db.executemany('INSERT INTO ' + table + ' (rowid,' + ','.join(name for name,_ in fields) +
                ') VALUES (' + ','.join('?' for _ in range(len(fields)+1)) + ')', rows)
            rows.clear()
        captured.clear()
        db.commit()
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        db.display_metadata = display_metadata
        db.observed_at = observed_at
        yield db
