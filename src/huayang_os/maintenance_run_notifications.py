"""Acknowledge obsolete scheduler waits without rewriting their run results."""

import re


_REASONS = frozenset({
    'model_request_unknown_no_resend', 'saved_conclusions_require_review',
    'local_maintenance_requires_review', 'unit_processing_requires_review',
})
DISPOSITION = 'superseded_maintenance_wait_observed'


def retired_run_disposition(db, row, coverage, unit_scopes):
    """Called under the original worker/Flow/queue gates after global proof.

    A later real complete scan replaces this *wait*, not its failed execution.
    The caller retains the old queue receipt in its immutable audit; the old
    system_task_runs row, model responses and all downstream results stay put.
    """
    from .maintenance_notifications import _object, _running, _timestamp

    key, raw, status, reason, reconcile, created, updated = row
    if (not re.fullmatch(r'system:system-run-[a-f0-9]{32}', key)
            or status != 'deferred' or reconcile != 0 or reason not in _REASONS
            or unit_scopes or not _timestamp(created) or not _timestamp(updated)
            or not created <= updated < coverage['created']):
        return None
    prior = db.execute('''SELECT r.*,t.active_run_id,t.status AS task_status
        FROM system_task_runs r JOIN system_tasks t USING(task_id)
        WHERE r.queue_key=?''', (key,)).fetchone()
    payload = _object(raw)
    if (not prior or not payload or key != 'system:' + prior['run_id']
            or prior['task_id'] != 'knowledge-maintenance'
            or prior['run_id'] == coverage['run_id'] or prior['status'] != 'needs_attention'
            or prior['active_run_id'] is not None or prior['task_status'] != 'ready'
            or prior['receipt_updated'] != updated or _object(prior['payload']) != payload
            or _object(prior['result']) != {'status': status, 'reason': reason}
            or payload.get('_system_run') != {'task_id': prior['task_id'],
                'run_id': prior['run_id'], 'queue_key': key}
            or not _timestamp(prior['created']) or not _timestamp(prior['updated'])
            or not prior['created'] <= created <= updated < coverage['created']
            or not prior['created'] <= prior['updated'] < coverage['created']):
        return None
    # Scheduler observation uses the tick's start time. The exact bound queue
    # receipt may finish later in that tick; both must precede the later scan.
    # Only a full completed maintenance scan can supersede these global waits.
    result = _object(coverage['result'])
    if not result or result.get('reason') != 'maintenance_completed':
        return None
    session = payload.get('session')
    if not isinstance(session, str) or not session:
        return None
    control = db.execute('SELECT value FROM meta WHERE key=?',
                         ('background-maintenance:session:' + session,)).fetchone()
    if control and not _running(_object(control[0])):
        return None
    # No pending unpublished unit may be hidden by an old global scan receipt.
    registry = db.execute("SELECT value FROM meta WHERE key='published-units:registry'").fetchone()
    if registry:
        units = (_object(registry[0]) or {}).get('rows')
        if (not isinstance(units, dict) or any(not isinstance(unit, dict)
                or unit.get('pending') is not False or unit.get('blocked') is not False
                for unit in units.values())):
            return None
    return DISPOSITION
