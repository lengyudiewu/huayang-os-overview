"""Finish redundant local wake receipts after a proved maintenance scan."""

import hashlib
import json
import math
import re
import sqlite3
import time
from contextlib import ExitStack

from .background_conclusions import SCOPED_MAINTENANCE_COMPLETE
from .background_model import ended_invalid_selection, input_hash
from .background_model_receipts import (
    ReadOnlyReceiptSnapshot, is_ended_consumer, legacy_closure_is_valid,
)
from .flow_state import DAY, fingerprint, canonical
from .knowledge_lock import shared_database_lock, writer_lock
from .locking import LockBusy, is_sqlite_busy
from .maintenance_run_notifications import retired_run_disposition
from .turn_completion import ended_turn_sql


_TASK = 'knowledge-maintenance'
_COVERED = 'maintenance_notification_covered'
_ORPHAN = 'orphan_notification_ended_no_dispatch'
_ORPHAN_LIFECYCLE = 'orphan_lifecycle_notification_observed_no_dispatch'
_EXPIRED_ORPHAN = 'expired_orphan_notification_observed_no_dispatch'
_UNAVAILABLE_ORPHAN = 'unavailable_event_notification_observed_no_dispatch'
_PRUNED = 'pruned_no_capture_notification_covered'
_WAITING_BOUNDARY = 'waiting_boundary_notification_observed'
_SCOPED_COVERED = 'independent_maintenance_notification_covered'
_CLOSED_JOB = 'closed_job_notification_observed'
_LATER_LOCAL_CLOSE = 'later_local_feedback_job_close_observed'
_NO_PUBLIC_INPUT = 'no_public_input_notification_observed'
_EXPIRED_FEEDBACK = 'expired_feedback_notification_observed'
_FINAL_NATIVE_FEEDBACK = 'final_native_feedback_notification_observed'
_RETAINED_SCAN = 'maintenance_scan_completed_retained_items'
_IDLE_RESCAN_DELAY = 15
_EVENT_KINDS = {'UserPromptSubmit', 'SessionStart', 'Stop', 'PostToolUse', 'Interrupt', 'SessionEnd'}
_FEEDBACK_FINISHED = {'no_capture', 'private', 'superseded', 'knowledge_ready', 'maintenance_complete'}
_FEEDBACK_IDLE = _FEEDBACK_FINISHED | {'uncertain', 'needs_evidence', 'rejected', 'invalid', 'pending_local'}
_CANDIDATES = ("status IN ('pending','deferred','failed') AND (task_key GLOB 'evt-*' "
               "OR task_key GLOB 'backfill:evt-*' OR task_key GLOB 'system:system-run-*')")
_FIELDS = 'task_key,payload,status,reason,reconcile,created,updated'


def _unique_keys(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError('duplicate JSON keys')
    return value


def _object(raw):
    try:
        value = json.loads(raw, object_pairs_hook=_unique_keys)
    except (TypeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _meta(db, key):
    row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
    return _object(row[0]) if row else None


def _running(control):
    return control is not None and not (control.get('enabled') is False
        or control.get('paused') is True or control.get('cancelled') is True
        or control.get('status') in ('paused', 'cancelled', 'disabled', 'stopped'))


def _timestamp(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def _coverage(db, queue_db):
    # Both the persisted run and its original execution queue must agree.
    # Earlier system runs need not be replayed to prove a later complete scan.
    runs = db.execute("SELECT r.*,t.event_id FROM system_task_runs r JOIN system_tasks t USING(task_id) "
        "WHERE r.task_id=? AND r.status='completed' AND "
        "json_extract(CASE WHEN json_valid(r.result) THEN r.result END,'$.reason') IN (?,?,?) "
        "ORDER BY r.created DESC,r.rowid DESC LIMIT 20",
        (_TASK, 'maintenance_completed', _RETAINED_SCAN, SCOPED_MAINTENANCE_COMPLETE))
    for run in runs:
        result = _object(run['result'])
        payload = _object(run['payload'])
        if (not result or not payload or result.get('status') != 'completed'
                or result.get('reason') not in ('maintenance_completed', _RETAINED_SCAN, SCOPED_MAINTENANCE_COMPLETE)
                or not _timestamp(run['created']) or not _timestamp(run['updated']) or run['updated'] < run['created']
                or not re.fullmatch(r'system-run-[a-f0-9]{32}', run['run_id'])
                or run['queue_key'] != 'system:' + run['run_id']
                or payload.get('event_id') != run['event_id']
                or payload.get('_system_run') != {'task_id': _TASK, 'run_id': run['run_id'],
                                                   'queue_key': run['queue_key']}):
            continue
        event = db.execute('SELECT session,turn,kind,created FROM events WHERE id=?', (run['event_id'],)).fetchone()
        if (not event or event['kind'] != 'UserPromptSubmit' or not _timestamp(event['created'])
                or event['created'] > run['created']
                or any(event[field] != payload.get(field) for field in ('session', 'turn', 'kind'))):
            continue
        receipt = queue_db.execute('SELECT payload,status,reason,created,updated,reconcile FROM background_tasks '
            'WHERE task_key=?', (run['queue_key'],)).fetchone()
        if (not receipt or _object(receipt[0]) != payload or receipt[1:3] != ('completed', result['reason'])
                or not _timestamp(receipt[3]) or not _timestamp(receipt[4])
                or not run['created'] <= receipt[3] <= receipt[4]):
            continue
        if result['reason'] == SCOPED_MAINTENANCE_COMPLETE and receipt[5] != 0:
            continue
        if result['reason'] == _RETAINED_SCAN:
            audit = _meta(db, 'background-conclusions:scan:' + run['run_id'])
            intent = _meta(db, 'knowledge-maintenance:retained-scan-recovery:' + run['run_id']) or {}
            fingerprint = intent.get('fingerprint')
            items = result.get('items')
            if (not audit or audit.get('mode') != 'original_retained_scan_summary'
                    or audit.get('eligible_pending') is not False or audit.get('items') != items
                    or not isinstance(items, list) or not items
                    or any(not isinstance(item, dict) or item.get('status') != 'retained' for item in items)
                    or not isinstance(fingerprint, str) or not re.fullmatch(r'[a-f0-9]{64}', fingerprint)
                    or run['gate_fingerprint'] != 'retained-scan:' + fingerprint
                    or intent.get('queue_key') != run['queue_key'] or intent.get('payload_sha256') != input_hash(payload)):
                continue
        return run
    return None


def _global_clear(db, state):
    if (db.execute('SELECT 1 FROM jobs WHERE closed IS NULL LIMIT 1').fetchone()
            or db.execute("SELECT 1 FROM proposals WHERE state IN "
                "('submit_intent','submission_unknown','submitted','tags_pending') LIMIT 1").fetchone()
            or db.execute("SELECT 1 FROM meta WHERE key='library-maintenance'").fetchone()):
        return False
    for row in db.execute("SELECT value FROM meta WHERE key LIKE 'source-upload:%'"):
        if (_object(row[0]) or {}).get('state') not in ('verified', 'consumed', 'not_sent'):
            return False
    journal_path = state.directory / 'records' / 'journal.json'
    try:
        if (journal_path.is_symlink() or journal_path.parent.is_symlink()
                or not journal_path.resolve().is_relative_to(state.directory)):
            return False
        if journal_path.exists():
            if journal_path.stat().st_size > 16777216:
                return False
            journal = _object(journal_path.read_text(encoding='utf8')) or {}
            if (journal.get('schema_version') != 1 or not isinstance(journal.get('records'), dict)
                    or any(not isinstance(record, dict) or record.get('state') not in ('submitted', 'ready', 'not_sent')
                           for record in journal['records'].values())):
                return False
            submitted = [(identity, record) for identity, record in journal['records'].items()
                         if record['state'] == 'submitted']
            if submitted:
                registered = {row[0]: tuple(row)[1:] for row in db.execute(
                    'SELECT identity,kb,document,content_hash FROM identities WHERE document IS NOT NULL')}
                if any(registered.get(identity) != (record.get('knowledge_base_id'), record.get('knowledge_id'),
                        record.get('request_hash')) for identity, record in submitted):
                    return False
    except OSError:
        return False
    now = state.clock()
    for key, raw in db.execute("SELECT key,value FROM meta WHERE key LIKE 'background-model:%'"):
        receipt = _object(raw)
        if (not receipt or (receipt.get('state') not in ('completed', 'not_sent')
                and not legacy_closure_is_valid(db, key, receipt, now=now)
                and not is_ended_consumer(db, key, receipt, now=now)
                and not ended_invalid_selection(db, key, receipt, now=now))):
            return False
    return True


def _notice_payload(row):
    key, raw, *_ = row
    payload = _object(raw)
    if (not payload or set(payload) != {'id','event_id','session','turn','kind'}
            or not isinstance(payload['event_id'], str) or not re.fullmatch(r'evt-[a-f0-9]{32}', payload['event_id'])
            or payload['id'] != payload['event_id'] or key not in (payload['id'], 'backfill:' + payload['id'])
            or not isinstance(payload['kind'], str) or payload['kind'] not in _EVENT_KINDS
            or not isinstance(payload['session'], str) or not 0 < len(payload['session']) <= 200
            or not isinstance(payload['turn'], str) or len(payload['turn']) > 200
            or (payload['kind'] == 'UserPromptSubmit' and not payload['turn'])):
        return None
    return payload


def _plan_finished(plan, payload):
    spec = plan.get('spec')
    results = plan.get('results')
    if (not isinstance(spec, dict) or not isinstance(results, dict)
            or plan.get('plan_id') != input_hash(spec)
            or spec.get('event') != {field: payload[field] for field in ('id','session','turn','kind')}):
        return False
    items = spec.get('items')
    return isinstance(items, list) and bool(items) and all(isinstance(item, dict)
        and isinstance(item.get('job_id'), str) and isinstance(results.get(item['job_id']), dict)
        and results[item['job_id']].get('status') == 'completed' for item in items)


def _no_orphan_relationship(db, event_id):
    job_id = 'job-' + event_id[4:]
    if (db.execute('SELECT 1 FROM jobs WHERE event_id=? OR id=? LIMIT 1', (event_id, job_id)).fetchone()
            or db.execute('SELECT 1 FROM proposals WHERE job_id=? LIMIT 1', (job_id,)).fetchone()
            or db.execute("SELECT 1 FROM meta WHERE key LIKE 'source-upload:%' "
                "AND (json_extract(value,'$.job_id')=? OR json_extract(value,'$.event_id')=?) LIMIT 1",
                (job_id, event_id)).fetchone()
            or db.execute('SELECT 1 FROM system_tasks WHERE event_id=? LIMIT 1', (event_id,)).fetchone()):
        return False
    for token in (event_id, job_id):
        if (db.proposal_contains(token) or db.source_upload_contains(token)
                or db.execute("SELECT 1 FROM meta WHERE key='published-units:registry' AND instr(value,?)>0",
                              (token,)).fetchone()
                or db.execute("SELECT 1 FROM meta WHERE (key LIKE 'background-model:%' OR "
                    "key LIKE 'background-model-attempt:%' OR key LIKE 'execution-binding:%') "
                    'AND (instr(key,?)>0 OR instr(value,?)>0) LIMIT 1', (token, token)).fetchone()):
            return False
    return True


def _feedback_identity(payload, feedback, run):
    return (feedback is not None and feedback.get('event_id') == payload['event_id']
            and _timestamp(feedback.get('checked_at')) and feedback['checked_at'] < run['created']
            and 'maintenance_request' not in feedback and 'task_id' not in feedback)


def _feedback_input(payload, feedback):
    if not isinstance(feedback.get('input_hash'), str) or not re.fullmatch(r'[a-f0-9]{64}', feedback['input_hash']):
        return False
    request = feedback.get('saved_request')
    return request is None or (isinstance(request, dict) and request.get('id') == payload['event_id']
        and request.get('input_hash') == feedback['input_hash']
        and all(request.get(field) == payload[field] for field in ('session', 'turn'))
        and input_hash({key: value for key, value in request.items() if key != 'input_hash'}) == feedback['input_hash'])


def _feedback_no_capture(payload, feedback, run):
    return (_feedback_identity(payload, feedback, run) and feedback.get('state') == 'no_capture'
            and _feedback_input(payload, feedback))


def _feedback_refusal(payload, feedback, run):
    if not _feedback_identity(payload, feedback, run):
        return False
    reason = feedback.get('reason')
    if feedback.get('state') == 'needs_evidence':
        return (reason in ('complete_redacted_fragment_required', 'complete_redacted_saved_material_required')
                and set(feedback) == {'event_id', 'checked_at', 'state', 'reason'})
    return (feedback.get('state') == 'invalid' and reason == 'native_cli_result_rejected'
            and _feedback_input(payload, feedback))


def _pruned_no_capture(db, payload, feedback, run):
    if not _feedback_no_capture(payload, feedback, run):
        return False
    ingress = _meta(db, 'hook-ingress:' + payload['event_id'])
    if (not ingress or set(ingress) != {'input_hash', 'sequence', 'receipt_id'}
            or not isinstance(ingress['input_hash'], str) or not re.fullmatch(r'[a-f0-9]{64}', ingress['input_hash'])
            or type(ingress['sequence']) is not int or not 0 < ingress['sequence'] < 10**20):
        return False
    session_hash = hashlib.sha256(payload['session'].encode('utf8')).hexdigest()[:32]
    return ingress['receipt_id'] == f"hki-{session_hash}-{ingress['sequence']:020d}"


def _expired_feedback_ended(db, event, payload, feedback, run):
    if (not feedback or feedback.get('event_id') != payload['event_id'] or event['state'] != 'captured'
            or event['empty_excerpt'] != 1 or event['evidence_complete'] != 1):
        return False
    from .feedback_expired_closure import PREFIX, STATES, audit_valid
    if feedback.get('state') not in STATES:
        return False
    audit = _meta(db, PREFIX + payload['event_id'])
    return (audit_valid(audit, feedback, run['created']) and audit['proof']['event_updated'] == event['updated']
            and bool(db.execute('SELECT ' + ended_turn_sql('?', '?'),
                (payload['session'], payload['turn'])).fetchone()[0]))


def _orphan_disposition(db, row, payload, run, pending_feedback_scopes):
    event_id, session, turn = (payload[k] for k in ('event_id', 'session', 'turn'))
    if (not _timestamp(row[5]) or row[5] >= run['created']
            or db.execute('SELECT 1 FROM meta WHERE key=?', ('hook-ingress:' + event_id,)).fetchone()):
        return None
    if payload['kind'] == 'UserPromptSubmit':
        enabled = db.execute("SELECT value FROM meta WHERE key='feedback-fallback-enabled-created'").fetchone()
        try:
            boundary = json.loads(enabled[0]) if enabled else None
        except (TypeError, ValueError):
            return None
        # The durable enablement record adds a conservative time boundary.
        # Queue age alone does not establish why an event is missing.
        if not _timestamp(boundary) or row[5] >= min(boundary, run['created'] - 30 * DAY):
            return None
        disposition = _EXPIRED_ORPHAN
    else:
        disposition = _ORPHAN_LIFECYCLE
    if turn and (
            _active_feedback_in_turn(db, session, turn, pending_feedback_scopes)
            or db.execute('SELECT 1 FROM jobs WHERE session=? AND turn=? LIMIT 1', (session, turn)).fetchone()
    ):
        return None
    return disposition if _no_orphan_relationship(db, event_id) else None


def _active_feedback_in_turn(db, session, turn, pending_feedback_scopes):
    return (session, turn) in pending_feedback_scopes or bool(db.execute(
        "SELECT 1 FROM events e JOIN meta m ON m.key='feedback-fallback:'||e.id "
        "WHERE e.session=? AND e.turn=? AND (CASE WHEN json_valid(m.value) THEN "
        "COALESCE(json_extract(m.value,'$.state') IN ('no_capture','private','uncertain',"
        "'needs_evidence','rejected','invalid','superseded','knowledge_ready',"
        "'maintenance_complete','pending_local'),0) ELSE 0 END)=0 LIMIT 1", (session, turn)).fetchone())


def _pending_feedback_scopes(db):
    # An older saved request can retain its exact scope after the event row
    # has expired. Collect the remaining active scopes once per sweep page.
    rows = db.execute("SELECT value FROM meta WHERE key LIKE 'feedback-fallback:evt-%' "
                      "AND CASE WHEN json_valid(value) THEN json_type(value,'$.saved_request')='object' "
                      "AND COALESCE(json_extract(value,'$.state') IN ('no_capture','private','uncertain',"
                      "'needs_evidence','rejected','invalid','superseded','knowledge_ready',"
                      "'maintenance_complete','pending_local'),0)=0 ELSE 0 END")
    scopes = set()
    for row in rows:
        request = (_object(row[0]) or {}).get('saved_request')
        if isinstance(request, dict) and all(isinstance(request.get(field), str) for field in ('session', 'turn')):
            scopes.add((request['session'], request['turn']))
    return scopes


def _feedback_gate_idle(root, event_id):
    if root is None:
        return False
    return _path_absent(root / ('event-' + fingerprint(event_id) + '.lock.exclusive'))


def _path_absent(path):
    from .cli_executor import real_path
    try:
        if any(part.is_symlink() for part in (path, *path.parents)):
            return False
        real_path(path).lstat()
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        pass
    return False


def _no_hook_identity(fallback_root, payload):
    if fallback_root is None:
        return False
    from .hook_inbox import _root
    try:
        folder = _root(fallback_root.parent) / fingerprint(payload['session'])[:32]
    except (ValueError, OSError):
        return False
    return _path_absent(folder / '.identities' / (payload['event_id'] + '.json'))


def _unavailable_orphan(db, row, payload, run, scopes, fallback_root):
    event_id, session, turn = (payload[k] for k in ('event_id', 'session', 'turn'))
    return (row[0] == event_id and payload['kind'] == 'UserPromptSubmit'
            and _timestamp(row[5]) and row[5] < run['created']
            and not db.execute('SELECT 1 FROM meta WHERE key=?', ('hook-ingress:' + event_id,)).fetchone()
            and not db.execute('SELECT 1 FROM jobs WHERE session=? AND turn=? LIMIT 1', (session, turn)).fetchone()
            and not _active_feedback_in_turn(db, session, turn, scopes)
            and _no_hook_identity(fallback_root, payload) and _feedback_gate_idle(fallback_root, event_id)
            and _no_orphan_relationship(db, event_id))


def _confirmed_obsolete(db, proposal_id, job_id, result):
    proof = result.get('confirmed_no_effect')
    original = result.get('original_proposal')
    if (not isinstance(proof, dict) or not isinstance(original, dict)
            or proof.get('kind') != 'confirmed_no_durable_create_effect'
            or type(proof.get('schema_version')) is not int or proof['schema_version'] != 1
            or proof.get('proposal_id') != proposal_id or original.get('id') != proposal_id
            or original.get('job_id') != job_id or original.get('state') != 'submission_unknown'
            or original.get('decision') != 'create' or type(result.get('remote_writes')) is not int
            or result['remote_writes'] != 0 or input_hash(original) != proof.get('proposal_hash')
            or not isinstance(proof.get('evidence_id'), str) or not 0 < len(proof['evidence_id']) <= 200):
        return False
    unsigned = {key: value for key, value in proof.items() if key != 'proof_hash'}
    audit = _meta(db, 'confirmed-no-effect-evidence:' + proof['evidence_id'])
    return (proof.get('proof_hash') == input_hash(unsigned) and audit is not None
            and type(audit.get('schema_version')) is int and audit['schema_version'] == 1
            and isinstance(audit.get('observations'), dict) and bool(audit['observations'])
            and audit.get('attestation') == {key: value for key, value in unsigned.items() if key != 'audit_sha256'}
            and proof.get('audit_sha256') == input_hash(audit))


def _closed_jobs(db, payload, closed_before):
    event_id, session, turn = (payload[k] for k in ('event_id', 'session', 'turn'))
    jobs = db.execute('SELECT id,event_id,session,turn,stage,created,closed,current_proposal FROM jobs '
        'WHERE event_id=? OR id=? OR (session=? AND turn=?) LIMIT 101',
        (event_id, 'job-' + event_id[4:], session, turn)).fetchall()
    if not 0 < len(jobs) <= 100:
        return None
    terminal = {}
    for job in jobs:
        owner = job['event_id']
        # Flow cleanup detaches old closed jobs from their expired user events.
        # A missing lifecycle notice can still use the original same-turn row.
        if (job['session'] != session or job['turn'] != turn
                or (owner is None and payload['kind'] == 'UserPromptSubmit')
                or (owner is not None and (not isinstance(owner, str) or not re.fullmatch(r'evt-[a-f0-9]{32}', owner)))
                or (job['id'] == 'job-' + event_id[4:] and job['event_id'] != event_id)
                or not _timestamp(job['created']) or not _timestamp(job['closed'])
                or not job['created'] <= job['closed'] < closed_before):
            return None
        proposals = db.execute('SELECT id,state,updated,result FROM proposals WHERE job_id=? LIMIT 101',
                               (job['id'],)).fetchall()
        if len(proposals) > 100:
            return None
        verified = None
        ids = []
        for proposal in proposals:
            result = _object(proposal['result'])
            if not _timestamp(proposal['updated']) or not job['created'] <= proposal['updated'] <= job['closed']:
                return None
            if (proposal['state'] == 'cancelled' and result == {} or proposal['state'] == 'obsolete' and result
                    and proposal['id'] != job['current_proposal']
                    and _confirmed_obsolete(db, proposal['id'], job['id'], result)):
                ids.append(proposal['id'])
                continue
            if (proposal['id'] != job['current_proposal'] or proposal['state'] != 'verified' or not result
                    or not all(isinstance(result.get(field), str) and result[field]
                               for field in ('document_id', 'version', 'content_hash'))
                    or not re.fullmatch(r'[a-f0-9]{64}', result['content_hash'])):
                return None
            verified = result
            ids.append(proposal['id'])
        if (job['stage'] == 'verified' and verified is None
                or job['stage'] == 'no_capture' and (verified is not None or job['current_proposal'] not in (None, *ids))
                or job['stage'] not in ('verified', 'no_capture')):
            return None
        terminal[job['id']] = (job['event_id'], job['current_proposal'], verified, ids)
    return terminal


def _closed_job_owner_clear(db, owner, fallback_root, *, proven_native_failure=False):
    if (not _feedback_gate_idle(fallback_root, owner)
            or db.execute('SELECT 1 FROM system_tasks WHERE event_id=? LIMIT 1', (owner,)).fetchone()):
        return False
    original = db.execute('SELECT value FROM meta WHERE key=?', ('feedback-fallback:' + owner,)).fetchone()
    if not original:
        return True
    feedback = _object(original[0]) or {}
    return (feedback.get('event_id') == owner and (feedback.get('state') in _FEEDBACK_FINISHED
            or proven_native_failure and feedback.get('state') == 'invalid')
            and 'maintenance_request' not in feedback and 'task_id' not in feedback)


def _closed_job_references_clear(db, payload, terminal, fallback_root, *, proven_failure_owner=None):
    event_id = payload['event_id']
    owners = {event_id, *(value[0] for value in terminal.values() if value[0] is not None)}
    owners.update('evt-' + job_id[4:] for job_id, value in terminal.items()
                  if value[0] is None and re.fullmatch(r'job-[a-f0-9]{32}', job_id))
    proposal_ids = {pid for value in terminal.values() for pid in value[3]}
    tokens = (*owners, *terminal)
    registry = db.execute("SELECT value FROM meta WHERE key='published-units:registry'").fetchone()
    if registry and any(token in registry[0] for token in tokens):
        units = (_object(registry[0]) or {}).get('rows')
        if not isinstance(units, dict):
            return False
        for unit in units.values():
            if not any(token in json.dumps(unit, ensure_ascii=False) for token in tokens):
                continue
            prepared = unit.get('prepared') if isinstance(unit, dict) else None
            binding = unit.get('binding') if isinstance(unit, dict) else None
            if not isinstance(prepared, dict) or not isinstance(binding, dict):
                return False
            job = terminal.get(prepared.get('job_id'))
            prepared_owner = prepared.get('event_id')
            if (not job or not job[2] or unit.get('pending') is not False or unit.get('blocked') is not False
                    or not isinstance(prepared_owner, str) or not re.fullmatch(r'evt-[a-f0-9]{32}', prepared_owner)
                    or job[0] not in (None, prepared_owner)
                    or (prepared.get('session'), prepared.get('turn')) != (payload['session'], payload['turn'])
                    or binding.get('proposal_id') != job[1]
                    or prepared.get('content_hash') != job[2]['content_hash']
                    or any(binding.get(field) != job[2][field] for field in ('document_id', 'version', 'content_hash'))):
                return False
            owners.add(prepared_owner)
    if not all(_closed_job_owner_clear(db, owner, fallback_root,
                                     proven_native_failure=owner == proven_failure_owner) for owner in owners):
        return False
    for token in (*owners, *terminal):
        if (db.source_upload_contains(token) or db.execute("SELECT 1 FROM meta WHERE (key LIKE 'background-model:%' "
                "OR key LIKE 'background-model-attempt:%' OR key LIKE 'execution-binding:%') "
                'AND (instr(key,?)>0 OR instr(value,?)>0) LIMIT 1', (token, token)).fetchone()):
            return False
        if db.proposal_contains(token) and any(row[0] not in proposal_ids for row in db.execute(
                'SELECT id FROM proposals WHERE instr(manifest,?)>0 OR instr(result,?)>0', (token, token))):
            return False
    return True


def _final_native_feedback(db, native_root, event, payload, feedback, run):
    if (native_root is None or event['state'] not in ('captured', 'work')
            or not _feedback_identity(payload, feedback, run)
            or set(feedback) != {'event_id', 'checked_at', 'input_hash', 'reason', 'state'}
            or not _feedback_input(payload, feedback)):
        return False
    verdict = feedback['state'], feedback['reason']
    if verdict not in (('invalid', 'native_cli_original_receipt_required'),
                       ('invalid', 'native_cli_exited_unsuccessfully'),
                       ('uncertain', 'uncertain_material_local_only')):
        return False
    if event['state'] == 'work' and verdict[0] != 'invalid':
        return False
    session, turn = payload['session'], payload['turn']
    if not db.execute('SELECT ' + ended_turn_sql('?', '?'), (session, turn)).fetchone()[0]:
        return False
    from .cli_executor import real_path
    from .cli_output import strict_result
    from .cli_worker import validate_native_receipts
    from .feedback_cli import FeedbackCLI, SCHEMA
    from .feedback_expired_closure import _read
    from .feedback_fallback import FeedbackFallback
    from .flow_state import FlowError

    event_id, expected = payload['event_id'], feedback['input_hash']
    try:
        folder = real_path(native_root / ('feedback-' + input_hash([event_id, expected])))
        gate = folder / 'classify.lock.exclusive'
        if gate.exists() or gate.is_symlink():
            return False
        request = _read(folder / 'request.json')
        if (not request or 'saved_material' in request or request.get('id') != event_id
                or request.get('input_hash') != expected or request.get('session') != session
                or request.get('turn') != turn):
            return False
        FeedbackCLI._validate(request)
        if event['empty_excerpt'] != 1 and not db.execute(
                'SELECT 1 FROM events WHERE id=? AND excerpt=?', (event_id, request['excerpt'])).fetchone():
            return False
        started = _read(folder / 'classify-started.json')
        exited = _read(folder / 'classify-exit.json')
        if (not started or not exited or started.get('state') != 'send_intent'
                or started.get('input_hash') != expected or exited.get('input_hash') != expected
                or type(exited.get('exit_code')) is not int
                or ('pid' in started and started['pid'] != exited.get('pid'))):
            return False
        real_path(folder / 'classify-execution.json')
        reader = FeedbackCLI.__new__(FeedbackCLI)
        execution = reader._execution_record(folder, request)
        validate_native_receipts(execution['binding'], execution['execution_binding'], (started, exited))
        output = folder / 'classify-result.json'
        if output.is_symlink():
            return False
        output = real_path(output)
        if verdict[0] == 'invalid':
            return exited['exit_code'] != 0 and (
                not output.exists() or (output.is_file() and output.stat().st_size == 0))
        if exited['exit_code'] != 0 or not 0 < output.stat().st_size <= 16384:
            return False
        decision = FeedbackFallback._decision(strict_result(output.read_bytes(), SCHEMA, limit=16384))
        return decision['decision'] == 'uncertain'
    except (FlowError, OSError, ValueError, KeyError, TypeError):
        return False


def _closed_native_feedback_job(db, payload, feedback, run, fallback_root, *, later_local_close_at=None):
    from .conclusion_contract import material_fingerprint

    event_id = payload['event_id']
    job_id = 'job-' + event_id[4:]
    closed_before = run['created'] if later_local_close_at is None else later_local_close_at
    terminal = _closed_jobs(db, payload, closed_before)
    if not terminal or job_id not in terminal or terminal[job_id][:3] != (event_id, None, None):
        return False
    job = db.execute('SELECT stage,closed,reason,summary,evidence FROM jobs WHERE id=?', (job_id,)).fetchone()
    decision = _meta(db, 'conclusion-consumption:' + job_id)
    if (not job or job['stage'] != 'no_capture' or job['closed'] < feedback['checked_at']
            or (later_local_close_at is not None and job['closed'] <= run['created'])
            or not decision or decision.get('event_id') != event_id
            or decision.get('decision') not in ('no_capture', 'skill_saved')
            or not job['reason'] or decision.get('reason') != job['reason']):
        return False
    try:
        if decision.get('material_sha256') != material_fingerprint(job):
            return False
    except (ValueError, TypeError):
        return False
    return _closed_job_references_clear(db, payload, terminal, fallback_root, proven_failure_owner=event_id)


def _pending_unit_scopes(db):
    row = db.execute("SELECT value FROM meta WHERE key='published-units:registry'").fetchone()
    if not row:
        return set()
    units = (_object(row[0]) or {}).get('rows')
    if not isinstance(units, dict) or len(units) > 2000:
        return None
    scopes = set()
    for unit in units.values():
        if not isinstance(unit, dict):
            return None
        prepared = unit.get('prepared')
        if unit.get('pending') is True and prepared is not None:
            if not isinstance(prepared, dict) or not all(isinstance(prepared.get(field), str)
                    for field in ('event_id', 'session', 'turn')):
                return None
            scopes.add((prepared['event_id'], prepared['session'], prepared['turn']))
    return scopes


def _disposition(db, row, run, unit_scopes, *, native_root=None, fallback_root=None, pending_feedback_scopes=None,
                 later_local_close_at=None):
    if row[0].startswith('system:'):
        return retired_run_disposition(db, row, run, unit_scopes)
    payload = _notice_payload(row)
    if not payload:
        return None
    event_id = payload['event_id']
    if any(event_id == owner or (payload['session'], payload['turn']) == (session, turn)
           for owner, session, turn in unit_scopes):
        return None
    origin = db.execute('SELECT value FROM meta WHERE key=?',
        ('background-maintenance:session:' + payload['session'],)).fetchone()
    if origin and not _running(_object(origin[0])):
        return None
    plan = db.execute('SELECT value FROM meta WHERE key=?', ('retained-closure:plan:' + event_id,)).fetchone()
    saved_feedback = db.execute('SELECT value FROM meta WHERE key=?', ('feedback-fallback:' + event_id,)).fetchone()
    feedback = _object(saved_feedback[0]) if saved_feedback else None
    if plan and not _plan_finished(_object(plan[0]) or {}, payload) or saved_feedback and not feedback:
        return None
    event = db.execute("SELECT session,turn,kind,created,updated,state,evidence_complete,excerpt='' AS empty_excerpt "
                       'FROM events WHERE id=?', (event_id,)).fetchone()
    if later_local_close_at is not None:
        # The real run establishes historical coverage of the original notice
        # and classifier receipt. Only the later local job is observed now.
        if (not event or event['state'] != 'work' or payload['kind'] != 'UserPromptSubmit' or row[0] != event_id
                or plan or not _timestamp(row[5]) or not row[5] < run['created'] < later_local_close_at
                or not _timestamp(event['created']) or event['created'] >= run['created']
                or any(event[field] != payload[field] for field in ('session','turn','kind'))
                or not _feedback_identity(payload, feedback, run) or feedback['checked_at'] < event['created']
                or not _final_native_feedback(db, native_root, event, payload, feedback, run)):
            return None
        return _LATER_LOCAL_CLOSE if _closed_native_feedback_job(db, payload, feedback, run, fallback_root,
                                                               later_local_close_at=later_local_close_at) else None
    if not event:
        if payload['kind'] == 'UserPromptSubmit' and not plan:
            if not saved_feedback and row[2:4] == ('failed', 'maintenance_event_identity_mismatch'):
                return _ORPHAN if _no_orphan_relationship(db, event_id) else None
            if _pruned_no_capture(db, payload, feedback, run):
                return _PRUNED if _no_orphan_relationship(db, event_id) else None
        if not plan and not saved_feedback:
            scopes = _pending_feedback_scopes(db) if pending_feedback_scopes is None else pending_feedback_scopes
            orphan = _orphan_disposition(db, row, payload, run, scopes)
            if orphan:
                return orphan
            if _unavailable_orphan(db, row, payload, run, scopes, fallback_root):
                return _UNAVAILABLE_ORPHAN
            if (row[0] == event_id and payload['kind'] in ('Stop', 'PostToolUse') and payload['turn']
                    and _timestamp(row[5]) and row[5] < run['created']
                    and not db.execute('SELECT 1 FROM meta WHERE key=?', ('hook-ingress:' + event_id,)).fetchone()
                    and not _active_feedback_in_turn(db, payload['session'], payload['turn'], scopes)
                    and _no_orphan_relationship(db, event_id)):
                jobs = _closed_jobs(db, payload, run['created'])
                if jobs and _closed_job_references_clear(db, payload, jobs, fallback_root):
                    return _CLOSED_JOB
        return None
    if (not _timestamp(event['created']) or event['created'] >= run['created']
            or any(event[field] != payload[field] for field in ('session','turn','kind'))):
        return None
    if payload['kind'] == 'UserPromptSubmit':
        if feedback and (not _timestamp(feedback.get('checked_at')) or feedback['checked_at'] < event['created']):
            return None
        if _feedback_no_capture(payload, feedback, run):
            return _COVERED
        if not plan and _expired_feedback_ended(db, event, payload, feedback, run):
            return _EXPIRED_FEEDBACK if _no_orphan_relationship(db, event_id) else None
        if not plan and _feedback_refusal(payload, feedback, run):
            return _NO_PUBLIC_INPUT if _no_orphan_relationship(db, event_id) else None
        if not plan and _final_native_feedback(db, native_root, event, payload, feedback, run):
            if event['state'] == 'captured':
                return _FINAL_NATIVE_FEEDBACK if _no_orphan_relationship(db, event_id) else None
            if row[0] == event_id and _closed_native_feedback_job(db, payload, feedback, run, fallback_root):
                return _CLOSED_JOB
        if (not plan and event['state'] == 'captured' and _feedback_identity(payload, feedback, run)
                and feedback.get('state') == 'pending_local' and set(feedback) == {'event_id', 'checked_at', 'state'}):
            if (not db.execute('SELECT ' + ended_turn_sql('?', '?'),
                    (payload['session'], payload['turn'])).fetchone()[0] and _no_orphan_relationship(db, event_id)):
                return _WAITING_BOUNDARY
        if row[0] == event_id and not plan and not saved_feedback and event['state'] == 'captured':
            session, turn = payload['session'], payload['turn']
            scopes = _pending_feedback_scopes(db) if pending_feedback_scopes is None else pending_feedback_scopes
            if not _active_feedback_in_turn(db, session, turn, scopes):
                ended = db.execute('SELECT ' + ended_turn_sql('?', '?'), (session, turn)).fetchone()[0]
                if (not ended and not db.execute('SELECT 1 FROM jobs WHERE session=? AND turn=? LIMIT 1',
                        (session, turn)).fetchone() and _feedback_gate_idle(fallback_root, event_id)
                        and _no_orphan_relationship(db, event_id)):
                    return _WAITING_BOUNDARY
                if event['empty_excerpt'] == 1:
                    jobs = _closed_jobs(db, payload, run['created'])
                    if (jobs and any(job[0] == event_id and job[2] for job in jobs.values())
                            and _closed_job_references_clear(db, payload, jobs, fallback_root)):
                        return _CLOSED_JOB
        if (event['state'] in ('casual', 'no_capture') and (not feedback
                or (feedback.get('state') in _FEEDBACK_FINISHED and feedback.get('state') != 'no_capture'
                    and _feedback_identity(payload, feedback, run)))):
            return _COVERED
    if feedback and (feedback.get('state') not in _FEEDBACK_FINISHED
            or feedback.get('event_id') != event_id or feedback.get('state') == 'no_capture'):
        return None
    if payload['kind'] in ('UserPromptSubmit', 'PostToolUse'):
        if (not payload['turn'] or not db.execute('SELECT ' + ended_turn_sql('?', '?'),
                    (payload['session'], payload['turn'])).fetchone()[0]):
            return None
    if payload['kind'] == 'UserPromptSubmit' and event['state'] == 'captured' and not feedback:
        return None
    return _COVERED


def _finish(queue_db, row, disposition, run, now):
    # The original payload and reconcile marker stay in their original row.
    changed = queue_db.execute("UPDATE background_tasks SET status='completed',reason=?,updated=? "
        "WHERE task_key=? AND payload=? AND status=? AND reason=? AND reconcile=? AND created=? AND updated=?",
        (disposition, now, *row)).rowcount
    if changed:
        key, payload, status, reason, reconcile, created, updated = row
        queue_db.execute('INSERT INTO maintenance_notification_receipts VALUES (?,?,?,?,?,?,?,?,?,?)',
            (key, hashlib.sha256(payload.encode('utf8')).hexdigest(), status, reason, reconcile,
             created, updated, run['run_id'], disposition, now))
    return changed


def _independent_disposition(db, row, run, unit_scopes, receipt_owners, receipt_turns,
                            feedback_scopes, *, native_root, fallback_root, later_local_close_at=None):
    """A technical notice may end when its own work and receipt scopes are clear."""
    payload = _notice_payload(row)
    if (not payload or row[0] != payload['event_id'] or row[4] != 0
            or row[2] not in ('pending', 'deferred')
            or row[3] not in ('', 'model_request_unknown_no_resend', 'saved_conclusions_require_review',
                              'original_receipts_require_review', 'unit_processing_requires_review')):
        return None
    event_id = payload['event_id']
    scope = (payload['session'], payload['turn'])
    if (event_id in receipt_owners or scope in receipt_turns
            or db.execute('SELECT 1 FROM jobs WHERE closed IS NULL AND '
                          '(event_id=? OR (session=? AND turn=?)) LIMIT 1', (event_id, *scope)).fetchone()
            or _meta(db, 'retained-closure:plan:' + event_id)):
        return None
    disposition = _disposition(db, row, run, unit_scopes, native_root=native_root, fallback_root=fallback_root,
                               pending_feedback_scopes=feedback_scopes, later_local_close_at=later_local_close_at)
    if (_active_feedback_in_turn(db, *scope, feedback_scopes)
            and not _distinct_terminal_feedback(db, payload, run, disposition)):
        return None
    return _SCOPED_COVERED if disposition == _COVERED else disposition


def _distinct_terminal_feedback(db, payload, run, disposition):
    # A turn can contain corrected captures. Its other original request must
    # not keep an independently finished input's technical wake alive forever.
    # Equal/missing input identities remain protected, including conflicting
    # terminal/unknown markers for the same logical input.
    if (payload['kind'] != 'UserPromptSubmit'
            or disposition not in (_COVERED, _FINAL_NATIVE_FEEDBACK, _EXPIRED_FEEDBACK)):
        return False
    final = _meta(db, 'feedback-fallback:' + payload['event_id'])
    if (not final or not _feedback_identity(payload, final, run) or not _feedback_input(payload, final)
            or disposition == _COVERED and not _feedback_no_capture(payload, final, run)):
        return False
    active = db.execute("SELECT m.key,m.value FROM meta m LEFT JOIN events e "
        "ON e.id=substr(m.key,length('feedback-fallback:')+1) WHERE m.key LIKE 'feedback-fallback:evt-%' "
        "AND ((e.session=? AND e.turn=?) OR CASE WHEN json_valid(m.value) THEN "
        "json_extract(m.value,'$.saved_request.session')=? "
        "AND json_extract(m.value,'$.saved_request.turn')=? ELSE 0 END)",
        (payload['session'], payload['turn'], payload['session'], payload['turn']))
    found = False
    for key, raw in active:
        marker = _object(raw)
        if marker is None:
            return False
        if marker.get('state') in _FEEDBACK_IDLE:
            continue
        expected = key.removeprefix('feedback-fallback:')
        digest = marker.get('input_hash')
        if (expected == payload['event_id'] or marker.get('event_id') != expected
                or not isinstance(digest, str) or not re.fullmatch(r'[a-f0-9]{64}', digest)
                or not _feedback_input({'event_id': expected, 'session': payload['session'],
                                        'turn': payload['turn']}, marker)
                or digest == final['input_hash']):
            return False
        found = True
    return found


def _active_keys(queue):
    keys = {lane['key'] for lane in queue._continuations.values()} | queue._ready_keys | queue._targeted_inflight
    keys.update(key for batch in queue._coalesced.values() for key in batch)
    if queue._retry_key:
        keys.add(queue._retry_key)
    return keys


def _wake_watermark(state, queue_db, active):
    # A scheduling hint only. All permission and receipt checks are still
    # recomputed before any subsequent disposition write.
    times = []
    for path in (state.path, state.directory / 'records' / 'journal.json'):
        try:
            stat = path.stat()
        except FileNotFoundError:
            times.append(None)
        else:
            times.append([stat.st_mtime_ns, stat.st_size])
    # On the maintenance queue almost all historical keys have one of the
    # notice prefixes. A sequential scan avoids an indexed row lookup per key.
    queue_activity = queue_db.execute('SELECT count(*),max(created),max(updated) FROM background_tasks NOT INDEXED WHERE '
        + _CANDIDATES).fetchone()
    return input_hash([times, list(queue_activity), sorted(key for key in active if key)])


def _record_cursor(state, queue_db, active, run, *, after, changed, rotation, now):
    cursor = {'after': after, 'changed': bool(after and changed), 'run': run['run_id']}
    if not changed:
        if after:
            cursor['rotation'] = rotation or _wake_watermark(state, queue_db, active)
        else:
            watermark = _wake_watermark(state, queue_db, active)
            if rotation is None or rotation == watermark:
                cursor.update(rescan_after=now + _IDLE_RESCAN_DELAY, watermark=watermark)
    queue_db.execute('INSERT OR REPLACE INTO maintenance_notification_cursor VALUES (1,?)',
        (json.dumps(cursor, separators=(',', ':')),))


def _sweep(state, queue, limit, *, offer_handoff=False):
    with ExitStack() as worker:
        try:
            worker.enter_context(writer_lock(queue.directory / 'background-tasks.lock'))
        except LockBusy:
            if offer_handoff:
                queue._offer_maintenance_sweep(lambda: _sweep(state, queue, limit))
            raise
        return _sweep_under_worker(state, queue, limit)


def _sweep_under_worker(state, queue, limit):
    # Keep the claim/proof order, but yield the Flow gate immediately if a
    # producer or status reader holds the queue database gate.
    with (state.db() as conn,
          shared_database_lock(queue.database.with_suffix('.access.lock'), timeout=0),
          queue._connect() as queue_db):
        conn.execute('PRAGMA query_only=ON')
        conn.execute('BEGIN')
        with ReadOnlyReceiptSnapshot(conn) as db:
            control = _meta(db, 'background-maintenance:control')
            if not _running(control) or control.get('enabled') is not True:
                return 0
            run = _coverage(db, queue_db)
            if not run:
                return 0
            queue_db.execute('''CREATE TABLE IF NOT EXISTS maintenance_notification_receipts (
                task_key TEXT PRIMARY KEY, payload_sha256 TEXT NOT NULL, original_status TEXT NOT NULL,
                original_reason TEXT NOT NULL, original_reconcile INTEGER NOT NULL, original_created REAL NOT NULL,
                original_updated REAL NOT NULL, covered_run_id TEXT NOT NULL, disposition TEXT NOT NULL, ended_at REAL NOT NULL)''')
            queue_db.execute('CREATE TABLE IF NOT EXISTS maintenance_notification_cursor '
                             '(singleton INTEGER PRIMARY KEY CHECK(singleton=1), task_key TEXT NOT NULL)')
            stored = queue_db.execute('SELECT task_key FROM maintenance_notification_cursor WHERE singleton=1').fetchone()
            cursor = _object(stored[0]) if stored else None
            if not cursor or cursor.get('run') != run['run_id']:
                cursor = {}
            after = cursor.get('after', '')
            changed = cursor.get('changed') is True
            rotation = cursor.get('rotation')
            now = time.time()
            rescan_after = cursor.get('rescan_after')
            if _timestamp(rescan_after) and 0 < rescan_after - now <= _IDLE_RESCAN_DELAY:
                with queue._condition:
                    active = _active_keys(queue)
                if cursor.get('watermark') == _wake_watermark(state, queue_db, active):
                    return 0
            page = ('SELECT ' + _FIELDS + ' FROM background_tasks WHERE ' + _CANDIDATES + ' AND created<? '
                    'AND NOT EXISTS (SELECT 1 FROM maintenance_notification_receipts audit '
                    'WHERE audit.task_key=background_tasks.task_key) ')
            rows = queue_db.execute(page + 'AND task_key>? ORDER BY task_key LIMIT ?',
                                    (run['created'], after, limit)).fetchall()
            if not rows and after:
                with queue._condition:
                    _record_cursor(state, queue_db, _active_keys(queue), run, after='', changed=changed,
                        rotation=rotation, now=now)
                return 0
            scoped = _object(run['result'])['reason'] == SCOPED_MAINTENANCE_COMPLETE
            if not rows:
                with queue._condition:
                    _record_cursor(state, queue_db, _active_keys(queue), run, after='', changed=False,
                                   rotation=rotation, now=now)
                return 0
            unit_scopes = _pending_unit_scopes(db)
            if unit_scopes is None:
                return 0
            native_root = state.directory.parent / 'cli-worker' / 'feedback-native'
            fallback_root = state.directory / 'feedback-fallback'
            feedback_scopes = _pending_feedback_scopes(db)
            receipts = _wake_receipts(db)
            globally_clear = not scoped and _global_clear(db, state)

            def disposition(row):
                if globally_clear:
                    reason = _disposition(db, row, run, unit_scopes, native_root=native_root,
                        fallback_root=fallback_root, pending_feedback_scopes=feedback_scopes)
                    if reason:
                        return reason
                if not receipts:
                    return None
                _, owners, turns = receipts
                if scoped:
                    reason = _independent_disposition(db, row, run, unit_scopes, owners, turns,
                        feedback_scopes, native_root=native_root, fallback_root=fallback_root)
                    if reason:
                        return reason
                return _independent_disposition(db, row, run, unit_scopes, owners, turns,
                    feedback_scopes, native_root=native_root, fallback_root=fallback_root, later_local_close_at=now)

            dispositions = map(disposition, rows)
            resolutions = [(row, reason) for row, reason in zip(rows, dispositions) if reason]
            with queue._condition:
                if queue._closed or queue._drain_wait():
                    return 0
                active = _active_keys(queue)
                closed = sum(_finish(queue_db, row, reason, run, now) for row, reason in resolutions if row[0] not in active)
                _record_cursor(state, queue_db, active, run, after=rows[-1][0] if len(rows) == limit else '',
                    changed=bool(closed or changed), rotation=rotation, now=now)
                queue_db.commit()
            return closed


def sweep_maintenance_notifications(state, queue, *, limit=100):
    """Close up to one bounded page of original local notices, without dispatch."""
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError('invalid notification sweep limit')
    if queue.directory != state.directory / 'background':
        raise ValueError('notification sweep requires the original maintenance queue')
    # An empty queue does not need the worker lock or any FlowState read.
    with queue._connect() as db:
        try:
            candidate = db.execute('SELECT 1 FROM background_tasks WHERE ' + _CANDIDATES + ' LIMIT 1').fetchone()
        except sqlite3.Error as exc:
            if is_sqlite_busy(exc):
                raise LockBusy('Maintenance queue candidate read is busy') from exc
            raise
    if not candidate:
        return 0
    try:
        return _sweep(state, queue, limit, offer_handoff=True)
    except LockBusy:
        return 0



def _wake_tables(q):
    q.execute('''CREATE TABLE IF NOT EXISTS maintenance_wake_coalescing (
        task_key TEXT PRIMARY KEY,payload TEXT NOT NULL,status TEXT NOT NULL,reason TEXT NOT NULL,
        reconcile INTEGER NOT NULL,created REAL NOT NULL,updated REAL NOT NULL,event_sha256 TEXT NOT NULL,
        epoch TEXT NOT NULL,day INTEGER NOT NULL,observed_at REAL NOT NULL)''')
    q.execute('CREATE INDEX IF NOT EXISTS maintenance_wake_epoch ON maintenance_wake_coalescing(epoch,task_key)')
    q.execute('''CREATE TABLE IF NOT EXISTS maintenance_wake_context (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),run_id TEXT NOT NULL,epoch TEXT NOT NULL,
        acknowledged INTEGER NOT NULL,audit_cursor TEXT NOT NULL,checked_at REAL NOT NULL)''')
    q.execute('''CREATE TABLE IF NOT EXISTS maintenance_wake_result (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),run_id TEXT NOT NULL,epoch TEXT NOT NULL,
        task_key TEXT NOT NULL,payload_sha256 TEXT NOT NULL,status TEXT NOT NULL,reason TEXT NOT NULL,updated REAL NOT NULL)''')


def record_maintenance_wake_result(q, plan, key, payload, encoded, status, reason, updated):
    """Bind a normal observation to the same transaction as its queue result."""
    epoch = plan.get('observe')
    if (not isinstance(epoch, str) or not re.fullmatch(r'[a-f0-9]{64}', epoch)
            or not isinstance(payload, dict) or any(k in payload for k in (
                '_system_run', '_background_recovery', '_background_continuation'))
            or not (status == 'completed' and reason in ('maintenance_completed', SCOPED_MAINTENANCE_COMPLETE)
                    or status == 'deferred' and reason in ('model_request_unknown_no_resend', 'saved_conclusions_require_review'))):
        return False
    _wake_tables(q)
    return q.execute('''INSERT OR REPLACE INTO maintenance_wake_result
        SELECT 1,run_id,epoch,?,?,?,?,? FROM maintenance_wake_context
        WHERE singleton=1 AND epoch=? AND acknowledged=0''',
        (key, hashlib.sha256(encoded.encode()).hexdigest(), status, reason, updated, epoch)).rowcount == 1


def _read_maintenance_wake_result(q, run_id, epoch):
    row = q.execute('''SELECT b.payload,b.status,b.reason,b.updated,b.reconcile,m.payload_sha256,m.status,m.reason,m.updated
        FROM maintenance_wake_result m JOIN background_tasks b USING(task_key)
        WHERE m.singleton=1 AND m.run_id=? AND m.epoch=?''', (run_id, epoch)).fetchone()
    return bool(row and row[4] == 0 and tuple(row[1:4]) == tuple(row[6:9])
                and hashlib.sha256(row[0].encode()).hexdigest() == row[5])


def _wake_receipts(db):
    # This invalidates a wake observation, not the scheduler's permission to
    # create another model task. Volatile polling/queue ingress is excluded.
    fields=('state','input_sha256','request_id','result_sha256','received_at','completed_at',
            'not_sent_at','failed_at','error_code','execution_binding','document_id','content_hash','version','job_id')
    projection = []
    owners = set()
    turns = set()
    for key,raw in db.execute("SELECT key,value FROM meta WHERE key LIKE 'background-model:%' OR key LIKE 'source-upload:%' ORDER BY key"):
        value = _object(raw)
        if value is None:
            return None
        projection.append([key,{k:value.get(k) for k in fields}])
        if value.get('state') not in ('completed','verified','consumed','not_sent'):
            owner = value.get('owner') or value
            if isinstance(owner,dict):
                if owner.get('event_id'):
                    owners.add(owner['event_id'])
                if owner.get('session') and owner.get('turn'):
                    turns.add((owner['session'],owner['turn']))
            if key.startswith('source-upload:') and not (value.get('job_id') or value.get('event_id')):
                return None
            if key.startswith('source-upload:') and value.get('job_id'):
                job = db.execute('SELECT event_id,session,turn FROM jobs WHERE id=?', (value['job_id'],)).fetchone()
                if not job:
                    return None
                if job['event_id']:
                    owners.add(job['event_id'])
                turns.add((job['session'], job['turn']))
    return (projection, owners, turns)


def coalesce_maintenance_wakes(state, queue, trigger, *, retry_before, protected=(), limit=100, observation=None):
    """Park wake delivery, never input/job processing, behind an observed scan.

    One bounded page shares one semantic scan. Previous observations are
    checked in a separate rotating page, with bulk reads and no idle rewrites.
    Originals retain their exact status, payload and reconcile marker.
    """
    if queue.directory != state.directory/'background' or not 1<=limit<=100:
        return None
    with state.db() as db:
        control = _meta(db, 'background-maintenance:control')
        if not _running(control) or control.get('enabled') is not True:
            return {'paused': True, 'candidate_keys': []}
        work_keys = [row[0] for row in db.execute(
            "SELECT j.event_id FROM jobs j JOIN events e ON e.id=j.event_id "
            "WHERE j.closed IS NULL AND e.kind='UserPromptSubmit' "
            "AND j.session=e.session AND j.turn=e.turn "
            "ORDER BY j.updated DESC,j.id LIMIT 32")]
    unconfirmed = {'candidate_keys': None, 'preferred_keys': work_keys, 'usable': False, 'paused': False}
    if observation is None:
        with queue._connect() as q:
            urgent = q.execute("SELECT 1 FROM background_tasks WHERE "
                "(status IN ('pending','recovery','running') OR (status IN ('deferred','blocked','failed') AND updated<?)) "
                "AND (status IN ('recovery','running','blocked','failed') OR reconcile<>0 OR task_key NOT GLOB 'evt-*' "
                "OR task_key IN (SELECT value FROM json_each(?))) LIMIT 1",
                (retry_before,json.dumps(sorted(protected)))).fetchone()
            if urgent:
                return {'candidate_keys': [], 'usable': False, 'paused': False}
            if not q.execute("SELECT 1 FROM background_tasks WHERE task_key GLOB 'evt-*' AND "
                    "(status IN ('pending','recovery') OR (status IN ('deferred','blocked','failed') AND updated<?)) LIMIT 1",
                    (retry_before,)).fetchone():
                return None
    current = trigger()
    with (state.db() as conn,
          shared_database_lock(queue.database.with_suffix('.access.lock'),timeout=0),
          queue._connect() as q):
        conn.execute('PRAGMA query_only=ON')
        conn.execute('BEGIN')
        control = _meta(conn, 'background-maintenance:control')
        if not _running(control) or control.get('enabled') is not True:
            return {'paused': True, 'candidate_keys': []}
        task=conn.execute("SELECT * FROM system_tasks WHERE task_id='knowledge-maintenance'").fetchone()
        run=conn.execute("SELECT * FROM system_task_runs WHERE task_id='knowledge-maintenance' ORDER BY created DESC,rowid DESC LIMIT 1").fetchone()
        result = _object(run['result']) if run else None
        previous = _object(run['trigger']) if run else None
        scoped = result and result.get('reason') == SCOPED_MAINTENANCE_COMPLETE
        covered_input = previous and (previous == current or scoped and previous.get('day') == current['day']
                                       and not set(current['items']) - set(previous.get('items', [])))
        if (not task or not run or task['last_run_at']!=run['created'] or task['active_run_id'] not in (None,run['run_id'])
                or run['status'] not in ('completed','needs_attention') or task['status'] not in ('ready','needs_attention')
                or not covered_input):
            return unconfirmed
        payload = _object(run['payload'])
        definition = _object(task['event_payload'])
        terminal=(result and (result.get('status')=='completed' and run['status']=='completed'
            and result.get('reason') in ('maintenance_completed', SCOPED_MAINTENANCE_COMPLETE)
            or result.get('status')=='deferred' and run['status']=='needs_attention'
            and result.get('reason') in ('model_request_unknown_no_resend','saved_conclusions_require_review')))
        origin=conn.execute('SELECT session,turn,kind FROM events WHERE id=?',(task['event_id'],)).fetchone()
        if (not terminal or not payload or not definition or not origin or origin['kind']!='UserPromptSubmit'
                or any(origin[k]!=definition.get(k) or payload.get(k)!=definition.get(k) for k in ('session','turn','kind'))
                or {key: value for key, value in payload.items() if key != '_system_run'} != definition
                or payload.get('event_id')!=task['event_id'] or run['queue_key']!='system:'+run['run_id']
                or payload.get('_system_run')!={'task_id':'knowledge-maintenance','run_id':run['run_id'],'queue_key':run['queue_key']}
                or conn.execute("SELECT 1 FROM system_task_runs WHERE task_id='knowledge-maintenance' AND status IN ('queued','running','resume_pending') LIMIT 1").fetchone()):
            return unconfirmed
        owner_control = _meta(conn, 'background-maintenance:session:' + definition['session'])
        if owner_control and not _running(owner_control):
            return unconfirmed  # Other original owners still run normally.
        receipt=q.execute('SELECT payload,status,reason,reconcile,updated FROM background_tasks WHERE task_key=?',(run['queue_key'],)).fetchone()
        with queue._condition:
            active = _active_keys(queue) | set(protected)
        if (not receipt or _object(receipt[0])!=payload or receipt[1]!=result['status'] or receipt[2]!=result.get('reason','')
                or receipt[3]!=0 or run['queue_key'] in active):
            return None
        receipts = _wake_receipts(conn)
        if receipts is None:
            return None
        raw_controls=conn.execute("SELECT key,value FROM meta WHERE key='background-maintenance:control' OR key LIKE 'background-maintenance:session:%' ORDER BY key").fetchall()
        controls = {key: _object(value) for key, value in raw_controls}
        if any(value is None for value in controls.values()):
            return None
        control_projection = [[key, {k: value.get(k) for k in ('status', 'enabled', 'paused', 'cancelled', 'event_id')}] for key, value in controls.items()]
        native_queue = state.directory.parent / 'cli-worker' / 'native-knowledge' / 'queue.sqlite3'
        native_signal = []
        for path in (native_queue, native_queue.with_name(native_queue.name + '-wal')):
            if path.is_symlink():
                return None
            try:
                status = path.stat()
            except FileNotFoundError:
                native_signal.append(None)
            else:
                native_signal.append([status.st_mtime_ns, status.st_size])
        # Metadata only invalidates an observation. It never proves success or
        # changes the original native request's unknown outcome.
        epoch = input_hash([run['run_id'], current, receipts[0], list(receipt), control_projection, native_signal])
        _wake_tables(q)
        stored=q.execute('SELECT run_id,epoch,acknowledged,audit_cursor FROM maintenance_wake_context WHERE singleton=1').fetchone()
        current_observed = (stored and stored[0] == run['run_id'] and stored[1] == epoch
                            and _read_maintenance_wake_result(q, run['run_id'], epoch))
        if observation is not None:
            if current_observed and epoch == observation:
                q.execute('UPDATE maintenance_wake_context SET acknowledged=1,checked_at=? WHERE singleton=1 AND epoch=?',(state.clock(),epoch))
                return True
            return False
        if not stored or stored[0]!=run['run_id']:
            q.execute('INSERT OR REPLACE INTO maintenance_wake_context VALUES (1,?,?,1,?,?)',(run['run_id'],epoch,'',state.clock()))
            stored = (run['run_id'], epoch, 1, '')
        elif stored[1]!=epoch:
            q.execute('UPDATE maintenance_wake_context SET epoch=?,acknowledged=0,audit_cursor=?,checked_at=? WHERE singleton=1',(epoch,'',state.clock()))
            stored = (run['run_id'], epoch, 0, '')
        elif not stored[2] and current_observed:
            q.execute('UPDATE maintenance_wake_context SET acknowledged=1,checked_at=? WHERE singleton=1 AND epoch=?',
                      (state.clock(), epoch))
            stored = (stored[0], stored[1], 1, stored[3])
        if not stored[2]:
            return {'candidate_keys': None, 'observe': epoch, 'usable': False, 'paused': False}
        # A changed queue row is immediately eligible. All priority/active keys
        # bypass the ordinary filter regardless of which audit page owns them.
        matching = 'p.payload=b.payload AND p.status=b.status AND p.reason=b.reason AND p.reconcile=b.reconcile AND p.created=b.created AND p.updated=b.updated'
        rows=q.execute('SELECT '+','.join('b.'+k for k in _FIELDS.split(','))+" FROM background_tasks b WHERE b.task_key GLOB 'evt-*' "
            "AND (b.status='pending' OR (b.status='deferred' AND b.updated<?)) AND NOT EXISTS "
            '(SELECT 1 FROM maintenance_wake_coalescing p WHERE p.task_key=b.task_key AND p.epoch=? AND '+matching+') '
            'ORDER BY b.updated,b.task_key LIMIT ?',(retry_before,epoch,limit)).fetchall()
        audit=q.execute('SELECT '+','.join('b.'+k for k in _FIELDS.split(','))+' FROM maintenance_wake_coalescing p '
            'JOIN background_tasks b USING(task_key) WHERE p.epoch=? AND p.task_key>? AND '+matching+
            ' ORDER BY p.task_key LIMIT ?',(epoch,stored[3],limit)).fetchall()
        if not audit and stored[3]:
            audit=q.execute('SELECT '+','.join('b.'+k for k in _FIELDS.split(','))+' FROM maintenance_wake_coalescing p '
                'JOIN background_tasks b USING(task_key) WHERE p.epoch=? AND '+matching+' ORDER BY p.task_key LIMIT ?',(epoch,limit)).fetchall()
        combined = {row[0]: row for row in [*rows, *audit]}
        previous={row[0]:row for row in q.execute('SELECT task_key,payload,status,reason,reconcile,created,updated,event_sha256,epoch '
            'FROM maintenance_wake_coalescing WHERE task_key IN (SELECT value FROM json_each(?))',
            (json.dumps(list(combined)),))}
        ids = {(_notice_payload(row) or {}).get('event_id') for row in combined.values()}
        ids.discard(None)
        events={row['id']:dict(row) for row in conn.execute('SELECT id,session,turn,kind,state,created,updated FROM events '
            'WHERE id IN (SELECT value FROM json_each(?))',(json.dumps(sorted(ids)),))}
        scopes = canonical([[event['session'], event['turn']] for event in events.values()])
        jobs=conn.execute('SELECT event_id,session,turn FROM jobs WHERE event_id IN (SELECT value FROM json_each(?)) '
            "OR EXISTS (SELECT 1 FROM json_each(?) scope WHERE jobs.session=json_extract(scope.value,'$[0]') AND jobs.turn=json_extract(scope.value,'$[1]'))",
            (json.dumps(sorted(ids)),scopes)).fetchall()
        owned_ids = {row[0] for row in jobs} | receipts[1]
        owned_turns = {(row[1], row[2]) for row in jobs} | receipts[2]
        units = _pending_unit_scopes(conn)
        if units is None:
            return None
        owned_ids.update(row[0] for row in units)
        owned_turns.update((row[1],row[2]) for row in units)
        plans={row[0].removeprefix('retained-closure:plan:') for row in conn.execute("SELECT key FROM meta WHERE key LIKE 'retained-closure:plan:%'")}
        live_owners={row[0] for row in conn.execute('SELECT event_id FROM jobs WHERE closed IS NULL') if row[0]}
        live_owners.update(receipts[1])
        live_owners.update(row[0] for row in units)
        live_owners.update(plans)
        skipped = set()
        paused = set()
        now = state.clock()
        for key,row in combined.items():
            notice = _notice_payload(row)
            event = events.get((notice or {}).get('event_id'))
            origin_control = controls.get('background-maintenance:session:' + notice['session']) if notice else None
            if origin_control and not _running(origin_control):
                paused.add(key)
            eligible=(notice and event and key==notice['event_id'] and key not in active and key not in paused
                and row[4]==0 and row[2] in ('pending','deferred')
                and row[3] in ('','model_request_unknown_no_resend','saved_conclusions_require_review')
                and event['state'] in ('captured','casual','no_capture') and event['id'] not in owned_ids
                and (event['session'],event['turn']) not in owned_turns and event['id'] not in plans
                and all(event[k]==notice[k] for k in ('session','turn','kind')))
            if eligible:
                known = previous.get(key)
                event_hash = input_hash(event)
                if not known or tuple(known[:7])!=tuple(row) or known[7:]!=(event_hash,epoch):
                    q.execute('INSERT OR REPLACE INTO maintenance_wake_coalescing VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                        (*row,event_hash,epoch,current['day'],now))
                skipped.add(key)
            else:
                q.execute('DELETE FROM maintenance_wake_coalescing WHERE task_key=?',(key,))
        q.execute('UPDATE maintenance_wake_context SET audit_cursor=?,checked_at=? WHERE singleton=1 AND epoch=?',
            (audit[-1][0] if len(audit)==limit else '',now,epoch))
        return {'candidate_keys':sorted({row[0] for row in rows if row[0] not in skipped and row[0] not in paused}
                    | live_owners | set(protected)),
                'usable':True,'paused':False}


def acknowledge_maintenance_wake(state, queue, trigger, plan, payload, result):
    # Only a real normal handler over an unchanged before/after observation can
    # reopen coalescing after receipt changes. No new task/model is created.
    if (not plan.get('observe') or not isinstance(payload,dict) or not isinstance(result,dict)
            or any(key in payload for key in ('_system_run','_background_recovery','_background_continuation'))
            or not (result.get('status')=='completed'
                and result.get('reason') in ('maintenance_completed', SCOPED_MAINTENANCE_COMPLETE)
                or result.get('status')=='deferred' and result.get('reason') in
                   ('model_request_unknown_no_resend','saved_conclusions_require_review'))):
        return
    return coalesce_maintenance_wakes(state, queue, trigger, retry_before=0, observation=plan['observe'])
