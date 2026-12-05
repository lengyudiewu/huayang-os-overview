"""Close returned analysis consumers while preserving their original model receipts."""

import json
import re
import sqlite3

from .background_model import QUALITY_MODEL, input_hash, _public_id, receipt_matches
from .background_model_receipts import _hash, _timestamp as _time
from .engineering_rsi import _running
from .flow_state import canonical

PREFIX = 'maintenance-analysis:ended:'
POLICY = 'maintenance-analysis:close-policy:v1'
CURSOR = 'maintenance-analysis:close-cursor'
_RESEARCH = 'research_absorption'
_UPGRADE = 'weknora_upgrade_assessment'
_NATIVE = 'research-native-resolution:'
_UPGRADE_INPUT = 'weknora-upgrade-assessment-input:'


def _meta(db, key):
    if hasattr(db, 'json_meta'):
        return db.json_meta(key)
    row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
    return json.loads(row[0]) if row else None


def _event_id(value):
    return isinstance(value, str) and re.fullmatch('evt-[a-f0-9]{32}', value) is not None


def _event(db, event_id):
    if not _event_id(event_id):
        return None
    row = db.execute('SELECT id,session,turn,kind,created FROM events WHERE id=?', (event_id,)).fetchone()
    if (row and row['kind'] == 'UserPromptSubmit' and row['session'] and row['turn']
            and _time(row['created'])):
        return dict(row)
    return None


def _identity(db, key, receipt):
    role = receipt.get('subject_kind')
    owner = receipt.get('owner')
    digest = receipt.get('input_sha256')
    if (role not in (_RESEARCH, _UPGRADE) or not _hash(digest) or receipt.get('schema_version') != 2
            or receipt.get('authorization') != 'current_flow_budget' or not _time(receipt.get('created_at'))
            or not _public_id(receipt.get('request_id')) or not isinstance(owner, dict) or set(owner) != {'event_id'}
            or not receipt_matches(db, key, receipt, role=role, slot=QUALITY_MODEL, digest=digest, owner=owner)
            or any(name in receipt for name in ('result', 'result_sha256', 'completed_at'))):
        return False
    if role == _RESEARCH:
        return (receipt.get('state') in ('intent', 'unknown')
                and not any(name in receipt for name in ('received_at', 'response_id', 'failed_at')))
    received, failed = receipt.get('received_at'), receipt.get('failed_at')
    return (receipt.get('state') == 'response_invalid' and _public_id(receipt.get('response_id'))
            and receipt.get('reason') == 'model_response_invalid_no_resend'
            and receipt.get('error_code') == 'model_review_invalid_or_hash_mismatch'
            and _time(received) and _time(failed) and receipt['created_at'] <= received <= failed)


def _completed_run(db, run_id, task_id, reason, received_at, ended_at):
    if not isinstance(run_id, str) or not re.fullmatch('system-run-[a-f0-9]{32}', run_id):
        return None
    run = db.execute("""SELECT run_id,queue_key,status,created,receipt_updated,updated,result,
        json_extract(payload,'$.event_id') AS event_id,json_extract(payload,'$.kind') AS event_kind,
        json_extract(payload,'$._system_run') AS marker FROM system_task_runs WHERE run_id=? AND task_id=?""",
        (run_id, task_id)).fetchone()
    task = db.execute('SELECT active_run_id FROM system_tasks WHERE task_id=?', (task_id,)).fetchone()
    if (not run or not task or task['active_run_id'] == run_id or run['status'] != 'completed'
            or run['queue_key'] != 'system:' + run_id
            or not _event_id(run['event_id']) or run['event_kind'] != 'UserPromptSubmit'
            or not all(_time(run[name]) for name in ('created', 'receipt_updated', 'updated'))
            or not run['created'] <= received_at <= run['updated'] <= ended_at):
        return None
    result = json.loads(run['result'])
    marker = {'task_id': task_id, 'run_id': run_id, 'queue_key': run['queue_key']}
    if (json.loads(run['marker']) != marker or result.get('status') != 'completed'
            or result.get('reason') != reason):
        return None
    return run, result


def _research_proof(db, key, receipt, registration, now):
    from .research_runtime import _registration_binding

    if not isinstance(registration, str) or not re.fullmatch('[a-f0-9]{32}', registration):
        return None
    resolution = _meta(db, _NATIVE + registration)
    entry = _meta(db, 'research-adoption:' + registration)
    if not isinstance(resolution, dict) or not isinstance(entry, dict):
        return None
    original, preflight = resolution.get('original_model', {}), entry.get('input_preflight', {})
    exact = {'receipt_key': key, 'receipt_sha256': input_hash(receipt), 'request_id': receipt['request_id'],
             'execution_binding': receipt['execution_binding'], 'gateway_status': 'success',
             'original_receipt_preserved': True, 'original_response_available': False, 'replacement_api_calls': 0}
    resolved = resolution.get('resolved_at')
    if (resolution.get('kind') != 'independent_native_agent_disposition'
            or resolution.get('registration_id') != registration or resolution.get('action') != 'keep'
            or not _hash(resolution.get('review_sha256')) or not _time(resolved)
            or not receipt['created_at'] <= resolved <= now
            or any(original.get(name) != value for name, value in exact.items())
            or not _public_id(original.get('gateway_request_id'))
            or entry.get('id') != registration or entry.get('state') != 'keep'
            or entry.get('event_id') != receipt['owner']['event_id']
            or entry.get('native_agent_resolution') != _NATIVE + registration
            or preflight.get('new_input_sha256') != receipt['input_sha256']
            or preflight.get('registration_binding_sha256') != _registration_binding(entry)
            or resolution.get('source') != {name: entry[name] for name in ('document_id', 'version', 'content_hash')}
            or not entry.get('target_receipt') or resolution.get('target_receipt') != entry['target_receipt']
            or entry.get('operation_id') or resolution.get('operation_id')):
        return None
    run = _completed_run(db, preflight.get('run_id'), 'research-disposition',
                         'native_agent_disposition_completed', resolved, now)
    if not run:
        return None
    row, result = run
    items = [item for item in result.get('items', []) if item.get('id') == registration]
    if len(items) != 1 or items[0].get('status') != 'keep' or items[0].get('operation_id'):
        return None
    # The research run serves many independently authorized registrations.
    # Its dispatch event identifies the run and the registration owns the input.
    return {'scope': registration, 'run_id': row['run_id'], 'resolution_sha256': input_hash(resolution),
            'result_sha256': input_hash(result)}


def _upgrade_proof(db, receipt, scope, run_id, now, *, check_evidence=False):
    if not _hash(scope):
        return None
    frozen = _meta(db, _UPGRADE_INPUT + scope)
    run = _completed_run(db, run_id, 'weknora-upgrade',
                         'upgrade_waiting_for_qualified_release', receipt['failed_at'], now)
    if not frozen or not run:
        return None
    row, result = run
    if (type(frozen.get('schema_version')) is not int or frozen['schema_version'] != 1 or frozen.get('fingerprint') != scope
            or frozen.get('owner') != receipt['owner'] or frozen.get('input_sha256') != receipt['input_sha256']
            or not _time(frozen.get('created_at'))
            or not row['created'] <= frozen['created_at'] <= receipt['created_at']
            or row['event_id'] != receipt['owner']['event_id']
            or result.get('decision', 'defer') != 'defer'
            or _meta(db, 'weknora-upgrade-assessment:' + scope) is not None):
        return None
    if check_evidence:
        # Evidence freshness is revalidated by later rounds; it is not part
        # of the immutable identity of this stopped consumer.
        evidence = _meta(db, 'weknora-upgrade-assessment-evidence:' + scope)
        if (not evidence or evidence.get('fingerprint') != scope or evidence.get('evidence_complete') is not True
                or not _time(evidence.get('evidence_checked_at'))):
            return None
    return {'scope': scope, 'run_id': run_id, 'input_sha256': input_hash(frozen),
            'result_sha256': input_hash(result)}


def _discover(db, key, receipt, now):
    if receipt['subject_kind'] == _RESEARCH:
        matches = db.execute(
            "SELECT key FROM meta WHERE key>=? AND key<? AND json_extract(value,'$.original_model.receipt_key')=? LIMIT 2",
            (_NATIVE, 'research-native-resolution;', key)).fetchall()
        if len(matches) == 1:
            return _research_proof(db, key, receipt, matches[0][0].removeprefix(_NATIVE), now)
        return None
    matches = db.execute(
        "SELECT key FROM meta WHERE key>=? AND key<? AND json_extract(value,'$.input_sha256')=? LIMIT 2",
        (_UPGRADE_INPUT, 'weknora-upgrade-assessment-input;', receipt['input_sha256'])).fetchall()
    if len(matches) != 1:
        return None
    runs = db.execute("""SELECT run_id FROM system_task_runs WHERE task_id='weknora-upgrade'
        AND created<=? AND updated>=? AND json_extract(payload,'$.event_id')=? LIMIT 2""",
        (receipt['created_at'], receipt['failed_at'], receipt['owner']['event_id'])).fetchall()
    if len(runs) == 1:
        return _upgrade_proof(db, receipt, matches[0][0].removeprefix(_UPGRADE_INPUT), runs[0][0], now,
                              check_evidence=True)
    return None


def _audit_proof(db, key, receipt, scope, now):
    if receipt['subject_kind'] == _RESEARCH:
        return _research_proof(db, key, receipt, scope.get('scope'), now)
    return _upgrade_proof(db, receipt, scope.get('scope'), scope.get('run_id'), now)


def maintenance_analysis_closure_is_valid(db, key, receipt, *, now):
    """Validate the exact durable closure without relying on a mutable policy."""
    try:
        digest = receipt.get('input_sha256')
        audit = _meta(db, PREFIX + digest) if _hash(digest) else None
        if not isinstance(audit, dict) or not _identity(db, key, receipt):
            return False
        proof, ended = audit['proof'], audit['ended_at']
        event, scope = proof['authorization_event'], proof['consumer']
        expected_outcome = 'unknown' if receipt['subject_kind'] == _RESEARCH else 'response_invalid'
        return (type(audit.get('schema_version')) is int and audit['schema_version'] == 1
                and audit.get('outcome') == expected_outcome
                and audit.get('disposition') == 'no_judgment_no_disposal'
                and audit.get('replay_policy') == 'no_resend' and input_hash(proof) == audit['proof_sha256']
                and proof['receipt_key'] == key and proof['receipt_sha256'] == input_hash(receipt)
                and event.get('kind') == 'UserPromptSubmit' and _event_id(event.get('id'))
                and event.get('session') and event.get('turn') and _time(event.get('created'))
                and _time(ended) and max(receipt['created_at'], event['created']) <= ended <= now
                and _audit_proof(db, key, receipt, scope, ended) == scope)
    except (AttributeError, ValueError, KeyError, TypeError, sqlite3.Error):
        return False


def _downstream_reference(db, tokens):
    for token in tokens:
        if db.execute('SELECT 1 FROM proposals WHERE instr(manifest,?)>0 OR instr(result,?)>0 LIMIT 1',
                      (token, token)).fetchone():
            return True
        for prefix in ('source-upload:', 'research-disposition:', 'weknora-auto-upgrade:request:'):
            if db.execute('SELECT 1 FROM meta WHERE key>=? AND key<? AND instr(value,?)>0 LIMIT 1',
                          (prefix, prefix[:-1]+';', token)).fetchone():
                return True
    return False


def recover_maintenance_analysis_waits(state, authorization_event_id):
    """Locally attest at most three exact returned consumers under standing authorization."""
    with state.db() as db:
        db.execute('BEGIN IMMEDIATE')
        policy = _meta(db, POLICY)
        authorized = _event(db, authorization_event_id)
        now = state.clock()
        if (not authorized or not _time(now) or authorized['created'] > now
                or not isinstance(policy, dict) or set(policy) != {'schema_version', 'enabled', 'authorization_event_id'}
                or type(policy['schema_version']) is not int or policy['schema_version'] != 1
                or policy['enabled'] is not True or policy['authorization_event_id'] != authorization_event_id
                or not _running(db, authorization_event_id)
                or db.execute("SELECT 1 FROM meta WHERE key='library-maintenance'").fetchone()):
            return 0
        first = 'background-model:'
        after = _meta(db, CURSOR) or first
        if not isinstance(after, str) or not after.startswith(first):
            return 0
        candidates = """SELECT m.key,m.value FROM meta m
            WHERE m.key>? AND m.key<? AND json_valid(m.value) AND json_extract(m.value,'$.schema_version')=2
            AND ((json_extract(m.value,'$.subject_kind')='research_absorption'
                    AND json_extract(m.value,'$.state') IN ('intent','unknown'))
                 OR (json_extract(m.value,'$.subject_kind')='weknora_upgrade_assessment'
                    AND json_extract(m.value,'$.state')='response_invalid'))
            AND NOT EXISTS(SELECT 1 FROM meta a WHERE a.key=?||json_extract(m.value,'$.input_sha256'))
            ORDER BY m.key LIMIT ?"""
        rows = db.execute(candidates, (after, 'background-model;', PREFIX, 4)).fetchall()
        if len(rows) > 3:
            db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', (CURSOR, canonical(rows[2]['key'])))
        elif after != first:
            db.execute('DELETE FROM meta WHERE key=?', (CURSOR,))
        closed = 0
        for row in rows[:3]:
            key, receipt = row['key'], json.loads(row['value'])
            try:
                if not _identity(db, key, receipt):
                    continue
                owner = _event(db, receipt['owner']['event_id'])
                if not owner or not _running(db, owner['id']) or owner['created'] > receipt['created_at']:
                    continue
                scope = _discover(db, key, receipt, now)
                if not scope:
                    continue
                staged = state.directory / 'model-responses' / (input_hash(key) + '.json')
                if staged.exists() or staged.is_symlink() or _downstream_reference(db,
                        (key, receipt['input_sha256'], receipt['request_id'],
                         receipt['execution_binding']['id'], scope['scope'])):
                    continue
                proof = {'receipt_key': key, 'receipt_sha256': input_hash(receipt),
                         'consumer': scope, 'authorization_event': authorized}
                audit = {'schema_version': 1, 'proof': proof, 'proof_sha256': input_hash(proof),
                         'ended_at': now, 'disposition': 'no_judgment_no_disposal', 'replay_policy': 'no_resend',
                         'outcome': 'unknown' if receipt['subject_kind'] == _RESEARCH else 'response_invalid'}
                db.execute('INSERT INTO meta VALUES (?,?)', (PREFIX + receipt['input_sha256'], canonical(audit)))
                closed += 1
            except (AttributeError, ValueError, KeyError, TypeError):
                continue
        return closed
