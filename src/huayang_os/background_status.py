"""Read-only homepage projection of current units and original request receipts.

Queue entries are wake events, so their counts belong only to diagnostics. This
reader never constructs FlowState, contacts a source/model, or repairs receipts.
"""
import hashlib
import json
import math
from collections import Counter
from pathlib import Path
import sqlite3
import time
from types import SimpleNamespace

from .background_model import ReviewDeferred, _public_id, ended_invalid_selection, input_hash, validate_review
from .background_model_receipts import legacy_closure_is_valid, is_ended_consumer, ReadOnlyReceiptSnapshot
from .display_snapshot import display_snapshot, DisplaySnapshotLimit, MAX_BYTES
from .flow_budget import AUTHORIZED_ROUTE_POLICY
from .flow_state import FlowState
from .knowledge_lock import shared_database_lock
from .model_bindings import BindingError, load_config, validate_receipt_execution
from .records import RecordStore


MODEL_RECEIPT_PENDING = frozenset(('intent', 'unknown', 'response_received'))
_UNCERTAIN = frozenset(('submit_intent', 'submission_unknown', 'submitted', 'tags_pending'))
_TERMINAL = frozenset(('verified', 'cancelled', 'obsolete', 'no_capture'))
_PROVIDER_FAILURES = {403: 'provider_rejected', 429: 'rate_limited'}
_PROVIDER_CLASSIFICATIONS = {403: 'free_tier_only_quota_exhausted', 429: 'quota_exhausted'}


def _unavailable(state='unavailable'):
    return {'schema_version': 1, 'state': state,
            'published': {'available': False, 'total': None, 'received': None,
                          'remaining': None, 'checked_at': None},
            'issues': {'available': False, 'native_submissions': None,
                       'model_receipts': None, 'model_receipt_id': None,
                       'model_responses_invalid': None, 'source_submissions': None,
                       'native_processing': None, 'source_processing': None},
            'diagnostics': {}, 'model_provider': {'state': 'unreadable', 'routes': []}}


def _observation_time(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def _configured_provider_models(directory):
    config = load_config(SimpleNamespace(work_root=directory.parent))
    models = {}
    for profile_id in set(config['task_bindings'].values()):
        model = config['models'][config['profiles'][profile_id]['model_ref']]
        connection_id = model['connection_id']
        connection = config['connections'][connection_id]
        if connection['enabled'] and connection['transport'] == 'litellm':
            models[(connection_id, model['model_id'])] = (model, connection)
    policy = {}
    if any(connection['billing_policy'] == AUTHORIZED_ROUTE_POLICY for _, connection in models.values()):
        path = directory / 'budget.json'
        if not path.is_file() or path.is_symlink() or path.stat().st_size > 262144:
            raise ValueError('provider_route_configuration_unreadable')
        policy = _object(path.read_text(encoding='utf-8-sig'))
    return models, policy


def _provider_route_identity(binding, model, connection, policy):
    frozen = binding['profile_snapshot']
    route = binding['route_observation']
    model_id = model['model_id']
    if (frozen['model'] != model or frozen['connection'] != connection
            or route.get('gateway_model') != model_id
            or route.get('credential_reference') != 'huayang-' + connection['provider_vault_credential_id']):
        return None
    if connection['billing_policy'] == AUTHORIZED_ROUTE_POLICY:
        grant = policy.get('api_route_authorizations', {}).get(model_id, {})
        budget = policy.get('api_route_budgets', {}).get(grant.get('budget_item'), {})
        authorization = route.get('authorization', {})
        if (grant.get('enabled') is not True or budget.get('enabled') is not True
                or any(grant.get(name) != connection[name] for name in
                    ('provider_vault_credential_id', 'application_vault_credential_id'))
                or grant.get('provider_model') != route.get('provider_model')
                or grant.get('route_sha256') != route.get('route_identity_sha256')
                or budget.get('application_vault_credential_version') != authorization.get('application_vault_credential_version')):
            return None
        return route['route_identity_sha256']
    return route.get('sha256')


def _provider_failure(db, key, receipt, now):
    error = receipt.get('gateway_http_error', {})
    code = error.get('http_status')
    created = receipt['created_at']
    request_id = receipt.get('request_id')
    if (receipt.get('state') != 'unknown' or type(code) is not int or code not in _PROVIDER_FAILURES
            or not _public_id(request_id) or error.get('litellm_call_id') != request_id):
        return None
    failed = receipt.get('failed_at')
    if not _observation_time(failed) or not created <= failed <= now:
        failed = created
    result = {'created_at': created, 'failed_at': failed, 'observed_at': failed,
        'http_status': code, 'reason': _PROVIDER_FAILURES[code]}
    row = db.execute('SELECT value FROM meta WHERE key=?',
        ('model-provider:failure:' + receipt['input_sha256'],)).fetchone()
    if row:
        try:
            evidence = _object(row[0])
            observed = evidence.get('observed_at')
            if (type(evidence.get('schema_version')) is int and evidence['schema_version'] == 1
                    and evidence.get('receipt_key') == key and evidence.get('receipt_sha256') == input_hash(receipt)
                    and evidence.get('request_id') == request_id and evidence.get('http_status') == code
                    and evidence.get('classification') == _PROVIDER_CLASSIFICATIONS[code]
                    and _observation_time(observed) and failed <= observed <= now):
                return dict(result, observed_at=observed, reason=evidence['classification'])
        except ValueError:
            pass  # The original exact HTTP failure is sufficient without the optional classification.
    return result


def _provider_success(receipt, now):
    created, received, completed = (receipt.get(name) for name in ('created_at', 'received_at', 'completed_at'))
    if (receipt.get('state') != 'completed' or not _public_id(receipt.get('response_id'))
            or not all(_observation_time(value) for value in (created, received, completed))
            or not created <= received <= completed <= now):
        return None
    result = validate_review(receipt.get('result'), receipt['input_sha256'])
    return (created, completed) if receipt.get('result_sha256') == input_hash(result) else None


def _model_provider_status(db, meta, directory, *, now):
    """Keep actual route health separate from document and receipt counts."""
    try:
        configured, policy = _configured_provider_models(directory)
    except (OSError, ValueError, TypeError, AttributeError):
        return {'state': 'unreadable', 'routes': []}
    observations = {key: {} for key in configured}
    for key, encoded in meta.items():
        if not key.startswith('background-model:'):
            continue
        receipt = _object(encoded)
        created = receipt.get('created_at')
        if receipt.get('schema_version') != 2 or not _observation_time(created) or created > now:
            continue
        if receipt.get('state') not in ('completed', 'unknown'):
            continue
        try:
            failure = _provider_failure(db, key, receipt, now)
            success = _provider_success(receipt, now)
            if not failure and not success:
                continue
            execution = validate_receipt_execution(db, key, receipt, expected_role=receipt['subject_kind'],
                input_sha256=receipt['input_sha256'], expected_owner=receipt.get('owner'))
            binding = execution['binding']
            selection = binding['connection_id'], binding['actual_model']
            if selection not in configured:
                continue
            fingerprint = _provider_route_identity(binding, *configured[selection], policy)
            if not fingerprint:
                continue
            route = observations[selection].setdefault(fingerprint, {'failure': None, 'success': None})
            if failure and (not route['failure'] or failure['failed_at'] >= route['failure']['failed_at']):
                route['failure'] = failure
            if success and (not route['success'] or success[0] > route['success'][0]):
                route['success'] = success
        except (BindingError, ReviewDeferred, KeyError, TypeError, AttributeError, ValueError):
            continue

    routes = []
    for selection, observed in sorted(observations.items()):
        connection = configured[selection][1]['provider_vault_credential_id']
        provider = connection if connection in ('bailian', 'mimo') else None
        failures = []
        successes = []
        for route in observed.values():
            failure, success = route['failure'], route['success']
            if failure and (not success or not (success[0] > failure['created_at'] and success[1] > failure['failed_at'])):
                failures.append(failure)
            if success:
                successes.append(success)
        item = {'model': selection[1], 'provider': provider, 'state': 'not_observed',
            'reason': None, 'http_status': None, 'observed_at': None}
        if failures:
            failure = max(failures, key=lambda failure: failure['failed_at'])
            item.update(state='unavailable', **{name: failure[name] for name in ('reason', 'http_status', 'observed_at')})
        elif successes:
            item.update(state='available', observed_at=max(success[1] for success in successes))
        routes.append(item)
    states = {item['state'] for item in routes}
    state = 'unavailable' if 'unavailable' in states else 'available' if states == {'available'} else 'not_observed'
    return {'state': state, 'routes': routes}


def _object(encoded):
    value = json.loads(encoded)
    if not isinstance(value, dict):
        raise ValueError('invalid local status object')
    return value


def _published(registry):
    if registry is None:
        return _unavailable()['published']
    rows = registry['rows']
    if not isinstance(rows, dict) or not isinstance(registry['checkpoint'], dict):
        raise ValueError('invalid unit registry')
    total = received = 0
    for uid, row in rows.items():
        descriptor = row['descriptor']
        if (descriptor['unit_id'] != uid or type(row['pending']) is not bool
                or descriptor['state'] not in ('active', 'contested', 'withdrawn', 'retired')
                or type(descriptor['revision']) is not int or descriptor['revision'] < 1
                or not isinstance(descriptor['payload_sha256'], str)):
            raise ValueError('invalid unit identity')
        if descriptor['state'] != 'active':
            continue
        total += 1
        binding = row.get('binding')
        if (not row['pending'] and binding and binding.get('document_id')
                and binding.get('revision') == descriptor['revision']
                and binding.get('payload_sha256') == descriptor['payload_sha256']):
            received += 1
    return {'available': True, 'total': total, 'received': received,
            'remaining': total - received, 'checked_at': registry['checkpoint'].get('checked_at')}


def _journal(directory, service):
    path = directory / 'records' / 'journal.json'
    if not path.exists():
        return {}
    with path.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise DisplaySnapshotLimit('receipt journal exceeds display snapshot bound')
    journal = _object(raw.decode('utf8'))
    if journal.get('schema_version') != 1 or journal.get('service') != service:
        raise ValueError('invalid receipt service binding')
    records = journal['records']
    if not isinstance(records, dict):
        raise ValueError('invalid original receipts')
    for key, row in records.items():
        if not isinstance(row, dict) or RecordStore._key(row['project'], row['record_id']) != key:
            raise ValueError('invalid original receipt identity')
        if row.get('state') not in ('unknown', 'submitting', 'submitted', 'ready', 'not_sent'):
            raise ValueError('invalid original receipt state')
    return records


def model_receipt_id(key):
    return 'model:' + hashlib.sha256(key.encode()).hexdigest()


def model_receipt_state(db, key, receipt, *, now):
    if legacy_closure_is_valid(db, key, receipt, now=now):
        return 'closed'
    if is_ended_consumer(db, key, receipt, now=now):
        return 'ended_analysis'
    state = receipt.get('state')
    if state not in MODEL_RECEIPT_PENDING | {'completed', 'not_sent', 'response_invalid'}:
        raise ValueError('invalid model receipt state')
    if state == 'response_invalid' and ended_invalid_selection(db, key, receipt, now=now):
        return 'ended_invalid'
    return state


def _issues(db, meta, directory, *, journal=None, receipt_observer=None, observed_at=None):
    if journal is None:
        journal = _journal(directory, meta.get('service'))
    unknown = {key for key, row in journal.items() if row.get('state') in ('unknown', 'submitting')}
    processing = set()
    # Newer/current proposals supersede historical receipts of the same record.
    # Closed jobs and terminal proposals must not resurrect stale journal issues.
    current = {}
    for row in db.execute('''SELECT p.id,p.manifest,p.state,p.result,j.closed,j.current_proposal
            FROM proposals p LEFT JOIN jobs j ON j.id=p.job_id ORDER BY p.updated,p.rowid'''):
        manifest = json.loads(row['manifest'])
        if manifest is None and row['state'] not in _UNCERTAIN:
            continue  # Old terminal manifests may have been pruned by FlowState.
        records = manifest['records']
        if not isinstance(records, list) or len(records) != 1:
            raise ValueError('invalid original proposal identity')
        record = records[0]
        key = RecordStore._key(record['project'], record['record_id'])
        if row['current_proposal'] in (None, row['id']):
            current[key] = row
    for key, row in current.items():
        if row['closed'] is not None or row['state'] in _TERMINAL:
            unknown.discard(key)
            continue
        if row['state'] not in _UNCERTAIN:
            continue
        result = _object(row['result'] or '{}')
        known = result.get('document_id') or journal.get(key, {}).get('knowledge_id')
        if row['state'] == 'submission_unknown' or not known:
            unknown.add(key)
        elif key not in unknown:
            processing.add(key)
    models, invalid_models, ended_invalid, ended_analysis, sources, source_processing = set(), set(), set(), set(), set(), set()
    now = time.time()
    pending_rows = []
    for key, encoded in meta.items():
        if key.startswith('background-model:'):
            receipt = _object(encoded)
            state = model_receipt_state(db, key, receipt, now=now)
            if state == 'ended_analysis':
                ended_analysis.add(key)
            elif state in ('response_invalid', 'ended_invalid'):
                invalid_models.add(key)
                if state == 'ended_invalid':
                    ended_invalid.add(key)
            elif state in MODEL_RECEIPT_PENDING:
                models.add(key)
                if receipt_observer is not None:
                    pending_rows.append((key, receipt, state))
        elif key.startswith('source-upload:'):
            receipt = _object(encoded)
            if receipt.get('state') not in ('verified', 'not_sent', 'submission_unknown', 'submitted'):
                raise ValueError('invalid source receipt state')
            if receipt.get('state') == 'submission_unknown':
                sources.add(key)
            elif receipt.get('state') == 'submitted':
                if receipt.get('document_id'):
                    source_processing.add(key)
                else:
                    sources.add(key)
    if receipt_observer is not None:
        try:
            receipt_observer(db, pending_rows, observed_at if observed_at is not None else now)
        except (KeyError, OSError, ValueError, TypeError, sqlite3.Error):
            pass
    issues = {'available': True, 'native_submissions': len(unknown), 'model_receipts': len(models),
            'model_receipt_id': model_receipt_id(next(iter(models))) if len(models) == 1 else None,
            'model_responses_invalid': len(invalid_models - ended_invalid),
            'source_submissions': len(sources), 'native_processing': len(processing - unknown),
            'source_processing': len(source_processing)}
    return issues, {'model_responses_invalid': len(invalid_models),
                    'model_responses_invalid_ended': len(ended_invalid),
                    'model_analysis_ended_without_result': len(ended_analysis)}


def read_background_status(background, *, receipt_observer=None):
    """A bounded local snapshot; failures stay unknown instead of becoming zero."""
    if background is None:
        return _unavailable('disabled')
    try:
        queue = background.status()
        if not isinstance(queue, dict) or queue.get('state') == 'unavailable':
            return _unavailable()
        directory = Path(background.directory).parent
        path = directory / 'state.sqlite3'
        if not path.is_file():
            return _unavailable()
        # Capture under the same host/container gate as every FlowState reader;
        # projections and receipt proofs run on the query-only in-memory copy.
        def capture_journal(source):
            service = source.execute("SELECT value FROM meta WHERE key='service'").fetchone()
            journal = _journal(directory, service[0] if service else None)
            return {'journal': {key: {name: row.get(name) for name in ('state', 'knowledge_id')}
                                for key, row in journal.items()},
                    'improvement': _improvement(source)}
        with display_snapshot(path, lock=shared_database_lock, capture=capture_journal) as db:
            meta = dict(db.execute("SELECT key,value FROM meta WHERE key IN "
                "('service','published-units:registry','background-maintenance:control') "
                "OR key LIKE 'background-model:%' OR key LIKE 'source-upload:%' "
                "OR key LIKE 'knowledge-health:selection:%'"))
            registry = _object(meta['published-units:registry']) if 'published-units:registry' in meta else None
            published = _published(registry)
            with ReadOnlyReceiptSnapshot(db) as receipt_db:
                issues, audit = _issues(receipt_db, meta, directory, journal=db.display_metadata['journal'],
                                        receipt_observer=receipt_observer, observed_at=getattr(db, 'observed_at', None))
                model_provider = _model_provider_status(receipt_db, meta, directory, now=time.time())
            improvement = db.display_metadata['improvement']
            control = _object(meta.get('background-maintenance:control', '{}'))
        if queue.get('closed'):
            state = 'stopped'
        elif control.get('status') in ('paused', 'cancelled', 'disabled', 'stopped') or control.get('enabled') is False:
            state = 'paused'
        elif (model_provider['state'] == 'unavailable' or any(issues[name]
                for name in ('native_submissions', 'model_receipts', 'model_responses_invalid', 'source_submissions'))):
            state = 'needs_attention'
        elif queue.get('continuation_state') == 'native_wait' or issues['native_processing'] or issues['source_processing']:
            state = 'waiting'
        elif queue.get('worker_running'):
            state = 'processing'
        elif published['available'] and published['remaining'] == 0:
            state = 'completed'
        else:
            state = 'waiting'
        return {'schema_version': 1, 'state': state, 'published': published, 'issues': issues, 'model_provider': model_provider,
                'improvement': improvement,
                'diagnostics': {**queue, **audit}}
    except Exception:
        # Never leak source contents, SQL paths, or receipt details to the page.
        return _unavailable()


def _improvement(db):
    from .rsi_discovery import REGISTRY

    keys = ('effective_unobserved', 'helpful', 'ineffective', 'regression', 'not_effective')
    counts = Counter(dict.fromkeys(keys, 0))
    stored = db.execute('SELECT value FROM meta WHERE key=?', (REGISTRY,)).fetchone()
    candidates = _object(stored[0]).get('candidates', {}) if stored else {}
    for candidate in candidates.values():
        outcome = candidate.get('observation_state')
        if outcome in ('helpful', 'ineffective', 'regression'):
            counts[outcome] += 1
        else:
            effective = candidate.get('execution_phase') == 'effective'
            counts['effective_unobserved' if effective else 'not_effective'] += 1
    knowledge = {'recorded': db.execute('SELECT COUNT(*) FROM uses').fetchone()[0]}
    if FlowState.has_use_ledger(db):
        knowledge.update(db.execute(
            'SELECT outcome,COUNT(*) FROM use_observations WHERE id IN ('
            'SELECT MAX(id) FROM use_observations WHERE event_id IS NOT NULL GROUP BY use_id) '
            'GROUP BY outcome').fetchall())
    return {'engineering': dict(counts), 'knowledge': knowledge}
