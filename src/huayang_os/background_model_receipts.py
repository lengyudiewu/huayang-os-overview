"""Exact maintenance closure of model consumers; outcomes remain unknown.

A closure ends the wait, never resolves the outcome or permits a replay. The
caller holds the background-tasks gate; this module performs no remote calls.
"""
from copy import deepcopy
import hashlib
import json
import math
import re
import time

from .flow_state import canonical, read_json_meta as _read_receipt_meta


_LEGACY_FIELDS = frozenset(('state', 'model', 'input_sha256', 'created_at', 'authorization', 'reason'))
_CLOSURE_FIELDS = frozenset(('schema_version', 'receipt_key', 'original_sha256', 'outcome',
    'disposition', 'replay_policy', 'mode', 'closed_at', 'authorization_event', 'lifecycle'))


class ReceiptClosureError(ValueError):
    pass


class _CachedMetaCursor:
    def __init__(self, row):
        self._rows = iter(()) if row is None else iter((row,))

    def fetchone(self):
        return next(self._rows, None)

    def fetchall(self):
        return list(self._rows)

    def __iter__(self):
        return self._rows


class ReadOnlyReceiptSnapshot:
    """Reuse exact metadata and reference fields in one read transaction.

    The caller retains the same query-only BEGIN until context exit; live
    state readers also retain their database gate. Exact JSON meta bytes may be parsed once here;
    each caller receives an independent container copy. Proof outcomes,
    safety filtering and dispatch/write authority are never cached.
    """
    _REFERENCE_BATCH_SIZE = 256

    def __init__(self, db):
        self._db = db
        self._meta = {}
        self._json_meta = {}
        self._raw_rows = {}
        self._closed = False
        self._require_readonly_transaction()

    def _require_readonly_transaction(self):
        if self._closed:
            raise ValueError('receipt_snapshot_closed')
        if not self._db.in_transaction or self._db.execute('PRAGMA query_only').fetchone()[0] != 1:
            self._meta.clear()
            self._json_meta.clear()
            self._raw_rows.clear()
            raise ValueError('receipt_readonly_transaction_required')

    def __enter__(self):
        self._require_readonly_transaction()
        return self

    def __exit__(self, *args):
        self._closed = True
        self._meta.clear()
        self._json_meta.clear()
        self._raw_rows.clear()
        self._db = None

    def _json_value(self, key):
        self._require_readonly_transaction()
        if not isinstance(key, str):
            raise ValueError('receipt_meta_key_invalid')
        if key not in self._json_meta:
            row = self.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
            self._json_meta[key] = json.loads(row[0]) if row else None
        return self._json_meta[key]

    def json_meta(self, key, *path):
        """Copy only the requested original JSON branch inside this snapshot."""
        value = self._json_value(key)
        for field in path:
            if not isinstance(value, dict):
                return None
            value = value.get(field)
        return deepcopy(value)

    def json_meta_text_rows(self, key, collection, *path):
        """Project immutable original row identities and a nested text field."""
        value = self._json_value(key)
        rows = value.get(collection) if isinstance(value, dict) else None
        if not isinstance(rows, dict):
            raise ValueError('receipt_meta_collection_invalid')
        fields = []
        for identity, row in rows.items():
            if not isinstance(row, dict):
                raise ValueError('receipt_meta_row_invalid')
            for field in path:
                row = row.get(field) if isinstance(row, dict) else None
            fields.append((identity, row if isinstance(row, str) else None))
        return fields

    def _contains_token(self, name, sql, token):
        """Re-evaluate native SQLite instr over bounded batches of raw fields.

        Reading each candidate set once avoids repeated table/index walks on
        the shared mount. Binding each field unchanged preserves SQLite's type
        and encoding semantics. Each proof searches the raw fields again.
        """
        self._require_readonly_transaction()
        if name not in self._raw_rows:
            self._raw_rows[name] = tuple(value for row in self._db.execute(sql) for value in row)
        values = self._raw_rows[name]
        for start in range(0, len(values), self._REFERENCE_BATCH_SIZE):
            batch = values[start:start + self._REFERENCE_BATCH_SIZE]
            placeholders = ','.join(['(?)'] * len(batch))
            match = self._db.execute(
                f'SELECT 1 FROM (VALUES {placeholders}) WHERE instr(column1,?) > 0 LIMIT 1',
                (*batch, token),
            ).fetchone()
            if match is not None:
                return True
        return False

    def proposal_contains(self, token):
        return self._contains_token('proposals', 'SELECT manifest,result FROM proposals', token)

    def source_upload_contains(self, token):
        # Keep the original LIKE case aliases and canonical binary prefix.
        return self._contains_token('source-upload', """SELECT value FROM meta WHERE key IN (
            SELECT key FROM meta WHERE key>='source-upload:' COLLATE BINARY
                AND key<'source-upload;' COLLATE BINARY
            UNION ALL SELECT key FROM meta WHERE key LIKE 'source-upload:%'
                AND NOT (key>='source-upload:' COLLATE BINARY AND key<'source-upload;' COLLATE BINARY)
            )""", token)

    def execute(self, sql, parameters=()):
        self._require_readonly_transaction()
        if (' '.join(sql.split()).lower() == 'select value from meta where key=?'
                and isinstance(parameters, (tuple, list)) and len(parameters) == 1
                and isinstance(parameters[0], str)):
            key = parameters[0]
            if key not in self._meta:
                self._meta[key] = self._db.execute(sql, parameters).fetchone()
            return _CachedMetaCursor(self._meta[key])
        # All other SQL runs unchanged; do not carry cached rows across any
        # transaction/control statement a future caller might introduce.
        if not sql.lstrip().lower().startswith('select '):
            self._meta.clear()
            self._json_meta.clear()
            self._raw_rows.clear()
        return self._db.execute(sql, parameters)


def _require(condition):
    if not condition:
        raise ReceiptClosureError('legacy_model_closure_evidence_invalid')


def _timestamp(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def _hash(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def _original(key, receipt):
    _require(isinstance(receipt, dict) and set(receipt) in (_LEGACY_FIELDS, _LEGACY_FIELDS | {'closure'}))
    original = {name: receipt[name] for name in _LEGACY_FIELDS}
    _require(original['state'] == 'unknown'
        and original['model'] in ('mimo-v2.6-flash', 'mimo-v2.6-pro')
        and _hash(original['input_sha256']) and _timestamp(original['created_at'])
        and original['authorization'] == 'current_flow_budget'
        and original['reason'] == 'model_request_not_verified_no_resend'
        and key == 'background-model:' + original['model'] + ':' + original['input_sha256'])
    return original, hashlib.sha256(canonical(original).encode('utf8')).hexdigest()


def _validate(key, receipt, now):
    original, digest = _original(key, receipt)
    audit = receipt.get('closure')
    _require(isinstance(audit, dict) and set(audit) == _CLOSURE_FIELDS)
    _require(type(audit['schema_version']) is int and audit['schema_version'] == 1
        and audit['receipt_key'] == key and audit['original_sha256'] == digest
        and audit['outcome'] == 'unknown' and audit['disposition'] == 'closed_unrecoverable'
        and audit['replay_policy'] == 'no_resend' and audit['mode'] == 'explicit_maintenance'
        and _timestamp(now) and _timestamp(audit['closed_at'])
        and original['created_at'] <= audit['closed_at'] <= now)
    event = audit['authorization_event']
    _require(isinstance(event, dict) and set(event) == {'id', 'session', 'turn', 'kind', 'created'}
        and isinstance(event['id'], str) and re.fullmatch(r'evt-[0-9a-f]{32}', event['id']) is not None
        and all(isinstance(event[name], str) and len(event[name]) <= 200 for name in ('session', 'turn'))
        and bool(event['session'])
        and event['kind'] == 'UserPromptSubmit' and _timestamp(event['created'])
        and original['created_at'] <= event['created'] <= audit['closed_at'])
    lifecycle = audit['lifecycle']
    _require(isinstance(lifecycle, dict) and set(lifecycle) == {'workbench', 'gateway'})
    for evidence in lifecycle.values():
        _require(isinstance(evidence, dict)
            and set(evidence) == {'container_id', 'started_at', 'observed_at', 'verified'}
            and _hash(evidence['container_id']) and evidence['verified'] is True
            and _timestamp(evidence['started_at']) and _timestamp(evidence['observed_at'])
            and original['created_at'] < evidence['started_at'] <= evidence['observed_at'] <= audit['closed_at'])
    _require(lifecycle['workbench']['container_id'] != lifecycle['gateway']['container_id'])
    return audit


def legacy_closure_is_valid(db, key, receipt, *, now=None):
    """Pure durable audit validation; event pruning cannot reopen a closed wait.

    ``db`` is retained as an explicit caller context, but not read: authorization
    was verified against the original event atomically by close_legacy_unknown.
    """
    try:
        _validate(key, receipt, time.time() if now is None else now)
        return True
    except (ReceiptClosureError, TypeError, ValueError, OverflowError):
        return False


def close_legacy_unknown(state, *, key, expected_sha256, authorization_event_id, lifecycle):
    """Close an exact legacy receipt once under the caller's background gate.

    Lifecycle evidence is collected and verified by the authorized maintenance
    caller. No age threshold, scheduler, or recovery path invokes this function.
    """
    _require(isinstance(key, str) and _hash(expected_sha256))
    _require(isinstance(authorization_event_id, str))
    now = state.clock()
    with state.db() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        _require(row is not None)
        try:
            receipt = json.loads(row[0])
        except (TypeError, ValueError):
            raise ReceiptClosureError('legacy_model_closure_receipt_invalid') from None
        original, digest = _original(key, receipt)
        _require(digest == expected_sha256)
        if 'closure' in receipt:
            audit = _validate(key, receipt, now)
            _require(audit['authorization_event']['id'] == authorization_event_id and audit['lifecycle'] == lifecycle)
            return receipt
        _require(row[0] == canonical(original))
        event = db.execute('SELECT id,session,turn,kind,created FROM events WHERE id=?', (authorization_event_id,)).fetchone()
        _require(event is not None and event['kind'] == 'UserPromptSubmit')
        # JSON copying fixes the submitted evidence at the time of the write.
        try:
            evidence = json.loads(canonical(lifecycle))
        except (TypeError, ValueError):
            raise ReceiptClosureError('legacy_model_closure_evidence_invalid') from None
        closed = dict(original, closure={'schema_version': 1, 'receipt_key': key,
            'original_sha256': digest, 'outcome': 'unknown', 'disposition': 'closed_unrecoverable',
            'replay_policy': 'no_resend', 'mode': 'explicit_maintenance', 'closed_at': now,
            'authorization_event': dict(event), 'lifecycle': evidence})
        _validate(key, closed, now)
        updated = db.execute('UPDATE meta SET value=? WHERE key=? AND value=?', (canonical(closed), key, row[0]))
        _require(updated.rowcount == 1)
        return closed


# The RSI implementation is separate so legacy proof contracts remain intact.
from .rsi_model_receipt_closure import (  # noqa: E402
    prove_rsi_analysis_wait, close_rsi_analysis_wait, rsi_analysis_closure_is_valid)


def is_ended_consumer(db, key, receipt, *, now):
    """Pure analysis consumption ended; the model outcome remains unknown."""
    if receipt.get('subject_kind') == 'rsi_candidate':
        from .rsi_model import rsi_received_invalid_is_ended
        return (rsi_analysis_closure_is_valid(db, key, receipt, now=now)
                or rsi_received_invalid_is_ended(db, key, receipt, now=now))
    if receipt.get('subject_kind') == 'knowledge_organization':
        from .organization_model_receipt_closure import organization_analysis_closure_is_valid
        return organization_analysis_closure_is_valid(db, key, receipt, now=now)
    if receipt.get('subject_kind') == 'saved_conclusion':
        from .saved_model_receipt_closure import saved_analysis_closure_is_valid
        return saved_analysis_closure_is_valid(db, key, receipt, now=now)
    if receipt.get('subject_kind') in ('research_absorption', 'weknora_upgrade_assessment'):
        from .maintenance_analysis_closure import maintenance_analysis_closure_is_valid
        return maintenance_analysis_closure_is_valid(db, key, receipt, now=now)
    if receipt.get('subject_kind') == 'knowledge_retirement_catalog':
        from .health_model_receipt_closure import health_catalog_closure_is_valid
        return health_catalog_closure_is_valid(db, key, receipt, now=now)
    return False


CONNECTION_RETRY_PREFIX='background-model-connection-retry:'
CONNECTION_RETRY_POLICY='background-model-connection-retry-policy:v1'


def _retry_hash(value):
    return hashlib.sha256(canonical(value).encode('utf8')).hexdigest()


def _retry_execution(db,key,receipt):
    from .background_model import receipt_matches,logical_slot
    from .model_bindings import load_binding
    if (receipt.get('schema_version')!=2 or receipt.get('state')!='unknown'
            or any(name in receipt for name in ('received_at','response_id','result'))
            or not receipt_matches(db,key,receipt,role=receipt.get('subject_kind'),
                slot=logical_slot(receipt),digest=receipt.get('input_sha256'),owner=receipt.get('owner'))):
        return None
    binding=load_binding(db,receipt['execution_binding']['id'])
    if (not binding or binding.get('billing_policy')!='existing_mimo_token_plan'
            or not str(binding.get('actual_model','')).startswith('mimo-')):
        return None
    return binding


def _retry_grant_record(key,receipt,event,now,max_retries,evidence,*,policy=None):
    value={'schema_version':1,'id':'connection-retry-'+_retry_hash([key,_retry_hash(receipt),event])[:32],
        'receipt_key':key,'input_sha256':receipt['input_sha256'],'owner':receipt.get('owner'),
        'subject_kind':receipt['subject_kind'],'execution_binding':receipt['execution_binding'],
        'origin_request_id':receipt['request_id'],'origin_receipt_sha256':_retry_hash(receipt),
        'authorization_event':event,'created_at':now,'expires_at':None,
        'expiry_policy':'control_and_attempt_limit',
        'connection_evidence':evidence,'max_retries':max_retries,'delays_seconds':[1,2,4],'consumed':[],
        'authorization_kind':'persistent_connection_policy' if policy else 'exact_request'}
    if policy:value['policy_sha256']=_retry_hash(policy)
    return value


def authorize_connection_retry_policy(state,*,authorization_event_id):
    """One durable prospective grant scope; never a route or budget change."""
    from .engineering_rsi import _running
    state.ensure_writable()
    with state.db() as db:
        event=db.execute('SELECT id,session,turn,kind,created FROM events WHERE id=?',(authorization_event_id,)).fetchone()
        if not event or event['kind']!='UserPromptSubmit' or not _running(db,authorization_event_id):
            raise ReceiptClosureError('connection_retry_policy_authorization_invalid')
        old=db.execute('SELECT value FROM meta WHERE key=?',(CONNECTION_RETRY_POLICY,)).fetchone()
        if old:
            value=json.loads(old[0])
            if value.get('authorization_event')==dict(event):return value
            raise ReceiptClosureError('connection_retry_existing_policy_requires_review')
        value={'schema_version':1,'enabled':True,'scope':'model_review_mimo_existing_token_plan',
            'authorization_event':dict(event),'created_at':state.clock(),'max_retries':3,
            'delays_seconds':[1,2,4],'possible_previous_delivery_acknowledged':True}
        db.execute('INSERT INTO meta VALUES (?,?)',(CONNECTION_RETRY_POLICY,canonical(value)))
        return value


def _retry_policy(db):
    row=db.execute('SELECT value FROM meta WHERE key=?',(CONNECTION_RETRY_POLICY,)).fetchone()
    value=json.loads(row[0]) if row else {}
    event=value.get('authorization_event',{})
    actual=db.execute('SELECT id,session,turn,kind,created FROM events WHERE id=?',(event.get('id'),)).fetchone()
    return value if (value.get('schema_version')==1 and value.get('enabled') is True
        and value.get('scope')=='model_review_mimo_existing_token_plan' and value.get('max_retries')==3
        and value.get('delays_seconds')==[1,2,4] and value.get('possible_previous_delivery_acknowledged') is True
        and _timestamp(value.get('created_at')) and actual and dict(actual)==event and event.get('kind')=='UserPromptSubmit') else None


def ensure_connection_retry_grant(state,key,receipt):
    """Only new structured connection failures inherit the prospective policy."""
    if receipt.get('connection_error',{}).get('kind') not in ('connection_error','timeout'):return None
    with state.db() as db:
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
        if not row or json.loads(row[0])!=receipt or not _retry_execution(db,key,receipt):return None
        old=db.execute('SELECT value FROM meta WHERE key=?',(CONNECTION_RETRY_PREFIX+_retry_hash(key),)).fetchone()
        if old:return json.loads(old[0])
        policy=_retry_policy(db)
        if (not policy or receipt.get('created_at',0)<policy['created_at']
                or is_ended_consumer(db,key,receipt,now=state.clock())):return None
        state.ensure_writable()
        value=_retry_grant_record(key,receipt,policy['authorization_event'],state.clock(),3,
            receipt['connection_error']['kind'],policy=policy)
        db.execute('INSERT INTO meta VALUES (?,?)',(CONNECTION_RETRY_PREFIX+_retry_hash(key),canonical(value)))
        return value


def authorize_connection_retries(state,*,key,expected_receipt_sha256,authorization_event_id,
        max_retries=3,legacy_connection_authorized=False):
    """Explicit exact-request grant; ambiguity/possible usage remains on record.

    The legacy flag is only for a human-authorized exact old connection failure
    whose gateway identity was not retained. It is not a not-sent attestation.
    No request is dispatched by granting; the resident consumer must resume.
    """
    from .engineering_rsi import _running
    if type(max_retries) is not int or not 1<=max_retries<=3 or type(legacy_connection_authorized) is not bool:
        raise ReceiptClosureError('connection_retry_grant_invalid')
    state.ensure_writable();now=state.clock();grant_key=CONNECTION_RETRY_PREFIX+_retry_hash(key)
    with state.db() as db:
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
        receipt=json.loads(row[0]) if row else {}
        if (_retry_hash(receipt)!=expected_receipt_sha256 or not _retry_execution(db,key,receipt)
                or not _running(db,authorization_event_id)):
            raise ReceiptClosureError('connection_retry_original_or_authorization_invalid')
        event=db.execute('SELECT id,session,turn,kind,created FROM events WHERE id=?',(authorization_event_id,)).fetchone()
        kind=receipt.get('connection_error',{}).get('kind')
        if kind not in ('connection_error','timeout') and not legacy_connection_authorized:
            raise ReceiptClosureError('connection_retry_connection_evidence_required')
        if not event or event['kind']!='UserPromptSubmit' or event['created']<receipt['created_at']:
            raise ReceiptClosureError('connection_retry_explicit_new_authorization_required')
        old=db.execute('SELECT value FROM meta WHERE key=?',(grant_key,)).fetchone()
        if old:
            value=json.loads(old[0])
            if (value.get('origin_receipt_sha256')==expected_receipt_sha256
                    and value.get('authorization_event')==dict(event) and value.get('max_retries')==max_retries):
                return value
            raise ReceiptClosureError('connection_retry_existing_grant_requires_review')
        grant=_retry_grant_record(key,receipt,dict(event),now,max_retries,
            kind if kind in ('connection_error','timeout') else 'legacy_connection_authorized_under_uncertainty')
        db.execute('INSERT INTO meta VALUES (?,?)',(grant_key,canonical(grant)))
        return grant


def _retry_expiry_valid(grant,now):
    # New grants survive process/machine downtime. Existing finite grants stay
    # strict until an exact CAS migration preserves their original allowance.
    if grant.get('expiry_policy')=='control_and_attempt_limit':
        return grant.get('expires_at') is None
    return ('expiry_policy' not in grant and _timestamp(grant.get('expires_at'))
        and now<grant['expires_at'])


def connection_retry_plan(db,key,receipt,*,now,_allow_exhausted=False):
    """Pure, short local readiness; an ended consumer needs this new grant."""
    from .engineering_rsi import _running
    try:
        if not _retry_execution(db,key,receipt):return None
        grant_key=CONNECTION_RETRY_PREFIX+_retry_hash(key)
        row=db.execute('SELECT value FROM meta WHERE key=?',(grant_key,)).fetchone()
        grant=json.loads(row[0]) if row else {}
        event=grant.get('authorization_event',{})
        actual=db.execute('SELECT id,session,turn,kind,created FROM events WHERE id=?',(event.get('id'),)).fetchone()
        consumed=grant.get('consumed')
        if (grant.get('schema_version')!=1 or grant.get('receipt_key')!=key
                or grant.get('input_sha256')!=receipt.get('input_sha256') or grant.get('owner')!=receipt.get('owner')
                or grant.get('subject_kind')!=receipt.get('subject_kind')
                or grant.get('execution_binding')!=receipt.get('execution_binding')
                or not actual or dict(actual)!=event
                or not _timestamp(now) or not _timestamp(grant.get('created_at'))
                or grant['created_at']>now or not _retry_expiry_valid(grant,now) or not isinstance(consumed,list)
                or type(grant.get('max_retries')) is not int or not 1<=grant['max_retries']<=3
                or (len(consumed)>=grant['max_retries'] and not (_allow_exhausted and len(consumed)==3))
                or grant.get('delays_seconds')!=[1,2,4]):
            return None
        owner=receipt.get('owner')
        if isinstance(owner,dict) and owner.get('event_id') and not _running(db,owner['event_id']):
            return None
        if grant.get('authorization_kind')=='persistent_connection_policy':
            policy=_retry_policy(db)
            if (not policy or _retry_hash(policy)!=grant.get('policy_sha256')
                    or is_ended_consumer(db,key,receipt,now=now)):return None
        elif grant.get('authorization_kind')!='exact_request' or not _running(db,event.get('id')):
            return None
        if consumed:
            if (any(item.get('attempt')!=index for index,item in enumerate(consumed,1))
                    or consumed[-1].get('request_id')!=receipt.get('request_id')
                    or receipt.get('connection_error',{}).get('kind') not in ('connection_error','timeout')):
                return None
        elif (receipt.get('request_id')!=grant.get('origin_request_id')
                or _retry_hash(receipt)!=grant.get('origin_receipt_sha256')
                or receipt.get('connection_error',{}).get('kind') not in ('connection_error','timeout')
                   and grant.get('connection_evidence')!='legacy_connection_authorized_under_uncertainty'):
            return None
        return {'grant_key':grant_key,'grant_id':grant['id'],'grant_sha256':_retry_hash(grant),
            'receipt_sha256':_retry_hash(receipt),'attempt':len(consumed)+1,
            'delay_seconds':grant['delays_seconds'][min(len(consumed),2)]}
    except (KeyError,TypeError,ValueError,AttributeError):
        return None


def resume_connection_retry_grant(state,*,key,expected_grant_sha256,
        expected_receipt_sha256,origin_receipt_sha256,authorization_event_id):
    """Migrate an exact legacy TTL grant; never create or replenish retries.

    The original UserPromptSubmit and receipt identity remain authoritative.
    This short local transaction only removes the elapsed-time barrier;
    current control, execution binding and remaining allowance must still pass.
    """
    state.ensure_writable();now=state.clock()
    grant_key=CONNECTION_RETRY_PREFIX+_retry_hash(key)
    with state.db() as db:
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('SELECT value FROM meta WHERE key=?',(grant_key,)).fetchone()
        current=db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
        grant=json.loads(row[0]) if row else {}
        receipt=json.loads(current[0]) if current else {}
        if (not row or not current or _retry_hash(grant)!=expected_grant_sha256
                or _retry_hash(receipt)!=expected_receipt_sha256
                or grant.get('origin_receipt_sha256')!=origin_receipt_sha256
                or grant.get('authorization_event',{}).get('id')!=authorization_event_id
                or grant.get('authorization_kind')!='exact_request'
                or 'expiry_policy' in grant or 'expiry_migration' in grant
                or not _timestamp(grant.get('created_at')) or not _timestamp(grant.get('expires_at'))
                or grant['expires_at']!=grant['created_at']+3600):
            raise ReceiptClosureError('connection_retry_legacy_resume_identity_changed')
        restored=dict(grant,expires_at=None,expiry_policy='control_and_attempt_limit',
            expiry_migration={'previous_expires_at':grant['expires_at'],
                'previous_grant_sha256':expected_grant_sha256,'migrated_at':now})
        updated=db.execute('UPDATE meta SET value=? WHERE key=? AND value=?',
            (canonical(restored),grant_key,row[0]))
        if updated.rowcount!=1 or connection_retry_plan(db,key,receipt,now=now) is None:
            # Raising rolls the transaction back, including the grant update.
            raise ReceiptClosureError('connection_retry_legacy_resume_not_ready')
        return restored


def consume_connection_retry(db,key,old,new,plan,*,now):
    """Archive the old unknown unchanged and atomically claim one new attempt."""
    current=connection_retry_plan(db,key,old,now=now)
    if current!=plan or new.get('request_id')==old.get('request_id'):
        raise ReceiptClosureError('connection_retry_grant_or_receipt_changed')
    grant=json.loads(db.execute('SELECT value FROM meta WHERE key=?',(plan['grant_key'],)).fetchone()[0])
    history_key='background-model-attempt:'+_retry_hash([key,old['request_id']])
    archive={'receipt_key':key,'request_id':old['request_id'],'receipt_sha256':_retry_hash(old),'receipt':old}
    existing=db.execute('SELECT value FROM meta WHERE key=?',(history_key,)).fetchone()
    if existing and json.loads(existing[0])!=archive:
        raise ReceiptClosureError('connection_retry_history_conflict')
    if not existing:db.execute('INSERT INTO meta VALUES (?,?)',(history_key,canonical(archive)))
    grant['consumed'].append({'attempt':plan['attempt'],'previous_request_id':old['request_id'],
        'previous_receipt_sha256':_retry_hash(old),'request_id':new['request_id'],'at':now})
    db.execute('UPDATE meta SET value=? WHERE key=?',(canonical(grant),plan['grant_key']))

CONNECTION_FALLBACK_POLICY='background-model-connection-fallback-policy:v1'
CONNECTION_FALLBACK_PREFIX='background-model-connection-fallback:'


def authorize_connection_fallback_policy(state, *, authorization_event_id):
    from .engineering_rsi import _running
    state.ensure_writable()
    with state.db() as db:
        event=db.execute('SELECT id,session,turn,kind,created FROM events WHERE id=?',(authorization_event_id,)).fetchone()
        if not event or event['kind']!='UserPromptSubmit' or not _running(db,authorization_event_id):
            raise ReceiptClosureError('connection_fallback_authorization_invalid')
        old=db.execute('SELECT value FROM meta WHERE key=?',(CONNECTION_FALLBACK_POLICY,)).fetchone()
        if old:
            value=json.loads(old[0])
            if value.get('authorization_event')==dict(event):return value
            raise ReceiptClosureError('connection_fallback_existing_policy_requires_review')
        value={'schema_version':1,'enabled':True,'scope':'mimo_flash_to_pro_after_connection_retries',
            'authorization_event':dict(event),'created_at':state.clock(),'max_fallbacks':1}
        db.execute('INSERT INTO meta VALUES (?,?)',(CONNECTION_FALLBACK_POLICY,canonical(value)))
        return value


def connection_fallback_policy(db):
    row=db.execute('SELECT value FROM meta WHERE key=?',(CONNECTION_FALLBACK_POLICY,)).fetchone()
    policy=json.loads(row[0]) if row else {}
    event=policy.get('authorization_event',{})
    actual=db.execute('SELECT id,session,turn,kind,created FROM events WHERE id=?',(event.get('id'),)).fetchone()
    return policy if (policy.get('schema_version')==1 and policy.get('enabled') is True
        and policy.get('scope')=='mimo_flash_to_pro_after_connection_retries' and policy.get('max_fallbacks')==1
        and _timestamp(policy.get('created_at')) and actual and dict(actual)==event
        and event.get('kind')=='UserPromptSubmit') else None


def connection_fallback_plan(db,key,receipt,*,now):
    from .engineering_rsi import _running
    from .model_bindings import FLASH,PRO
    binding=_retry_execution(db,key,receipt)
    if (not binding or binding.get('actual_model')!=FLASH or binding.get('fallback_parent')
            or receipt.get('connection_error',{}).get('kind') not in ('connection_error','timeout')
            or is_ended_consumer(db,key,receipt,now=now)):return None
    frozen=binding.get('connection_fallback',{});policy=connection_fallback_policy(db)
    if (not policy or frozen.get('policy')!=policy or binding['created_at']<policy['created_at']
            or not isinstance(frozen.get('selection'),dict) or frozen['selection'].get('actual_model')!=PRO):return None
    owner=receipt.get('owner')
    if isinstance(owner,dict) and owner.get('event_id') and not _running(db,owner['event_id']):return None
    grant_key=CONNECTION_RETRY_PREFIX+_retry_hash(key)
    row=db.execute('SELECT value FROM meta WHERE key=?',(grant_key,)).fetchone()
    grant=json.loads(row[0]) if row else {}
    consumed=grant.get('consumed',[])
    # Reuse the complete original grant checks; relax only its exhausted limit.
    if (len(consumed)!=3 or grant.get('max_retries')!=3
            or connection_retry_plan(db,key,receipt,now=now,_allow_exhausted=True) is None):return None
    fallback_key=CONNECTION_FALLBACK_PREFIX+_retry_hash(key)
    if db.execute('SELECT 1 FROM meta WHERE key=?',(fallback_key,)).fetchone():return None
    return {'fallback_key':fallback_key,'receipt_sha256':_retry_hash(receipt),
        'grant_sha256':_retry_hash(grant),'policy_sha256':_retry_hash(policy),'parent_binding':receipt['execution_binding']}


def consume_connection_fallback(db,key,old,new,plan,*,now):
    from .model_bindings import load_binding,binding_ref,_validate_fallback_parent
    if connection_fallback_plan(db,key,old,now=now)!=plan or old['request_id']==new['request_id']:
        raise ReceiptClosureError('connection_fallback_plan_changed')
    child=load_binding(db,new['execution_binding']['id'])
    if not child or binding_ref(child)!=new['execution_binding'] or child.get('fallback_parent')!=plan['parent_binding']:
        raise ReceiptClosureError('connection_fallback_child_invalid')
    _validate_fallback_parent(db,child)
    history_key='background-model-attempt:'+_retry_hash([key,old['request_id']])
    archive={'receipt_key':key,'request_id':old['request_id'],'receipt_sha256':_retry_hash(old),'receipt':old}
    existing=db.execute('SELECT value FROM meta WHERE key=?',(history_key,)).fetchone()
    if existing and json.loads(existing[0])!=archive:raise ReceiptClosureError('connection_fallback_history_conflict')
    if not existing:db.execute('INSERT INTO meta VALUES (?,?)',(history_key,canonical(archive)))
    db.execute('INSERT INTO meta VALUES (?,?)',(plan['fallback_key'],canonical({**plan,'request_id':new['request_id'],'at':now})))
