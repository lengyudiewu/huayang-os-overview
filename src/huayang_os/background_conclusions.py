"""Bounded public-summary maintenance through the original knowledge writer.

Only deliberately saved, complete public summaries of stopped work are model
input. Prompts, transcript references and local source files are never read.
"""
import re
import hashlib
import json
from itertools import islice

from .background_model import MODEL, QUALITY_MODEL, ReviewDeferred, input_hash, review_key, validate_review, receipt_matches, review_execution
from .background_duplicates import select_originals
from .flow_state import FlowError, canonical, redact, unsent_draft_result
from .knowledge import KnowledgeError
from .records import RecordError, RecordStore, record_identity, validate_manifest, validate_record
from .knowledge_lock import shared_database_lock
from .turn_completion import ended_turn_sql, ready_turn


UNCERTAIN = ('submit_intent', 'submission_unknown', 'submitted', 'tags_pending')
PUBLIC_FIELDS = {'classification', 'complete', 'source', 'knowledge_base_id'}
RECORD_FIELDS = {'project', 'record_id', 'kind', 'status', 'title', 'body', 'sources', 'applies_to', 'excludes'}
SAVED_FIELDS = ('event_id', 'session', 'turn', 'summary', 'evidence')
SCOPED_MAINTENANCE_COMPLETE = 'maintenance_completed_with_retained_work'
_DEFER_QUALITY_PREFIX = 'background-conclusions:deferred-value-quality:'
_MODEL_HOLDS = frozenset(('model_request_unknown_no_resend', 'model_request_not_verified_no_resend',
                          'model_response_invalid_no_resend', 'native_review_pending'))
_REVIEW_HOLDS = frozenset(('public_conclusion_value_requires_review', 'public_conclusion_quality_requires_review',
                           'public_conclusion_existing_proposal_requires_review',
                           'public_conclusion_original_review_required'))


def _published(job):
    # Feed jobs have their own complete-unit receipts and exclusive ownership.
    text = canonical(job['evidence'])
    return (job['id'].startswith('job-unit-') or 'research-results' in text
            or any(key in text for key in ('"research_feed"', '"published_unit"', '"unit_id"')))


def _stopped(m, job):
    return ready_turn(m.state, job['session'], job['turn'])


def _signature(job):
    return input_hash({key: job[key] for key in SAVED_FIELDS})


def _unsent_ambiguity(state, job):
    """Prove a local defer, rather than infer non-submission from an absent reply."""
    if not job or job['stage'] != 'ambiguous' or not job['current_proposal'] or job['closed'] is not None:
        return None
    try:
        with state.db() as db:
            current = db.execute('SELECT * FROM jobs WHERE id=?', (job['id'],)).fetchone()
            proposals = {r['id']:r for r in db.execute('SELECT * FROM proposals WHERE job_id=?', (job['id'],))}
            if (not current or current['stage'] != job['stage'] or current['closed'] is not None
                    or current['current_proposal'] != job['current_proposal']
                    or any(current[k] != job[k] for k in SAVED_FIELDS if k != 'evidence')
                    or json.loads(current['evidence']) != job['evidence']):
                return None
            proposal = proposals.get(job['current_proposal'])
            if proposal is None or any(unsent_draft_result(old, successors=proposals) is None
                                      for old in proposals.values() if old['id'] != proposal['id']):
                return None
            proposal = dict(proposal)
            if (proposal['id'] != job['current_proposal'] or proposal['state'] != 'ambiguous'
                    or proposal['decision'] != 'defer' or proposal['expected_version']
                    or proposal['created'] != proposal['updated'] or json.loads(proposal['result']) != {}):
                return None
            kb, records = validate_manifest(json.loads(proposal['manifest']))
            if len(records) != 1 or records[0]['status'] != 'candidate':
                return None
            record = records[0]
            identity = RecordStore._key(record['project'], record['record_id'])
            if (db.execute('SELECT 1 FROM identities WHERE identity=?', (identity,)).fetchone()
                    or db.execute("SELECT 1 FROM meta WHERE key LIKE 'source-upload:%' "
                        "AND json_extract(value,'$.job_id')=? LIMIT 1", (job['id'],)).fetchone()):
                return None
            journal_path = state.directory / 'records/journal.json'
            if journal_path.exists():
                if journal_path.is_symlink() or journal_path.stat().st_size > 16777216:
                    return None
                journal = json.loads(journal_path.read_text(encoding='utf-8'))
                service = db.execute("SELECT value FROM meta WHERE key='service'").fetchone()
                if (journal.get('schema_version') != 1 or not service or journal.get('service') != service[0]
                        or not isinstance(journal.get('records'), dict) or identity in journal['records']):
                    return None
        return {'id':job['id'], 'proposal_id':proposal['id'], 'kb':kb, 'record':record, 'identity':identity,
                'fingerprint':input_hash([_signature(job), proposal])}
    except (OSError, ValueError, TypeError, KeyError, RecordError, KnowledgeError):
        return None


def _ambiguities(state):
    with state.db() as db:
        ids = [row[0] for row in db.execute("SELECT j.id FROM jobs j JOIN proposals p ON j.current_proposal=p.id "
            "WHERE j.closed IS NULL AND (j.stage='ambiguous' OR p.state='ambiguous' OR p.decision='defer') "
            "ORDER BY j.id LIMIT 33")]
    if len(ids) > 32:
        raise ReviewDeferred('public_conclusion_ambiguity_snapshot_exceeds_bound')
    proofs = [_unsent_ambiguity(state, state.get_job(identifier)) for identifier in ids]
    if any(proof is None for proof in proofs):
        raise ReviewDeferred('public_conclusion_retained_ambiguity_proof_changed')
    return proofs


def _guard_ambiguities(state, kb, record, *, document_id=None, expected=None):
    proofs = _ambiguities(state)
    if expected is not None and [p['fingerprint'] for p in proofs] != expected:
        raise ReviewDeferred('public_conclusion_retained_ambiguity_proof_changed')
    identity = RecordStore._key(record['project'], record['record_id'])
    documents = {(r['knowledge_base_id'], r['document_id']) for r in record.get('source_documents', [])}
    if document_id:
        documents.add((kb, document_id))
    for proof in proofs:
        held = proof['record']
        held_documents = {(r['knowledge_base_id'], r['document_id']) for r in held.get('source_documents', [])}
        if (identity == proof['identity'] or documents & held_documents
                or set(record.get('sources',[])) & set(held.get('sources',[]))
                or ' '.join(record['body'].split()) == ' '.join(held['body'].split())
                or record['project'] == held['project'] and (held['record_id'] in record.get('supersedes', [])
                    or record['record_id'] in held.get('supersedes', []))):
            raise ReviewDeferred('public_conclusion_retained_ambiguity_dependency')


def _retained_reason(state, job):
    """Eligibility only; never discard feedback or invent a public attestation."""
    if not job.get('session') or not job.get('turn'):
        return 'public_conclusion_origin_identity_incomplete'
    if not ready_turn(state, job['session'], job['turn']):
        return 'original_turn_not_stopped'
    event = state.get_event(job['event_id']) if job['event_id'] else None
    if not event or event['state'] != 'work' or event['kind'] != 'UserPromptSubmit':
        return 'public_conclusion_origin_not_ready'
    if _unsent_ambiguity(state, job):
        return 'public_conclusion_unsent_ambiguity_retained'
    if not job['current_proposal']:
        try:
            _approved_evidence(state,job)
        except ReviewDeferred as exc:
            return str(exc)
    return None


def _retained_item(job_id, reason):
    waiting = reason in ('original_turn_not_stopped', 'public_conclusion_origin_identity_incomplete')
    return {'id':job_id, 'status':'waiting' if waiting else 'retained', 'reason':reason,
            'conclusion':('原会话或回合身份不完整，原待办保留，本轮未领取也未入库。'
                          if reason == 'public_conclusion_origin_identity_incomplete' else
                          '原方案明确尚未提交，歧义待核；原待办、方案和证据全部保留，本轮未入库。'
                          if reason == 'public_conclusion_unsent_ambiguity_retained' else
                          '原回合尚未结束，待办保留，本轮未领取也未入库。' if waiting else
                          '材料尚不满足自动公开发布条件，原文、证据和反馈全部保留，本轮未入库。')}


def retained_scan_plan(state, trigger):
    """Re-read only the exact jobs pinned to the original stopped scan."""
    entries = [item[4:].rsplit(':', 1) for item in trigger.get('items', [])
               if isinstance(item, str) and item.startswith('job:')]
    if not entries or len(entries) > 32 or any(len(row) != 2 for row in entries):
        return None
    units = [item[5:].rsplit(':', 1) for item in trigger.get('items', [])
             if isinstance(item, str) and item.startswith('unit:')]
    if units:
        with state.db() as db:
            row = db.execute("SELECT value FROM meta WHERE key='published-units:registry'").fetchone()
        registry = json.loads(row[0]).get('rows', {}) if row else {}
        for unit_id, version in units:
            unit = registry.get(unit_id)
            if (not unit or unit.get('pending') is True or input_hash({key:unit['descriptor'].get(key)
                    for key in ('revision','payload_sha256')}) != version):
                return None
    items, identities = [], []
    for job_id, expected in entries:
        job = state.get_job(job_id)
        if (not job or input_hash([job['summary'], job['evidence']]) != expected
                or job['closed'] is not None or job['stage'] in UNCERTAIN):
            return None
        ambiguity = _unsent_ambiguity(state, job) if job['current_proposal'] else None
        if job['current_proposal'] and not ambiguity:
            return None
        reason = _retained_reason(state, job)
        if reason is None:
            return None  # A ready job still needs its normal authorized consumer.
        item = _retained_item(job['id'], reason)
        items.append(item)
        identities.append([job['id'], _signature(job), reason] + ([ambiguity['fingerprint']] if ambiguity else []))
    return {'fingerprint': input_hash(sorted(identities)), 'items': items}


def _public_evidence(job):
    evidence = job['evidence']
    if not job['summary'].strip() or not evidence:
        raise ReviewDeferred('public_conclusion_complete_summary_required')
    for row in evidence:
        if (not isinstance(row, dict) or set(row) - PUBLIC_FIELDS
                or row.get('classification') != 'public_summary' or row.get('complete') is not True):
            raise ReviewDeferred('public_conclusion_complete_attestation_required')
        if 'knowledge_base_id' in row and (not isinstance(row['knowledge_base_id'], str) or not row['knowledge_base_id']):
            raise ReviewDeferred('public_conclusion_target_ambiguous')
        source = row.get('source')
        if (not isinstance(source, str) or not 1 <= len(source) <= 1000 or source != source.strip()
                or any(ord(c) < 32 for c in source) or redact(source) != source
                or re.search(r'(?i)(?:(?<![a-z0-9])[a-z]:[/\\]|file:|^[/\\]|(?:^|\s)(?:src|docs|work|framework|tests)[/\\])', source)):
            raise ReviewDeferred('public_conclusion_public_source_required')
    if redact(job['summary']) != job['summary'] or '[REDACTED' in job['summary']:
        raise ReviewDeferred('public_conclusion_summary_requires_redaction')
    return evidence


def _approved_evidence(state,job,config=None):
    from .conclusion_contract import consumption_input
    selected=consumption_input(state,job,config)
    if selected['decision']!='public':
        raise ReviewDeferred('public_conclusion_local_carrier_pending' if selected['decision'] in ('no_capture','skill_saved')
                             else selected['reason'] or 'public_conclusion_local_carrier_pending')
    return selected['evidence']


def _saved_subject(job, evidence):
    return {'kind': 'saved_conclusion', 'summary': job['summary'], 'evidence': evidence,
        'owner': {'job_id': job['id'], **{name: job[name] for name in ('event_id', 'session', 'turn')}},
        'instruction': 'Classify reusable public facts only. Defer procedures, rules and private facts.'}


def _completed_value_defer(db, digest, owner):
    key = review_key(digest, MODEL)
    raw = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
    receipt = json.loads(raw[0]) if raw else {}
    result = receipt.get('result')
    if (receipt.get('state') != 'completed' or receipt.get('subject_kind') != 'saved_conclusion'
            or receipt.get('owner') != owner or receipt.get('input_sha256') != digest
            or not isinstance(result, dict) or result.get('decision') != 'defer'
            or receipt.get('result_sha256') != input_hash(result)
            or not receipt_matches(db, key, receipt, role='saved_conclusion', slot=MODEL, digest=digest, owner=owner)):
        return None
    try:
        validate_review(result, digest)
    except ReviewDeferred:
        return None
    return input_hash(receipt)


def _pin_deferred_value_quality(state, job, value_digest, quality_subject):
    """Keep one quality input for the same saved classification once sent."""
    key = _DEFER_QUALITY_PREFIX + job['id']
    owner = quality_subject['owner']
    with state.db() as db:
        db.execute('BEGIN IMMEDIATE')
        first = _completed_value_defer(db, value_digest, owner)
        if first is None:
            raise ReviewDeferred('public_conclusion_original_review_required')
        basis = {'value_input_sha256': value_digest, 'value_receipt_sha256': first,
                 'quality_input_sha256': input_hash(quality_subject), 'job_sha256': _signature(job)}
        row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        previous = json.loads(row[0]) if row else None
        if previous == basis:
            return
        if previous and previous['value_input_sha256'] == value_digest:
            receipt = db.execute('SELECT value FROM meta WHERE key=?',
                (review_key(previous['quality_input_sha256'], QUALITY_MODEL),)).fetchone()
            if receipt and json.loads(receipt[0]).get('state') != 'not_sent':
                # A changed catalog cannot replace a sent review for unchanged
                # saved material or reuse its now-stale duplicate judgment.
                raise ReviewDeferred('public_conclusion_quality_requires_review')
        db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
            (key, canonical(basis)))


def deferred_quality_owner_is_verified(db, key, receipt):
    """Identify only quality reviews backed by the exact completed defer."""
    owner = receipt.get('owner')
    digest = receipt.get('input_sha256')
    if (receipt.get('subject_kind') != 'public_conclusion' or receipt.get('schema_version') != 2
            or not isinstance(digest, str) or key != review_key(digest, QUALITY_MODEL)
            or not isinstance(owner, dict) or set(owner) != {'job_id', 'event_id', 'session', 'turn'}
            or not all(isinstance(value, str) and value for value in owner.values())):
        return False
    saved = db.execute('SELECT value FROM meta WHERE key=?', (_DEFER_QUALITY_PREFIX + owner['job_id'],)).fetchone()
    if not saved:
        return False
    try:
        basis = json.loads(saved[0])
        if basis['quality_input_sha256'] != digest:
            return False
        row = db.execute("SELECT j.id,j.event_id,j.session,j.turn,j.summary,j.evidence FROM jobs j "
            "JOIN events e ON e.id=j.event_id AND e.session=j.session AND e.turn=j.turn "
            "WHERE j.id=? AND e.kind='UserPromptSubmit'", (owner['job_id'],)).fetchone()
        if not row or any(row[field] != owner[field] for field in ('event_id', 'session', 'turn')):
            return False
        job = dict(row)
        job['evidence'] = json.loads(job['evidence'])
        return (basis['job_sha256'] == _signature(job)
                and _completed_value_defer(db, basis['value_input_sha256'], owner) == basis['value_receipt_sha256']
                and isinstance(basis['value_receipt_sha256'], str)
                and receipt_matches(db, key, receipt, role='public_conclusion', slot=QUALITY_MODEL,
                                    digest=digest, owner=owner))
    except (ValueError, TypeError, KeyError):
        return False


def _private_feedback_decision(job, raw):
    """Recognize a completed classifier decision over this exact saved job."""
    from .conclusion_contract import material_fingerprint

    try:
        receipt = json.loads(raw) if raw else {}
    except (TypeError, ValueError):
        return None
    if (not isinstance(receipt, dict) or receipt.get('state') != 'private'
            or receipt.get('reason') != 'private_material_local_only'
            or receipt.get('event_id') != job['event_id'] or 'maintenance_request' in receipt):
        return None
    request = receipt.get('saved_request')
    if (not isinstance(request, dict) or request.get('id') != job['event_id']
            or any(request.get(key) != job[key] for key in ('session', 'turn'))
            or receipt.get('input_hash') != input_hash({key: value for key, value in request.items()
                                                       if key != 'input_hash'})
            or request.get('input_hash') != receipt['input_hash']):
        return None
    material = request.get('saved_material')
    if (not isinstance(material, dict) or material.get('job_id') != job['id']
            or material.get('material_sha256') != material_fingerprint(job)
            or any(material.get(key) != job[key] for key in ('summary', 'evidence'))):
        return None
    return {'decision': 'private', 'reason': receipt['reason'], 'material_sha256': material['material_sha256']}


def _private_feedback_ready(db, job):
    # Preserve a different carrier or any unresolved downstream write. This
    # also verifies the real origin again under the same gate as finish().
    origin = db.execute("SELECT 1 FROM events origin WHERE id=? AND session=? AND turn=? AND turn<>'' "
        "AND kind='UserPromptSubmit' AND state='work' AND evidence_complete=1 AND "
        + ended_turn_sql('origin.session', 'origin.turn'), (job['event_id'], job['session'], job['turn'])).fetchone()
    if not origin or db.execute('SELECT 1 FROM proposals WHERE job_id=? LIMIT 1', (job['id'],)).fetchone():
        return False
    return not db.execute("SELECT 1 FROM meta WHERE key LIKE 'source-upload:%' "
        "AND json_extract(value,'$.job_id')=? AND json_extract(value,'$.state') "
        "IN ('intent','submit_intent','unknown','submission_unknown','submitted') LIMIT 1", (job['id'],)).fetchone()


def _local_disposition_ready(m):
    from .conclusion_contract import saving_feedback, local_request_pending
    with m.state.db() as db:
        ids=[row[0] for row in db.execute("SELECT j.id FROM jobs j "
            "LEFT JOIN meta x ON x.key='conclusion-consumption:'||j.id "
            "LEFT JOIN meta f ON f.key='feedback-fallback:'||j.event_id "
            "WHERE j.closed IS NULL AND j.stage IN ('awaiting_analysis','needs_evidence') AND j.current_proposal IS NULL "
            "AND (json_extract(x.value,'$.decision') IN ('no_capture','skill_saved') OR (x.key IS NULL "
            "AND CASE WHEN json_valid(f.value) THEN json_extract(f.value,'$.state')='private' "
            "AND json_extract(f.value,'$.saved_request.saved_material.job_id')=j.id END)) "
            "ORDER BY j.created,j.id")]
    for identifier in ids:
        job=m.state.get_job(identifier)
        if (not job or job['closed'] is not None or job['current_proposal']
                or job['stage'] not in ('awaiting_analysis', 'needs_evidence')):continue
        event=m.state.get_event(job['event_id'])
        if (not event or event['state']!='work'
                or not job['session'] or event['session']!=job['session'] or event['turn']!=job['turn']):continue
        sessions={job['session']}
        if getattr(m,'payload',{}).get('session'):sessions.add(m.payload['session'])
        binding_key='conclusion-consumption:'+identifier
        feedback_key='feedback-fallback:'+job['event_id']
        keys=['background-maintenance:control']+['background-maintenance:session:'+s for s in sorted(sessions)]
        keys.extend((binding_key, feedback_key))
        with m.state.db() as db:
            if local_request_pending(db, job['id']):continue
            controls={key:(row[0] if (row:=db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()) else None) for key in keys}
            private = controls[binding_key] is None
            if private:
                selected = _private_feedback_decision(job, controls[feedback_key])
                if not selected or not _private_feedback_ready(db, job):continue
            else:
                own_source=db.execute("SELECT 1 FROM meta WHERE key LIKE 'source-upload:%' AND json_extract(value,'$.job_id')=? "
                    "AND json_extract(value,'$.state') IN ('intent','submit_intent','submission_unknown','submitted') LIMIT 1",(job['id'],)).fetchone()
                own_proposal=db.execute("SELECT 1 FROM proposals WHERE job_id=? AND state IN ('submit_intent','submission_unknown','submitted','tags_pending') LIMIT 1",(job['id'],)).fetchone()
                if own_source or own_proposal:continue
        if not private:
            controls.pop(feedback_key)
            selected=saving_feedback(m.state,job,m.runtime.knowledge_config(),m.runtime)
            if selected['status'] != 'local_ready' or selected['decision'] not in ('no_capture','skill_saved'):continue
        enabled=controls['background-maintenance:control']
        if not enabled or json.loads(enabled).get('enabled') is not True:continue
        if any(value and (lambda c:c.get('enabled') is False or c.get('paused') is True or c.get('cancelled') is True
                or c.get('status') in ('paused','cancelled','disabled','stopped'))(json.loads(value))
                for key,value in controls.items() if key.startswith('background-maintenance:')):continue
        yield job,selected,controls,event['kind']


def local_disposition_hint(m):
    """Local continuation even when unrelated remote requests remain uncertain."""
    items=[]
    for job,selected,_,_ in _local_disposition_ready(m):
        items.append([job['id'],selected['material_sha256'],selected['decision']])
        if len(items)==4:break
    return {'fingerprint':input_hash(items),'pending':len(items)} if items else None


def process_local_dispositions(m):
    """Close up to three local decisions using their existing receipts."""
    from .flow_state import fingerprint
    result={'closed':0,'items':[]}
    for job,selected,controls,origin_kind in islice(_local_disposition_ready(m), 3):
        try:
            if hasattr(m,'_guard'):m._guard('local_disposition')
            expected={'summary_utf8':fingerprint(job['summary']),'evidence_json_utf8':fingerprint(canonical(job['evidence'])),
                      'stage':job['stage'],'current_proposal':job['current_proposal'],'controls':controls}
            with shared_database_lock(m.state.path.with_suffix('.access.lock')):
                m.state.ensure_writable()
                if selected['decision'] == 'private':
                    with m.state.db() as db:
                        if not _private_feedback_ready(db, job):continue
                if origin_kind == 'SessionStart' and not job['turn']:
                    # The shared SQLite gate covers this read and the existing
                    # finish CAS over the exact decision and saved material.
                    current = m.state.get_job(job['id'])
                    origin = m.state.get_event(job['event_id'])
                    if (not current or any(current[field] != job[field] for field in ('event_id','session','turn'))
                            or not origin or origin['kind'] != origin_kind or origin['state'] != 'work'
                            or origin['session'] != job['session'] or origin['turn'] != job['turn']):
                        continue
                m.state.finish(job['id'],'no_capture',reason=selected['reason'],expected=expected)
            result['closed']+=1
            result['items'].append({'id':job['id'],'status':'no_capture','reason':selected['reason']})
        except (FlowError,ReviewDeferred):
            continue
    hint=local_disposition_hint(m)
    result.update(remaining=bool(hint),fingerprint=hint['fingerprint'] if hint else None)
    return result


def _kb(m, evidence):
    from .conclusion_contract import target
    try:
        return target(evidence,m.runtime.knowledge_config())
    except FlowError as exc:
        raise ReviewDeferred(str(exc)) from exc


def _candidate(reviewed, evidence):
    value = reviewed.get('record')
    if (not isinstance(value, dict) or not RECORD_FIELDS <= value.keys()
            or value.keys() - RECORD_FIELDS - {'tags', 'supersedes'}
            or value.get('kind') not in ('analysis', 'lesson', 'decision')
            or value.get('status') != 'reference' or value.get('supersedes', []) != []
            or not isinstance(value.get('body'), str) or not 1 <= len(value['body']) <= 4096):
        raise ReviewDeferred('public_conclusion_record_schema_invalid')
    for key in ('applies_to', 'excludes', 'sources'):
        rows = value[key]
        if (not isinstance(rows, list) or len(rows) > 5
                or any(not isinstance(x, str) or len(x) > (1000 if key == 'sources' else 300) for x in rows)):
            raise ReviewDeferred('public_conclusion_record_bounds_invalid')
    sources = {row['source'] for row in evidence}
    if not value['sources'] or not set(value['sources']) <= sources:
        raise ReviewDeferred('public_conclusion_source_invented')
    if 'tags' in value and value['tags'] != reviewed['tags']:
        raise ReviewDeferred('public_conclusion_tags_mismatch')
    value = validate_record({**value, 'tags': reviewed['tags'], 'supersedes': []})
    if redact(canonical(value)) != canonical(value):
        raise ReviewDeferred('public_conclusion_record_requires_redaction')
    return value


def _identity(reviewed, record, originals, discovery, flow):
    identity = record['project'], record['record_id']
    matches = []
    for original in originals:
        try:
            found = record_identity(original['content'])
        except RecordError:
            continue
        if found == identity:
            matches.append(original)
    reserved = [row for row in discovery['registered_identities']
                if row['identity'] == flow.records._key(*identity)]
    if reviewed['action'] == 'create':
        if matches or reserved or reviewed.get('match_id'):
            raise ReviewDeferred('public_conclusion_existing_identity_requires_update')
        return None
    if len(matches) != 1 or reviewed.get('match_id') != matches[0]['id']:
        raise ReviewDeferred('public_conclusion_update_identity_ambiguous')
    if any(row.get('document') not in (None, matches[0]['id']) or row.get('retired_by') for row in reserved):
        raise ReviewDeferred('public_conclusion_registered_identity_changed')
    return matches[0]['version']


def _process(m, job):
    expected = job
    from .conclusion_contract import consumption_input, material_fingerprint
    selected_signature = input_hash(consumption_input(m.state,job))
    with m.state.db() as db:
        binding_row=db.execute('SELECT value FROM meta WHERE key=?',('conclusion-consumption:'+job['id'],)).fetchone()
    expected_binding=binding_row[0] if binding_row else None
    ambiguity_snapshot = [p['fingerprint'] for p in _ambiguities(m.state)]

    def guard(operation):
        m._guard(operation)
        # The originating chat may be paused independently of this worker chat.
        control = m._get('background-maintenance:session:' + job['session'])
        if control and (control.get('enabled') is False or control.get('paused') is True
                or control.get('cancelled') is True
                or control.get('status') in ('paused', 'cancelled', 'disabled', 'stopped')):
            if operation != 'reconcile_read':
                raise ReviewDeferred('public_conclusion_origin_paused')
        current = m.state.get_job(job['id'])
        event = m.state.get_event(job['event_id'])
        if (not current or current['closed'] is not None or not event or event['state'] != 'work'
                or event['kind'] != 'UserPromptSubmit' or not _stopped(m, current)
                or event['session'] != job['session'] or event['turn'] != job['turn']
                or any(current[key] != expected[key] for key in (*SAVED_FIELDS, 'stage', 'current_proposal'))
                or input_hash(consumption_input(m.state,current)) != selected_signature):
            raise ReviewDeferred('public_conclusion_saved_job_changed')

    # An existing proposal is owned by its original request, never by a new model
    # decision. Even a legacy unknown request is read back rather than replaced.
    if job['current_proposal']:
        guard('reconcile_read')
        flow = m._knowledge_flow()
        proposal = flow._proposal(job['current_proposal'])
        if proposal['job_id'] != job['id']:
            raise ReviewDeferred('public_conclusion_proposal_identity_changed')
        if proposal['state'] in UNCERTAIN:
            old = m.recovering
            m.recovering = True
            try:
                result = flow.reconcile(proposal['id'])
            finally:
                m.recovering = old
            if result['state'] == 'tags_pending':
                expected = m.state.get_job(job['id'])
                m._active_conclusion_job = expected
                guard('native_write')
                m._budget()
                result = flow.sync_tags(proposal['id'])
            if result.get('supersession_pending'):
                expected=m.state.get_job(job['id'])
                m._active_conclusion_job = expected
                guard('native_write')
                m._budget()
                result=flow.advance_supersession(proposal['id'],guard=guard)
            return result.get('state') != 'verified'
        if proposal['state'] != 'proposal':
            raise ReviewDeferred('public_conclusion_existing_proposal_requires_review')
        guard('job_write')
        audit = m._get('background-conclusion:' + job['id'])
        receipt = m._get(review_key(audit.get('input_sha256', ''), QUALITY_MODEL)) if audit else None
        if (not audit or audit.get('job_sha256') != _signature(job)
                or audit.get('manifest_sha256') != input_hash(proposal['manifest'])
                or not receipt or receipt.get('state') != 'completed'
                or receipt.get('input_sha256') != audit.get('input_sha256')
                or not isinstance(receipt.get('result'), dict)
                or receipt['result'].get('decision') != 'accept'
                or input_hash(receipt['result']) != receipt.get('result_sha256')
                or receipt['result_sha256'] != audit.get('result_sha256')):
            raise ReviewDeferred('public_conclusion_original_review_required')
        with m.state.db() as db:
            if not receipt_matches(db, review_key(audit['input_sha256'], QUALITY_MODEL), receipt,
                    role='public_conclusion', slot=QUALITY_MODEL, digest=audit['input_sha256'],
                    owner={key:job[key] for key in ('event_id','session','turn')} | {'job_id':job['id']}, audit=audit):
                raise ReviewDeferred('public_conclusion_original_review_required')
        validate_review(receipt['result'], audit['input_sha256'])
        evidence = _approved_evidence(m.state,job,m.runtime.knowledge_config())
        candidate = _candidate(receipt['result'], evidence)
        _guard_ambiguities(m.state, proposal['manifest']['knowledge_base_id'], candidate,
            document_id=receipt['result'].get('match_id'), expected=ambiguity_snapshot)
        if (proposal['manifest']['knowledge_base_id'] != _kb(m, evidence)
                or proposal['manifest']['records'] != [candidate]
                or proposal['decision'] != receipt['result'].get('action')):
            raise ReviewDeferred('public_conclusion_original_review_changed')
        guard('native_write')
        m._budget()
        _guard_ambiguities(m.state, proposal['manifest']['knowledge_base_id'], candidate,
            document_id=receipt['result'].get('match_id'), expected=ambiguity_snapshot)
        result = flow.commit(proposal['id'], allow_model_cost=True)
        return result.get('state') != 'verified'
    if job['stage'] in UNCERTAIN:
        raise ReviewDeferred('public_conclusion_original_request_missing')
    guard('job_read')
    evidence = _approved_evidence(m.state,job)
    subject = _saved_subject(job, evidence)

    def finish_no_value(reviewed):
        m.state.finish(job['id'], 'no_capture', reason=reviewed['reason'], expected={
            'summary_utf8':hashlib.sha256(job['summary'].encode('utf8')).hexdigest(),
            'evidence_json_utf8':hashlib.sha256(canonical(job['evidence']).encode('utf8')).hexdigest(),
            'stage':job['stage'],'current_proposal':job['current_proposal'],
            'controls':{'conclusion-consumption:'+job['id']:expected_binding}})
        return False

    from .saved_model_receipt_closure import record_saved_analysis_return, saved_analysis_ended_for_subject
    independent_public_review = saved_analysis_ended_for_subject(m.state, subject)
    deferred_value_digest = None
    if not independent_public_review:
        try:
            reviewed = m.model.review(subject, guard=guard)
        except ReviewDeferred as exc:
            if str(exc) == 'model_request_not_verified_no_resend':
                record_saved_analysis_return(m.state, subject, getattr(m, 'payload', None) or {})
            raise
        validate_review(reviewed, input_hash(subject))
        guard('job_write')
        if reviewed['decision'] == 'no_value':
            return finish_no_value(reviewed)
        if reviewed['decision'] == 'defer':
            deferred_value_digest = input_hash(subject)
            independent_public_review = True
        elif reviewed['decision'] != 'accept':
            raise ReviewDeferred('public_conclusion_value_requires_review')
    evidence = _approved_evidence(m.state,job,m.runtime.knowledge_config())
    kb = _kb(m, evidence)
    flow = m._knowledge_flow()
    guard('native_read')
    discovery = flow.discover(kb, job['summary'])
    if discovery['unresolved_submissions'] and not flow.conclusion_read_scope(job, discovery.get('pending_sha256')):
        raise ReviewDeferred('public_conclusion_original_submission_unverified')
    originals = select_originals(m, flow, discovery, job['summary'], guard)
    subject = {'kind': 'public_conclusion', 'summary': job['summary'], 'evidence': evidence,
               'owner':{'job_id':job['id'],'event_id':job['event_id'],'session':job['session'],'turn':job['turn']},
               'knowledge_base_id': kb, 'existing_knowledge': originals, 'existing_tags': discovery['existing_tags'],
               'existing_catalog': discovery['catalog'], 'original_ids_read': [row['id'] for row in originals],
               'registered_identities': discovery['registered_identities'],
               'record_schema': {'required': sorted(RECORD_FIELDS), 'kind': ['analysis', 'lesson', 'decision'],
                                 'status': 'reference', 'body_max_chars': 4096, 'max_conditions': 5,
                                 'sources': [row['source'] for row in evidence], 'supersedes': []},
               'instruction': 'Return short supported facts only; preserve exact existing project/record_id on update. '
                              'The complete catalogue is metadata only: only original_ids_read have actual originals. '
                              'If any unread entry could contain the same knowledge or identity, defer. '
                              'Rules and reusable procedures belong in skills; ambiguous identity must defer.'}
    if independent_public_review:
        subject['instruction'] += (' Decide independently whether the evidence provides reusable public value. '
            'Return no_value only when the evidence clearly provides none. Defer if evidence or identity is ambiguous.')
    if deferred_value_digest:
        guard('job_write')
        _pin_deferred_value_quality(m.state, job, deferred_value_digest, subject)
    reviewed = m.model.review(subject, guard=guard)
    validate_review(reviewed, input_hash(subject))
    guard('job_write')
    if (independent_public_review and reviewed['decision'] == 'no_value'
            and not {'record', 'action', 'match_id'} & reviewed.keys() and not reviewed.get('tags')):
        return finish_no_value(reviewed)
    if reviewed['decision'] != 'accept':
        raise ReviewDeferred('public_conclusion_quality_requires_review')
    candidate = _candidate(reviewed, evidence)
    _guard_ambiguities(m.state, kb, candidate, document_id=reviewed.get('match_id'), expected=ambiguity_snapshot)
    version = _identity(reviewed, candidate, originals, discovery, flow)
    manifest = {'schema_version': 1, 'knowledge_base_id': kb, 'records': [candidate]}
    validate_manifest(manifest)
    guard('job_write')
    m._put('background-conclusion:' + job['id'], {'job_sha256': _signature(job), 'input_sha256': input_hash(subject),
           'result_sha256': input_hash(reviewed), 'manifest_sha256': input_hash(manifest), 'model': QUALITY_MODEL,
           **review_execution(m.state, subject)})
    guard('job_write')
    proposal = flow.propose(job['id'], discovery['id'], manifest, decision=reviewed['action'],
                            reason=reviewed['reason'], reviewed_ids=[row['id'] for row in discovery['catalog']],
                            expected_version=version,expected_material=material_fingerprint(job))
    expected = m.state.get_job(job['id'])
    m._active_conclusion_job = expected
    guard('native_write')
    m._budget()
    _guard_ambiguities(m.state, kb, candidate, document_id=reviewed.get('match_id'), expected=ambiguity_snapshot)
    result = flow.commit(proposal['id'], allow_model_cost=True)
    return result.get('state') != 'verified'


def conclusion_page_hint(m):
    payload = getattr(m, 'payload', None) or {}
    owner = payload.get('_system_run', {}).get('run_id') or payload.get('event_id')
    page = m._get('background-conclusions:page:' + owner) if owner else None
    return ({'fingerprint':input_hash(page), 'owner':owner} if page and page.get('continuable')
            and not page.get('done') else None)


def _model_hold(m, job, reason):
    """Project an unchanged original receipt and any exact terminal observation."""
    if job['current_proposal'] or reason not in _MODEL_HOLDS | {
            'public_conclusion_value_requires_review', 'public_conclusion_quality_requires_review'}:
        return None
    try:
        evidence = _approved_evidence(m.state, job)
    except ReviewDeferred:
        return None
    subject = _saved_subject(job, evidence)
    digest = input_hash(subject)
    key = review_key(digest, MODEL)
    receipt = m._get(key)
    if not receipt or receipt.get('owner') != subject['owner'] or receipt.get('input_sha256') != digest:
        return None
    job_hash = _signature(job)
    if receipt.get('state') == 'completed' and receipt.get('result', {}).get('decision') == 'defer':
        if reason == 'public_conclusion_value_requires_review':
            return None  # Older scans held a valid defer before the quality step existed.
        basis = m._get(_DEFER_QUALITY_PREFIX + job['id'])
        if (not basis or basis.get('value_input_sha256') != digest or basis.get('job_sha256') != job_hash
                or basis.get('value_receipt_sha256') != input_hash(receipt)):
            return None
        digest = basis['quality_input_sha256']
        key = review_key(digest, QUALITY_MODEL)
        receipt = m._get(key)
        if not receipt or receipt.get('owner') != subject['owner'] or receipt.get('input_sha256') != digest:
            return None
    if reason in _MODEL_HOLDS and receipt.get('state') not in ('intent', 'unknown', 'response_invalid'):
        return None
    if reason == 'public_conclusion_value_requires_review' and (
            receipt.get('state') != 'completed' or receipt.get('result', {}).get('decision') in ('accept', 'no_value', 'defer')):
        return None
    if reason == 'public_conclusion_quality_requires_review' and (
            receipt.get('subject_kind') != 'public_conclusion' or receipt.get('state') != 'completed'
            or receipt.get('result', {}).get('decision') == 'accept'):
        return None
    from .saved_model_receipt_closure import PREFIX, _staged_response, saved_native_unknown
    if _staged_response(m.state, key) or m._get(PREFIX + digest):
        return None
    if reason == 'native_review_pending':
        with m.state.db() as db:
            if saved_native_unknown(db, key, receipt, now=m.state.clock()):
                reason = 'model_request_unknown_no_resend'
    return input_hash([job_hash, receipt]), reason


def process_conclusions(maintenance, *, recovery_only=False):
    """Return True for unfinished eligible work, keeping ineligible jobs intact."""
    m = maintenance
    m._conclusion_scan_items = []
    audits = []
    deferred, examined = False, 0
    payload = getattr(m, 'payload', None) or {}
    owner = payload.get('_system_run', {}).get('run_id') or payload.get('event_id')
    key = 'background-conclusions:page:' + owner if owner else None
    page = m._get(key) if key and not recovery_only else None
    if not page or page.get('done'):
        with m.state.db() as db:
            upper = db.execute('SELECT COALESCE(created,0),id FROM jobs WHERE closed IS NULL '
                'ORDER BY COALESCE(created,0) DESC,id DESC LIMIT 1').fetchone()
        page = {'cursor':[-1,''], 'upper':list(upper) if upper else [-1,''], 'done':False,'continuable':False}
    cursor, upper = page['cursor'], page['upper']
    unsettled = page.get('unsettled', False)
    retained_count = page.get('retained_count', 0)
    if key and cursor != [-1, '']:
        prior_scan = m._get('background-conclusions:scan:' + owner) or {}
        m._conclusion_scan_items = list(prior_scan.get('items', []))[:50]
    with m.state.db() as db:
        rows = db.execute('SELECT id,COALESCE(created,0) AS created FROM jobs WHERE closed IS NULL '
            'AND (COALESCE(created,0),id)>(?,?) AND (COALESCE(created,0),id)<=(?,?) '
            'ORDER BY COALESCE(created,0),id LIMIT 200', (*cursor,*upper)).fetchall()
    for row in rows:
        job = m.state.get_job(row['id'])
        position = [row['created'],row['id']]
        if not job or job['closed'] is not None:
            cursor = position
            continue
        if _published(job):
            cursor = position
            continue
        retained = _retained_reason(m.state, job)
        if retained is not None:
            item = _retained_item(job['id'], retained)
            m._conclusion_scan_items.append(item)
            retained_count += 1
            if owner:
                audits.append(('background-conclusions:retained:' + job['id'],
                               item | {'job_sha256': _signature(job)}))
            cursor = position
            continue
        if recovery_only:
            if not job['current_proposal']:
                cursor = position
                continue
            proposal = m._knowledge_flow()._proposal(job['current_proposal'])
            if proposal['state'] not in UNCERTAIN:
                cursor = position
                continue
        elif owner:
            hold_key = 'background-conclusions:retained:' + job['id']
            hold = m._get(hold_key)
            current = _model_hold(m, job, hold.get('reason')) if hold and hold.get('fingerprint') else None
            if current and hold['fingerprint'] == current[0]:
                projected = hold | {'reason': current[1]}
                m._conclusion_scan_items.append({k: projected[k] for k in ('id', 'reason', 'status')})
                if projected != hold:
                    audits.append((hold_key, projected))
                retained_count += 1
                deferred = True
                cursor = position
                continue
        if examined == 3:
            deferred = True
            break
        examined += 1
        previous_session = getattr(m, '_active_subject_session', None)
        previous_job = getattr(m, '_active_conclusion_job', None)
        m._active_subject_session = job['session']
        m._active_conclusion_job = job
        if m._new_work_fence in ('original_submission_not_verified', 'model_request_unknown_no_resend',
                                'model_request_not_verified_no_resend'):
            m._new_work_fence = None  # Re-prove this item's scope in the guard.
        try:
            blocked = _process(m, job)
            unsettled |= blocked
        except (ReviewDeferred, FlowError, KnowledgeError, ValueError) as exc:
            blocked = True
            reason = str(exc) if isinstance(exc, ReviewDeferred) else 'public_conclusion_requires_review'
            current = _model_hold(m, job, reason) if owner and reason in _MODEL_HOLDS | _REVIEW_HOLDS else None
            if current:
                fingerprint, reason = current
            item = {'id': job['id'], 'status': 'retained', 'reason': reason}
            m._conclusion_scan_items.append(item)
            if reason in _MODEL_HOLDS | _REVIEW_HOLDS:
                retained_count += 1
                if current:
                    audits.append(('background-conclusions:retained:' + job['id'], item | {'fingerprint': fingerprint}))
            else:
                unsettled = True
        finally:
            m._active_subject_session = previous_session
            m._active_conclusion_job = previous_job
        deferred |= blocked
        cursor = position
        # Budget, pause and unassignable uncertainty remain run-level fences.
        # An item-local defer does not starve later independently proved work.
        if m._new_work_fence and m._new_work_fence not in (
                'original_submission_not_verified','model_request_unknown_no_resend',
                'model_request_not_verified_no_resend'):
            deferred = blocked = True
            break
    with m.state.db() as db:
        more = bool(db.execute('SELECT 1 FROM jobs WHERE closed IS NULL '
            'AND (COALESCE(created,0),id)>(?,?) AND (COALESCE(created,0),id)<=(?,?) LIMIT 1',
            (*cursor,*upper)).fetchone())
    deferred |= more
    if key and not recovery_only:
        audits.append((key, {'cursor': cursor, 'upper': upper, 'done': not more, 'unsettled': unsettled,
            'retained_count': retained_count,
            'continuable': more and m._new_work_fence in (None, 'original_submission_not_verified',
                                                           'model_request_unknown_no_resend')}))
    if owner:
        audits.append(('background-conclusions:scan:' + owner, {'items': m._conclusion_scan_items[:50],
            'eligible_pending': unsettled or more, 'checked_at': m.state.clock()}))
    if audits:
        with m.state.db() as db:
            db.executemany('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value '
                'WHERE meta.value<>excluded.value', [(key, canonical(value)) for key, value in audits])
    return deferred
