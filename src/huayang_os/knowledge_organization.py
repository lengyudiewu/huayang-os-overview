"""Bounded semantic organization, using the existing flow for every native write.

Titles select candidates; exact originals decide a merge. This journal tracks a
maintenance cycle, not a second knowledge database. Unknown items retain their
original operations while unrelated groups continue.
"""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
import math
import re

from .background_model import (ModelReview, ReviewDeferred, input_hash, review_key, model_for,
    ended_invalid_selection, CATALOG_RECOVERY_POLICY, MODEL)
from .background_maintenance import _install_transport_guard
from .flow import KnowledgeFlow
from .flow_budget import check_budget
from .flow_state import FlowError, canonical, fingerprint
from .gateway import request_json
from .knowledge_lock import writer_lock
from .knowledge import KnowledgeError
from .locking import LockBusy
from .native_records import NativeRecordClient
from .native_user import NativeUserError
from .records import RecordError, record_identity, render_record, validate_record
from .research_cleanup import NativeResearchCleanup

PREFIX = 'knowledge-organization:'
FINAL = frozenset(('merged', 'kept_separate', 'no_change', 'skipped', 'held', 'analysis_ended'))
INDEX_RECHECK_SECONDS = 900


def organization_policy(runtime):
    """Read the same local authorization and catalog scope at each entry point."""
    path = runtime.work_root / 'config/knowledge-organization.json'
    if not path.is_file() or path.is_symlink():
        raise ReviewDeferred('organization_not_enabled')
    policy = json.loads(path.read_text(encoding='utf-8'))
    if (not isinstance(policy, dict) or policy.get('schema_version') != 1
            or policy.get('enabled') is not True or policy.get('model') != 'mimo-v2.6-pro'):
        raise ReviewDeferred('organization_not_enabled')
    event_id = policy.get('authorization_event_id')
    if not isinstance(event_id, str) or not event_id:
        raise ReviewDeferred('organization_authorization_missing')
    config = runtime.knowledge_config()
    allowed = policy.get('knowledge_base_ids')
    if (not isinstance(allowed, list) or not allowed
            or any(not isinstance(kb, str) or not kb for kb in allowed)
            or len(set(allowed)) != len(allowed)
            or not set(allowed) <= set(config['knowledge_base_ids'])
            or set(allowed) & set(config.get('source_knowledge_base_ids', []))
            or set(allowed) & set(config.get('profile_knowledge_base_ids', []))):
        raise ReviewDeferred('organization_scope_invalid')
    return policy


class _MergeCleanup(NativeResearchCleanup):
    def _retired_document(self, value):
        doc = value['document_id']
        original = self.flow.client.read_original(doc)
        info = self.flow.client.document_info(doc)
        retired = value['retirement']
        if (info.get('id') != doc or info['knowledge_base_id'] != retired['knowledge_base_id']
                or original['knowledge_base_id'] != retired['knowledge_base_id']
                or info['updated_at'] != original['updated_at']
                or info.get('type') != 'manual' or info.get('parse_status') != 'completed'
                or record_identity(original['content']) != tuple(value['record_identity'])
                or fingerprint(original['content']) != retired['content_hash']
                or not value.get('native_retirement') and original['updated_at'] != retired['version']
                or self.native.base_url != self.flow.client.base):
            raise FlowError('organization_retired_binding_changed')
        return original


def select_groups(result, catalog):
    if result.get('decision') != 'accept':
        raise ReviewDeferred('organization_catalog_deferred')
    record = result.get('record')
    if not isinstance(record, dict) or set(record) != {'groups'} or not isinstance(record['groups'], list) or len(record['groups']) > 24:
        raise ReviewDeferred('organization_groups_invalid')
    known = {item['id']: item for item in catalog}
    seen, groups = set(), []
    for item in record['groups']:
        if (not isinstance(item, dict) or set(item) != {'ids', 'topic'}
                or not isinstance(item['ids'], list) or not 2 <= len(item['ids']) <= 4
                or any(not isinstance(i, str) or i not in known or i in seen for i in item['ids'])
                or len(set(item['ids'])) != len(item['ids'])
                or not isinstance(item['topic'], str) or not item['topic']):
            raise ReviewDeferred('organization_groups_invalid')
        if len({known[i]['knowledge_base_id'] for i in item['ids']}) != 1:
            # Cross-library moves are a separate authorized operation.
            continue
        seen.update(item['ids'])
        ids = sorted(item['ids'])
        groups.append({'id': fingerprint(canonical([known[i] for i in ids]))[:32],
                       'ids': ids, 'topic': item['topic'][:120], 'state': 'selected'})
    return groups


def merge_records(result, originals):
    """Make the model choose meaning, never identities, sources or authority."""
    if result.get('decision') != 'accept':
        raise ReviewDeferred('organization_semantic_deferred')
    plan = result.get('record')
    keys = {'action', 'target_id', 'absorbed_ids', 'title', 'body', 'applies_to', 'excludes', 'limitations'}
    if not isinstance(plan, dict) or set(plan) != keys or plan['action'] not in ('merge', 'keep_separate', 'no_change'):
        raise ReviewDeferred('organization_plan_invalid')
    if plan['action'] != 'merge':
        if plan != dict(action=plan['action'], target_id=None, absorbed_ids=[], title='', body='', applies_to=[], excludes=[], limitations=[]):
            raise ReviewDeferred('organization_nonmerge_invalid')
        return plan['action'], []
    target, absorbed = plan['target_id'], plan['absorbed_ids']
    if (target not in originals or not isinstance(absorbed, list) or not 1 <= len(absorbed) <= 3
            or len(set(absorbed)) != len(absorbed) or target in absorbed
            or any(i not in originals for i in absorbed)
            or not isinstance(plan['body'], str) or not 1 <= len(plan['body']) <= 3500):
        raise ReviewDeferred('organization_target_invalid')
    records = [originals[i]['record'] for i in [target, *absorbed]]
    if any(record['status'] != 'reference' for record in records):
        raise ReviewDeferred('organization_cannot_rewrite_adopted')
    merged = deepcopy(records[0])
    merged.update({k: plan[k] for k in ('title', 'body')})
    merged['tags'] = result['tags']
    # A reference remains conservative: no original condition can disappear
    # because a model abbreviated it. Different conditions remain labelled by
    # original identity; this does not promote any research to an adopted rule.
    conditions = []
    extra_conditions = []
    for key in ('applies_to', 'excludes', 'limitations'):
        values = plan[key]
        if not isinstance(values, list) or any(not isinstance(v, str) or not v.strip() for v in values):
            raise ReviewDeferred('organization_conditions_invalid')
        prior = list(dict.fromkeys(value for row in records for value in row.get(key, [])))
        additional = [v for v in dict.fromkeys(values) if v not in prior]
        merged[key] = prior + additional
        if additional:
            label = {'applies_to':'补充适用条件', 'excludes':'补充排除条件', 'limitations':'补充局限'}[key]
            extra_conditions.append(label + '：' + '；'.join(additional))
    for doc, row in zip([target, *absorbed], records):
        conditions.append('### ' + row['title'] + '（weknora-document:' + doc + '）\n'
            + '\n'.join(label + '：' + ('；'.join(row.get(key, [])) or '未指定')
                        for key,label in (('applies_to','原适用范围'),('excludes','原排除条件'),('limitations','原局限'))))
    merged['body'] += '\n\n## 各来源的适用条件\n\n按所用结论核对应来源的条件；不得把条件列表视为任一项成立即可采用全文。\n\n' + '\n\n'.join(conditions)
    if extra_conditions:
        merged['body'] += '\n\n## 本次合并的补充限定\n\n以下限定与相关来源条件共同适用，不扩大原结论范围。\n\n' + '\n'.join(extra_conditions)
    # Preserve provenance exactly; a semantic decision cannot erase dependencies.
    for key in ('sources', 'source_documents'):
        values = []
        for row in records:
            for value in row.get(key, []):
                if value not in values:
                    values.append(value)
        if values or key == 'sources':
            merged[key] = values
    # Retirement is a subsequent exact write after the new body reads back.
    # Do not set supersedes early: existing resolve must not retire originals
    # before the validated merged body exists.
    validate_record(merged)
    actions = [{'document_id': target, 'record': merged, 'operation': 'merge_target'}]
    for i in absorbed:
        retired = deepcopy(originals[i]['record'])
        retired['status'] = 'superseded'
        retired['body'] = ('本条已并入现行参考知识（保留原身份用于修订核对）：\n\n'
                           + 'weknora-document:' + target + '\n\n'
                           + '请按目标条目的当前正文、适用条件与局限使用。')
        retired['tags'] = retired.get('tags') or result['tags']
        validate_record(retired)
        actions.append({'document_id': i, 'record': retired, 'operation': 'merge_retire'})
    return 'merge', actions


class KnowledgeOrganization:
    def __init__(self, runtime, state, *, flow=None, model=None, lifecycle=None):
        self.runtime, self.state = runtime, state
        self.flow, self.lifecycle = flow, lifecycle
        self.model = model or ModelReview(runtime, state)
        self.policy = None
        self.payload = None

    def _get(self, key):
        with self.state.db() as db:
            row = db.execute('SELECT value FROM meta WHERE key=?', (PREFIX + key,)).fetchone()
        return json.loads(row[0]) if row else None

    def _put(self, key, value):
        with self.state.db() as db:
            db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                       (PREFIX + key, canonical(value)))

    def _configure(self):
        self.policy = organization_policy(self.runtime)
        event = self.state.get_event(self.policy['authorization_event_id'])
        if (not event or event['kind'] != 'UserPromptSubmit' or not event['session']
                or ('_system_run' in self.payload and self.payload.get('event_id') != event['id'])):
            raise ReviewDeferred('organization_authorization_missing')
        self.policy['session'] = event['session']
        allowed = self.policy['knowledge_base_ids']
        options = self.payload.get('task_options', {})
        self.scope_reassessment = options.get('reassess_scope')
        if self.scope_reassessment is not None and (
                not isinstance(self.scope_reassessment, dict)
                or set(self.scope_reassessment) != {'cycle_id', 'group_id'}
                or any(not isinstance(value, str) or not re.fullmatch('[a-f0-9]{32}', value)
                       for value in self.scope_reassessment.values())):
            raise ReviewDeferred('organization_scope_reassessment_invalid')
        chosen = options.get('knowledge_base_ids', allowed)
        if not isinstance(chosen, list) or not chosen or not set(chosen) <= set(allowed):
            raise ReviewDeferred('organization_scope_invalid')
        self.kbs = sorted(set(chosen))
        limit = options.get('limit', 3)
        if type(limit) is not int or not 1 <= limit <= 3:
            raise ReviewDeferred('organization_batch_invalid')
        self.limit = limit
        self._guard('read')
        if self.flow is None:
            factory = getattr(self.runtime, 'native_record_client', None)
            client = factory() if factory else NativeRecordClient.from_runtime(self.runtime, actor='knowledge-organization')
            client = _install_transport_guard(client, self._guard)
            self.flow = KnowledgeFlow(self.state, client, pipeline_session=event['session'], pipeline_limit=4)
        if self.lifecycle is None:
            from .knowledge_lifecycle import KnowledgeLifecycle
            self.lifecycle = KnowledgeLifecycle(self.flow)

    def _guard(self, operation):
        if operation == 'reconcile_read':
            return
        keys = ['background-maintenance:control', 'background-maintenance:session:' + self.policy['session']]
        with self.state.db() as db:
            rows = {key: db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone() for key in keys}
        if not rows[keys[0]]:
            raise ReviewDeferred('background_maintenance_not_enabled')
        for row in rows.values():
            if row:
                control = json.loads(row[0])
                if (control.get('enabled') is False or control.get('paused') or control.get('cancelled')
                        or control.get('status') in ('paused', 'cancelled', 'disabled', 'stopped')):
                    raise ReviewDeferred('background_maintenance_paused')
        self.state.ensure_writable()

    def _catalog(self):
        catalog = [dict(row, knowledge_base_id=kb) for kb in self.kbs for row in self.flow.catalog(kb)]
        with self.state.db() as db:
            current = {row['document']:dict(row) for row in db.execute(
                'SELECT document,kb,version,status FROM identities WHERE document IS NOT NULL')}
        # Skip only an exact already-resolved version. New/native-only versions
        # remain candidates and are resolved before any semantic/write action.
        excluded = self._channel_exclusions(catalog)
        return [row for row in catalog if row['id'] not in excluded and not (row['id'] in current
            and current[row['id']]['kb'] == row['knowledge_base_id']
            and current[row['id']]['version'] == row['updated_at']
            and current[row['id']]['status'] != 'reference')]

    def _channel_exclusions(self, catalog):
        """Prove exact current non-durable identities; ambiguity stays eligible for checking."""
        from .published_units import PublishedUnits, PROJECT, _record_id
        from .records import RecordStore
        excluded = {}
        with self.state.db() as db:
            registry = PublishedUnits._load(db)
            if not registry:
                return excluded
            bindings = {}
            for uid, item in registry['rows'].items():
                binding = item.get('current_binding') or item.get('binding') or {}
                bindings.setdefault(binding.get('document_id'), []).append((uid, item, binding))
            for native in catalog:
                matches = bindings.get(native['id'], [])
                if len(matches) != 1 or native['knowledge_base_id'] not in self.kbs:
                    continue
                uid, item, binding = matches[0]
                lane = item['descriptor']['lane']
                if lane not in ('event', 'process'):
                    continue
                current = db.execute('SELECT * FROM identities WHERE identity=?',
                    (RecordStore._key(PROJECT, _record_id(uid)),)).fetchone()
                if (not current or current['document'] != native['id'] or current['status'] != 'reference'
                        or current['kb'] != native['knowledge_base_id'] or current['version'] != native['updated_at']):
                    continue
                # Reuse the source's state/revision/invalidation and exact binding
                # guard in its own lane; never infer exclusion from an old label.
                if PublishedUnits._consumption_block(db, PROJECT, _record_id(uid), native['id'], lane=lane,
                        content_hash=current['content_hash'], version=native['updated_at'],
                        knowledge_base_id=native['knowledge_base_id']) is not None:
                    continue
                excluded[native['id']] = {'document_id': native['id'], 'knowledge_base_id': native['knowledge_base_id'],
                    'version': native['updated_at'], 'unit_id': uid, 'lane': lane}
        return excluded

    def _reassess_group_scope(self, cycle, group_id):
        """Split one proven unsent held group, without touching native knowledge."""
        groups = [group for group in cycle['groups'] if group['id'] == group_id]
        if len(groups) != 1:
            raise ReviewDeferred('organization_scope_reassessment_group_missing')
        group = groups[0]
        if group.get('scope_reassessment'):
            return group.get('remaining_group_id')
        if (group['state'] != 'held' or group.get('resume_state') != 'selected'
                or group.get('reason') != 'organization_current_reference_required'
                or any(group.get(key) for key in ('actions', 'operations', 'originals', 'model_input', 'target_receipt'))
                or not 2 <= len(group['ids']) <= 4):
            raise ReviewDeferred('organization_scope_reassessment_requires_unsent_group')
        native = [dict(self._scope_info(doc), id=doc) for doc in group['ids']]
        excluded = self._channel_exclusions(native)
        if not excluded:
            raise ReviewDeferred('organization_scope_reassessment_not_proven')
        remaining = [item for item in native if item['id'] not in excluded]
        successor = None
        if remaining:
            successor = {'id': fingerprint(canonical([group_id, remaining]))[:32],
                'ids': [item['id'] for item in remaining], 'topic': group['topic'],
                'state': 'selected' if len(remaining) >= 2 else 'kept_separate', 'split_from': group_id}
            if len(remaining) == 1:
                successor['reason'] = 'organization_single_in_scope_member'
            cycle['groups'].append(successor)
        group.update(state='skipped', reason='organization_outside_durable_consumption_channel',
            conclusion='其他消费通道成员已明确排除；其余成员另列处理，未执行合并。',
            scope_reassessment=True, scope_exclusions=list(excluded.values()), excluded_ids=list(excluded),
            remaining_group_id=successor['id'] if successor else None)
        cycle['state'] = 'processing'
        cycle.pop('completed', None)
        self._put('cycle:' + cycle['id'], cycle)
        return group['remaining_group_id']

    def _scope_info(self, document_id, expected_kb=None):
        native = self.flow.client.document_info(document_id)
        kb = native.get('knowledge_base_id')
        if kb not in self.kbs or expected_kb is not None and kb != expected_kb:
            raise ReviewDeferred('organization_scope_changed')
        return native

    def _original(self, document_id):
        from .knowledge_lifecycle import original_record
        self._guard('native_read')
        before = self._scope_info(document_id)
        current = self.flow.resolve(document_id)
        if not current['reference_eligible'] or current['metadata']['status'] != 'reference':
            raise ReviewDeferred('organization_current_reference_required')
        native = self._scope_info(document_id, before['knowledge_base_id'])
        if native.get('updated_at') != current['version']:
            raise ReviewDeferred('organization_original_changed')
        record = original_record({'content': current['content']})
        return {'document_id': document_id, 'version': current['version'],
                'content_hash': current['content_hash'], 'record': record,
                'knowledge_base_id': native['knowledge_base_id']}

    def _step(self, group, cycle):
        if group['state'] == 'selected':
            with ThreadPoolExecutor(max_workers=min(4, len(group['ids']))) as pool:
                originals = dict(zip(group['ids'], pool.map(self._original, group['ids'])))
            if len({row['knowledge_base_id'] for row in originals.values()}) != 1:
                raise ReviewDeferred('organization_group_scope_changed')
            subject = {'kind': 'knowledge_organization', 'schema_version': 1,
                       'originals': originals, 'trust': 'accepted_reference_organize_only'}
            if group.get('model_input') and group['model_input'] != input_hash(subject):
                raise ReviewDeferred('organization_original_changed_during_model_recovery')
            group['model_input'] = input_hash(subject)
            group['originals'] = {key: {k:v for k,v in row.items() if k != 'record'} for key,row in originals.items()}
            self._put('cycle:' + cycle['id'], cycle)
            from .background_model import review_execution
            try:
                result = self.model.review(subject, guard=self._guard)
            finally:
                execution = review_execution(self.state, subject)
                if execution:
                    group['execution'] = execution
                    self._put('cycle:' + cycle['id'], cycle)
            action, actions = merge_records(result, originals)
            group.update(model_input=input_hash(subject), conclusion=result['reason'])
            if action != 'merge':
                group['state'] = 'kept_separate' if action == 'keep_separate' else 'no_change'
                return
            # Exact bodies/versions are temporary recovery material for this group.
            group.update(state='applying', actions=actions, action_index=0,
                         originals={key: {k:v for k,v in row.items() if k != 'record'} for key,row in originals.items()})
            self._put('cycle:' + cycle['id'], cycle)
            return
        if group['state'] != 'applying':
            return
        index = group['action_index']
        action = group['actions'][index]
        self._guard('native_write')
        frozen = group['originals'][action['document_id']]
        expected_kb = frozen.get('knowledge_base_id')
        if expected_kb is None:
            raise ReviewDeferred('organization_scope_unverified')
        self._scope_info(action['document_id'], expected_kb)
        def check_frozen_original(document_id):
            evidence = group['originals'][document_id]
            self._scope_info(document_id, evidence['knowledge_base_id'])
            original = self.flow.client.read_original(document_id)
            if (original.get('knowledge_base_id') != evidence['knowledge_base_id']
                    or original['updated_at'] != evidence['version']
                    or fingerprint(original['content']) != evidence['content_hash']):
                raise ReviewDeferred('organization_original_changed')

        absorbed = [member['document_id'] for member in group['actions'] if member['operation'] == 'merge_retire'
                    ] if action['operation'] == 'merge_target' else []

        def check_before_merge_send():
            if not absorbed:
                return
            from .knowledge_lifecycle import load
            with self.state.db() as db:
                intent = load(db, action['operation_id'])
                proposal = db.execute('SELECT p.state FROM jobs j JOIN proposals p ON p.id=j.current_proposal WHERE j.id=?',
                    (intent['job_id'],)).fetchone() if intent else None
            # Allow original readback and tag recovery after a possible body write.
            if proposal and proposal['state'] != 'proposal':
                return
            for document_id in absorbed:
                check_frozen_original(document_id)

        def target_current():
            if action['operation'] != 'merge_retire':
                return
            target = group.get('target_receipt')
            if not target:
                raise ReviewDeferred('organization_target_not_confirmed')
            if target.get('knowledge_base_id') is None:
                raise ReviewDeferred('organization_scope_unverified')
            if target['document_id'] == action['document_id'] or target['knowledge_base_id'] != expected_kb:
                raise FlowError('organization_retirement_target_invalid')
            self._scope_info(target['document_id'], target['knowledge_base_id'])
            current = self.flow.resolve(target['document_id'])
            if (not current['reference_eligible'] or current['metadata']['status'] != 'reference'
                    or current['version'] != target['version'] or current['content_hash'] != target['content_hash']):
                raise ReviewDeferred('organization_target_changed')
        target_current()
        if not action.get('operation_id'):
            check_frozen_original(action['document_id'])
            for document_id in absorbed:
                check_frozen_original(document_id)
            intent = self.lifecycle.prepare_update(action['document_id'], action['record'],
                event_id=self.policy['authorization_event_id'], operation=action['operation'], group_id=group['id'])
            action['operation_id'] = intent['id']
            self._put('cycle:' + cycle['id'], cycle)
        # Cash indexing checks belong at the actual commit; no restriction on
        # MiMo interpretation because an unrelated embedding budget is exhausted.
        def write_guard(operation):
            self._guard(operation)
            if operation in ('native_write', 'commit'):
                self._scope_info(action['document_id'], expected_kb)
                target_current()
                check_budget(self.runtime, request=getattr(self.runtime, 'request_json', request_json))
                check_before_merge_send()
        retirement = action.get('index_retirement')
        response = (self.lifecycle.advance(action['operation_id'], guard=write_guard)
                    if retirement is None else {'state':'completed', 'after':retirement['retirement']})
        action['last_state'] = response['state']
        if response['state'] == 'completed':
            if action['operation'] == 'merge_retire' and not self._retire_index(
                    action, response['after'], group, cycle, target_current):
                return
            if index == 0:
                group['target_receipt'] = response['after']
            group.pop('retry_count', None)
            group.pop('next_retry', None)
            group['action_index'] += 1
            if group['action_index'] == len(group['actions']):
                group.update(state='merged', target_id=group['actions'][0]['document_id'],
                    absorbed_ids=[a['document_id'] for a in group['actions'][1:]],
                    operations=[a['operation_id'] for a in group['actions']])
                group.pop('actions', None)
                group.pop('originals', None)
        elif response['state'] in ('submission_unknown', 'unknown'):
            self._defer_group(group, 'organization_original_submission_unknown')

    def _retire_index(self, action, after, group, cycle, target_current):
        doc, record = action['document_id'], action['record']
        if (after['document_id'] != doc
                or after['knowledge_base_id'] != group['originals'][doc]['knowledge_base_id']
                or record['status'] != 'superseded'
                or after['content_hash'] != fingerprint(render_record(record))):
            raise FlowError('organization_retired_receipt_invalid')
        value = action.setdefault('index_retirement', {
            'document_id':doc, 'record_identity':[record['project'], record['record_id']],
            'retirement':after, 'before':group['originals'][doc]})
        def checkpoint():
            self._put('cycle:' + cycle['id'], cycle)

        with writer_lock(self.flow.lock):
            self._guard('native_read')
            target_current()
            adapter = self.flow._native_retirement_adapter()
            if adapter is None:
                raise ReviewDeferred('organization_retirement_adapter_unavailable')
            cleanup = _MergeCleanup(self.flow, adapter.native, authorized_sources=[])

            def guard(operation):
                self._guard(operation)
                if operation == 'native_write':
                    target_current()
                    cleanup._retired_document(value)
                    self.flow.client._write_guard()

            previous = canonical(value.get('native_retirement'))
            receipt = cleanup.retire_chunks(value, guard=guard, checkpoint=checkpoint)
            if receipt['state'] != 'disabled':
                if previous == canonical(receipt):
                    self._defer_group(group, 'organization_native_retirement_pending')
                else:
                    group.pop('retry_count', None)
                    group.pop('next_retry', None)
                return False
            cleanup.verify_retirement(value, guard=guard)
            if group['action_index'] == len(group['actions']) - 1:
                for earlier in group.get('index_retirements', {}).values():
                    cleanup.verify_retirement(earlier, guard=guard)
            group.setdefault('index_retirements', {})[action['operation_id']] = value
        return True

    def _defer_group(self, group, reason):
        """Retry known-unsent preconditions or reconcile an original operation.

        Retries never construct a second model/native request identity. After a
        bounded unchanged wait retain the item; independent groups keep moving.
        """
        actions = group.get('actions', [])
        index = group.get('action_index', 0)
        pending = actions[index] if index < len(actions) else {}
        retryable = ('operation_id' in pending
                     or reason in ('organization_current_binding_unavailable', 'budget_or_token_plan_unavailable',
                                   'approved_model_route_preflight_unavailable', 'organization_group_native_unavailable',
                                   'model_preflight_not_sent', 'organization_writer_lock_busy'))
        count = group.get('retry_count', 0) + 1
        group['reason'] = reason
        if reason == 'model_preflight_not_sent':
            # Mark the bounded policy from its first failure, so exhaustion
            # cannot later masquerade as an unhandled historical hold.
            group['preflight_retry_version'] = 1
        if retryable and count <= 3:
            group.update(resume_state=group.get('resume_state',group['state']), state='recovery_pending',
                         retry_count=count, next_retry=self.state.clock()+min(300,15*4**(count-1)))
        else:
            group.setdefault('resume_state', group['state'])
            group['state'] = 'held'
            group['receipt_fingerprint'] = self._receipt_fingerprint(group)
            if self._uncertain_index_chunk(group):
                group['index_recheck_at'] = self.state.clock() + INDEX_RECHECK_SECONDS

    @staticmethod
    def _uncertain_index_chunk(group):
        actions = group.get('actions', [])
        index = group.get('action_index', 0)
        if index < len(actions):
            value = actions[index].get('index_retirement', {})
            chunks = value.get('native_retirement', {}).get('chunks', {})
            for chunk_id, receipt in chunks.items():
                if receipt['state'] in ('disable_intent', 'disable_unknown', 'disable_submitted'):
                    return value, chunk_id, receipt
        return None

    def _recheck_index(self, scope_cycle_id):
        now = self.state.clock()
        with self.state.db() as db:
            row = db.execute("""
                SELECT c.key, json_extract(g.value, '$.id')
                FROM meta AS c, json_each(c.value, '$.groups') AS g
                WHERE c.key >= ? AND c.key < ?
                  AND NOT EXISTS (
                    SELECT 1 FROM json_each(c.value, '$.knowledge_base_ids') AS kb
                    WHERE kb.value NOT IN (SELECT value FROM json_each(?))
                  )
                  AND json_extract(g.value, '$.state') IN ('held', 'applying', 'recovery_pending')
                  AND json_extract(g.value, '$.index_recheck_at') <= ?
                ORDER BY json_extract(g.value, '$.index_recheck_at'), c.key, g.key
                LIMIT 1
            """, (PREFIX+'cycle:', PREFIX+'cycle;', canonical(self.kbs), now)).fetchone()
        if row is None:
            return
        key, group_id = row[0][len(PREFIX):], row[1]
        cycle = self._get(key)
        group = next(g for g in cycle['groups'] if g['id'] == group_id)
        if group['state'] == 'held':
            uncertain = self._uncertain_index_chunk(group)
            if uncertain is None:
                group.pop('index_recheck_at')
                self._put(key, cycle)
                return
            group['index_recheck_at'] = now + INDEX_RECHECK_SECONDS
            self._put(key, cycle)
            value, chunk_id, receipt = uncertain
            try:
                self._guard('native_read')
                adapter = self.flow._native_retirement_adapter()
                if adapter is None:
                    return
                cleanup = _MergeCleanup(self.flow, adapter.native, authorized_sources=[])
                cleanup._retired_document(value)
                actual = cleanup._retirement_chunks(value).get(chunk_id)
                if (not actual or actual['is_enabled'] or actual.get('index_status') != 'ready'
                        or actual['content_revision'] not in (receipt['revision'], receipt['revision']+1)
                        or fingerprint(actual['content']) != receipt['content_hash']):
                    return
            except (KnowledgeError, NativeUserError, FlowError, RecordError, LockBusy, OSError, ValueError):
                return
            receipt.update(state='disabled', verified_revision=actual['content_revision'])
            group.update(state='applying', retry_count=0)
            group.pop('next_retry', None)
            cycle.update(state='processing')
            cycle.pop('completed', None)
            if cycle['id'] != scope_cycle_id:
                group['index_recheck_at'] = now
                self._put(key, cycle)
                return
        if cycle['id'] != scope_cycle_id:
            return key, cycle, group
        group.pop('index_recheck_at')
        self._put(key, cycle)

    def _advance_index_group(self, key, cycle, group):
        if group['state'] == 'recovery_pending':
            group['state'] = group.pop('resume_state')
        self._run_group(group, cycle)
        if group['state'] in FINAL and not self._uncertain_index_chunk(group):
            group.pop('index_recheck_at', None)
        elif group['state'] != 'held':
            group['index_recheck_at'] = group.get('next_retry', self.state.clock())
        if all(g['state'] in FINAL for g in cycle['groups']):
            cycle.update(state='completed', completed=self.state.clock())
        self._put(key, cycle)

    def _receipt_fingerprint(self, group):
        keys=[]
        for action in group.get('actions', []):
            if action.get('operation_id'):
                keys.append('knowledge-lifecycle:' + action['operation_id'])
        if group.get('model_input'):
            keys.append('background-model:mimo-v2.6-pro:' + group['model_input'])
        with self.state.db() as db:
            rows=[db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone() for key in keys]
        return fingerprint(canonical([row[0] if row else None for row in rows]))

    def _revive(self, cycle):
        for group in cycle['groups']:
            if 'index_recheck_at' in group:
                continue
            if self._historical_preflight_retry(group):
                cycle['state'] = 'processing'
                cycle.pop('completed', None)
                self._put('cycle:' + cycle['id'], cycle)
                continue
            if (group['state']=='held' and group.get('receipt_fingerprint')
                    and self._receipt_fingerprint(group)!=group['receipt_fingerprint']):
                group.update(state=group.get('resume_state','applying' if group.get('actions') else 'selected'), retry_count=0)
                cycle['state']='processing'

    def _historical_preflight_retry(self, group):
        """Migrate one exact local unsent hold into the existing bounded retry.

        The saved pre-dispatch reason is the positive evidence; a missing model
        receipt alone never authorizes a request. Any contrary receipt blocks
        this migration, and the original group/input are kept unchanged.
        """
        digest = group.get('model_input')
        count = group.get('retry_count', 0)
        if (group['state'] != 'held' or group.get('reason') != 'model_preflight_not_sent'
                or group.get('resume_state') != 'selected' or group.get('preflight_retry_version')
                or type(count) is not int or not 0 <= count < 3
                or any(group.get(key) for key in ('actions', 'operations', 'target_receipt'))
                or not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest)
                or not 2 <= len(group.get('ids', [])) <= 4
                or set(group.get('originals', {})) != set(group['ids'])):
            return False
        with self.state.db() as db:
            row = db.execute('SELECT value FROM meta WHERE key=?',
                             (review_key(digest, 'mimo-v2.6-pro'),)).fetchone()
        if row:
            receipt = json.loads(row[0])
            if (receipt.get('state') != 'not_sent' or receipt.get('input_sha256') != digest
                    or not self._execution_matches(receipt, review_key(digest, 'mimo-v2.6-pro'),
                        role='knowledge_organization', slot='mimo-v2.6-pro', digest=digest)):
                return False
        group.update(state='recovery_pending', preflight_retry_version=1, retry_count=count + 1,
                     next_retry=self.state.clock() + min(300, 15 * 4 ** count))
        return True

    def _progress(self, cycle, stage):
        complete = sum(group['state'] in FINAL for group in cycle['groups'])
        if '_system_run' in self.payload:
            from .system_scheduler import report_system_progress
            report_system_progress(self.state, self.payload, stage=stage, completed=complete, total=len(cycle['groups']))

    def run(self, payload):
        self.payload = payload
        if isinstance(self.model, ModelReview):
            from .system_scheduler import validate_system_run
            self.model.native_run_scope = payload.get('_system_run') if validate_system_run(self.state, payload) else None
        try:
            with writer_lock(self.state.directory / 'knowledge-organization.lock'):
                return self._run()
        except ReviewDeferred as exc:
            return {'status': 'deferred', 'reason': str(exc), 'stage': '等待恢复', 'items': []}
        except KnowledgeError:
            return {'status': 'deferred', 'reason': 'organization_native_unavailable', 'stage': '知识服务暂不可用', 'items': []}
        except (OSError, ValueError, FlowError):
            # Never include native exception bodies or model input in UI output.
            return {'status': 'failed', 'reason': 'organization_local_precondition_failed', 'stage': '准备条件变化'}

    def _execution_matches(self, receipt, key, **identity):
        from .background_model import receipt_matches
        with self.state.db() as db:
            return receipt_matches(db, key, receipt, **identity)

    def _end_invalid_catalog(self, subject, catalog_hash):
        """An exact received response ends without claiming a selection judgment."""
        digest, model = input_hash(subject), model_for(subject)
        if catalog_hash != fingerprint(canonical(subject.get('catalog'))):
            return False
        key = review_key(digest, model)
        self._guard('selection_end')
        with self.state.db() as db:
            row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
            receipt = json.loads(row[0]) if row else {}
            received, failed, now = receipt.get('received_at'), receipt.get('failed_at'), self.state.clock()
            if (receipt.get('state') != 'response_invalid' or receipt.get('input_sha256') != digest
                    or receipt.get('subject_kind') != 'organization_catalog'
                    or receipt.get('reason') != 'model_response_invalid_no_resend'
                    or receipt.get('catalog_recovery') != subject.get('catalog_recovery')
                    or any(not isinstance(receipt.get(field), str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}', receipt[field])
                           for field in ('request_id', 'response_id'))
                    or any(type(value) not in (int, float) or not math.isfinite(value) for value in (received, failed, now))
                    or not 0 < received <= failed <= now):
                return False
            from .background_model import api_role, receipt_matches, execution_fields
            if not receipt_matches(db, key, receipt, role=api_role(subject), slot=model, digest=digest):
                return False
            execution = execution_fields(db, key, receipt, role=api_role(subject), slot=model, digest=digest)
            ended = {'state':'ended_received_invalid', 'disposition':'no_judgment_no_disposal',
                     'receipt_key':key, 'model_input':digest, 'request_id':receipt['request_id'],
                     'response_id':receipt['response_id'], 'subject_kind':'organization_catalog',
                     'received_at':received, 'ended_at':now, 'catalog_hash':catalog_hash,
                     'knowledge_base_ids':list(self.kbs), 'recovery':subject.get('catalog_recovery'),
                     **({'execution':execution} if execution else {})}
            self._guard('selection_end')
            db.execute('INSERT OR IGNORE INTO meta VALUES (?,?)',
                       (PREFIX+'selection-ended:'+digest, canonical(ended)))
            return ended_invalid_selection(db, key, receipt, now=now)

    def _select_catalog(self, subject, catalog_hash):
        try:
            return select_groups(self.model.review(subject, guard=self._guard), subject['catalog']), None
        except ReviewDeferred as error:
            if str(error) != 'model_response_invalid_no_resend' or not self._end_invalid_catalog(subject, catalog_hash):
                raise
        recovery = dict(subject, catalog_recovery={'original_receipt_key':review_key(input_hash(subject), MODEL),
                        'attempt':1, 'policy':CATALOG_RECOVERY_POLICY})
        key = 'selection-attempt:'+input_hash(recovery)
        attempt = {'state':'recovery_pending', 'policy':CATALOG_RECOVERY_POLICY, 'attempt':1,
                   'original_receipt_key':recovery['catalog_recovery']['original_receipt_key'],
                   'recovery_receipt_key':review_key(input_hash(recovery), model_for(recovery)),
                   'catalog_hash':catalog_hash, 'catalog_count':len(subject['catalog'])}
        self._guard('selection_recovery')
        self._put(key, attempt)
        try:
            groups = select_groups(self.model.review(recovery, guard=self._guard), subject['catalog'])
        except ReviewDeferred as error:
            if str(error) == 'model_response_invalid_no_resend':
                if not self._end_invalid_catalog(recovery, catalog_hash):
                    raise
            elif str(error) not in ('organization_catalog_deferred', 'organization_groups_invalid'):
                raise
            attempt.update(state='held', reason=str(error))
            self._put(key, attempt)
            return [], attempt
        attempt['state'] = 'recovered'
        self._put(key, attempt)
        return groups, attempt

    @staticmethod
    def _catalog_entry_key(row):
        return canonical([row['knowledge_base_id'], row['id']])

    def _completed_catalog_hash(self, cycle):
        """Accept only documented, exact changes produced by this cycle."""
        original = cycle['catalog_hash']
        baseline = cycle.get('catalog_baseline')
        if not baseline:
            return original
        changed_versions, retired = {}, set()
        for group in cycle['groups']:
            target = group.get('target_receipt')
            if target:
                changed_versions[canonical([target['knowledge_base_id'], target['document_id']])] = target['version']
            index_receipts = list(group.get('index_retirements', {}).values())
            index_receipts.extend(action['index_retirement'] for action in group.get('actions', []) if action.get('index_retirement'))
            for receipt in index_receipts:
                after = receipt['retirement']
                key = canonical([after['knowledge_base_id'], after['document_id']])
                changed_versions[key] = after['version']
                retired.add(key)
        if not changed_versions:
            return original
        current = self._catalog()
        seen = set()
        for row in current:
            key = self._catalog_entry_key(row)
            if (key in seen or key not in baseline
                    or (fingerprint(canonical(row)) != baseline[key] and row['updated_at'] != changed_versions.get(key))):
                return original
            seen.add(key)
        if set(baseline) - seen - retired:
            return original
        return fingerprint(canonical(current))

    def _run(self):
        self._configure()
        scope = fingerprint(canonical(self.kbs))[:24]
        current = self._get('scope:' + scope)
        recovered = None
        if not self.scope_reassessment:
            recovered = self._recheck_index(current['cycle_id'] if current else None)
        cycle = self._get('cycle:' + current['cycle_id']) if current else None
        reassessed_group = None
        if cycle and cycle.get('selection', {}).get('state') == 'held':
            if (cycle['selection'].get('policy') == CATALOG_RECOVERY_POLICY
                    and fingerprint(canonical(self._catalog())) == cycle['catalog_hash']):
                if recovered:
                    self._advance_index_group(*recovered)
                return self._result(cycle)
            cycle = None
        if self.scope_reassessment:
            if not cycle or cycle['id'] != self.scope_reassessment['cycle_id'] or cycle['knowledge_base_ids'] != self.kbs:
                raise ReviewDeferred('organization_scope_reassessment_not_current')
            reassessed_group = self._reassess_group_scope(cycle, self.scope_reassessment['group_id'])
            if cycle['state'] == 'completed':
                return self._result(cycle, unchanged=True)
        if cycle and not self.scope_reassessment:
            self._revive(cycle)
        if not self.scope_reassessment and (not cycle or cycle['state'] == 'completed'):
            catalog = self._catalog()
            catalog_hash = fingerprint(canonical(catalog))
            if (current and cycle and current.get('completed_catalog_hash') == catalog_hash
                    and cycle.get('covered_catalog_hash', cycle['catalog_hash']) == catalog_hash):
                if recovered:
                    self._advance_index_group(*recovered)
                return self._result(cycle, unchanged=True)
            subject = {'kind': 'organization_catalog', 'schema_version': 1, 'catalog': catalog}
            selection = None
            if len(catalog) < 2:
                groups = []
            else:
                groups, selection = self._select_catalog(subject, catalog_hash)
            cycle = {'id': input_hash(subject)[:32], 'state': 'processing', 'groups': groups,
                     'knowledge_base_ids': self.kbs, 'catalog_hash': catalog_hash, 'created': self.state.clock(),
                     'catalog_baseline': {self._catalog_entry_key(row): fingerprint(canonical(row)) for row in catalog}}
            if selection is not None:
                cycle['selection'] = selection
                if selection['state'] == 'held':
                    cycle['state'] = 'selection_held'
            self._put('cycle:' + cycle['id'], cycle)
            self._put('scope:' + scope, {'cycle_id': cycle['id']})
        if cycle.get('selection', {}).get('state') == 'held':
            if recovered:
                self._advance_index_group(*recovered)
            return self._result(cycle)
        now = self.state.clock()
        runnable = [g for g in cycle['groups']
                    if (not self.scope_reassessment or g['id'] == reassessed_group)
                    and g['state'] not in FINAL
                    and (g['state'] != 'recovery_pending' or g['next_retry'] <= now)]
        remaining = self.limit
        if recovered:
            contested = self.limit == 1 and bool(runnable)
            if not contested or not cycle.pop('index_recovery_yield', False):
                if contested:
                    # A one-step round that resumes an older group yields the
                    # next contested round to the current cycle.
                    cycle['index_recovery_yield'] = True
                    self._put('cycle:' + cycle['id'], cycle)
                self._advance_index_group(*recovered)
                remaining -= 1
        for group in runnable[:remaining]:
            if group['state']=='recovery_pending':
                group['state']=group.pop('resume_state')
            self._progress(cycle, '整理：' + group['topic'])
            self._run_group(group, cycle)
            self._put('cycle:' + cycle['id'], cycle)
        if all(group['state'] in FINAL for group in cycle['groups']):
            covered = self._completed_catalog_hash(cycle)
            cycle.update(state='completed', completed=self.state.clock(), covered_catalog_hash=covered)
            self._put('cycle:' + cycle['id'], cycle)
            self._put('scope:' + scope, {'cycle_id': cycle['id'], 'completed_catalog_hash': covered})
        self._progress(cycle, '本轮整理完成' if cycle['state'] == 'completed' else '继续整理')
        return self._result(cycle)

    def _run_group(self, group, cycle):
        try:
            self._step(group, cycle)
        except ReviewDeferred as exc:
            if str(exc) in ('background_maintenance_paused', 'background_maintenance_not_enabled'):
                raise
            self._defer_group(group,str(exc))
        except RecordError:
            self._defer_group(group,'organization_record_invalid')
        except (KnowledgeError, NativeUserError):
            self._defer_group(group,'organization_group_native_unavailable')
        except LockBusy:
            self._defer_group(group,'organization_writer_lock_busy')
        except (FlowError, ValueError, OSError):
            self._defer_group(group,'organization_current_binding_unavailable')

    @staticmethod
    def _result(cycle, unchanged=False):
        groups = cycle.get('groups', []) if cycle else []
        if cycle and cycle.get('selection', {}).get('state') == 'held':
            return {'status':'deferred', 'reason':'organization_catalog_received_invalid_held',
                    'stage':'目录选择未形成判断，保留全部知识待核',
                    'progress':{'completed':0, 'total':cycle['selection']['catalog_count']}, 'items':[],
                    'selection':{key:cycle['selection'][key] for key in
                                 ('state','policy','attempt','original_receipt_key','recovery_receipt_key')}}
        finished = cycle is None or cycle['state'] == 'completed'
        held = sum(g['state'] == 'held' for g in groups)
        ended = sum(g['state'] == 'analysis_ended' for g in groups)
        result = {'status': 'completed' if finished else 'deferred',
                  'reason': 'organization_unchanged' if unchanged else
                            'organization_cycle_finished_with_holds' if finished and held else
                            'organization_cycle_finished_without_judgment' if finished and ended else
                            'organization_cycle_completed' if finished else 'organization_progress',
                  'stage': '检查完成，有项目待核' if finished and held else
                           '本轮整理结束，有项目未形成判断' if finished and ended else '整理完成' if finished else '整理处理中',
                  'assessed': sum(g['state'] in ('merged', 'kept_separate', 'no_change') for g in groups),
                  'ended_without_judgment': ended,
                  'progress': {'completed': sum(g['state'] in FINAL for g in groups), 'total': len(groups)},
                  'items': [{'id':g['id'], 'theme':g['topic'], 'status':g['state'],
                             'action':'merged' if g['state']=='merged' else g['state'],
                             'reason':'' if g['state'] in ('merged', 'kept_separate', 'no_change') else g.get('reason',''),
                             'conclusion':g.get('conclusion','')}
                            for g in groups]}
        if not finished:
            waiting=all(g['state'] in FINAL or g['state']=='recovery_pending' for g in groups)
            result.update(continuation={'scope': PREFIX + cycle['id'], 'mode': 'native_wait' if waiting else 'progress',
                'fingerprint': fingerprint(canonical(groups))}, recovery_continuation=True)
        return result
