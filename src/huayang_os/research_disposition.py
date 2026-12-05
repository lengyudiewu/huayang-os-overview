"""Bounded research absorption and retirement over existing Flow receipts.

This journal stores identities, decisions and receipt references, never a second
copy of research. Target evidence is read from the owning subsystem. Cleanup is
separate from retirement and cannot run without a complete dependency probe.
"""
import json

from .flow_state import FlowError, bounded, canonical, fingerprint, clean_json
from .knowledge import KnowledgeError
from .knowledge_lifecycle import KnowledgeLifecycle, original_record
from .knowledge_lock import writer_lock
from .published_units import PublishedUnits, PROJECT, _record_id
from .source_archive import source_documents

PREFIX = 'research-disposition:'


class _ResearchRequired(FlowError):
    def __init__(self, dependencies):
        super().__init__('research_still_required')
        self.dependencies = dependencies


def _load(db, oid):
    row = db.execute('SELECT value FROM meta WHERE key=?', (PREFIX + oid,)).fetchone()
    return json.loads(row[0]) if row else None


def _save(db, value):
    db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', (PREFIX + value['id'], canonical(value)))


def evaluation(value, outcome):
    """An explicit content judgment; retrieval frequency is never a verdict."""
    fields = {'outcome', 'evaluator', 'reason', 'evidence', 'conditions_preserved', 'independent_value'}
    if (not isinstance(value, dict) or set(value) != fields or value['outcome'] != outcome
            or not isinstance(value['evaluator'], dict) or value['evaluator'].get('kind') not in ('agent', 'model')
            or not isinstance(value['evaluator'].get('id'),str) or not value['evaluator']['id'].strip()
            or not isinstance(value['reason'],str) or not value['reason'].strip()
            or not isinstance(value['evidence'],list) or not 1 <= len(value['evidence']) <= 30
            or any(not isinstance(e,str) or not e.strip() for e in value['evidence'])
            or value['independent_value'] is not False or value['conditions_preserved'] is not True):
        raise FlowError('退出须有明确Agent/模型内容判断、依据和独立价值核对')
    return json.loads(bounded(canonical(clean_json(value)), 8192))


class ResearchDisposition:
    def __init__(self, flow, *, targets=None, dependency_probe=None, cleanup=None):
        from .research_targets import TrustedTargets
        self.flow, self.state = flow, flow.state
        self.targets = targets or TrustedTargets(flow)
        self.dependency_probe, self.cleanup = dependency_probe, cleanup
        # The reader uses the very same resolver after a dependency switch.
        flow.absorption_targets = self.targets

    def prepare(self, document_id, *, event_id, evaluation_record, target=None, disposable_sources=None):
        outcome = 'absorbed' if target else 'retired'
        judgment = evaluation(evaluation_record, outcome)
        sources = source_documents(disposable_sources or [])
        if sources and not target:
            raise FlowError('普通退出不授权清理原件；仅充分吸收研究可处置副本')
        with writer_lock(self.flow.lock):
            self.state.ensure_writable()
            event = self.state.get_event(event_id)
            if not event or event['kind'] != 'UserPromptSubmit':
                raise FlowError('研究处置须绑定真实授权事件')
            original = self.flow.client.read_original(document_id)
            record = original_record(original)
            if record['status'] != 'reference':
                # Idempotence after native retirement: retrieve the original intent.
                with self.state.db() as db:
                    existing = [json.loads(r[0]) for r in db.execute('SELECT value FROM meta WHERE key LIKE ?', (PREFIX+'%',))]
                matches = [r for r in existing if r['document_id'] == document_id and r['event_id'] == event_id
                           and r['target'] == target and r['evaluation'] == judgment and r['sources'] == sources]
                if len(matches) == 1:
                    return matches[0]
                raise FlowError('仅研究参考可进入吸收/低价值退出；不改工作规则或用户原件')
            if any(s not in record.get('source_documents', []) for s in sources):
                raise FlowError('清理范围须为此研究精确引用的获准副本')
            if sources:
                if not self.cleanup:
                    raise FlowError('来源清理须有受控授权范围')
                for source in sources:
                    self.cleanup._check(source)
            live = self.targets.resolve(target) if target else None
            before = {'version': original['updated_at'], 'content_hash': fingerprint(original['content']),
                      'knowledge_base_id': original['knowledge_base_id'],
                      'identity': self.flow.records._key(record['project'], record['record_id'])}
            oid = fingerprint(canonical([document_id, before, outcome]))[:32]
            value = {'id': oid, 'state': 'prepared', 'document_id': document_id, 'event_id': event_id,
                     'before': before, 'target': target, 'adopted_target': live, 'evaluation': judgment,
                     'sources': sources, 'cleanup': {}, 'created_at': self.state.clock()}
            with self.state.db() as db:
                old = _load(db, oid)
                if old:
                    if any(old[k] != value[k] for k in ('target', 'evaluation', 'sources', 'event_id')):
                        raise FlowError('同修订处置意图不能改换目标或清理范围')
                    return old
                for row in db.execute('SELECT value FROM meta WHERE key LIKE ?', (PREFIX+'%',)):
                    active = json.loads(row[0])
                    if active['before']['identity'] == before['identity'] and active['state'] != 'completed':
                        raise FlowError('同身份已有未收结处置')
                _save(db, value)
            return value

    def _persist(self, value):
        with self.state.db() as db:
            _save(db, value)
        return value

    def advance(self, operation_id, *, guard):
        """One bounded mutation or one reconciliation. A lost reply never resends."""
        with writer_lock(self.state.directory / 'research-disposition.lock'):
            with self.state.db() as db:
                value = _load(db, operation_id)
            if not value:
                raise FlowError('研究处置意图不存在')
            if not self.cleanup or not all(callable(getattr(self.cleanup,name,None))
                                           for name in ('retire_chunks','verify_retirement')):
                return {**value,'state':'native_retirement_unsupported' if value['state']=='completed' else value['state'],
                        'reason':'native_retirement_adapter_unavailable'}
            native_pending=(self.cleanup and hasattr(self.cleanup,'retire_chunks')
                and value.get('native_retirement',{}).get('state')!='disabled')
            if value['state'] == 'completed' and not native_pending:
                self._verify_native_exit(value,guard)
                return value
            outer_guard = guard
            def guard(action):
                outer_guard(action)
                # Every intent retains its own authorizing owner. The queue's
                # policy owner may be independent and still running. Read-only
                # reconciliation remains available for already sent requests.
                if action in ('native_write', 'prepare', 'local_cleanup'):
                    from .engineering_rsi import _running
                    with self.state.db() as db:
                        if not _running(db, value['event_id']):
                            raise FlowError('operation_owner_paused')
            if value['state'] == 'completed':
                return self._retire_native(value,guard)
            # Reconcile known delete intents before reading a target whose old
            # source may now legitimately be absent. This never dispatches.
            if value['state'] == 'switched' and self.cleanup:
                for source in value['sources']:
                    receipt = value['cleanup'].get(source['document_id'])
                    if receipt and receipt.get('state') in ('delete_intent','delete_unknown','delete_submitted'):
                        guard('reconcile_read')
                        value['cleanup'][source['document_id']] = self.cleanup.reconcile(source, receipt)
                        return self._persist(value)
            guard('native_read')
            target = self.targets.resolve(value['target']) if value['target'] else None
            if value['state'] == 'prepared':
                guard('prepare')
                dependencies = self.retirement_dependencies(value)
                if dependencies:
                    return {**value, 'reason':'research_still_required', 'dependencies':dependencies}
                guard('native_read')
                original = self.flow.client.read_original(value['document_id'])
                if (original['updated_at'] != value['before']['version']
                        or fingerprint(original['content']) != value['before']['content_hash']):
                    raise FlowError('处置原修订已变化，保留原意图待核')
                record = original_record(original)
                link = target['identity'] if target else 'retired:' + value['id']
                record.update(status='superseded', supersedes=record.get('supersedes', []),
                              body='研究已'+('吸收' if target else '退出')+'。当前目标：'+link+'。原因：'+value['evaluation']['reason'])
                # Preserve source identity but discard redundant original body in the live record.
                intent = KnowledgeLifecycle(self.flow).prepare_update(value['document_id'], record,
                    event_id=value['event_id'], operation='retire_current', group_id='disposition-'+value['id'],
                    expected_original=value['before'])
                value.update(state='retiring', governance_id=intent['id'])
                return self._persist(value)
            if value['state'] == 'retiring':
                job = self.state.get_job('job-' + value['governance_id'])
                pid = job.get('current_proposal')
                unsubmitted = not pid or self.flow._proposal(pid)['state'] == 'proposal'
                def retirement_guard(action):
                    guard(action)
                    # Preparation/discovery can be separated by a long delay.
                    # Recheck only before new writes; uncertain prior requests
                    # must still reconcile without dispatch or rollback.
                    if action == 'native_write' and unsubmitted:
                        dependencies = self.retirement_dependencies(value)
                        if dependencies:
                            raise _ResearchRequired(dependencies)
                try:
                    result = KnowledgeLifecycle(self.flow).advance(value['governance_id'], guard=retirement_guard)
                except _ResearchRequired as required:
                    return {**value, 'reason':'research_still_required', 'dependencies':required.dependencies}
                if result['state'] != 'completed':
                    return {**value, 'receipt_state': result['state']}
                # Make source substitutions and reimport suppression durable BEFORE cleanup.
                with self.state.db() as db:
                    db.execute('BEGIN IMMEDIATE')
                    value.update(state='switched', retirement=result['after'])
                    registry = PublishedUnits._load(db)
                    if registry:
                        for uid, row in registry['rows'].items():
                            if (row.get('current_binding') or row.get('binding') or {}).get('document_id') == value['document_id']:
                                descriptor = row['descriptor']
                                row.setdefault('local_dispositions', {})[str(descriptor['revision'])] = {
                                    'operation_id':value['id'], 'outcome':value['evaluation']['outcome'],
                                    'revision':descriptor['revision'], 'payload_sha256':descriptor['payload_sha256'],
                                    'target':value['target'], 'reason':value['evaluation']['reason']}
                                row.update(pending=False, blocked=True)
                        PublishedUnits._save(db, registry)
                    _save(db, value)
                    self.state.advance(db)
                return value
            if value['state'] == 'switched':
                if native_pending:
                    return self._retire_native(value,guard)
                self._verify_native_exit(value,guard)
                if not value['sources']:
                    if value['target'] and self.cleanup:
                        guard('local_cleanup')
                        self._verify_native_exit(value,guard)
                        value['local_cleanup'] = self.cleanup.collect_retirement_backup(value)
                    value.update(state='completed', completed_at=self.state.clock())
                    return self._persist(value)
                if not self.cleanup or not self.dependency_probe:
                    return {**value, 'reason':'cleanup_requires_native_adapter_and_complete_dependency_probe'}
                for source in value['sources']:
                    key = source['document_id']
                    receipt = value['cleanup'].get(key)
                    release_recovery = getattr(self.cleanup,'release_redundant_recovery',None)
                    if receipt and receipt['state'] == 'cleaned':
                        if release_recovery:
                            release_recovery(source,receipt)
                        continue
                    guard('native_read')
                    dependencies = self.dependencies(value, source)
                    dependencies += self.dependency_probe(source, value)
                    if dependencies:
                        return {**value, 'reason':'source_still_required', 'dependencies':dependencies}
                    if receipt and receipt.get('state') not in ('delete_staged','delete_not_sent'):
                        guard('reconcile_read')
                        result = self.cleanup.reconcile(source, receipt)
                    else:
                        # Exact source must still exist before authorized dispatch.
                        from .source_archive import verify_sources
                        verify_sources(self.flow.client, [source], value['before']['knowledge_base_id'])
                        guard('native_write')
                        if not receipt:
                            receipt = self.cleanup.intent(source, value)
                            value['cleanup'][key] = receipt
                            self._persist(value)
                        # Staging may take time. Recheck the actual target and
                        # dependencies under the SAME controlled Flow writer gate
                        # through DELETE dispatch. Native UI edits remain outside
                        # this gate and native version checks still apply.
                        with writer_lock(self.flow.lock):
                            self.targets.resolve(value['target'])
                            if self.dependencies(value, source) or self.dependency_probe(source, value):
                                return {**value, 'reason':'dependency_changed_before_cleanup'}
                            guard('native_write')
                            self._verify_native_exit(value,guard)
                            receipt = {**receipt, 'state':'delete_intent'}
                            value['cleanup'][key] = receipt
                            self._persist(value)
                            result = self.cleanup.submit(source, receipt)
                    value['cleanup'][key] = result
                    self._persist(value)
                    if release_recovery:
                        release_recovery(source,result)
                    return value
                # Check actual current target once more after all cleanups.
                self.targets.resolve(value['target'])
                guard('local_cleanup')
                self._verify_native_exit(value,guard)
                value['local_cleanup'] = self.cleanup.collect_retirement_backup(value)
                value.update(state='completed', completed_at=self.state.clock())
                return self._persist(value)
            raise FlowError('未知研究处置阶段')

    def _verify_native_exit(self, value, guard):
        if not self.cleanup or not callable(getattr(self.cleanup,'verify_retirement',None)):
            raise FlowError('native_retirement_adapter_unavailable')
        self.cleanup.verify_retirement(value,guard=guard)

    def _retire_native(self, value, guard):
        """Resume the same intent; native index exit precedes source cleanup."""
        def retirement_guard(action):
            guard(action)
            if action=='native_write':
                dependencies=self.retirement_dependencies(value)
                if dependencies:
                    raise _ResearchRequired(dependencies)
        with writer_lock(self.flow.lock):
            if value['target']:
                self.targets.resolve(value['target'])
            try:
                self.cleanup.retire_chunks(value,guard=retirement_guard,checkpoint=lambda:self._persist(value))
            except _ResearchRequired as required:
                return {**value,'reason':'research_still_required','dependencies':required.dependencies}
        if value['state']=='completed' and value.get('native_retirement',{}).get('state')!='disabled':
            # Preserve the historical completed timestamp, but don't expose the
            # missing native-index step as already complete during backfill.
            return {**value,'state':'native_retirement_pending'}
        return value

    def dependencies(self, value, source):
        """Exact native source references plus active local Flow inputs.

        Runtime dependency_probe additionally covers skills and non-Flow tasks;
        its absence blocks cleanup rather than pretending that inventory exists.
        """
        result = []
        target_document = (value['target'] or {}).get('document_id')
        client = self.flow.client
        readable = (getattr(client, 'default_search_kb_ids', client.kb_ids)
                    | getattr(client, 'research_kb_ids', frozenset())) & client.kb_ids
        for kb in sorted(readable):
            for row in self.flow.catalog(kb):
                if row['id'] == value['document_id']:
                    continue
                original = self.flow.client.read_original(row['id'])
                from .flow import metadata
                try:
                    record = metadata(original['content'])
                except (FlowError, KnowledgeError, ValueError):
                    # A complete probe must account for unstructured native content.
                    if source['document_id'] in original['content']:
                        result.append({'kind':'unstructured_document', 'id':row['id']})
                    continue
                if any(s['document_id'] == source['document_id'] for s in record.get('source_documents', [])):
                    if row['id'] != target_document:
                        result.append({'kind':'knowledge', 'id':row['id']})
        result += self.active_jobs(value, [source])
        return result

    def active_jobs(self, value, sources):
        """Only open Flow inputs; static references are not retirement blockers."""
        identities = {value['document_id'], *(source['document_id'] for source in sources)}
        own_job = 'job-' + value['governance_id'] if value.get('governance_id') else None
        with self.state.db() as db:
            return [{'kind':'active_job', 'id':row['id']}
                    for row in db.execute('SELECT id,summary,evidence FROM jobs WHERE closed IS NULL')
                    if row['id'] != own_job and any(identity in row['evidence'] or identity in row['summary']
                                                   for identity in identities)]

    def retirement_dependencies(self, value):
        """Protect research and selected sources before changing current status.

        The existing external probe covers active skills/tasks/organization;
        exact native source references stay in the separate cleanup decision.
        """
        result = self.active_jobs(value, value['sources'])
        if self.dependency_probe:
            for source in value['sources'] or [{'document_id':value['document_id']}]:
                for dependency in self.dependency_probe(source, value):
                    if dependency not in result:
                        result.append(dependency)
        return result

    def pending(self, limit=3):
        if type(limit) is not int or not 1 <= limit <= 3:
            raise FlowError('处置批次须为1到3项')
        with self.state.db() as db:
            rows = [json.loads(r[0]) for r in db.execute('SELECT value FROM meta WHERE key LIKE ? ORDER BY key', (PREFIX+'%',))]
            cursor = db.execute("SELECT value FROM meta WHERE key='research-disposition-cursor'").fetchone()
        scope=getattr(self.flow.client,'research_kb_ids',getattr(self.flow.client,'kb_ids',frozenset()))
        pending = [r for r in rows if r['state'] != 'completed' or
            r['before']['knowledge_base_id'] in scope
            and r.get('native_retirement',{}).get('state')!='disabled']
        after = cursor[0] if cursor else ''
        return ([r for r in pending if r['id'] > after] + [r for r in pending if r['id'] <= after])[:limit]

    def ingest(self, candidates, *, event_id, limit=3):
        """Consume exact reviewed results from the existing model/RSI consumer.

        Schema is intentionally identity-only: document_id, version,
        content_hash, evaluation, target (optional), disposable_sources.
        No model-provided filesystem path or native route is accepted.
        """
        if not isinstance(candidates, list) or type(limit) is not int or not 1 <= limit <= 3:
            raise FlowError('处置候选批次须为1到3项')
        results = []
        allowed = {'document_id','version','content_hash','evaluation','target','disposable_sources'}
        for candidate in candidates[:limit]:
            try:
                if not isinstance(candidate, dict) or set(candidate)-allowed or not {'document_id','version','content_hash','evaluation'} <= set(candidate):
                    raise FlowError('处置候选字段无效')
                original = self.flow.client.read_original(candidate['document_id'])
                if original['updated_at'] != candidate['version'] or fingerprint(original['content']) != candidate['content_hash']:
                    # A restart may see the verified superseded record; prepare
                    # still verifies the original durable decision for idempotence.
                    with self.state.db() as db:
                        prior = [json.loads(r[0]) for r in db.execute('SELECT value FROM meta WHERE key LIKE ?', (PREFIX+'%',))]
                    if not any(r['document_id'] == candidate['document_id'] and r['before']['version'] == candidate['version']
                               and r['before']['content_hash'] == candidate['content_hash'] for r in prior):
                        raise FlowError('候选已不是所审阅的研究修订')
                results.append(self.prepare(candidate['document_id'], event_id=event_id,
                    evaluation_record=candidate['evaluation'], target=candidate.get('target'),
                    disposable_sources=candidate.get('disposable_sources')))
            except (FlowError, KnowledgeError, ValueError, OSError):
                results.append({'document_id':candidate.get('document_id') if isinstance(candidate,dict) else None,
                                'state':'deferred', 'reason':'candidate_requires_review'})
        return results

    def ingest_effective_task(self, queue, task_id, *, event_id):
        task = queue.load(task_id)
        if task['phase'] != 'effective' or task['details'].get('activation_verified') is not True:
            raise FlowError('代码任务尚未实际生效，不能消费关联研究')
        # Written by the trusted engineering owner after explicit analysis; not
        # inferred from a task title, retrieval count or arbitrary source path.
        candidates = task['details'].get('research_dispositions', [])
        return self.ingest(candidates, event_id=event_id)

    def run_batch(self, *, guard, limit=3):
        results = []
        for item in self.pending(limit):
            try:
                results.append(self.advance(item['id'], guard=guard))
            except (FlowError, KnowledgeError, OSError, ValueError):
                unfinished_native=(item['state']=='completed' and self.cleanup
                    and hasattr(self.cleanup,'retire_chunks')
                    and item.get('native_retirement',{}).get('state')!='disabled')
                results.append({'id':item['id'],
                    'state':'native_retirement_pending' if unfinished_native else item['state'],
                    'reason':'disposition_requires_review'})
            with self.state.db() as db:
                db.execute("INSERT OR REPLACE INTO meta VALUES ('research-disposition-cursor',?)", (item['id'],))
        return results


def consumed_source(flow, source, consumer, *, validate_target=True):
    """Only a scoped, completed cleanup receipt may replace a missing source."""
    with flow.state.db() as db:
        rows = [json.loads(r[0]) for r in db.execute('SELECT value FROM meta WHERE key LIKE ?', (PREFIX+'%',))]
    for item in rows:
        origin_keys = ('document_id','knowledge_base_id','sha256','version')
        if item['state'] not in ('switched', 'completed') or not any(
                all(s.get(k) == source.get(k) for k in origin_keys) for s in item['sources']):
            continue
        if item['cleanup'].get(source['document_id'], {}).get('state') != 'cleaned':
            continue
        target = item['target'] or {}
        if consumer != item['document_id'] and (target.get('kind') != 'knowledge' or target.get('document_id') != consumer):
            continue
        from .research_targets import TrustedTargets
        resolver = getattr(flow, 'absorption_targets', None) or TrustedTargets(flow)
        current = resolver.resolve(target) if validate_target else None
        return {'operation_id':item['id'], 'target':current, 'state':'absorbed_and_cleaned'}
    return None


def source_disposition(flow, document_id, *, verify_target=True):
    """Small UI/detail view, without returning research bodies or private paths."""
    with flow.state.db() as db:
        rows = [json.loads(r[0]) for r in db.execute('SELECT value FROM meta WHERE key LIKE ?', (PREFIX+'%',))]
    for item in rows:
        if item['document_id'] == document_id or any(s['document_id'] == document_id for s in item['sources']):
            from .research_targets import TrustedTargets
            resolver = getattr(flow, 'absorption_targets', None) or TrustedTargets(flow)
            current = resolver.resolve(item['target']) if verify_target and item['target'] else None
            source = next((s for s in item['sources'] if s['document_id'] == document_id), None)
            return {'operation_id':item['id'], 'state':item['state'], 'outcome':item['evaluation']['outcome'],
                    'target':item['target'], 'adopted_target':item['adopted_target'],
                    'source':source, 'current_target':current,
                    'cleaned':item['cleanup'].get(document_id, {}).get('state') == 'cleaned',
                    'reason':item['evaluation']['reason']}
    return None
