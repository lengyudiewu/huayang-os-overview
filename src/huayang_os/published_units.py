"""Local published-unit coordination over the existing Flow writer.

Only descriptors, hashes, native identities and review receipts are retained.
The authenticated connector owns fixed-commit source acquisition; this module
does not authenticate Git, resolve historical evidence, or perform native I/O.
"""
import hashlib
import json
import re

from . import published_contract as contract
from .flow_state import FlowError, bounded, canonical, redact
from .knowledge_lock import writer_lock as file_lock
from .knowledge import KnowledgeError, identifier
from .records import RecordStore, render_record, validate_manifest
from .research_feed import validate_catalog


KEY = 'published-units:registry'
PROJECT = contract.FEED_ID
REPOSITORY = 'example-org/research-results'


def _require(condition, message):
    if not condition:
        raise FlowError(message)


def _hash(value):
    return contract.digest(value)


def _record_id(uid):
    # Protocol IDs allow 96 characters; formal record IDs permit at most 80.
    return 'unit-' + hashlib.sha256((PROJECT + ':' + uid).encode('utf8')).hexdigest()[:48]


def _snapshot(manifest, catalog, report_map, commit):
    _require(isinstance(commit, str) and re.fullmatch('[a-f0-9]{40}', commit), '需要固定完整 commit')
    try:
        contract.validate_manifest_shape(manifest)
        contract.validate_report_map_shape(report_map)
        validate_catalog(catalog)
        _require(len(manifest['units']) <= 2000, '知识清单超过有界上限')
        _require(manifest['report_catalog_sha256'] == _hash(catalog), '研究目录指纹不符')
        _require(manifest['report_map']['sha256'] == _hash(report_map), '报告映射指纹不符')
        rows = {x['unit_id']: x for x in manifest['units']}
        reports = {x['result_id']: x for x in catalog['results']}
        _require(len(report_map['records']) == len(reports), '报告映射须覆盖完整目录')
        for mapped in report_map['records']:
            original = reports.get(mapped['result_id'])
            _require(original and all(mapped[k] == original[k] for k in ('revision', 'payload_sha256')),
                     '报告映射身份/修订/指纹不符')
            _require(all(x['unit_id'] in rows for x in mapped['unit_links']), '报告映射引用未知单元')
        for group in manifest['change_groups']:
            for endpoint in group['to_units'] + group['retired_units']:
                current = rows.get(endpoint['unit_id'])
                _require(current and current['revision'] >= endpoint['revision'], '变更组当前端点缺失或回退')
                if current['revision'] == endpoint['revision']:
                    _require(current['payload_sha256'] == endpoint['payload_sha256'], '变更组端点指纹不符')
            _require(all(rows[x['unit_id']]['state'] == 'retired' for x in group['retired_units']),
                     '变更组原单元须保留为 retired')
        for invalidation in manifest['invalidated_revisions']:
            current = rows.get(invalidation['unit_id'])
            _require(current and current['revision'] >= invalidation['introduced_revision'], '失效声明修订尚不存在')
            if current['revision'] == invalidation['introduced_revision']:
                _require(current['payload_sha256'] == invalidation['introduced_payload_sha256'], '失效声明引入指纹不符')
        # Bound complete input before it reaches the local journal.
        _require(len(contract.canonical_bytes(manifest)) + len(contract.canonical_bytes(catalog)) +
                 len(contract.canonical_bytes(report_map)) <= 2 * 1024 * 1024, '单元清单输入超过 2 MiB')
    except (contract.KnowledgeError, TypeError, KeyError, RecursionError) as error:
        raise FlowError('知识单元契约无效: ' + str(error)) from None
    checkpoint = {'commit': commit, 'manifest_sha256': _hash(manifest), 'catalog_sha256': _hash(catalog),
                  'report_map_sha256': _hash(report_map)}
    return rows, checkpoint


def _validate_unit(unit, descriptor):
    try:
        contract.validate_unit_shape(unit)
        _require(_hash(unit) == descriptor['payload_sha256'], '单元完整正文指纹不符')
        _require(all(unit[k] == descriptor[k] for k in ('unit_id', 'revision', 'state', 'lane')),
                 '单元正文与完整清单身份不符')
        _require(len(contract.canonical_bytes(unit)) <= 128 * 1024, '单元正文超过有界上限')
    except (contract.KnowledgeError, TypeError, KeyError, RecursionError) as error:
        raise FlowError('知识单元正文契约无效: ' + str(error)) from None


class PublishedUnits:
    def __init__(self, state):
        self.state = state

    @staticmethod
    def _load(db):
        row = db.execute('SELECT value FROM meta WHERE key=?', (KEY,)).fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def pending_prepared_jobs(db):
        registry = PublishedUnits._load(db)
        return {row['prepared']['job_id'] for row in registry['rows'].values()
                if row['pending'] and row.get('prepared')} if registry else set()

    @staticmethod
    def _read(db, name):
        """Read within the caller's existing writer transaction; never lock again."""
        _require(name == 'checkpoint', '未知单元登记字段')
        registry = PublishedUnits._load(db)
        return registry['checkpoint'] if registry else None

    @staticmethod
    def _save(db, registry):
        db.execute('INSERT OR REPLACE INTO meta VALUES(?,?)', (KEY, canonical(registry)))

    @staticmethod
    def _view(registry, *, limit=3, offset=0, db=None, session=None):
        _require(type(limit) is int and 1 <= limit <= 30 and type(offset) is int and offset >= 0, '分页边界无效')
        if registry is None:
            return {'checkpoint': None, 'complete': False, 'blocked': [], 'items': [], 'total': 0, 'next_offset': None, 'next_action': 'inspect'}
        pending = []
        for uid, row in sorted(registry['rows'].items()):
            if row['pending']:
                prepared = row.get('prepared')
                job = (db.execute('SELECT * FROM jobs WHERE id=?', (prepared['job_id'],)).fetchone()
                       if db is not None and prepared else None)
                pid = job['current_proposal'] if job else None
                proposal = (db.execute('SELECT state FROM proposals WHERE id=?', (pid,)).fetchone()
                            if db is not None and pid else None)
                proposal_state = proposal['state'] if proposal else None
                # Stop can request a continued turn; it is not proof the owner released its job.
                active_other = bool(job and (not session or job['session'] != session) and job['closed'] is None)
                if proposal_state in ('submit_intent', 'submission_unknown', 'submitted'):
                    action = 'reconcile'
                elif proposal_state == 'tags_pending':
                    action = 'reconcile' if active_other else 'sync-tags'
                elif proposal_state == 'verified':
                    action = 'receipt'
                elif active_other:
                    action = 'skip_active'
                elif prepared and (not job or job['closed'] is not None):
                    action = 'blocked'
                elif proposal_state == 'proposal':
                    action = 'commit'
                elif proposal_state == 'not_sent':
                    action = 'retry-not-sent'
                elif proposal_state in ('ambiguous', 'cancelled', 'obsolete'):
                    action = 'review_existing'
                else:
                    action = 'discover' if prepared else 'prepare'
                pending.append({**row['descriptor'], 'commit': row['source_commit'],
                    'document_id': (row.get('binding') or {}).get('document_id'),
                    'knowledge_base_id': (row.get('current_binding') or row.get('binding') or {}).get('knowledge_base_id', registry['knowledge_base_id']),
                    'blocked': row['blocked'], 'prepared': bool(prepared),
                    'job_id': prepared['job_id'] if prepared else None,
                    'job_session': job['session'] if job else None, 'job_turn': job['turn'] if job else None,
                    'job_state': job['stage'] if job else None, 'job_closed': job['closed'] if job else None,
                    'proposal_id': pid, 'proposal_state': proposal_state,
                    'active_other_session': active_other, 'next_action': action})
        return {'checkpoint': registry['checkpoint'], 'complete': not pending,
                'blocked': sorted(uid for uid, row in registry['rows'].items() if row['blocked']),
                'items': pending[offset:offset+limit], 'total': len(pending),
                'next_offset': offset+limit if offset+limit < len(pending) else None,
                'next_action': pending[offset]['next_action'] if offset < len(pending) else 'complete'}

    def status(self):
        with self.state.db() as db:
            return self._view(self._load(db), db=db)

    def pending(self, limit=3, offset=0, session=None):
        with self.state.db() as db:
            return self._view(self._load(db), limit=limit, offset=offset, db=db, session=session)

    def backfill(self, unit_ids, baseline_commit, commit, event_id, session, turn):
        """Queue explicitly authorized baseline results; never perform source/native I/O.

        The current complete observation already checked unchanged descriptors.
        Pin their reception to that snapshot without rebuilding the baseline or
        invalidating unrelated proposals. Existing work always keeps its owner.
        """
        _require(isinstance(unit_ids, list) and 1 <= len(unit_ids) <= 100
                 and all(isinstance(uid, str) for uid in unit_ids)
                 and len(set(unit_ids)) == len(unit_ids), '补入须明确指定最多100个不同单元')
        _require(all(isinstance(value, str) and re.fullmatch('[a-f0-9]{40}', value)
                     for value in (baseline_commit, commit)), '补入须使用完整固定commit')
        request_hash = _hash([sorted(unit_ids), baseline_commit, commit, event_id, session, turn])
        with file_lock(self.state.directory / 'writer.lock'), self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            event = db.execute('SELECT * FROM events WHERE id=?', (event_id,)).fetchone()
            _require(event and event['kind'] == 'UserPromptSubmit' and session and turn
                     and event['session'] == session and event['turn'] == turn,
                     '补入须引用匹配会话/回合的真实用户事件')
            receipt_key = 'published-units:backfill:' + event['id']
            saved = db.execute('SELECT value FROM meta WHERE key=?', (receipt_key,)).fetchone()
            if saved:
                receipt = json.loads(saved[0])
                _require(receipt['request_hash'] == request_hash, '同一补入回执不能改换目标')
                return {**receipt, 'duplicate': True, 'remote_writes': 0}
            registry = self._load(db)
            _require(registry and registry['baseline']['commit'] == baseline_commit
                     and registry['checkpoint']['commit'] == commit, '补入基线或当前完整观测已变化')
            _require(all(uid in registry['rows'] for uid in unit_ids), '补入包含未知单元')
            queued, skipped, selected = [], {}, []
            for uid in sorted(unit_ids):
                row = registry['rows'][uid]
                descriptor = row['descriptor']
                if str(descriptor['revision']) in row.get('local_dispositions', {}):
                    skipped[uid] = 'revision_consumed_locally'
                elif row['pending'] or row.get('binding') or row.get('prepared'):
                    skipped[uid] = 'existing_work_or_binding'
                elif row['source_commit'] != baseline_commit:
                    skipped[uid] = 'not_untouched_baseline'
                elif descriptor['state'] != 'active':
                    skipped[uid] = 'not_active'
                elif db.execute('SELECT 1 FROM identities WHERE identity=?',
                                (RecordStore._key(PROJECT, _record_id(uid)),)).fetchone():
                    skipped[uid] = 'identity_already_registered'
                else:
                    selected.append({'unit_id': uid, 'revision': descriptor['revision'],
                                     'payload_sha256': descriptor['payload_sha256']})
                    row.update(pending=True, blocked=True, source_commit=commit)
                    queued.append(uid)
            receipt = {'event_id': event_id, 'session': session, 'turn': turn,
                'baseline_commit': baseline_commit, 'commit': commit, 'request_hash': request_hash,
                'selected': selected, 'queued': queued, 'skipped': skipped,
                'registered_at': self.state.clock(), 'duplicate': False, 'remote_writes': 0}
            if queued:
                self._save(db, registry)
            db.execute('INSERT INTO meta VALUES(?,?)', (receipt_key, canonical(receipt)))
            return receipt

    def claim_finish_notice(self, session, turn):
        """One local notice for newly observed unit identities, only alongside actual current work."""
        with file_lock(self.state.directory / 'writer.lock'), self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            work = db.execute("SELECT 1 FROM jobs WHERE session=? AND turn=? AND stage NOT IN "
                "('no_capture','cancelled') AND (summary<>'' OR evidence<>'[]' OR current_proposal IS NOT NULL)",
                (session, turn)).fetchone()
            registry = self._load(db)
            if not work or registry is None:
                return []
            key = 'published-units:finish-notice'
            saved = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
            noticed = json.loads(saved[0]) if saved else {}
            changed = []
            for uid, row in sorted(registry['rows'].items()):
                if not row['pending'] or row.get('prepared'):
                    continue
                identity = [row['descriptor'][k] for k in ('revision','payload_sha256')]
                if noticed.get(uid) != identity:
                    changed.append(uid)
                    noticed[uid] = identity
            if changed:
                # Mark all currently observed identities once. Completing the first page is not new evidence.
                db.execute('INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                           (key, canonical(noticed)))
            return changed[:3]

    def bootstrap(self, manifest, catalog, report_map, commit, knowledge_base_id, units=None):
        rows, checkpoint = _snapshot(manifest, catalog, report_map, commit)
        try:
            knowledge_base_id = identifier(knowledge_base_id)
        except KnowledgeError:
            raise FlowError('正式 KB 需要原生 UUID') from None
        if units is not None:
            _require(isinstance(units, list) and len(units) == len(rows), '基线全文集合不完整')
            supplied = {x.get('unit_id'): x for x in units if isinstance(x, dict)}
            _require(set(supplied) == set(rows) and len(supplied) == len(units), '基线全文身份不完整或重复')
            for uid, value in supplied.items():
                _validate_unit(value, rows[uid])
        with file_lock(self.state.directory / 'writer.lock'), self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            existing = self._load(db)
            if existing:
                _require({k:v for k,v in existing['baseline'].items() if k != 'checked_at'} == checkpoint
                         and {k:v for k,v in existing['checkpoint'].items() if k != 'checked_at'} == checkpoint
                         and existing['knowledge_base_id'] == knowledge_base_id,
                         '已有单元登记；不能重新建立基线抹掉修订或未明回执')
                return {**self._view(existing, db=db), 'baseline_registered': len(rows), 'remote_writes': 0}
            checkpoint['checked_at'] = self.state.clock()
            registry = {'knowledge_base_id': knowledge_base_id, 'baseline': checkpoint, 'checkpoint': checkpoint,
                'commits': {commit: checkpoint['manifest_sha256']},
                'reports': {x['result_id']: {k:x[k] for k in ('revision', 'payload_sha256')} for x in catalog['results']},
                'invalidations': manifest['invalidated_revisions'], 'rows': {},
                'report_snapshots': {commit: {x['result_id']: {k:x[k] for k in ('revision', 'payload_sha256')}
                    for x in catalog['results']}}}
            for uid, descriptor in rows.items():
                registry['rows'][uid] = {'descriptor': descriptor, 'source_commit': commit, 'pending': False,
                    'blocked': descriptor['state'] != 'active', 'binding': None, 'prepared': None}
            self._save(db, registry)
            return {**self._view(registry, db=db), 'baseline_registered': len(rows), 'remote_writes': 0}

    def _install_revision(self, db, registry, uid, descriptor, commit):
        old = registry['rows'].get(uid) or {}
        binding = old.get('binding')
        current = old.get('current_binding') or binding
        if binding:
            identity = RecordStore._key(PROJECT, _record_id(uid))
            registered = db.execute('SELECT * FROM identities WHERE identity=?', (identity,)).fetchone()
            _require(registered and registered['kb'] == current['knowledge_base_id']
                     and registered['document'] == binding['document_id'], '旧单元正式身份登记不可核')
            db.execute("UPDATE identities SET status='withdrawn',updated=? WHERE identity=?",
                       (self.state.clock(), identity))
        closed_unbound = not binding and descriptor['state'] in ('withdrawn', 'retired')
        row = {'descriptor': descriptor, 'source_commit': commit, 'pending': not closed_unbound,
               'blocked': True, 'binding': binding, 'prepared': None}
        if current:
            row['current_binding'] = current
        for field in ('binding_history', 'local_dispositions'):
            if old.get(field):
                row[field] = old[field]
        registry['rows'][uid] = row

    def inspect(self, manifest, catalog, report_map, commit, limit=3):
        rows, checkpoint = _snapshot(manifest, catalog, report_map, commit)
        _require(type(limit) is int and 1 <= limit <= 30, '单轮最多 30 个单元')
        with file_lock(self.state.directory / 'writer.lock'), self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            registry = self._load(db)
            _require(registry is not None, '先登记已核基线；不得默认全量导入')
            # Preserve observed report identities at each pinned source commit, not current HEAD.
            registry.setdefault('report_snapshots', {}).setdefault(registry['checkpoint']['commit'], registry['reports'])
            old_rows = registry['rows']
            _require(set(old_rows) <= set(rows), '完整清单遗漏已观察单元；撤回也须保留身份')
            known_commit = registry['commits'].get(commit)
            _require(known_commit is None or known_commit == checkpoint['manifest_sha256'], '同 commit 清单指纹变化')
            old_invalidations = {x['invalidation_id']: x for x in registry['invalidations']}
            new_invalidations = {x['invalidation_id']: x for x in manifest['invalidated_revisions']}
            _require(all(new_invalidations.get(key) == value for key, value in old_invalidations.items()),
                     '既有失效声明不能删除或改写')
            detected = []
            governance_deferred = []
            revision_deferred = []
            active_governance = {json.loads(r[0])['before']['identity'] for r in
                db.execute("SELECT value FROM meta WHERE key LIKE 'knowledge-lifecycle:%'")
                if json.loads(r[0])['state'] not in ('completed', 'cancelled')}
            for uid, descriptor in rows.items():
                old = old_rows.get(uid)
                if old:
                    previous = old['descriptor']
                    observed = old.get('deferred_revision', {}).get('descriptor', previous)
                    _require(descriptor['revision'] >= observed['revision'], '单元修订回退')
                    if descriptor['revision'] == observed['revision']:
                        _require(descriptor == observed, '同修订身份或正文指纹变化')
                    if descriptor == previous:
                        if old['pending'] and not old.get('prepared') and old['source_commit'] != commit:
                            # A new snapshot can supply an identical body absent
                            # from the older commit. Prepared input stays fixed.
                            old['source_commit'] = commit
                            detected.append(uid)
                        continue
                    if RecordStore._key(PROJECT, _record_id(uid)) in active_governance:
                        # Keep the current receipt/descriptor until the local
                        # operation settles, but do not consume the old rule.
                        old['blocked'] = True
                        governance_deferred.append(uid)
                        continue
                if old and old['pending'] and old.get('prepared'):
                    unresolved = db.execute("SELECT 1 FROM proposals WHERE job_id=? AND state IN "
                        "('submit_intent','submission_unknown','submitted','tags_pending','verified')",
                        (old['prepared']['job_id'],)).fetchone()
                    if unresolved:
                        staged = {'descriptor': descriptor, 'source_commit': commit}
                        if old.get('deferred_revision') != staged:
                            old['deferred_revision'] = staged
                            detected.append(uid)
                        revision_deferred.append(uid)
                        continue
                self._install_revision(db, registry, uid, descriptor, commit)
                detected.append(uid)
            registry['invalidations'] = manifest['invalidated_revisions']
            checkpoint['checked_at'] = self.state.clock()
            registry['checkpoint'] = checkpoint
            registry['reports'] = {x['result_id']: {k:x[k] for k in ('revision', 'payload_sha256')} for x in catalog['results']}
            registry['report_snapshots'][commit] = registry['reports']
            needed_commits = {x['source_commit'] for x in old_rows.values() if x['pending']} | {commit}
            needed_commits.update(x['deferred_revision']['source_commit'] for x in old_rows.values()
                                  if x.get('deferred_revision'))
            registry['report_snapshots'] = {key: value for key, value in registry['report_snapshots'].items()
                                            if key in needed_commits}
            registry['commits'][commit] = checkpoint['manifest_sha256']
            if detected or new_invalidations != old_invalidations:
                self.state.advance(db)
            self._save(db, registry)
            view = self._view(registry, limit=limit, db=db)
            return {**view, 'changed': view['items'], 'detected_count': len(detected),
                    'governance_deferred': governance_deferred, 'revision_deferred': revision_deferred,
                    'remote_writes': 0}

    @staticmethod
    def _current(registry, uid, revision, commit):
        _require(registry is not None and uid in registry['rows'], '单元未登记')
        row = registry['rows'][uid]
        _require(type(revision) is int and row['descriptor']['revision'] == revision
                 and row['source_commit'] == commit, '单元修订或固定来源 commit 已变化')
        return row

    def prepare(self, unit_id, revision, commit, unit, reviewed, session, turn, tags=None, event_id=None,
                *, acceptance='manual_review'):
        _require(acceptance in ('manual_review', 'trusted_published'), '未知单元接收方式')
        _require(reviewed is (acceptance == 'manual_review'),
                 '人工审阅须明确已审阅；信任已发布单元不得冒称本地审阅')
        audit = {}
        for key, value in (('session', session), ('turn', turn)):
            _require(isinstance(value, str) and bool(value.strip()), '实际审阅缺少会话/回合身份')
            audit[key] = bounded(redact(value), 200)
        with file_lock(self.state.directory / 'writer.lock'), self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            event = db.execute('SELECT * FROM events WHERE id=?', (event_id,)).fetchone()
            _require(event is not None and event['session'] == session and event['turn'] == turn
                     and event['kind'] == 'UserPromptSubmit', '准备须引用匹配当前会话/回合的真实用户事件')
            registry = self._load(db)
            row = self._current(registry, unit_id, revision, commit)
            _require(str(revision) not in row.get('local_dispositions', {}),
                     '此上游修订已被本机消费退出；新目标版本不重新导入旧研究')
            _require(row['pending'], '当前单元没有待同步变化；不得重导基线或已完成单元')
            from .knowledge_lifecycle import PREFIX
            identity = RecordStore._key(PROJECT, _record_id(unit_id))
            for entry in db.execute('SELECT value FROM meta WHERE key LIKE ?', (PREFIX+'%',)):
                intent = json.loads(entry[0])
                _require(intent['before']['identity'] != identity or intent['state'] in ('completed', 'cancelled'),
                         '当前成果存在未完成治理操作，不能并发准备新修订')
            _validate_unit(unit, row['descriptor'])
            _require(unit['review']['status'] == 'accepted', '未经 accepted 审查不得提交正式引用')
            for reference in unit['evidence_refs']:
                report_ref = reference['report_ref']
                evidence_commit = report_ref.get('results_commit', commit)
                known_reports = registry.get('report_snapshots', {}).get(evidence_commit)
                if known_reports is None and evidence_commit == registry['checkpoint']['commit']:
                    known_reports = registry['reports']
                # Explicit historical references remain the Agent's fixed-commit verification duty.
                # Missing implicit history must fail closed instead of comparing to a newer catalog.
                if 'results_commit' not in report_ref or known_reports is not None:
                    _require(known_reports is not None, '固定来源报告目录未保留；须核原commit恢复目录后再准备')
                    expected = known_reports.get(report_ref['result_id'])
                    _require(expected and all(report_ref[k] == expected[k] for k in ('revision', 'payload_sha256')),
                             '当前证据与完整报告目录身份/指纹不符')
            _require(all(target in registry['rows'] for target in unit['replacements']) and
                     all(relation['target_unit_id'] in registry['rows'] for relation in unit['relations']),
                     '单元关系或替代目标未保留在完整清单中')
            linked = set(unit['replacements']) | {relation['target_unit_id'] for relation in unit['relations']}
            _require(not any(registry['rows'][target].get('deferred_revision') for target in linked),
                     '关联单元的原修订尚未收结；保留当前单元待办')
            wrapper = {'feed_id': PROJECT, 'unit_id': unit_id, 'revision': revision,
                'source_commit': commit, 'payload_sha256': row['descriptor']['payload_sha256'],
                'normative_status': 'reference_only', 'unit': unit}
            record = {'project': PROJECT, 'record_id': _record_id(unit_id), 'kind': 'analysis',
                'status': 'reference' if unit['state'] == 'active' else 'disputed',
                'title': unit['title'], 'sources': ['https://github.com/' + REPOSITORY + '/blob/' + commit +
                    '/knowledge/units/' + unit_id + '.json'], 'applies_to': [unit['scope']],
                'excludes': [unit['limitations']], 'supersedes': [], 'tags': tags or [],
                'body': 'Published evidence; reference_only. Assess scope and limitations before use.\n\n```json\n' +
                        contract.canonical_bytes(wrapper).decode('utf8') + '\n```'}
            binding = row.get('current_binding') or row.get('binding')
            target_kb = binding['knowledge_base_id'] if binding else registry['knowledge_base_id']
            manifest = {'schema_version': 1, 'knowledge_base_id': target_kb, 'records': [record]}
            try:
                validate_manifest(manifest)
                rendered = bounded(render_record(record), 32768)
                content_hash = hashlib.sha256(rendered.encode('utf8')).hexdigest()
            except (ValueError, KnowledgeError) as error:
                raise FlowError('正式引用记录无效: ' + str(error)) from None
            job_id = 'job-unit-' + _hash([PROJECT, unit_id, revision, commit])[:32]
            prepared = {'prepare_id': _hash(manifest), 'manifest_sha256': _hash(manifest),
                'content_hash': content_hash, 'decision': 'update' if binding else 'create',
                'document_id': binding['document_id'] if binding else None,
                'expected_version': binding['version'] if binding else None,
                'job_id': job_id, 'event_id': event_id, 'reviewed': reviewed, **audit}
            if acceptance == 'trusted_published':
                prepared['acceptance'] = acceptance
                prepared['tags'] = record['tags']
            if row.get('prepared'):
                _require(all(row['prepared'][k] == prepared[k] for k in
                             ('manifest_sha256', 'content_hash', 'decision', 'document_id', 'expected_version')),
                         '当前单元已有不同准备回执；不得覆盖未明方案')
                prepared = row['prepared']
            evidence = [{'published_unit': {'feed_id': PROJECT, 'unit_id': unit_id, 'revision': revision,
                'payload_sha256': row['descriptor']['payload_sha256'], 'source_commit': commit,
                'prepare_id': prepared['prepare_id']}}]
            now = self.state.clock()
            db.execute('INSERT OR IGNORE INTO jobs '
                       '(id,event_id,session,turn,stage,summary,evidence,created,updated,reason) '
                       'VALUES (?,?,?,?,?,?,?,?,?,?)',
                       (prepared['job_id'], prepared['event_id'], prepared['session'], prepared['turn'],
                        'awaiting_analysis', 'Published unit ' + unit_id + ' r' + str(revision),
                        canonical(evidence), now, now, 'Trusted fixed-commit published result' if
                        acceptance == 'trusted_published' else 'Reviewed fixed-commit published evidence'))
            job = db.execute('SELECT event_id,evidence FROM jobs WHERE id=?', (prepared['job_id'],)).fetchone()
            _require(job is not None and job['event_id'] == prepared['event_id']
                     and json.loads(job['evidence']) == evidence, '既有单元子待办身份/证据不符；不能重建或覆盖')
            row['prepared'] = prepared
            self._save(db, registry)
            return {**prepared, 'commit': commit, 'unit_id': unit_id, 'revision': revision, 'manifest': manifest}

    def receipt(self, unit_id, revision, commit, proposal_id):
        with file_lock(self.state.directory / 'writer.lock'), self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            registry = self._load(db)
            observed = registry['rows'].get(unit_id) if registry else None
            if observed and (observed['descriptor']['revision'], observed['source_commit']) != (revision, commit):
                history = [observed.get('binding'), *observed.get('binding_history', [])]
                for prior in history:
                    if prior and (prior['revision'], prior.get('source_commit'), prior['proposal_id']) == (revision, commit, proposal_id):
                        return {**self._view(registry, db=db), 'binding': prior, 'remote_writes': 0}
            row = self._current(registry, unit_id, revision, commit)
            if not row['pending']:
                binding = row.get('binding')
                _require(binding and binding['proposal_id'] == proposal_id, '没有对应待收结提案')
                return {**self._view(registry, db=db), 'binding': binding, 'remote_writes': 0}
            prepared = row.get('prepared')
            _require(prepared is not None, '先准备已审阅的精确单元')
            proposal = db.execute('SELECT * FROM proposals WHERE id=?', (proposal_id,)).fetchone()
            _require(proposal is not None and proposal['state'] == 'verified', 'Flow 提案尚未 verified；保留阻断')
            _require(proposal['job_id'] == prepared['job_id'], 'verified 提案不属于当前单元真实子待办')
            try:
                manifest, result = json.loads(proposal['manifest']), json.loads(proposal['result'] or '{}')
                kb, records = validate_manifest(manifest)
                current = row.get('current_binding') or row.get('binding')
                target_kb = current['knowledge_base_id'] if current else registry['knowledge_base_id']
                _require(len(records) == 1 and kb == target_kb and
                         records[0]['project'] == PROJECT and records[0]['record_id'] == _record_id(unit_id),
                         '正式提案 KB 或稳定单元身份不符')
                _require(_hash(manifest) == prepared['manifest_sha256'] and
                         hashlib.sha256(render_record(records[0]).encode('utf8')).hexdigest() == prepared['content_hash'],
                         '正式提案完整清单/正文不符')
                _require(proposal['decision'] == prepared['decision'], '正式提案创建/更新决策不符')
                _require(proposal['expected_version'] == prepared['expected_version'],
                         '正式提案预期原版本与单元准备回执不符')
                did = result.get('document_id')
                _require(isinstance(did, str) and bool(did) and isinstance(result.get('version'), str)
                         and bool(result['version']) and result.get('content_hash') == prepared['content_hash'],
                         'verified 提案缺少精确原生版本/全文指纹回执')
                _require(prepared['document_id'] is None or did == prepared['document_id'], '更新必须使用原文档 ID')
                identity = RecordStore._key(PROJECT, _record_id(unit_id))
                registered = db.execute('SELECT * FROM identities WHERE identity=?', (identity,)).fetchone()
                _require(registered and registered['kb'] == kb and registered['document'] == did
                         and registered['version'] == result['version'] and registered['content_hash'] == result['content_hash'],
                         '正式协调登记与 verified 原生回执不符')
            except (TypeError, KeyError, ValueError, KnowledgeError) as error:
                raise FlowError('不能收结单元: ' + str(error)) from None
            binding = {'document_id': did, 'knowledge_base_id': kb, 'version': result['version'],
                'content_hash': result['content_hash'], 'proposal_id': proposal_id, 'revision': revision,
                        'payload_sha256': row['descriptor']['payload_sha256'], 'source_commit': commit}
            if row.get('binding'):
                row.setdefault('binding_history', []).append(row['binding'])
            row.update(binding=binding, current_binding=dict(binding), pending=False, blocked=row['descriptor']['state'] != 'active')
            db.execute('UPDATE identities SET status=?,updated=? WHERE identity=?',
                       (records[0]['status'], self.state.clock(), identity))
            if staged := row.get('deferred_revision'):
                self._install_revision(db, registry, unit_id, staged['descriptor'], staged['source_commit'])
                self.state.advance(db)
            self._save(db, registry)
            return {**self._view(registry, db=db), 'binding': binding, 'remote_writes': 0}

    @staticmethod
    def assert_prepared(db, manifest, job_id, *, decision=None, expected_version=None):
        """Formal Flow calls this in its existing transaction before any write."""
        if job_id.startswith('job-governance-'):
            from .knowledge_lifecycle import authorized_update
            if authorized_update(db, manifest, job_id, decision, expected_version):
                return
        records = manifest.get('records', [])
        published = [record for record in records if record.get('project') == PROJECT]
        if not published:
            return
        _require(len(records) == 1, '已发布单元每个正式提案只含一个独立单元')
        registry = PublishedUnits._load(db)
        _require(registry is not None, '正式单元 feed/KB 尚未登记')
        matches = [row for uid, row in registry['rows'].items()
                   if _record_id(uid) == published[0]['record_id']]
        _require(len(matches) == 1, '正式提案引用未知已发布单元')
        row = matches[0]
        binding = row.get('current_binding') or row.get('binding')
        _require(manifest['knowledge_base_id'] == (binding['knowledge_base_id'] if binding else registry['knowledge_base_id']),
                 '正式单元当前KB指向不符')
        prepared = row.get('prepared')
        _require(row['pending'] and prepared and prepared['job_id'] == job_id
                 and prepared['manifest_sha256'] == _hash(manifest), '单元准备回执/修订/子待办已失效，禁止写入旧方案')
        _require(decision == prepared['decision'] and expected_version == prepared['expected_version'],
                 '单元创建/更新决策或预期原版本与准备回执不符，禁止写入')

    @staticmethod
    def _consumption_block(db, project, record_id, document_id, *, content_hash=None, version=None,
                           knowledge_base_id=None, lane='durable'):
        """Return a reason or None without I/O beyond the caller's transaction."""
        if project != PROJECT:
            return None
        registry = PublishedUnits._load(db)
        if registry is None:
            return '已发布知识 feed 尚未登记'
        matches = [(uid, row) for uid, row in registry['rows'].items() if _record_id(uid) == record_id]
        if len(matches) != 1:
            return '未知已发布单元身份'
        uid, row = matches[0]
        descriptor = row['descriptor']
        binding = row.get('current_binding') or row.get('binding')
        if str(descriptor['revision']) in row.get('local_dispositions', {}):
            return '此研究修订已被本机吸收或退出；请使用当前转化目标'
        if row['pending'] or row['blocked'] or descriptor['state'] != 'active':
            return '已发布单元正在更新、撤回或存在争议'
        if lane not in ('durable', 'event', 'process') or descriptor['lane'] != lane:
            return '已发布单元不属于当前显式消费通道'
        if (not binding or binding['document_id'] != document_id or
                knowledge_base_id != binding['knowledge_base_id']):
            return '已发布单元缺少对应原文档/KB 核验回执'
        if (binding['revision'] != descriptor['revision'] or binding['payload_sha256'] != descriptor['payload_sha256']
                or not content_hash or binding['content_hash'] != content_hash or not version or binding['version'] != version):
            return '已发布单元完整原文指纹/版本与当前回执不符'
        if any(x['unit_id'] == uid and x['from_revision'] <= descriptor['revision'] <= x['through_revision']
               for x in registry['invalidations']):
            return '已发布单元修订处于失效闭区间'
        return None

    def consumption_block(self, project, record_id, document_id, **kwargs):
        with self.state.db() as db:
            return self._consumption_block(db, project, record_id, document_id, **kwargs)

    def is_blocked(self, unit_id, revision, *, lane='durable'):
        with self.state.db() as db:
            registry = self._load(db)
            if registry is None or unit_id not in registry['rows']:
                return True
            row = registry['rows'][unit_id]
            if (row['blocked'] or str(revision) in row.get('local_dispositions', {}) or row['descriptor']['revision'] != revision or
                    lane not in ('durable', 'event', 'process') or row['descriptor']['lane'] != lane):
                return True
            return any(x['unit_id'] == unit_id and x['from_revision'] <= revision <= x['through_revision']
                       for x in registry['invalidations'])
