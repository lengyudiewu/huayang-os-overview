"""One controlled writer and an original-document adoption path for Codex.

Semantic judgments belong to the Agent. A saved discovery generation binds that
judgment to a complete bounded directory, including unindexed local reservations.
It is not a server-side CAS and cannot serialize unrelated native UI writers.
"""
import json
from contextlib import nullcontext
import re
from uuid import uuid4

from .flow_state import FlowError, canonical, fingerprint, bounded, redact, clean_json, unsent_draft_result
from .knowledge import KnowledgeError
from .knowledge_tags import KnowledgeTags
from .knowledge_lock import writer_lock as file_lock
from .source_archive import SourceArchive, verify_sources
from .records import RecordStore, RecordError, validate_manifest, render_record, record_identity, V2_PREFIX, MARKER
from .published_units import PublishedUnits


def metadata(content):
    record_identity(content)
    lines = content.split('\n')
    data = json.loads(lines[0][len(V2_PREFIX):] if lines[0].startswith(V2_PREFIX) else lines[2])
    for key in ('applies_to','excludes','sources','supersedes'):
        if not isinstance(data.get(key, []), list) or any(not isinstance(x,str) for x in data.get(key, [])):
            raise FlowError('知识条件元数据无效')
    if data.get('status') not in ('adopted','reference','candidate','disputed','superseded') or not data.get('sources') or not data.get('applies_to'):
        raise FlowError('知识状态或依据不完整')
    return data


class StaleDiscovery(FlowError):
    """The current proposal was rejected before any native submission intent."""


class KnowledgeFlow:
    def __init__(self, state, client, *, read_only=False, pipeline_session=None, pipeline_limit=1,
                 retirement_factory=None):
        if type(pipeline_limit) is not int or not 1 <= pipeline_limit <= 16:
            raise FlowError('pipeline_limit must be an integer from 1 through 16')
        if pipeline_session is not None and (not isinstance(pipeline_session, str) or not pipeline_session.strip()):
            raise FlowError('pipeline_session must be an actual owner session')
        self.pipeline_session, self.pipeline_limit = pipeline_session, pipeline_limit
        if retirement_factory is None:
            from .native_records import NativeRecordClient
            if isinstance(getattr(client,'_client',client),NativeRecordClient):
                retirement_factory=client.retirement_factory
        self.retirement_factory,self._retirement_adapter=retirement_factory,None
        self.state = state
        self.client = client
        self.records = RecordStore(client, state.directory / 'records')
        self.tags = KnowledgeTags(client)
        self.lock = state.directory / 'writer.lock'
        if read_only and getattr(state, 'verify_service_on_read', False) is True:
            state.expected_service = self.records.service
            return
        with state.db() as db:
            if not read_only:
                db.execute("INSERT OR IGNORE INTO meta VALUES ('service',?)", (self.records.service,))
            binding = db.execute("SELECT value FROM meta WHERE key='service'").fetchone()
            if binding is None or binding[0] != self.records.service:
                raise FlowError('流程状态属于另一知识库实例，须核验迁移，不能当作空库')

    def archive_source(self, **request):
        return SourceArchive(self).archive(**request)

    def recover_sources(self, *, offset=0):
        return SourceArchive(self).recover(offset=offset)

    def retry_source_parse(self, **request):
        return SourceArchive(self).retry_parse(**request)

    def verify_sources(self, rows, kb, *, record=None):
        consumer = None
        if record is not None:
            key = self.records._key(record['project'], record['record_id'])
            with self.state.db() as db:
                registered = db.execute('SELECT document,kb FROM identities WHERE identity=?', (key,)).fetchone()
            if registered and registered['kb'] == kb:
                consumer = registered['document']
        return verify_sources(self.client,rows,kb,flow=self,consumer=consumer)

    def catalog(self, kb):
        self.client._kb(kb)
        # Real clients retain the exact REST versions used by original reads
        # and optimistic writes. Older injected clients keep their old method;
        # a failing precise reader is never retried through coarse MCP.
        reader = getattr(self.client, 'catalog_documents', None)
        if reader is None:
            reader = self.client.documents
        rows, seen, total = [], set(), None
        for page in range(1, 21):
            data = reader(kb, page=page, page_size=100)
            if not isinstance(data, dict):
                raise FlowError('目录返回无效，重新查重')
            current_total = data.get('total')
            if type(current_total) is not int or current_total < 0 or current_total > 2000:
                raise FlowError('目录超出本轮核对上限或缺少总数；不能据此新增')
            if total is not None and total != current_total:
                raise FlowError('目录变化，重新查重')
            total = current_total
            items = data.get('documents', [])
            if not isinstance(items, list) or len(items) > 100:
                raise FlowError('目录分页无效，重新查重')
            for item in items:
                if (not isinstance(item, dict) or not isinstance(item.get('id'), str) or not item['id']
                        or item['id'] in seen or not isinstance(item.get('updated_at'), str) or not item['updated_at']):
                    raise FlowError('目录身份/版本无效，重新查重')
                seen.add(item['id'])
                rows.append({k:item.get(k) for k in ('id','updated_at','title')})
            if len(rows) == total:
                return sorted(rows, key=lambda x:x['id'])
            if not items or len(rows) > total:
                break
        raise FlowError('目录分页未核齐；不把检索前几项当空库')

    def discover(self, kb, query, *, published_unit=None, governance_operation=None):
        with file_lock(self.lock):
            with self.state.db() as db:
                target = self._published_target(db, kb, published_unit) if published_unit is not None else None
                if governance_operation is not None:
                    if published_unit is not None:
                        raise FlowError('同一操作不能同时声明成果接收与本地整理')
                    from .knowledge_lifecycle import KnowledgeLifecycle, load
                    intent = load(db, governance_operation)
                    if not intent or intent['before']['knowledge_base_id'] != kb:
                        raise FlowError('整理目标范围不符')
                    target = KnowledgeLifecycle.target(db, governance_operation)
                # Directory reads do not submit a body. Preserve the pending
                # snapshot for the caller; writes still require a proved target.
            if target is not None or published_unit is not None or governance_operation is not None:
                snapshot = self._pipeline_native_snapshot(target=target)
                self._admit_pipeline(self._pipeline_status_locked(target=target, native_snapshot=snapshot), target)
            generation = self.state.generation()
            catalog = self.catalog(kb)
            hits = self.client.search(query, mode='keyword', knowledge_base_ids=[kb])
            with self.state.db() as db:
                reservations = [dict(x) for x in db.execute('SELECT * FROM identities WHERE kb=?', (kb,))]
                pending = [dict(x) for x in db.execute("SELECT id,state,reason FROM proposals WHERE state IN ('submit_intent','submission_unknown','submitted','tags_pending')")]
                sid = 'scan-' + uuid4().hex
                db.execute('INSERT INTO discoveries VALUES (?,?,?,?,?,?)',
                           (sid,generation,kb,fingerprint(canonical(catalog)),canonical(catalog),self.state.clock()))
            return {'id':sid,'generation':generation,'catalog':catalog,'keyword_candidates':hits,
                    'existing_tags':self.tags.list(kb),
                    'registered_identities':reservations,'unresolved_submissions':pending,
                    'pending_sha256':self.conclusion_pending_fingerprint(),
                    'instruction':'阅读相关原文并判断同一知识；不确定用 defer，不以相似度直接覆盖。'}

    def propose(self, job_id, discovery_id, manifest, *, decision, reason, reviewed_ids, expected_version=None,
                expected_material=None):
        if decision not in ('create','update','defer'):
            raise FlowError('决定必须为 create/update/defer')
        kb, rows = validate_manifest(manifest)
        if len(rows) != 1:
            raise FlowError('自动提交每次只处理一条知识')
        if decision != 'defer' and rows[0]['status']=='candidate':
            raise FlowError('候选只保留本地摘要和来源引用；证据核实后才进入正式知识库')
        if getattr(self.client,'source_kb_ids',None) and kb not in self.client.kb_ids:
            raise FlowError('提炼知识须提交到正式知识库')
        if not rows[0].get('tags'):
            raise FlowError('自动入库须选择 1–3 个主题标签；先复用 discover 返回的已有分类')
        if any(re.search(r'(?:(?<![A-Za-z0-9])[A-Za-z]:[/\\]|(?:^|[\s；;])(?:framework|work|docs|tests|src)[/\\]|file://)',s)
               for s in rows[0]['sources']):
            raise FlowError('本地来源不能只留路径：先 archive-source，改用 source_documents 引用原件；路径放原件的来源说明')
        self.verify_sources(rows[0].get('source_documents',[]),kb,record=rows[0] if decision == 'update' else None)
        body = render_record(rows[0])
        bounded(body,32768)
        if redact(body) != body:
            raise FlowError('候选包含疑似秘密，请先整理，不保存或提交原始值')
        reason = bounded(redact(reason),2048)
        if not reason.strip() or (decision == 'update' and not expected_version):
            raise FlowError('缺少判断理由或更新版本')
        job = self.state.get_job(job_id)
        if not job or job['closed'] is not None or job['stage'] in ('submit_intent','submission_unknown','submitted','tags_pending'):
            raise FlowError('待办不能提交新方案')
        candidate = {'manifest': manifest, 'job_id': job_id, 'decision': decision, 'expected_version': expected_version}
        snapshot = self._pipeline_native_snapshot(candidate)
        with self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            current_job = db.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
            if (not current_job or current_job['closed'] is not None or
                    current_job['stage'] in ('submit_intent','submission_unknown','submitted','tags_pending','verified') or
                    current_job['current_proposal'] != job['current_proposal'] or current_job['stage'] != job['stage']):
                raise FlowError('待办在核对期间已变化或存在未明提交；沿原回执恢复，不覆盖活动方案')
            from .conclusion_contract import has_linked_correction, material_fingerprint
            material_hash = material_fingerprint(current_job)
            if expected_material is not None and expected_material != material_hash:
                raise FlowError('原材料已变化，未提交旧提案；请沿当前更正重新审阅')
            if decision != 'defer' and has_linked_correction(db,job_id):
                raise FlowError('原材料已有另行保存的更正；请沿更正待办处理，原稿保持本地')
            unresolved = db.execute("SELECT 1 FROM proposals WHERE job_id=? AND (state IN "
                "('submit_intent','submission_unknown','submitted','tags_pending') OR (state='verified' AND "
                "CASE WHEN json_valid(result) THEN json_type(result,'$.remaining_material_sha256') IS NULL ELSE 1 END))",
                (job_id,)).fetchone()
            if unresolved:
                raise FlowError('当前待办已有未收结提案；沿原回执恢复，禁止覆盖')
            PublishedUnits.assert_prepared(db, manifest, job_id,
                decision=decision, expected_version=expected_version)
            scan = db.execute('SELECT * FROM discoveries WHERE id=?', (discovery_id,)).fetchone()
            if not scan or scan['kb'] != kb:
                raise FlowError('查重范围不一致')
            if set(reviewed_ids) != {x['id'] for x in json.loads(scan['catalog'])}:
                raise FlowError('须核对完整目录，相关候选再读原文；无法判断保留候选')
            target = self._prepared_target(db, manifest, job_id, decision, expected_version)
            self._admit_pipeline(self._pipeline_status_locked(candidate, connection=db, native_snapshot=snapshot), target)
            pid = 'proposal-' + uuid4().hex
            stage = 'ambiguous' if decision == 'defer' else 'proposal'
            now = self.state.clock()
            from .research_feed import ResearchFeed
            evidence = db.execute('SELECT evidence FROM jobs WHERE id=?', (job_id,)).fetchone()
            bindings = ResearchFeed(self.state).proposal_bindings(db, json.loads(evidence['evidence']))
            initial_result = {'research_bindings': bindings} if bindings else {}
            if decision != 'defer' and not job_id.startswith(('job-unit-', 'job-governance-')):
                initial_result['job_material_sha256'] = material_hash
            db.execute('INSERT INTO proposals VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                (pid,job_id,discovery_id,decision,canonical(manifest),reason,expected_version,stage,now,now,canonical(initial_result)))
            drafts = db.execute("SELECT * FROM proposals WHERE job_id=? AND id<>? AND state IN ('proposal','ambiguous')",
                                (job_id,pid)).fetchall()
            for draft in drafts:
                original = unsent_draft_result(draft)
                if original is not None:
                    db.execute("UPDATE proposals SET state='obsolete',updated=?,result=? WHERE id=?",
                        (now,canonical({**original,'replaced_draft_by':pid}),draft['id']))
            db.execute('UPDATE jobs SET stage=?,updated=?,current_proposal=? WHERE id=?', (stage,now,pid,job_id))
        return {'id':pid,'state':stage}

    def _proposal(self, pid):
        with self.state.db() as db:
            row = db.execute('SELECT * FROM proposals WHERE id=?',(pid,)).fetchone()
        if not row:
            raise FlowError('提交方案不存在')
        result = dict(row)
        result['manifest'] = json.loads(result['manifest'])
        return result

    def _set(self, proposal, state, result):
        now = self.state.clock()
        previous = json.loads(proposal.get('result','{}'))
        if state != 'verified' and 'tag_intent' not in result and previous.get('tag_intent'):
            result = {**result, 'tag_intent':previous['tag_intent']}
        with self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            current = db.execute('SELECT result FROM proposals WHERE id=?', (proposal['id'],)).fetchone()
            durable = json.loads(current['result'] or '{}') if current else {}
            result = {**result, **{field:durable[field] for field in ('research_bindings','job_material_sha256')
                                   if field in durable}}
            remaining = None
            if state == 'verified' and durable.get('job_material_sha256'):
                from .conclusion_contract import material_fingerprint
                job = db.execute('SELECT * FROM jobs WHERE id=? AND current_proposal=? AND closed IS NULL',
                                 (proposal['job_id'],proposal['id'])).fetchone()
                if job and material_fingerprint(job) != durable['job_material_sha256']:
                    remaining = material_fingerprint(job)
                    result['remaining_material_sha256'] = remaining
            db.execute('UPDATE proposals SET state=?,result=?,updated=? WHERE id=?',
                       (state,canonical(result),now,proposal['id']))
            if remaining:
                db.execute("UPDATE jobs SET stage='awaiting_analysis',current_proposal=NULL,updated=? WHERE id=?",
                           (now,proposal['job_id']))
            else:
                db.execute('UPDATE jobs SET stage=?,updated=?,closed=? WHERE id=?',
                           (state,now,now if state == 'verified' else None,proposal['job_id']))
        return {'id':proposal['id'],'state':state,**result}

    def _attach(self, row, kb, catalog):
        key = self.records._key(row['project'],row['record_id'])
        with self.records._lock():
            journal = self.records._load()
            if key in journal['records']:
                return
            candidates = []
            for item in catalog:
                try:
                    original = self.client.read_original(item['id'])
                    if record_identity(original['content']) == (row['project'],row['record_id']):
                        candidates.append((item['id'],original))
                except RecordError:
                    continue
            if len(candidates) != 1:
                raise FlowError('无法唯一定位原记录；不能按标题认领或重建')
            document_id, original = candidates[0]
            if original['knowledge_base_id'] != kb:
                raise FlowError('记录库范围变化')
            journal['records'][key] = {'project':row['project'],'record_id':row['record_id'],
                'knowledge_base_id':kb,'knowledge_id':document_id,'state':'submitted','operation':'attach',
                'request_hash':fingerprint(original['content'])}
            self.records._save(journal)

    def _trusted_pipeline_proposal(self, db, p):
        """Prove exact current published prepare and original owner, without writes."""
        from .published_units import PROJECT, _record_id
        manifest = p['manifest'] if isinstance(p['manifest'], dict) else json.loads(p['manifest'])
        kb, rows = validate_manifest(manifest)
        if p['job_id'].startswith('job-governance-'):
            from .knowledge_lifecycle import KnowledgeLifecycle, authorized_update, load
            if authorized_update(db, manifest, p['job_id'], p['decision'], p['expected_version']):
                job = db.execute('SELECT * FROM jobs WHERE id=?', (p['job_id'],)).fetchone()
                if (not job or job['closed'] is not None or job['current_proposal'] != p['id']
                        or job['stage'] != p['state']):
                    return None
                operation = load(db, p['job_id'].removeprefix('job-'))
                return kb, rows[0], operation['before']['document_id'], KnowledgeLifecycle.dependency_record(operation)
        if len(rows) != 1 or rows[0]['project'] != PROJECT:
            target = self._ordinary_target(db, manifest, p['job_id'], p['decision'], p['expected_version'])
            job = db.execute('SELECT * FROM jobs WHERE id=?', (p['job_id'],)).fetchone()
            if (not target or not job or job['current_proposal'] != p['id'] or job['stage'] != p['state']):
                return None
            return kb, rows[0], target['document_id']
        job = db.execute('SELECT * FROM jobs WHERE id=?', (p['job_id'],)).fetchone()
        if (not job or job['closed'] is not None
                or job['current_proposal'] != p['id'] or job['stage'] != p['state']):
            return None
        PublishedUnits.assert_prepared(db, manifest, p['job_id'], decision=p['decision'], expected_version=p['expected_version'])
        registry = PublishedUnits._load(db)
        matches = [r for uid, r in registry['rows'].items() if _record_id(uid) == rows[0]['record_id']]
        prepared = matches[0]['prepared']
        event = db.execute('SELECT * FROM events WHERE id=?', (prepared['event_id'],)).fetchone()
        if (prepared.get('acceptance') != 'trusted_published' or prepared.get('reviewed') is not False
                or prepared['session'] != job['session'] or not event
                or event['kind'] != 'UserPromptSubmit' or event['session'] != job['session']
                or event['turn'] != job['turn'] or prepared['turn'] != job['turn'] or job['event_id'] != event['id']
                or prepared['content_hash'] != fingerprint(render_record(rows[0]))):
            return None
        return kb, rows[0], prepared.get('document_id')

    def _published_target(self, db, kb, unit):
        from .published_units import PROJECT, _record_id
        if self.pipeline_session is None or not isinstance(unit, dict):
            raise FlowError('正式成果隔离须有当前负责人及完整单元身份')
        registry = PublishedUnits._load(db)
        row = PublishedUnits._current(registry, unit['unit_id'], unit['revision'], unit['commit'])
        binding = row.get('current_binding') or row.get('binding')
        if (binding['knowledge_base_id'] if binding else registry['knowledge_base_id']) != kb or not row['pending']:
            raise FlowError('正式成果目标范围或当前修订无效')
        prepared = row.get('prepared')
        if prepared and prepared['session'] != self.pipeline_session:
            raise FlowError('不能领取其他会话的活动准备任务')
        return {'kb': kb, 'identity': self.records._key(PROJECT, _record_id(unit['unit_id'])),
                'document_id': (binding or {}).get('document_id')}

    def _prepared_target(self, db, manifest, job_id, decision, expected_version):
        if job_id.startswith('job-governance-'):
            from .knowledge_lifecycle import KnowledgeLifecycle, authorized_update
            if authorized_update(db, manifest, job_id, decision, expected_version):
                return KnowledgeLifecycle.target(db, job_id.removeprefix('job-'))
        from .published_units import PROJECT, _record_id
        kb, rows = validate_manifest(manifest)
        if len(rows) != 1 or rows[0]['project'] != PROJECT:
            return self._ordinary_target(db, manifest, job_id, decision, expected_version)
        if self.pipeline_session is None:
            return None
        registry = PublishedUnits._load(db)
        matches = [(uid, r) for uid, r in registry['rows'].items() if _record_id(uid) == rows[0]['record_id']]
        if len(matches) != 1:
            return None
        uid, row = matches[0]
        target = self._published_target(db, kb, {'unit_id': uid, 'revision': row['descriptor']['revision'],
                                                'commit': row['source_commit']})
        prepared = row.get('prepared') or {}
        job = db.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
        event = db.execute('SELECT * FROM events WHERE id=?', (prepared.get('event_id'),)).fetchone()
        PublishedUnits.assert_prepared(db, manifest, job_id, decision=decision, expected_version=expected_version)
        if (prepared.get('acceptance') != 'trusted_published' or prepared.get('reviewed') is not False
                or not job or job['closed'] is not None or job['session'] != self.pipeline_session
                or prepared.get('session') != job['session'] or not event or event['kind'] != 'UserPromptSubmit'
                or job['event_id'] != event['id'] or event['session'] != job['session'] or event['turn'] != job['turn']
                or prepared.get('turn') != job['turn']
                or prepared.get('content_hash') != fingerprint(render_record(rows[0]))):
            return None
        return target

    def _ordinary_target(self, db, manifest, job_id, decision, expected_version):
        """Derive a public target from the original completed semantic receipt."""
        from .background_conclusions import _candidate, _signature, _approved_evidence
        from .background_model import QUALITY_MODEL, ReviewDeferred, input_hash, review_key, validate_review, receipt_matches
        from .turn_completion import ready_turn
        try:
            kb, rows = validate_manifest(manifest)
            job = self.state.get_job(job_id)
            event = self.state.get_event(job['event_id']) if job else None
            audit_row = db.execute('SELECT value FROM meta WHERE key=?', ('background-conclusion:'+job_id,)).fetchone()
            audit = json.loads(audit_row[0]) if audit_row else None
            receipt_row = db.execute('SELECT value FROM meta WHERE key=?',
                (review_key(audit['input_sha256'], QUALITY_MODEL),)).fetchone() if audit else None
            receipt = json.loads(receipt_row[0]) if receipt_row else None
            if (len(rows) != 1 or not job or job['closed'] is not None or not event
                    or event['kind'] != 'UserPromptSubmit' or event['state'] != 'work'
                    or event['session'] != job['session'] or event['turn'] != job['turn']
                    or not ready_turn(self.state, job['session'], job['turn'])
                    or not audit or audit.get('job_sha256') != _signature(job)
                    or audit.get('manifest_sha256') != input_hash(manifest)
                    or not receipt or receipt.get('state') != 'completed'
                    or receipt.get('subject_kind') != 'public_conclusion'
                    or receipt.get('owner') != {key:job[key] for key in ('event_id','session','turn')} | {'job_id':job_id}
                    or receipt.get('input_sha256') != audit['input_sha256']
                    or input_hash(receipt.get('result')) != receipt.get('result_sha256')
                    or receipt.get('result_sha256') != audit.get('result_sha256')):
                return None
            if not receipt_matches(db, review_key(audit['input_sha256'], QUALITY_MODEL), receipt,
                    role='public_conclusion', slot=QUALITY_MODEL, digest=audit['input_sha256'],
                    owner={key:job[key] for key in ('event_id','session','turn')} | {'job_id':job_id}, audit=audit):
                return None
            reviewed = validate_review(receipt['result'], audit['input_sha256'])
            if (reviewed['decision'] != 'accept' or reviewed.get('action') != decision
                    or rows != [_candidate(reviewed, _approved_evidence(self.state, job))]
                    or decision == 'update' and (not expected_version or not reviewed.get('match_id'))
                    or decision == 'create' and (expected_version or reviewed.get('match_id'))):
                return None
            return {'kb':kb, 'identity':self.records._key(rows[0]['project'], rows[0]['record_id']),
                    'document_id':reviewed.get('match_id'), 'record':rows[0], 'job_id':job_id}
        except (ValueError, TypeError, KeyError, ReviewDeferred):
            return None

    @staticmethod
    def _records_depend(a, b, document_a=None, document_b=None):
        documents_a = {(r['knowledge_base_id'],r['document_id']) for r in a.get('source_documents', [])}
        documents_b = {(r['knowledge_base_id'],r['document_id']) for r in b.get('source_documents', [])}
        bodies_a = set(a.get('_dependency_body_hashes', [])) | {fingerprint(' '.join(a['body'].split()))}
        bodies_b = set(b.get('_dependency_body_hashes', [])) | {fingerprint(' '.join(b['body'].split()))}
        return (a['project'] == b['project'] and (a['record_id'] == b['record_id']
                or a['record_id'] in b.get('supersedes', []) or b['record_id'] in a.get('supersedes', []))
                or document_a and document_b and document_a == document_b
                or documents_a & documents_b
                or document_a and any(did == document_a for _,did in documents_b)
                or document_b and any(did == document_b for _,did in documents_a)
                or set(a['sources']) & set(b['sources'])
                or bool(bodies_a & bodies_b))

    def conclusion_pending_fingerprint(self):
        with self.state.db() as db:
            pending = [dict(r) for r in db.execute("SELECT * FROM proposals WHERE state IN "
                "('submit_intent','submission_unknown','submitted','tags_pending') ORDER BY id")]
        return fingerprint(canonical(pending))

    def conclusion_read_scope(self, job, expected=None):
        """Prove source separation before reviewing another saved public job."""
        from .background_conclusions import _approved_evidence
        if not isinstance(job, dict):
            return False
        with self.state.db() as db:
            pending = [dict(r) for r in db.execute("SELECT * FROM proposals WHERE state IN "
                "('submit_intent','submission_unknown','submitted','tags_pending') ORDER BY id")]
            if len(pending) > 32 or expected is not None and fingerprint(canonical(pending)) != expected:
                return False
            sources = {row['source'] for row in _approved_evidence(self.state,job)}
            journal = self.records._load()['records']
            for p in pending:
                manifest = json.loads(p['manifest'])
                target = self._ordinary_target(db,manifest,p['job_id'],p['decision'],p['expected_version'])
                owner = db.execute('SELECT * FROM jobs WHERE id=?',(p['job_id'],)).fetchone()
                if (not target or not owner or owner['current_proposal'] != p['id'] or owner['stage'] != p['state']
                        or p['job_id'] == job['id'] or p['state'] != 'submission_unknown'):
                    return False
                entry = journal.get(target['identity'])
                if (not entry or entry.get('state') != 'unknown' or entry.get('knowledge_base_id') != target['kb']
                        or entry.get('project') != target['record']['project']
                        or entry.get('record_id') != target['record']['record_id']
                        or entry.get('operation') != p['decision']
                        or entry.get('request_hash') != fingerprint(render_record(target['record']))
                        or sources & set(target['record']['sources'])
                        or ' '.join(job['summary'].split()) == ' '.join(target['record']['body'].split())):
                    return False
        return True

    def published_read_scope(self, kb, unit, expected):
        """A pending published target may read only under its original lane proof."""
        try:
            if not isinstance(expected, str) or self.conclusion_pending_fingerprint() != expected:
                return False
            with self.state.db() as db:
                target = self._published_target(db, kb, unit)
            snapshot = self._pipeline_native_snapshot(target=target)
            with self.state.db() as db:
                pending = [dict(r) for r in db.execute("SELECT * FROM proposals WHERE state IN "
                    "('submit_intent','submission_unknown','submitted','tags_pending') ORDER BY id")]
                current_target = self._published_target(db, kb, unit)
                if fingerprint(canonical(pending)) != expected or current_target != target:
                    return False
                status = self._pipeline_status_locked(target=current_target, connection=db,
                                                     native_snapshot=snapshot)
                self._admit_pipeline(status, current_target)
            return True
        except (FlowError, KnowledgeError, ValueError, TypeError, KeyError, OSError):
            return False

    @staticmethod
    def _admit_pipeline(status, target):
        if (status['blocked'] or status['full'] or status['needs_reconcile']
                or status['pending_count'] and target is None):
            raise FlowError('存在冲突或不可隔离的未确认提交，先核对原回执')

    def _pipeline_status_locked(self, candidate=None, *, target=None, connection=None, native_snapshot=None):
        """Prove independent fixed published identities without claiming their jobs.

        Unknown trusted bodies retain their original receipt and local fence;
        only known native processing occupies the bounded dispatch capacity.
        Sources, ordinary records and incomplete proofs remain global fences.
        """
        result = {'blocked': False, 'count': 0, 'pending_count': 0, 'limit': self.pipeline_limit,
                  'native': [], 'isolated': [], 'identities': [], 'needs_reconcile': []}
        native_reads = []
        proofs = []
        try:
            with nullcontext(connection) if connection is not None else self.state.db() as db:
                pending = [dict(r) for r in db.execute("SELECT * FROM proposals WHERE state IN ('submit_intent','submission_unknown','submitted','tags_pending')")]
                result['pending_count'] = len(pending)
                result['count'] = sum(p['state'] != 'submission_unknown' for p in pending)
                sources = [json.loads(r[0]) for r in db.execute("SELECT value FROM meta WHERE key LIKE 'source-upload:%'")]
                if self.pipeline_session is not None and any(r.get('state') in ('submitted', 'submission_unknown', 'submit_intent') for r in sources):
                    result['blocked'] = True
                journal = self.records._load()['records']
                documents = set()
                if candidate is not None:
                    target = self._prepared_target(db, candidate['manifest'], candidate['job_id'],
                                                   candidate['decision'], candidate['expected_version'])
                    if pending and target is None:
                        result['blocked'] = True
                for p in pending:
                    proved = self._trusted_pipeline_proposal(db, p)
                    if not proved or p['state'] == 'submit_intent':
                        result['blocked'] = True
                        continue
                    kb, row, expected_did = proved[:3]
                    dependency_row = proved[3] if len(proved) == 4 else row
                    proofs.append(proved)
                    # Ordinary isolation is available only to another audited
                    # ordinary target with a full record/dependency comparison.
                    # Default and published consumers retain their prior fence.
                    from .published_units import PROJECT
                    if row['project'] != PROJECT and not (target and target.get('record')):
                        result['blocked'] = True
                        continue
                    identity = self.records._key(row['project'], row['record_id'])
                    receipt = json.loads(p['result'] or '{}')
                    entry = journal.get(identity)
                    did = (entry or {}).get('knowledge_id')
                    unknown = p['state'] == 'submission_unknown'
                    if (identity in result['identities'] or not entry or receipt.get('tag_intent') or receipt.get('error')
                            or entry.get('state') not in (('unknown', 'submitted') if unknown else ('submitted',))
                            or entry.get('knowledge_base_id') != kb or entry.get('project') != row['project']
                            or entry.get('record_id') != row['record_id']
                            or entry.get('operation') != p['decision']
                            or entry.get('request_hash') != fingerprint(render_record(row))
                            or receipt.get('document_id') not in (None, did)
                            or not unknown and (not isinstance(did, str) or not did or receipt.get('document_id') != did)
                            or p['decision'] == 'update' and (not did or did != expected_did)
                            or did is not None and (not isinstance(did, str) or not did or did in documents)):
                        result['blocked'] = True
                        continue
                    if target and (target['identity'] == identity or did and target['document_id'] == did):
                        result['blocked'] = True
                    if target and target.get('record') and self._records_depend(
                            target['record'], dependency_row, target.get('document_id'), did or expected_did):
                        result['blocked'] = True
                    result['identities'].append(identity)
                    if did:
                        documents.add(did)
                    if unknown:
                        result['isolated'].append([p['id'], p['state'], did, entry['request_hash']])
                        continue
                    native_reads.append((p, kb, did, receipt, entry['request_hash']))
                local_hash = fingerprint(canonical({'result': result, 'pending': pending,
                    'sources': sources, 'journal': journal, 'target': target, 'proofs': proofs}))
                if native_snapshot is None:
                    result['_local_hash'] = local_hash
                    result['_native_documents'] = [item[2] for item in native_reads]
                elif native_snapshot.get('local_hash') != local_hash:
                    result['blocked'] = True
                else:
                    for p, kb, did, receipt, request_hash in native_reads:
                        current = native_snapshot.get('documents', {}).get(did) or {}
                        if (current.get('id') != did or current.get('knowledge_base_id') != kb
                                or not (p['state'] == 'submitted' and current.get('parse_status') in ('pending', 'processing', 'finalizing', 'completed')
                                    or p['state'] == 'tags_pending' and receipt.get('content_verified') is True
                                    and receipt.get('content_hash') == request_hash
                                    and current.get('parse_status') == 'completed')):
                            result['blocked'] = True
                            continue
                        result['native'].append([p['id'], p['state'], did, request_hash])
                        if p['state'] == 'submitted' and current.get('parse_status') == 'completed':
                            result['needs_reconcile'].append(p['id'])
        except (ValueError, TypeError, KeyError, KnowledgeError, OSError, FlowError):
            result['blocked'] = True
        result['full'] = result['count'] >= result['limit']
        return result

    def _pipeline_native_snapshot(self, candidate=None, *, target=None):
        # Only the bounded native reads run outside the shared database gate.
        # The caller rechecks the complete local proof in its own transaction.
        local = self._pipeline_status_locked(candidate, target=target)
        documents = {}
        for did in local.get('_native_documents', []):
            try:
                documents[did] = self.client.document_info(did)
            except (KnowledgeError, OSError):
                documents[did] = None
        return {'local_hash': local.get('_local_hash'), 'documents': documents}

    def pipeline_status(self):
        with file_lock(self.lock):
            snapshot = self._pipeline_native_snapshot()
            return self._pipeline_status_locked(native_snapshot=snapshot)

    def commit(self, pid, *, allow_model_cost=False):
        with file_lock(self.lock):
            self.state.ensure_writable()
            p = self._proposal(pid)
            if p['state'] != 'proposal':
                raise FlowError('仅可提交待提交方案；未明结果先 reconcile，禁止重发')
            job=self.state.get_job(p['job_id'])
            if not job or job['closed'] is not None or job['current_proposal']!=pid or job['stage']!='proposal':
                raise FlowError('待办已关闭或方案已被替换，不提交旧方案')
            with self.state.db() as db:
                scan = db.execute('SELECT * FROM discoveries WHERE id=?',(p['discovery'],)).fetchone()
            snapshot = self._pipeline_native_snapshot(p)
            pipeline = self._pipeline_status_locked(p, native_snapshot=snapshot)
            unknown = pipeline['blocked'] or pipeline['full'] or pipeline['needs_reconcile']
            if scan['generation'] != self.state.generation():
                raise StaleDiscovery('登记代次已变化，重新查重后再决定')
            catalog = self.catalog(scan['kb'])
            if fingerprint(canonical(catalog)) != scan['catalog_hash']:
                raise StaleDiscovery('目录变化或存在未确认提交，重新查重/核对')
            if unknown:
                raise FlowError('目录变化或存在未确认提交，重新查重/核对')
            with self.state.db() as db:
                source_pending=[json.loads(r[0]) for r in db.execute("SELECT value FROM meta WHERE key LIKE 'source-upload:%'")]
            if any((r.get('kb')==scan['kb'] or r.get('job_id')==p['job_id']) and r.get('state') in ('submission_unknown','submitted') for r in source_pending):
                raise FlowError('来源文件仍有未确认提交，先 recover，再更新知识')
            kb, rows = validate_manifest(p['manifest'])
            row = rows[0]
            if row['status']=='candidate':
                raise FlowError('旧候选提案不能直接提交正式知识库；先核证据并重新提案')
            if getattr(self.client,'source_kb_ids',None) and kb not in self.client.kb_ids:
                raise FlowError('正式知识目标范围已变化，重新核对')
            self.verify_sources(row.get('source_documents',[]),kb,record=row if p['decision'] == 'update' else None)
            key = self.records._key(row['project'],row['record_id'])
            from .knowledge_migration import active_move
            with self.state.db() as db:
                if active_move(db, key):
                    raise FlowError('该知识正在迁库，等待原迁库回执，不提交正文更新')
            if p['decision'] == 'update':
                self._attach(row,kb,catalog)
                self.records.check(row['project'],row['record_id'])
            else:
                entry = self.records._load()['records'].get(key)
                if entry:
                    if entry.get('state')!='ready' or entry.get('request_hash')!=fingerprint(render_record(row)):
                        raise FlowError('稳定身份已存在，重新查重并更新原条目')
                    self.records._ready_create(entry)
            self.client._write_guard(may_use_model=True, allow_model_cost=allow_model_cost)
            # Refresh after external preflight; the intent transaction rechecks this proof.
            snapshot = self._pipeline_native_snapshot(p)
            # Intent + reservation + generation advance survive a process death before I/O.
            with self.state.db() as db:
                db.execute('BEGIN IMMEDIATE')
                job=db.execute('SELECT * FROM jobs WHERE id=?',(p['job_id'],)).fetchone()
                if not job or job['closed'] is not None or job['current_proposal']!=pid or job['stage']!='proposal':
                    raise FlowError('核对期间任务或方案变化，未提交')
                from .conclusion_contract import has_linked_correction
                if has_linked_correction(db,p['job_id']):
                    raise FlowError('原材料已有另行保存的更正，未提交旧方案')
                # Re-read the original manifests, journal and reviewed target
                # in the intent transaction after all external preflight reads.
                current_target = self._prepared_target(db,p['manifest'],p['job_id'],p['decision'],p['expected_version'])
                self._admit_pipeline(self._pipeline_status_locked(p, connection=db, native_snapshot=snapshot),current_target)
                PublishedUnits.assert_prepared(db, p['manifest'], p['job_id'],
                    decision=p['decision'], expected_version=p['expected_version'])
                self.state.advance(db)
                db.execute("UPDATE proposals SET state='submit_intent',updated=? WHERE id=?", (self.state.clock(),pid))
                db.execute("UPDATE jobs SET stage='submit_intent',updated=? WHERE id=?", (self.state.clock(),p['job_id']))
                db.execute('INSERT INTO identities (identity,kb,status,updated) VALUES (?,?,?,?) '
                           'ON CONFLICT(identity) DO UPDATE SET status=excluded.status,updated=excluded.updated',
                           (key,kb,'reserved',self.state.clock()))
            try:
                if p['decision'] == 'create':
                    self.records.publish(p['manifest'],allow_model_cost=allow_model_cost)
                else:
                    self.records.update(p['manifest'],expected_updated_at=p['expected_version'],allow_model_cost=allow_model_cost,
                                        backup_owner={'proposal_id':pid,'created':self.state.clock()})
            except (KnowledgeError, OSError):
                return self._set(p,'submission_unknown',{'next_action':'只读核对原回执；不重发'})
            result = self._verify(p)
            return self._sync_tags(self._proposal(pid)) if result['state']=='tags_pending' else result

    def _verify(self, p, document_id=None):
        kb, rows = validate_manifest(p['manifest'])
        row = rows[0]
        key = self.records._key(row['project'],row['record_id'])
        entry = self.records._load()['records'].get(key)
        if entry is None or entry.get('request_hash') != fingerprint(render_record(row)):
            # The existing writer persists the exact request hash before dispatch.
            return self._set(p,'not_sent',{'next_action':'提交入口未持久化此请求；重新查重后可提出新方案'})
        if entry['state'] == 'not_sent':
            return self._set(p,'not_sent',{'next_action':'先 retry-not-sent 恢复回执，再重新查重；不能直接重发'})
        if entry['state'] == 'ready' and 'confirmed_no_effect' in entry:
            self.records._ready_create(entry)
            proof = entry['confirmed_no_effect']
            if (p['state'] != 'submission_unknown' or p['id'] != proof['proposal_id']
                    or fingerprint(canonical(p)) != proof['proposal_hash']):
                raise FlowError('无持久创建效果恢复期间原方案已变化，保留现状待核')
            # A crash after journal persistence must not let the normal readback
            # worker rewrite the frozen proposal and invalidate its proof.
            return {'id': p['id'], 'state': 'submission_unknown', 'registry_mutated': False,
                    'reason': 'confirmed_no_effect_recovery_pending',
                    'next_action': '沿原维护证据完成本地恢复；不核认或重发原请求'}
        try:
            known_id = entry.get('knowledge_id')
            if entry['state'] == 'submitted' and known_id and (not document_id or document_id == known_id):
                if (entry.get('knowledge_base_id') != kb or entry.get('project') != row['project']
                        or entry.get('record_id') != row['record_id']):
                    raise RecordError('提交回执身份不匹配')
                current = self.client.document_info(known_id)
                if current.get('id') != known_id or current.get('knowledge_base_id') != kb:
                    raise RecordError('原生文档身份不匹配')
                # Parsing can still replace the original/version. A successful exact
                # receipt permits waiting, never content verification or a new body.
                if current.get('parse_status') in ('pending','processing','finalizing'):
                    return self._set(p,'submitted',{'document_id':known_id,'next_action':'等待原生处理，不新增'})
            if document_id or entry['state'] != 'submitted':
                checked = self.records.reconcile(row['project'],row['record_id'],document_id)
            else:
                checked = self.records.check(row['project'],row['record_id'])
        except KnowledgeError:
            receipt = json.loads(p.get('result') or '{}')
            if known_id:
                receipt['document_id'] = known_id
            return self._set(p,'submission_unknown',{**receipt,'reason':'readback_unconfirmed',
                'next_action':'原文身份/指纹/版本尚未核实，保留回执'})
        if checked.get('parse_status') != 'completed':
            return self._set(p,'submitted',{'document_id':checked['knowledge_id'],'next_action':'等待原生处理，不新增'})
        with self.state.db() as db:
            sources=[json.loads(r[0]) for r in db.execute("SELECT value FROM meta WHERE key LIKE 'source-upload:%'")]
        if any(r.get('job_id')==p['job_id'] and r.get('state') in ('submission_unknown','submitted') for r in sources):
            return self._set(p,'submitted',{'document_id':checked['knowledge_id'],'content_verified':True,
                'next_action':'知识正文已核，相关来源尚未确认；先 recover 来源，不关闭待办'})
        if row.get('tags'):
            try:
                tag_result = self.tags.check(kb,checked['knowledge_id'],row['tags'],
                    intent=json.loads(p['result'] or '{}').get('tag_intent'),
                    expected_version=checked['updated_at'])
            except KnowledgeError:
                tag_result = {'verified':False}
            if not tag_result['verified']:
                return self._set(p,'tags_pending',{'document_id':checked['knowledge_id'],
                    'version':checked['updated_at'],'content_hash':entry['request_hash'],
                    'content_verified':True,'next_action':'用 sync-tags 核对并补齐标签；不重发正文，未明标签请求不重发'})
        if row.get('supersedes') and row['status'] in ('reference','adopted'):
            from .supersession_retirement import SupersessionRetirement
            adapter=self._native_retirement_adapter()
            retirement=SupersessionRetirement(self,adapter)
            if not retirement.verified(p['id'],guard=lambda _:None):
                return self._set(p,'submitted',{'document_id':checked['knowledge_id'],'version':checked['updated_at'],
                    'content_hash':entry['request_hash'],'content_verified':True,'supersession_pending':True,
                    'reason':'native_supersession_pending' if adapter else 'native_supersession_adapter_unavailable',
                    'next_action':'沿原proposal显式advance_supersession；旧原生检索停用未核齐，未关闭待办'})
        with self.state.db() as db:
            db.execute('UPDATE identities SET document=?,status=?,version=?,content_hash=?,updated=? WHERE identity=?',
                (checked['knowledge_id'],row['status'],checked['updated_at'],entry['request_hash'],self.state.clock(),key))
            for old in row.get('supersedes',[]):
                old_key = self.records._key(row['project'],old)
                db.execute('INSERT INTO identities (identity,kb,status,updated,retired_by) VALUES (?,?,?,?,?) '
                           'ON CONFLICT(identity) DO UPDATE SET status=excluded.status,retired_by=excluded.retired_by,updated=excluded.updated',
                           (old_key,kb,'superseded',self.state.clock(),key))
        return self._set(p,'verified',{'document_id':checked['knowledge_id'],'version':checked['updated_at'],
                                    'content_hash':entry['request_hash'],'effect_observed':False})

    def _native_retirement_adapter(self):
        if self._retirement_adapter is None and self.retirement_factory is not None:
            self._retirement_adapter=self.retirement_factory(self)
        adapter=self._retirement_adapter
        return adapter if adapter and all(callable(getattr(adapter,name,None))
                                          for name in ('retire_chunks','verify_retirement')) else None

    def advance_supersession(self,pid,*,guard):
        """Explicit authorized mutation; reconcile itself remains read-only."""
        from .supersession_retirement import SupersessionRetirement
        with file_lock(self.lock):
            self.state.ensure_writable()
            progress=SupersessionRetirement(self,self._native_retirement_adapter()).advance(pid,guard=guard)
            result=self._verify(self._proposal(pid))
            if result['state']!='verified' and progress.get('reason'):
                result=self._set(self._proposal(pid),'submitted',{
                    **json.loads(self._proposal(pid)['result']),'reason':progress['reason']})
            return result

    def reconcile(self, pid):
        with file_lock(self.lock):
            p = self._proposal(pid)
            if p['state'] not in ('submit_intent','submission_unknown','submitted','tags_pending','verified'):
                raise FlowError('此状态不需要远端结果核对')
            if p['state']=='verified':
                receipt=json.loads(p['result'])
                current=self.client.document_info(receipt['document_id'])
                return {'id':pid,'state':'verified',**receipt,'historical_receipt':True,
                        'current_version':current['updated_at'],'registry_mutated':False}
            kb, rows = validate_manifest(p['manifest'])
            row = rows[0]
            entry = self.records._load()['records'].get(self.records._key(row['project'],row['record_id']))
            if p['state'] == 'submission_unknown' and (not entry or entry.get('request_hash') != fingerprint(render_record(row))):
                raise FlowError('未明请求缺少精确持久回执；不能推断未发送或重建')
            if entry and not entry.get('knowledge_id') and entry['state'] not in ('not_sent','ready'):
                matches = []
                with self.state.db() as db:
                    trusted = self._trusted_pipeline_proposal(db, p)
                catalog = self.catalog(kb)
                if trusted and p['decision'] == 'create':
                    prefix = '[' + row['record_id'] + '] '
                    candidates = [item for item in catalog if item.get('title', '').startswith(prefix)
                                  or item.get('title') == row['title']]
                    # Native installations may normalize titles. Keep the old
                    # readback fallback only for a small bounded catalogue.
                    catalog = candidates if candidates else catalog if len(catalog) <= 40 else []
                    if len(catalog) > 40:
                        raise FlowError('原请求标题候选超过有界核对范围；保留未明回执')
                original_bytes = 0
                for item in catalog:
                    original = self.client.read_original(item['id'])
                    original_bytes += len(original['content'].encode('utf8'))
                    if trusted and original_bytes > 262144:
                        raise FlowError('原请求候选全文超过有界核对范围；保留未明回执')
                    if fingerprint(original['content']) == entry['request_hash']:
                        matches.append(item['id'])
                if len(matches) == 1:
                    return self._verify(p,matches[0])
                return self._set(p,'submission_unknown',{**json.loads(p['result'] or '{}'), 'next_action':'尚不能唯一核实原请求，未重发'})
            return self._verify(p)

    def sync_tags(self, pid):
        with file_lock(self.lock):
            self.state.ensure_writable()
            p = self._proposal(pid)
            if p['state'] != 'tags_pending':
                raise FlowError('先 reconcile 核正文；仅 tags_pending 可补齐标签')
            return self._sync_tags(p)

    def _sync_tags(self, p):
        result = self._verify(p)
        if result['state'] != 'tags_pending':
            return result
        p = self._proposal(p['id'])
        kb, rows = validate_manifest(p['manifest'])
        receipt = json.loads(p['result'])
        def checkpoint(intent):
            self._set(p,'tags_pending',{**receipt,'tag_intent':intent})
        try:
            self.tags.sync(kb,receipt['document_id'],rows[0]['tags'],
                expected_version=receipt['version'],intent=receipt.get('tag_intent'),checkpoint=checkpoint)
        except (KnowledgeError,OSError) as exc:
            current = self._proposal(p['id'])
            return self._set(current,'tags_pending',{**json.loads(current['result']),
                'error':bounded(redact(str(exc)),1024),'next_action':'先只读 reconcile；保留意图，不能重发正文或未明标签请求'})
        return self._verify(self._proposal(p['id']))

    def recover_confirmed_no_effect(self, pid, proof):
        """Operator-only local recovery of a fully attested native create unknown.

        No background/HTTP command dispatch exposes this maintenance operation.
        The reviewed audit must already be recorded under its evidence identity;
        the original unknown is retained in both journals. Lock ordering remains
        flow writer -> records -> SQLite, with journal persisted before flow.
        """
        with file_lock(self.lock):
            proof = self.records._confirmed_no_effect_proof(proof)
            if proof['proposal_id'] != pid:
                raise FlowError('维护证据不属于此原方案')
            with self.state.db() as db:
                audit_row = db.execute('SELECT value FROM meta WHERE key=?',
                    ('confirmed-no-effect-evidence:' + proof['evidence_id'],)).fetchone()
                authorization = db.execute('SELECT kind FROM events WHERE id=?',
                    (proof['authorization']['event_id'],)).fetchone()
            try:
                audit = json.loads(audit_row[0]) if audit_row else None
                attestation = {key: value for key, value in proof.items() if key not in ('audit_sha256', 'proof_hash')}
                if (not isinstance(audit, dict) or audit.get('schema_version') != 1
                        or not isinstance(audit.get('observations'), dict) or not audit['observations']
                        or audit.get('attestation') != attestation
                        or fingerprint(canonical(audit)) != proof['audit_sha256']):
                    raise ValueError
            except (ValueError, TypeError):
                raise FlowError('缺少已审核且指纹绑定的原始维护审计，不能恢复') from None
            if not authorization or authorization['kind'] != 'UserPromptSubmit':
                raise FlowError('维护证据须绑定实际用户授权事件')
            p = self._proposal(pid)
            previous = json.loads(p['result'] or '{}')
            if p['state'] == 'obsolete' and previous.get('confirmed_no_effect') == proof:
                # A repeated acknowledgement must not affect a subsequent attempt.
                return {'id': pid, 'state': 'obsolete', 'remote_writes': 0,
                        'proof_hash': proof['proof_hash'], 'already_recovered': True}
            if (p['state'] != 'submission_unknown' or p['decision'] != 'create'
                    or fingerprint(canonical(p)) != proof['proposal_hash']):
                raise FlowError('原 create unknown 方案或完整指纹已变化，不能恢复')
            kb, rows = validate_manifest(p['manifest'])
            if len(rows) != 1:
                raise FlowError('维护恢复仅支持单一原稳定身份')
            row = rows[0]
            key = self.records._key(row['project'], row['record_id'])
            if (kb != proof['knowledge_base_id'] or fingerprint(render_record(row)) != proof['request_hash']
                    or row['project'] != proof['project'] or row['record_id'] != proof['record_id']):
                raise FlowError('原方案身份、正文或目标库与维护证据不一致')
            def check_binding(db):
                job = db.execute('SELECT * FROM jobs WHERE id=?', (p['job_id'],)).fetchone()
                identity = db.execute('SELECT * FROM identities WHERE identity=?', (key,)).fetchone()
                if (not job or job['closed'] is not None or job['current_proposal'] != pid
                        or job['stage'] != 'submission_unknown' or not identity
                        or identity['status'] != 'reserved' or identity['document'] is not None
                        or identity['kb'] != kb):
                    raise FlowError('原任务或保留身份已变化，不能释放')
            with self.state.db() as db:
                check_binding(db)
            self.records.recover_confirmed_no_effect(row['project'], row['record_id'], proof)
            result = {**previous, 'confirmed_no_effect': proof, 'original_proposal': p,
                      'remote_writes': 0, 'next_action': '重新 discover/propose/commit；保留原身份，不能重放旧方案'}
            with self.state.db() as db:
                db.execute('BEGIN IMMEDIATE')
                check_binding(db)
                current = dict(db.execute('SELECT * FROM proposals WHERE id=?', (pid,)).fetchone())
                current['manifest'] = json.loads(current['manifest'])
                if fingerprint(canonical(current)) != proof['proposal_hash']:
                    raise FlowError('本地恢复期间原方案已变化，保留现状待核')
                self.state.advance(db)
                db.execute("DELETE FROM identities WHERE identity=? AND kb=? AND status='reserved' AND document IS NULL",
                           (key, kb))
                db.execute("UPDATE proposals SET state='obsolete',result=?,updated=? WHERE id=?",
                           (canonical(result), self.state.clock(), pid))
                db.execute("UPDATE jobs SET stage='awaiting_analysis',updated=?,current_proposal=NULL WHERE id=? AND current_proposal=?",
                           (self.state.clock(), p['job_id'], pid))
            return {'id': pid, 'state': 'obsolete', 'remote_writes': 0,
                    'proof_hash': proof['proof_hash'], 'next_action': result['next_action']}

    def retry_not_sent(self, pid):
        """Release only a proven pre-dispatch attempt, without a remote write."""
        with file_lock(self.lock):
            p = self._proposal(pid)
            if p['state']!='not_sent':
                raise FlowError('仅可恢复明确未发送的方案；结果未明时禁止重发')
            owner_sql = "SELECT 1 FROM jobs WHERE id=? AND current_proposal=? AND stage='not_sent' AND closed IS NULL"
            owner = (p['job_id'], pid)
            with self.state.db() as db:
                if not db.execute(owner_sql, owner).fetchone():
                    raise FlowError('原待办已关闭或不再归属本方案，不能恢复')
            _, rows=validate_manifest(p['manifest'])
            row=rows[0]
            key=self.records._key(row['project'],row['record_id'])
            entry=self.records._load()['records'].get(key)
            wanted=fingerprint(render_record(row))
            if entry and entry.get('request_hash')==wanted:
                if entry['state']=='not_sent':
                    self.records.recover_not_sent(row['project'],row['record_id'])
                elif entry['state']=='ready':
                    self.records._ready_create(entry)
                else:
                    raise FlowError('原回执已变化，不能按未发送恢复')
                entry=self.records._load()['records'][key]
            restored=None
            if entry and entry.get('knowledge_id'):
                self.records.check(row['project'],row['record_id'])
                restored=self.client.read_original(entry['knowledge_id'])
                old_meta=metadata(restored['content'])
            elif entry and entry['state']!='ready':
                raise FlowError('原回执不再属于受控未发送状态')
            with self.state.db() as db:
                db.execute('BEGIN IMMEDIATE')
                if not db.execute(owner_sql, owner).fetchone():
                    raise FlowError('原待办已关闭或不再归属本方案，不能恢复')
                self.state.advance(db)
                if restored:
                    db.execute('UPDATE identities SET status=?,version=?,content_hash=?,updated=? WHERE identity=?',
                        (old_meta['status'],restored['updated_at'],fingerprint(restored['content']),self.state.clock(),key))
                else:
                    db.execute("DELETE FROM identities WHERE identity=? AND status='reserved' AND document IS NULL",(key,))
                db.execute("UPDATE proposals SET state='obsolete',updated=? WHERE id=?",(self.state.clock(),pid))
                db.execute("UPDATE jobs SET stage='awaiting_analysis',updated=?,current_proposal=NULL WHERE id=? AND current_proposal=?",
                    (self.state.clock(),p['job_id'],pid))
            return {'id':pid,'state':'obsolete','remote_writes':0,'next_action':'重新 discover/propose；保留原身份，不能重放旧方案'}

    def resolve(self, document_id):
        return self._resolve_current(document_id, self.client.document_info(document_id))

    def _resolve_current(self, document_id, current, *, require_same_library=False):
        detail = self._read_current_original(document_id, current, require_same_library=require_same_library)
        if not detail['metadata']:
            return detail
        with self.state.db() as db:
            return self._check_current_status(db, current, detail)

    def _read_current_original(self, document_id, current, *, require_same_library=False):
        original = self.client.read_original(document_id)
        if original['updated_at'] != current['updated_at']:
            raise FlowError('读取期间版本变化')
        if original['knowledge_base_id'] != current['knowledge_base_id']:
            reason = '读取期间知识库范围变化'
            if require_same_library:
                raise FlowError(reason)
            # Consumption callers can inspect the block without receiving the original.
            return {'document_id':document_id,'version':original['updated_at'],
                    'content_hash':'','content':'','metadata':{},
                    'eligible':False,'blocked_reasons':[reason],'requires_applicability_assessment':True,
                    'reference_eligible':False,'reference_blocked_reasons':[reason],
                    'source_verification':{'verified':False,'count':0,'level':None,
                                           'legacy_byte_checks':0,'dispositions':[]}}
        content_hash = fingerprint(original['content'])
        meta = metadata(original['content'])
        source_check=verify_sources(self.client,meta.get('source_documents',[]),current['knowledge_base_id'],
                                    check_bytes=False,flow=self,consumer=document_id)
        return {'document_id':document_id,'version':original['updated_at'],'content_hash':content_hash,
                'content':original['content'],'metadata':meta,'source_verification':source_check}

    def _check_current_status(self, db, current, detail):
        """Apply local governance to a verified original without native I/O."""
        from .knowledge_migration import active_move
        document_id, content_hash, meta = detail['document_id'], detail['content_hash'], detail['metadata']
        key = self.records._key(meta['project'],meta['record_id'])
        registered = db.execute('SELECT status FROM identities WHERE identity=?',(key,)).fetchone()
        migrating = active_move(db, key)
        withdrawn=db.execute('SELECT value FROM meta WHERE key=?',('method-block:'+document_id+':'+content_hash,)).fetchone()
        unit_block = PublishedUnits._consumption_block(db, meta['project'], meta['record_id'], document_id,
            content_hash=content_hash, version=detail['version'], knowledge_base_id=current['knowledge_base_id'])
        reasons = []
        if migrating:
            reasons.append('知识迁库尚未核实并激活当前位置')
        if current['knowledge_base_id'] in getattr(self.client,'source_kb_ids',()):
            reasons.append('此条目属于来源资料，不能作为正式采用知识')
        if current.get('parse_status') != 'completed':
            reasons.append('原文处理尚未完成')
        if registered and registered['status'] in ('reserved','superseded','disputed','withdrawn'):
            reasons.append('协调登记正在更新、存在争议或已停用')
        if withdrawn:
            reasons.append('此精确方法版本已有退步证据，已停止采用')
        if unit_block:
            reasons.append(unit_block)
        reference_reasons = list(reasons)
        if meta['status'] not in ('adopted', 'reference'):
            reference_reasons.append('原文尚未核实为参考或已停用')
        if meta['status'] != 'adopted':
            reasons.append('原文尚未采用或已停用')
        return {**detail, 'eligible':not reasons,'blocked_reasons':reasons,'requires_applicability_assessment':True,
                'reference_eligible':not reference_reasons,'reference_blocked_reasons':reference_reasons}

    def use(self, document_id, *, session, turn, expected_hash, assessment, purpose='adoption',
            expected_version=None, replaces_use_id=None):
        if purpose not in ('adoption', 'reference'):
            raise FlowError('用途须为 adoption 或 reference')
        if (not isinstance(assessment, dict) or set(assessment) != {'applies_to','excludes','evidence'}
                or not isinstance(assessment['evidence'],str) or not assessment['evidence'].strip()):
            raise FlowError('适用条件不足或冲突；不能直接采用')
        stored_assessment = dict(assessment)
        if purpose == 'reference':
            stored_assessment['purpose'] = purpose
        evidence = bounded(canonical(clean_json(stored_assessment)),8192)
        with self.state.db() as db:
            before = {row['id'] for row in self.state.active_uses(
                db, session, turn, document=document_id, assessment=evidence)}

        current = self.resolve(document_id)
        meta = current['metadata']
        version, content_hash = current['version'], current['content_hash']
        eligibility = 'eligible' if purpose == 'adoption' else 'reference_eligible'
        if (not current[eligibility] or expected_hash != content_hash
                or expected_version is not None and version != expected_version):
            raise FlowError('原条目失效或版本变化，须重新读取，不采用旧正文')
        if (assessment['applies_to'] != {x:'met' for x in meta['applies_to']}
                or assessment['excludes'] != {x:'not_met' for x in meta.get('excludes',[])}):
            raise FlowError('适用条件不足或冲突；不能直接采用')

        identity = [session,turn,document_id,version,content_hash,evidence]
        uid = 'use-' + fingerprint(canonical(identity))[:32]
        legacy_identity = [session,turn,document_id,content_hash]
        if purpose == 'reference':
            legacy_identity.append(purpose)
        legacy_uid = 'use-' + fingerprint(canonical(legacy_identity))[:32]
        with self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            self.state.ensure_use_ledger(db)
            active = self.state.active_uses(db, session, turn, document=document_id, assessment=evidence)
            active_ids = {row['id'] for row in active}
            legacy = db.execute('SELECT * FROM uses WHERE id=?', (legacy_uid,)).fetchone()
            if (legacy is not None and (legacy['version'],legacy['content_hash'],legacy['assessment'])
                    == (version,content_hash,evidence)):
                uid = legacy_uid
            if active_ids != before and uid not in active_ids:
                raise FlowError('同期采用记录已变化，须重新读取版本和适用判断')
            if db.execute('SELECT 1 FROM use_replacements WHERE old_id=?', (uid,)).fetchone():
                raise FlowError('此采用记录已被替换，须重新读取版本和适用判断')
            predecessors = active_ids - {uid}
            if replaces_use_id is not None:
                replaced = db.execute('SELECT * FROM uses WHERE id=?', (replaces_use_id,)).fetchone()
                if (replaced is None or replaced['id'] == uid
                        or (replaced['session'],replaced['turn'],replaced['document']) != (session,turn,document_id)
                        or json.loads(replaced['assessment']).get('purpose','adoption') != purpose):
                    raise FlowError('只可替换本回合、同文档和同用途的原采用记录')
                replacement = db.execute('SELECT new_id FROM use_replacements WHERE old_id=?',
                                         (replaces_use_id,)).fetchone()
                if replacement and replacement[0] != uid:
                    raise FlowError('原采用记录已被其他记录替换')
                predecessors.add(replaces_use_id)
            db.execute('INSERT INTO uses VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET checked=excluded.checked',
                       (uid,session,turn,document_id,version,content_hash,evidence,self.state.clock(),'unobserved','[]'))
            db.executemany('INSERT INTO use_replacements VALUES (?,?) ON CONFLICT(old_id) DO NOTHING',
                           ((old,uid) for old in predecessors))
            receipt = db.execute('SELECT id,document,version,content_hash FROM uses WHERE id=?', (uid,)).fetchone()
        result = dict(receipt)
        result['document_id'] = result.pop('document')
        if purpose == 'reference':
            result['purpose'] = purpose
        return result

    def validate_uses(self, session, turn):
        with self.state.db() as db:
            uses = self.state.active_uses(db, session, turn)
        results = []
        for item in uses:
            try:
                current = self.resolve(item['document'])
                purpose = json.loads(item['assessment']).get('purpose', 'adoption')
                eligibility = 'reference_eligible' if purpose == 'reference' else 'eligible'
                valid = purpose in ('adoption', 'reference') and current[eligibility] and current['content_hash'] == item['content_hash'] and current['version'] == item['version']
            except (KnowledgeError,FlowError):
                valid = False
            results.append({'id': item['id'], 'document_id': item['document'],
                            'valid': valid, 'outcome': item['outcome']})
        return {'valid':all(r['valid'] for r in results),'uses':results,
                'note':'valid 核当前正文、状态和版本。任务条件改变时重新判断适用性。'
                       'outcome 是最近登记的效果，历次反馈可用 use-history 查询。'}

    def use_history(self, **request):
        return self.state.use_history(**request)

    def observe(self, use_id, *, outcome, evidence, event_id=None, previous_use_id=None, previous_event_id=None):
        if outcome not in ('helpful','ineffective','regression','unknown') or not evidence:
            raise FlowError('须提供实际观察及证据，不以重复次数或沉默当成功')
        if event_id is not None and (not isinstance(event_id,str) or not event_id):
            raise FlowError('须提供已捕获的用户反馈事件')
        if ((previous_use_id is not None or previous_event_id is not None)
                and (event_id is None or outcome not in ('ineffective','regression')
                     or not isinstance(previous_use_id,str) or not isinstance(previous_event_id,str)
                     or event_id == previous_event_id)):
            raise FlowError('再次失败须同时关联原用法和原反馈事件')
        evidence_text = bounded(canonical(clean_json(evidence)),8192)
        with self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            self.state.ensure_use_ledger(db)
            use = db.execute('SELECT * FROM uses WHERE id=?', (use_id,)).fetchone()
            if use is None:
                raise FlowError('采用记录不存在')
            if event_id is not None:
                row = self.state.use_observation_rows(db, 'o.use_id=? AND o.event_id=?', (use_id,event_id)).fetchone()
                if row is not None:
                    if (row['outcome'],row['evidence'],row['previous_use_id'],row['previous_event_id']) != (
                            outcome,evidence_text,previous_use_id,previous_event_id):
                        raise FlowError('同一反馈事件已登记了不同的结果、证据或原事件')
                    return {'id':use_id,'automatic_promotion':False} | self.state.use_observation_result(row)
                event = self.state.user_feedback_event(db, event_id)
                if event is None:
                    raise FlowError('须提供已捕获的用户反馈事件')
            if previous_event_id is not None:
                previous = db.execute('''SELECT o.outcome,u.document,u.assessment FROM use_observations o
                    JOIN uses u ON u.id=o.use_id WHERE o.use_id=? AND o.event_id=?''',
                    (previous_use_id,previous_event_id)).fetchone()
                if (previous is None or previous['outcome'] not in ('ineffective','regression')
                        or previous['document'] != use['document']
                        or json.loads(previous['assessment']).get('purpose','adoption')
                        != json.loads(use['assessment']).get('purpose','adoption')):
                    raise FlowError('原事件须是同文档、同用途的已登记负面反馈')
                previous_event = self.state.user_feedback_event(db, previous_event_id)
                if previous_event is not None and not self.state.feedback_follows(event, previous_event):
                    raise FlowError('再次失败的反馈事件须晚于原反馈事件')

            last = db.execute('SELECT event_id,outcome,evidence FROM use_observations WHERE use_id=? ORDER BY id DESC LIMIT 1',
                              (use_id,)).fetchone()
            if last is None and use['outcome'] != 'unobserved':
                db.execute('INSERT INTO use_observations(use_id,outcome,evidence) VALUES (?,?,?)',
                           (use_id,use['outcome'],use['evidence']))
            result = {'id':use_id,'outcome':outcome,'automatic_promotion':False}
            if event_id is None:
                # Old callers can still report an outcome without claiming an actual event.
                if (last is None or last['event_id'] is None) and (outcome,evidence_text) == (use['outcome'],use['evidence']):
                    return result
            receipt = db.execute('''INSERT INTO use_observations
                (use_id,event_id,outcome,evidence,observed,previous_use_id,previous_event_id) VALUES (?,?,?,?,?,?,?)''',
                (use_id,event_id,outcome,evidence_text,self.state.clock(),previous_use_id,previous_event_id))
            db.execute('UPDATE uses SET outcome=?,evidence=? WHERE id=?', (outcome,evidence_text,use_id))
            if event_id is not None:
                row = self.state.use_observation_rows(db, 'o.id=?', (receipt.lastrowid,)).fetchone()
                result.update(self.state.use_observation_result(row))
        return result
