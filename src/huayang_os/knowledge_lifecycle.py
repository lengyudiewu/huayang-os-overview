"""Exact, recoverable local governance of accepted native knowledge.

Publication receipts remain immutable. Local transformations carry their own
intent and current binding; they never masquerade as an upstream revision.
"""
import json

from huayang_os.flow_state import FlowError, canonical, fingerprint
from huayang_os.records import render_record, record_identity
from huayang_os.knowledge_lock import writer_lock

PREFIX = 'knowledge-lifecycle:'


def original_record(original):
    from huayang_os.flow import metadata
    value = metadata(original['content'])
    marker = 'HUAYANG_BODY_BOUNDARY_9ea4b871'
    for version in (2, 1):
        template = render_record({**value, 'body': marker}, version=version)
        before, after = template.split(marker)
        content = original['content']
        if content.startswith(before) and content.endswith(after):
            return {**value, 'body': content[len(before):len(content)-len(after)]}
    raise FlowError('原知识格式不能无损读取；不猜测正文边界')


def load(db, operation_id):
    row = db.execute('SELECT value FROM meta WHERE key=?', (PREFIX+operation_id,)).fetchone()
    return json.loads(row[0]) if row else None


def save(db, value):
    db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
               (PREFIX+value['id'], canonical(value)))


def authorized_update(db, manifest, job_id, decision, expected_version):
    if not job_id.startswith('job-governance-'):
        return False
    operation = load(db, job_id.removeprefix('job-'))
    if (not operation or operation.get('kind') != 'update' or operation['state'] not in ('prepared', 'submitted')
            or operation['job_id'] != job_id or operation['manifest_hash'] != fingerprint(canonical(manifest))
            or decision != 'update' or expected_version != operation['before']['version']):
        raise FlowError('知识整理原意图、版本或待办不符')
    event = db.execute('SELECT * FROM events WHERE id=?', (operation['event_id'],)).fetchone()
    job = db.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
    if (not event or event['kind'] != 'UserPromptSubmit' or not job or job['event_id'] != event['id']
            or job['session'] != event['session'] or job['turn'] != event['turn']):
        raise FlowError('知识整理缺少真实授权事件')
    return True


def current_binding(row):
    return row.get('current_binding') or row.get('binding')


class KnowledgeLifecycle:
    def __init__(self, flow):
        self.flow, self.state = flow, flow.state

    @staticmethod
    def _current_receipt(db, receipt, pid):
        """Validate the original local binding inside the caller's short write transaction."""
        current = load(db, receipt['id'])
        frozen = ('id','kind','operation','group_id','job_id','event_id','before',
                  'manifest_hash','after_hash','reviewed_record_hash','dependencies','dependency_hash')
        if not current or any(current.get(key) != receipt.get(key) for key in frozen):
            raise FlowError('知识整理原身份或精确意图变化；保留当前回执')
        job = db.execute('SELECT current_proposal FROM jobs WHERE id=?', (receipt['job_id'],)).fetchone()
        if (not job or job['current_proposal'] != pid or current.get('proposal_id') not in (None,pid)
                or current['state'] not in ('prepared','submitted','completed')):
            raise FlowError('知识整理原提案或回执状态变化；保留当前回执')
        return current

    def prepare_source_refresh(self, document_id, old_source, new_source, *, event_id, group_id):
        """Rebind one exact same-byte source after a verified parse/summary change.

        No evidence hash, claim, status or body changes. Until this original-ID
        update is verified, only the affected consumer remains version-blocked.
        """
        from .source_archive import source_documents, verify_sources
        source_documents([old_source]); source_documents([new_source])
        if (not old_source.get('version') or not new_source.get('version')
                or old_source['version'] == new_source['version']
                or {k:v for k,v in old_source.items() if k != 'version'}
                    != {k:v for k,v in new_source.items() if k != 'version'}):
            raise FlowError('来源刷新仅可改变同一原件的精确版本，不能更换证据或指纹')
        original = self.flow.client.read_original(document_id)
        record = original_record(original)
        if old_source not in record.get('source_documents', []):
            raise FlowError('知识不是所声明旧来源版本的消费者')
        verify_sources(self.flow.client, [new_source], original['knowledge_base_id'], check_bytes=True)
        record['source_documents'] = [new_source if s == old_source else s for s in record['source_documents']]
        return self.prepare_update(document_id, record, event_id=event_id, operation='format', group_id=group_id,
                                   expected_original={'version':original['updated_at'], 'content_hash':fingerprint(original['content'])})

    def prepare_update(self, document_id, record, *, event_id, operation, group_id, reviewed_record_hash=None, expected_original=None):
        with writer_lock(self.flow.lock):
            self.state.ensure_writable()
            return self._prepare_update(document_id, record, event_id=event_id, operation=operation, group_id=group_id,
                                        reviewed_record_hash=reviewed_record_hash, expected_original=expected_original)

    def _prepare_update(self, document_id, record, *, event_id, operation, group_id, reviewed_record_hash=None, expected_original=None):
        if operation not in ('merge_target', 'merge_retire', 'format', 'retire_current', 'reclassify_reference'):
            raise FlowError('未知知识整理操作')
        event = self.state.get_event(event_id)
        if not event or event['kind'] != 'UserPromptSubmit':
            raise FlowError('知识整理须绑定真实授权事件')
        info = self.flow.client.document_info(document_id)
        original = self.flow.client.read_original(document_id)
        if info['updated_at'] != original['updated_at'] or info.get('parse_status') != 'completed':
            raise FlowError('整理对象仍在处理或版本变化')
        if expected_original and (original['updated_at'] != expected_original['version']
                                  or fingerprint(original['content']) != expected_original['content_hash']):
            raise FlowError('所审阅原版本在准备期间变化，不覆盖其他修改')
        old = original_record(original)
        if (old['project'], old['record_id']) != (record['project'], record['record_id']):
            raise FlowError('整理必须更新同一稳定身份')
        if operation == 'reclassify_reference':
            # This explicit reviewed correction is unavailable to topic merging.
            if (old['status'] != 'adopted' or record['status'] != 'reference'
                    or reviewed_record_hash != fingerprint(canonical(record))):
                raise FlowError('历史分析重分类须为经精确审阅的 adopted 到 reference')
            proposed = original_record({'content':render_record(record)})
            if ({k:v for k,v in old.items() if k not in ('status','body')}
                    != {k:v for k,v in proposed.items() if k not in ('status','body')}):
                raise FlowError('重分类不能改变身份、来源、适用条件或其他元数据')
            if record['body'] != old['body']:
                # Preserve the historical analysis byte for byte after paragraph one.
                # Missing boundaries are ambiguous and require a separate review.
                old_head, old_sep, old_tail = old['body'].partition('\n\n')
                new_head, new_sep, new_tail = record['body'].partition('\n\n')
                if not old_sep or not new_sep or not new_head.strip() or old_tail != new_tail:
                    raise FlowError('重分类仅可修订已审阅首段，历史正文必须逐字保留')
        if operation.startswith('merge_') and old['status'] != 'reference':
            raise FlowError('自动主题合并不能改写已采用的稳定工作规则')
        if (operation == 'merge_target' and record['status'] != 'reference' or
                operation in ('merge_retire','retire_current') and record['status'] != 'superseded' or
                operation == 'format' and record['status'] != old['status']):
            raise FlowError('整理操作不能越过原知识状态和采用边界')
        kb = original['knowledge_base_id']
        manifest = {'schema_version': 1, 'knowledge_base_id': kb, 'records': [record]}
        body = render_record(record)
        identity = self.flow.records._key(record['project'], record['record_id'])
        before = {'document_id': document_id, 'knowledge_base_id': kb, 'version': original['updated_at'],
                  'content_hash': fingerprint(original['content']), 'identity': identity}
        oid = 'governance-' + fingerprint(canonical([group_id, operation, before, fingerprint(body)]))[:32]
        value = {'id': oid, 'kind': 'update', 'operation': operation, 'group_id': group_id,
                 'state': 'prepared', 'job_id': 'job-'+oid, 'event_id': event_id, 'before': before,
                 'manifest_hash': fingerprint(canonical(manifest)), 'manifest': manifest, 'after_hash': fingerprint(body),
                 'created_at': self.state.clock()}
        # Local isolation proof includes both sides of an explicit correction;
        # removing a source from the new body cannot erase an in-flight dependency.
        new = original_record({'content':body})
        dependencies = {'sources':sorted(set(old['sources']) | set(new['sources'])),
            'source_documents':[{'knowledge_base_id':kb,'document_id':did} for kb,did in sorted({
                (source['knowledge_base_id'],source['document_id']) for row in (old,new) for source in row.get('source_documents',[])})],
            'supersedes':sorted(set(old.get('supersedes',[])) | set(new.get('supersedes',[]))),
            'body_hashes':sorted({fingerprint(' '.join(row['body'].split())) for row in (old,new)})}
        value['dependencies'] = dependencies
        value['dependency_hash'] = fingerprint(canonical([before,value['after_hash'],dependencies]))
        if operation == 'reclassify_reference':
            value['reviewed_record_hash'] = reviewed_record_hash
        from huayang_os.published_units import PublishedUnits, PROJECT, _record_id
        with self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            existing = load(db, oid)
            if existing:
                return {**existing, 'manifest': manifest}
            pending = db.execute("SELECT 1 FROM identities WHERE identity=? AND status='reserved'", (identity,)).fetchone()
            if pending:
                raise FlowError('当前知识正在其他任务中写入')
            for row in db.execute('SELECT value FROM meta WHERE key LIKE ?', (PREFIX+'%',)):
                active = json.loads(row[0])
                if active['before']['identity'] == identity and active['state'] not in ('completed', 'cancelled'):
                    raise FlowError('同一知识已有未完成治理意图')
            if record['project'] == PROJECT:
                registry = PublishedUnits._load(db)
                rows = [r for uid, r in (registry or {}).get('rows', {}).items() if _record_id(uid) == record['record_id']]
                if len(rows) != 1 or rows[0]['pending'] or rows[0]['blocked']:
                    raise FlowError('上游修订未收结，暂不整理该知识')
                binding = current_binding(rows[0]) or {}
                if any(binding.get(k) != before[k] for k in ('document_id', 'knowledge_base_id', 'version', 'content_hash')):
                    raise FlowError('已发布知识当前指向不符，先恢复原回执')
            save(db, value)
            now = self.state.clock()
            db.execute('INSERT INTO jobs (id,event_id,session,turn,stage,summary,evidence,created,updated,reason) '
                       'VALUES (?,?,?,?,?,?,?,?,?,?)',
                       (value['job_id'],event_id,event['session'],event['turn'],'awaiting_analysis',
                        '知识整理：'+record['title'],canonical([{'governance_operation':oid}]),now,now,operation))
        return {**value, 'manifest': manifest}

    def advance(self, operation, *, guard):
        """One bounded step. Unknown requests only reconcile through Flow."""
        oid = operation['id'] if isinstance(operation, dict) else operation
        with self.state.db() as db:
            receipt = load(db, oid)
        if not receipt:
            raise FlowError('知识整理意图不存在')
        if receipt['state'] == 'completed':
            return receipt
        job = self.state.get_job(receipt['job_id'])
        pid = job.get('current_proposal')
        if pid:
            proposal = self.flow._proposal(pid)
            if proposal['state'] == 'proposal':
                guard('native_write')
                result = self._commit(pid, receipt)
                if result.get('state') == 'prepared':
                    return result
            elif proposal['state'] == 'tags_pending':
                guard('native_write')
                result = self.flow.sync_tags(pid)
            elif proposal['state'] in ('submitted','submission_unknown','submit_intent','verified'):
                guard('reconcile_read')
                result = self.flow.reconcile(pid)
            else:
                return {**receipt, 'state': 'deferred', 'reason': 'governance_proposal_requires_review', 'proposal_id':pid}
        else:
            manifest = operation.get('manifest') if isinstance(operation, dict) and 'manifest' in operation else receipt.get('manifest')
            if manifest is None:
                raise FlowError('未发送意图须有原精确方案，不能猜测重新生成')
            if fingerprint(canonical(manifest)) != receipt['manifest_hash']:
                raise FlowError('整理精确方案指纹不符')
            guard('native_read')
            before = receipt['before']
            original = self.flow.client.read_original(before['document_id'])
            if original['updated_at'] != before['version'] or fingerprint(original['content']) != before['content_hash']:
                raise FlowError('整理前原知识已变化，不覆盖')
            scan = self.flow.discover(before['knowledge_base_id'], manifest['records'][0]['title'],
                                      governance_operation=oid)
            proposal = self.flow.propose(receipt['job_id'], scan['id'], manifest, decision='update',
                reason='已批准的知识整理；保持原身份和条件，沿独立整理意图更新',
                reviewed_ids=[x['id'] for x in scan['catalog']], expected_version=before['version'])
            guard('native_write')
            pid = proposal['id']
            result = self._commit(pid, receipt)
            if result.get('state') == 'prepared':
                return result
        if result['state'] != 'verified':
            with self.state.db() as db:
                db.execute('BEGIN IMMEDIATE')
                current = self._current_receipt(db, receipt, pid)
                if current['state'] == 'completed':
                    return current
                current.update(state='submitted', proposal_id=pid)
                save(db, current)
            return {**current,'state':result['state'],'proposal_id':pid}
        # Verify live version before exposing the new current binding. Historical
        # proposals and uses are deliberately never rewritten.
        original = self.flow.client.read_original(receipt['before']['document_id'])
        if (original['updated_at'] != result['version'] or fingerprint(original['content']) != receipt['after_hash']
                or result['content_hash'] != receipt['after_hash']):
            raise FlowError('知识整理当前读回与提交回执不符')
        from huayang_os.published_units import PublishedUnits, PROJECT, _record_id
        project, rid = record_identity(original['content'])
        with self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            current = self._current_receipt(db, receipt, pid)
            if current['state'] == 'completed':
                return current
            if project == PROJECT:
                registry = PublishedUnits._load(db)
                rows = [r for uid,r in registry['rows'].items() if _record_id(uid) == rid]
                if len(rows) != 1 or rows[0]['pending']:
                    raise FlowError('整理期间上游修订变化；保留提交，待核当前关联')
                row = rows[0]
                row['current_binding'] = {**current_binding(row),
                    'version': result['version'], 'content_hash': result['content_hash'],
                    'knowledge_base_id': original['knowledge_base_id'], 'local_operation':oid}
                PublishedUnits._save(db, registry)
            current.update(state='completed',proposal_id=pid,completed_at=self.state.clock(),
                after={'document_id':result['document_id'],'version':result['version'],
                       'content_hash':result['content_hash'],'knowledge_base_id':original['knowledge_base_id']})
            save(db, current)
        return current

    def _commit(self, pid, receipt):
        from .flow import StaleDiscovery
        try:
            return self.flow.commit(pid, allow_model_cost=True)
        except StaleDiscovery:
            # This typed rejection happens before submission intent/native I/O.
            # Preserve old proposal bytes; a fresh discovery is the next step.
            with writer_lock(self.flow.lock), self.state.db() as db:
                db.execute('BEGIN IMMEDIATE')
                proposal = db.execute('SELECT state FROM proposals WHERE id=?',(pid,)).fetchone()
                job = db.execute('SELECT current_proposal,stage FROM jobs WHERE id=?',(receipt['job_id'],)).fetchone()
                if not proposal or proposal['state']!='proposal' or not job or job['current_proposal']!=pid or job['stage']!='proposal':
                    raise FlowError('过时查重的原待办状态变化；不覆盖')
                db.execute("UPDATE proposals SET state='obsolete',updated=? WHERE id=?",(self.state.clock(),pid))
                db.execute("UPDATE jobs SET current_proposal=NULL,stage='awaiting_analysis',updated=? WHERE id=?",(self.state.clock(),receipt['job_id']))
                receipt.update(state='prepared',last_obsolete_proposal=pid)
                save(db,receipt)
            return {**receipt,'reason':'目录代次变化；原提案未发送，下一步重新查重'}

    @staticmethod
    def dependency_record(value):
        """Frozen comparison-only projection, never a native request body."""
        manifest = value.get('manifest');dependencies = value.get('dependencies')
        if (not isinstance(manifest,dict) or fingerprint(canonical(manifest)) != value['manifest_hash']
                or not isinstance(dependencies,dict)
                or value.get('dependency_hash') != fingerprint(canonical([value['before'],value['after_hash'],dependencies]))):
            raise FlowError('治理缺少原/新依赖证明；保留未知请求保护')
        record = manifest['records'][0]
        from .records import RecordStore
        if (len(manifest['records']) != 1 or manifest['knowledge_base_id'] != value['before']['knowledge_base_id']
                or RecordStore._key(record['project'],record['record_id']) != value['before']['identity']
                or fingerprint(render_record(record)) != value['after_hash']):
            raise FlowError('治理依赖证明与原精确方案不符')
        return {**record,'sources':dependencies['sources'],'source_documents':dependencies['source_documents'],
                'supersedes':dependencies['supersedes'],'_dependency_body_hashes':dependencies['body_hashes']}

    @staticmethod
    def target(db, operation_id):
        value = load(db, operation_id)
        if not value or value.get('kind') != 'update' or value['state'] == 'completed':
            raise FlowError('整理对象缺少有效未完成意图')
        return {'kb':value['before']['knowledge_base_id'], 'identity':value['before']['identity'],
                'document_id':value['before']['document_id'],'record':KnowledgeLifecycle.dependency_record(value)}


# Name used by the background governance adapter.
Governance = KnowledgeLifecycle
