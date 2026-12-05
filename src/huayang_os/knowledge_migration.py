"""Pinned native move, durable intent and independent current-location binding.

One document per operation. The native task preserves document IDs; activation
also verifies that exact ID, body hash and completed task. No copy/delete route.
"""
import json
import re

from .flow_state import FlowError, canonical, fingerprint
from .knowledge import identifier, KnowledgeError
from .knowledge_lock import writer_lock
from .knowledge_lifecycle import PREFIX, load, save, original_record, current_binding

PINNED_NATIVE_COMMIT = '3e8b0bfc80b845b2d4b2ed683994748741450a97'


def active_move(db, identity):
    for row in db.execute('SELECT value FROM meta WHERE key LIKE ?', (PREFIX+'%',)):
        item = json.loads(row[0])
        if item.get('kind') == 'move' and item['before']['identity'] == identity and item['state'] not in ('completed','cancelled'):
            return item['id']
    return None


class KnowledgeMigration:
    def __init__(self, flow):
        self.flow, self.state, self.client = flow, flow.state, flow.client

    def _get(self, path):
        raw, _ = self.client._request(self.client.base + path)
        response = json.loads(raw)
        if response.get('success') is not True or 'data' not in response:
            raise FlowError('原生迁库读取回执无效')
        return response['data']

    def compatibility(self, source, target):
        self.client._kb(source)
        self.client._kb(target)
        if source == target:
            raise FlowError('迁库源与目标须不同')
        values = [self._get('/api/v1/knowledge-bases/'+identifier(kb)) for kb in (source,target)]
        signatures = []
        for kb, value in zip((source,target),values):
            if not isinstance(value,dict) or value.get('id') != kb:
                raise FlowError('知识库兼容性返回无效')
            # Never serialize whole library metadata: legacy storage config can
            # contain credentials. Only these non-secret routing fields are used.
            signatures.append({'tenant_id':value.get('tenant_id'),'type':value.get('type'),
                'embedding_model_id':value.get('embedding_model_id'),
                'vector_store_id':value.get('vector_store_id') or '',
                'storage_backend_id':(value.get('storage_backend_id') or '').strip(),
                'storage_provider':(value.get('storage_provider_config') or {}).get('provider','').strip().lower()})
        if (not signatures[0]['tenant_id'] or not signatures[0]['type'] or not signatures[0]['embedding_model_id']
                or signatures[0] != signatures[1] or values[0].get('storage_config') != values[1].get('storage_config')):
            raise FlowError('迁库类型、模型、向量或文件存储未证明兼容；不改用重解析')
        return {'native_commit':PINNED_NATIVE_COMMIT,'mode':'reuse_vectors','configuration_hash':fingerprint(canonical(signatures[0]))}

    def prepare(self, document_id, target_kb, *, event_id, group_id):
        with writer_lock(self.flow.lock):
            self.state.ensure_writable()
            event=self.state.get_event(event_id)
            if not event or event['kind'] != 'UserPromptSubmit':
                raise FlowError('迁库需要真实用户授权事件')
            document_id, target_kb=identifier(document_id),identifier(target_kb)
            info=self.client.document_info(document_id)
            original=self.client.read_original(document_id)
            if info.get('parse_status') != 'completed' or info['updated_at'] != original['updated_at']:
                raise FlowError('迁库对象处理或版本未稳定')
            record=original_record(original)
            if record['status'] not in ('reference','superseded','disputed'):
                raise FlowError('自动研究分流只接受参考或已停用资料，不能搬走现行采用规则')
            identity=self.flow.records._key(record['project'],record['record_id'])
            source=original['knowledge_base_id']
            compatibility=self.compatibility(source,target_kb)
            before={'document_id':document_id,'knowledge_base_id':source,'version':original['updated_at'],
                    'content_hash':fingerprint(original['content']),'identity':identity,'status':record['status']}
            oid='governance-move-'+fingerprint(canonical([group_id,before,target_kb]))[:32]
            with self.state.db() as db:
                db.execute('BEGIN IMMEDIATE')
                prior=load(db,oid)
                if prior:
                    return prior
                for row in db.execute('SELECT value FROM meta WHERE key LIKE ?', (PREFIX+'%',)):
                    active=json.loads(row[0])
                    if active['before']['identity']==identity and active['state'] not in ('completed','cancelled'):
                        raise FlowError('同一知识已有未完成治理操作')
                registered=db.execute('SELECT * FROM identities WHERE identity=?',(identity,)).fetchone()
                if registered and (registered['status']=='reserved' or registered['document']!=document_id or registered['kb']!=source):
                    raise FlowError('迁库身份当前登记有冲突')
                from .published_units import PublishedUnits,PROJECT,_record_id
                if record['project']==PROJECT:
                    registry=PublishedUnits._load(db)
                    matches=[r for uid,r in (registry or {}).get('rows',{}).items() if _record_id(uid)==record['record_id']]
                    if len(matches)!=1 or matches[0]['pending'] or matches[0]['blocked']:
                        raise FlowError('成果修订未收结，不能迁库')
                    binding=current_binding(matches[0]) or {}
                    if any(binding.get(key)!=before[key] for key in ('document_id','knowledge_base_id','version','content_hash')):
                        raise FlowError('成果当前关联和迁库源不一致')
                result={'id':oid,'kind':'move','state':'prepared','event_id':event_id,'group_id':group_id,
                        'before':before,'target_kb':target_kb,'compatibility':compatibility,'created_at':self.state.clock()}
                save(db,result)
            return result

    def advance(self, operation, *, guard):
        oid=operation['id'] if isinstance(operation,dict) else operation
        with writer_lock(self.flow.lock):
            self.state.ensure_writable()
            with self.state.db() as db:
                intent=load(db,oid)
            if not intent or intent.get('kind')!='move':
                raise FlowError('迁库意图不存在')
            if intent['state']=='completed':
                return intent
            before=intent['before']
            if intent['state']=='prepared':
                guard('native_read')
                compatibility=self.compatibility(before['knowledge_base_id'],intent['target_kb'])
                if compatibility!=intent['compatibility']:
                    raise FlowError('知识库配置已变化，停止原迁库意图')
                original=self.client.read_original(before['document_id'])
                if any((original['knowledge_base_id']!=before['knowledge_base_id'],original['updated_at']!=before['version'],
                        fingerprint(original['content'])!=before['content_hash'])):
                    raise FlowError('迁库前原知识变化，保留现状')
                guard('native_write')
                self.client._write_guard()
                intent['state']='submit_intent'
                with self.state.db() as db:
                    save(db,intent)
                try:
                    raw,_=self.client._request(self.client.base+'/api/v1/knowledge/move',method='POST',mutation=True,tag_write=True,
                        body={'knowledge_ids':[before['document_id']],'source_kb_id':before['knowledge_base_id'],
                              'target_kb_id':intent['target_kb'],'mode':'reuse_vectors'})
                    response=json.loads(raw)
                    receipt=response.get('data',{})
                    if (response.get('success') is not True or receipt.get('source_kb_id')!=before['knowledge_base_id']
                            or receipt.get('target_kb_id')!=intent['target_kb'] or receipt.get('knowledge_count')!=1
                            or not isinstance(receipt.get('task_id'),str) or not re.fullmatch(r'[A-Za-z0-9:_-]{1,200}',receipt['task_id'])):
                        raise FlowError('原生迁库提交回执不符')
                    intent.update(state='submitted',task_id=receipt['task_id'])
                except Exception:
                    intent['state']='submission_unknown'
                    with self.state.db() as db:
                        save(db,intent)
                    raise
                with self.state.db() as db:
                    save(db,intent)
                return intent
            guard('reconcile_read')
            if not intent.get('task_id'):
                # Old location, 404 or the absence of a response do not prove no
                # request was sent. Never enqueue this original intent again.
                return {**intent,'reason':'原请求未明且缺原生task_id；只核原回执，不重发'}
            progress=self._get('/api/v1/knowledge/move/progress/'+intent['task_id'])
            if any(progress.get(k)!=v for k,v in {'task_id':intent['task_id'],'source_kb_id':before['knowledge_base_id'],'target_kb_id':intent['target_kb']}.items()):
                raise FlowError('原生迁库进度身份不符')
            if progress.get('status')!='completed':
                return {**intent,'native_status':progress.get('status'),'native_completed':progress.get('processed')}
            info=self.client.document_info(before['document_id'])
            original=self.client.read_original(before['document_id'])
            if (info.get('id')!=before['document_id'] or info.get('parse_status')!='completed'
                    or info['knowledge_base_id']!=intent['target_kb'] or original['knowledge_base_id']!=intent['target_kb']
                    or original['updated_at']!=info['updated_at'] or fingerprint(original['content'])!=before['content_hash']):
                raise FlowError('原生迁库完成回执与原ID、正文或当前位置不一致')
            self._activate(intent,original)
            with self.state.db() as db:
                return load(db,oid)

    def _activate(self,intent,original):
        before=intent['before']
        record=original_record(original)
        if self.flow.records._key(record['project'],record['record_id'])!=before['identity']:
            raise FlowError('迁库后稳定知识身份变化')
        # The mutable record coordinator must follow the new location while its
        # historical prior-entry chain remains byte-for-byte unchanged.
        with self.flow.records._lock():
            journal=self.flow.records._load()
            previous=journal['records'].get(before['identity'])
            if previous:
                if previous.get('knowledge_id')!=before['document_id'] or previous.get('request_hash')!=before['content_hash'] or previous.get('state')!='submitted':
                    raise FlowError('当前写入协调回执不符，不能激活迁库')
                if previous['knowledge_base_id'] not in (before['knowledge_base_id'],intent['target_kb']):
                    raise FlowError('当前写入协调位置冲突')
                if previous['knowledge_base_id']!=intent['target_kb']:
                    current={**previous,'knowledge_base_id':intent['target_kb'],
                             'location_history':previous.get('location_history',[])+[{'migration':intent['id'],'before':before}]}
                    journal['records'][before['identity']]=current
                    self.flow.records._save(journal)
            with self.state.db() as db:
                db.execute('BEGIN IMMEDIATE')
                from .published_units import PublishedUnits,PROJECT,_record_id
                if record['project']==PROJECT:
                    registry=PublishedUnits._load(db)
                    rows=[r for uid,r in registry['rows'].items() if _record_id(uid)==record['record_id']]
                    if len(rows)!=1 or rows[0]['pending']:
                        raise FlowError('迁库期间成果修订变化，保留原回执待核')
                    rows[0]['current_binding']={**current_binding(rows[0]),'knowledge_base_id':intent['target_kb'],
                        'version':original['updated_at'],'local_migration':intent['id']}
                    PublishedUnits._save(db,registry)
                db.execute('INSERT INTO identities(identity,kb,document,status,version,content_hash,updated) VALUES (?,?,?,?,?,?,?) '
                    'ON CONFLICT(identity) DO UPDATE SET kb=excluded.kb,document=excluded.document,status=excluded.status,version=excluded.version,content_hash=excluded.content_hash,updated=excluded.updated',
                    (before['identity'],intent['target_kb'],before['document_id'],record['status'],original['updated_at'],before['content_hash'],self.state.clock()))
                intent.update(state='completed',completed_at=self.state.clock(),after={'knowledge_base_id':intent['target_kb'],
                    'document_id':before['document_id'],'version':original['updated_at'],'content_hash':before['content_hash']})
                save(db,intent)
                self.state.advance(db)
