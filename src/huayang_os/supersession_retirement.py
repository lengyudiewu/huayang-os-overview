"""Exact ordinary supersession receipts; native content is disabled, never deleted."""
import json

from .flow_state import FlowError, canonical, fingerprint
from .knowledge import KnowledgeError
from .knowledge_lifecycle import original_record
from .records import record_identity, render_record, validate_manifest
from .research_cleanup import NativeResearchCleanup

PREFIX = 'supersession-retirement:'


class NativeSupersessionCleanup(NativeResearchCleanup):
    """Reuse native chunk retirement with a checked ordinary parent proposal."""
    def __init__(self, flow, native):
        super().__init__(flow,native,authorized_sources=[])

    def retire_chunks(self,value,*,guard,checkpoint):
        def checked_guard(operation):
            guard(operation)
            if operation=='native_write':
                self.flow.client._write_guard()
        return super().retire_chunks(value,guard=checked_guard,checkpoint=checkpoint)

    def _retired_document(self, value):
        proposal=self.flow._proposal(value['parent_proposal'])
        kb,rows=validate_manifest(proposal['manifest'])
        parent=json.loads(proposal['result'])
        new=self.flow.client.read_original(parent['document_id'])
        original=self.flow.client.read_original(value['document_id'])
        info=self.flow.client.document_info(value['document_id'])
        retirement=value.get('retirement',{})
        if (fingerprint(canonical(proposal['manifest']))!=value['parent_manifest_sha256']
                or proposal['state'] not in ('submitted','verified')
                or fingerprint(new['content'])!=fingerprint(render_record(rows[0]))
                or new['knowledge_base_id']!=kb or kb not in self.flow.client.kb_ids
                or value['record_id'] not in rows[0].get('supersedes',[])
                or record_identity(original['content'])!=(rows[0]['project'],value['record_id'])
                or original_record(original)['status']!='superseded'
                or original['knowledge_base_id']!=kb or info.get('type')!='manual'
                or info.get('parse_status')!='completed'
                or retirement.get('document_id')!=value['document_id']
                or fingerprint(original['content'])!=retirement.get('content_hash')
                or not value.get('native_retirement') and original['updated_at']!=retirement.get('version')
                or self.native.base_url!=self.flow.client.base):
            raise FlowError('supersession_retirement_binding_changed')
        return original


class SupersessionRetirement:
    """One metadata update or one chunk step per explicitly authorized advance."""
    def __init__(self, flow, adapter):
        self.flow,self.state,self.adapter=flow,flow.state,adapter

    def _load(self,pid):
        with self.state.db() as db:
            row=db.execute('SELECT value FROM meta WHERE key=?',(PREFIX+pid,)).fetchone()
        return json.loads(row[0]) if row else None

    def _save(self,value):
        with self.state.db() as db:
            db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                       (PREFIX+value['proposal_id'],canonical(value)))
        return value

    def _parent(self,pid):
        proposal=self.flow._proposal(pid)
        kb,rows=validate_manifest(proposal['manifest'])
        job=self.state.get_job(proposal['job_id'])
        result=json.loads(proposal['result'])
        if (proposal['state']!='submitted' or not job or job['closed'] is not None
                or job['current_proposal']!=pid or job['stage']!='submitted'
                or not result.get('content_verified') or not rows[0].get('supersedes')):
            raise FlowError('supersession_parent_not_ready')
        original=self.flow.client.read_original(result['document_id'])
        if original['knowledge_base_id']!=kb or fingerprint(original['content'])!=fingerprint(render_record(rows[0])):
            raise FlowError('supersession_parent_content_changed')
        return proposal,kb,rows[0],result

    def _freeze(self,proposal,kb,row):
        identifiers=row['supersedes']
        if len(identifiers)>16 or len(set(identifiers))!=len(identifiers) or row['record_id'] in identifiers:
            raise FlowError('supersession_target_bound_or_self_reference')
        catalog=self.flow.catalog(kb)
        items=[];read_bytes=0
        for old_id in identifiers:
            key=self.flow.records._key(row['project'],old_id)
            with self.state.db() as db:
                binding=db.execute('SELECT * FROM identities WHERE identity=?',(key,)).fetchone()
                if binding and binding['retired_by'] not in (None,self.flow.records._key(row['project'],row['record_id'])):
                    raise FlowError('supersession_target_already_owned')
                active=[json.loads(r[0]) for r in db.execute('SELECT value FROM meta WHERE key LIKE ?',(PREFIX+'%',))]
            if any(value['proposal_id']!=proposal['id'] and value.get('state')!='completed'
                   and any(item['before']['identity']==key for item in value['items']) for value in active):
                raise FlowError('supersession_target_active_other_proposal')
            candidates=[r for r in catalog if binding and r['id']==binding['document']]
            if not candidates:
                if len(catalog)>40:raise FlowError('supersession_requires_registered_document')
                candidates=catalog
            matches=[]
            for candidate in candidates:
                original=self.flow.client.read_original(candidate['id'])
                read_bytes+=len(original['content'].encode('utf8'))
                if read_bytes>262144:raise FlowError('supersession_originals_exceed_bound')
                if record_identity(original['content'])==(row['project'],old_id):
                    matches.append((candidate['id'],original))
            if len(matches)!=1:raise FlowError('supersession_original_identity_ambiguous')
            did,original=matches[0]
            info=self.flow.client.document_info(did)
            old=original_record(original)
            if (did==json.loads(proposal['result'])['document_id'] or old['status'] not in ('reference','adopted')
                    or info.get('type')!='manual' or info.get('parse_status')!='completed'
                    or info['updated_at']!=original['updated_at'] or original['knowledge_base_id']!=kb):
                raise FlowError('supersession_original_not_current_manual')
            self.flow._attach(old,kb,catalog)
            journal=self.flow.records._load()['records'][key]
            if journal.get('state')!='submitted' or journal.get('request_hash')!=fingerprint(original['content']):
                raise FlowError('supersession_original_receipt_unresolved')
            items.append({'record_id':old_id,'document_id':did,'state':'prepared',
                'parent_proposal':proposal['id'],'parent_manifest_sha256':fingerprint(canonical(proposal['manifest'])),
                'before':{'identity':key,'knowledge_base_id':kb,'version':original['updated_at'],
                          'content_hash':fingerprint(original['content'])}})
        return self._save({'proposal_id':proposal['id'],'manifest_sha256':fingerprint(canonical(proposal['manifest'])),
                           'state':'pending','items':items})

    def verified(self,pid,*,guard):
        value=self._load(pid)
        if not value or value.get('state')!='completed' or not self.adapter:
            return False
        for item in value['items']:
            self.adapter.verify_retirement(item,guard=guard)
        return True

    def advance(self,pid,*,guard):
        proposal,kb,row,result=self._parent(pid)
        outer_guard=guard
        def guard(operation):
            outer_guard(operation)
            if operation=='native_write':
                with self.state.db() as db:
                    job=db.execute('SELECT * FROM jobs WHERE id=?',(proposal['job_id'],)).fetchone()
                    event=db.execute('SELECT * FROM events WHERE id=?',(job['event_id'],)).fetchone() if job else None
                    if (not job or job['closed'] is not None or job['current_proposal']!=pid
                            or not event or event['kind']!='UserPromptSubmit' or not event['session'] or not event['turn']
                            or event['session']!=job['session'] or event['turn']!=job['turn']):
                        raise FlowError('supersession_original_owner_changed')
                    for key in ('background-maintenance:control','background-maintenance:session:'+event['session']):
                        control=db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
                        value=json.loads(control[0]) if control else {}
                        if (value.get('status') in ('paused','cancelled','disabled','stopped')
                                or value.get('enabled') is False or value.get('paused') or value.get('cancelled')):
                            raise FlowError('operation_owner_paused')
        if not self.adapter or not all(callable(getattr(self.adapter,name,None)) for name in ('retire_chunks','verify_retirement')):
            return {'state':'pending','reason':'native_supersession_adapter_unavailable'}
        value=self._load(pid)
        if value is None:return self._freeze(proposal,kb,row)
        if value['manifest_sha256']!=fingerprint(canonical(proposal['manifest'])):
            raise FlowError('supersession_parent_manifest_changed')
        for item in value['items']:
            if item['state']=='completed':
                self.adapter.verify_retirement(item,guard=guard);continue
            if item['state']=='prepared':
                original=self.flow.client.read_original(item['document_id'])
                if (original['updated_at']!=item['before']['version']
                        or fingerprint(original['content'])!=item['before']['content_hash']):
                    raise FlowError('supersession_original_changed_before_update')
                old=original_record(original);old['status']='superseded'
                item.update(state='body_intent',retired_hash=fingerprint(render_record(old)))
                guard('native_write');self._save(value)
                try:
                    self.flow.records.update({'schema_version':1,'knowledge_base_id':kb,'records':[old]},
                        expected_updated_at=item['before']['version'],allow_model_cost=True)
                    item['state']='body_submitted'
                except (KnowledgeError,OSError):
                    item['state']='body_unknown'
                return self._save(value)
            if item['state'] in ('body_intent','body_unknown','body_submitted'):
                guard('reconcile_read')
                entry=self.flow.records._load()['records'].get(item['before']['identity'])
                if not entry or entry.get('request_hash')!=item['retired_hash']:
                    return {**value,'reason':'supersession_original_update_receipt_unresolved'}
                try:checked=self.flow.records.reconcile(row['project'],item['record_id'],item['document_id'])
                except (KnowledgeError,OSError):return {**value,'reason':'supersession_original_update_unknown_no_resend'}
                if checked.get('parse_status')!='completed':return {**value,'reason':'supersession_original_update_processing'}
                item.update(state='switched',retirement={'document_id':item['document_id'],
                    'version':checked['updated_at'],'content_hash':item['retired_hash']})
                return self._save(value)
            if item['state']=='switched':
                self.adapter.retire_chunks(item,guard=guard,checkpoint=lambda:self._save(value))
                if item.get('native_retirement',{}).get('state')=='disabled':
                    self.adapter.verify_retirement(item,guard=guard);item['state']='completed'
                return self._save(value)
            raise FlowError('supersession_original_state_unknown')
        value['state']='completed';return self._save(value)
