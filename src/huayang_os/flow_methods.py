"""Frozen comparisons and scoped method selection; never edits executable code."""
import hashlib
import json
from pathlib import Path

from .evaluation import evaluate, contract_fingerprint
from .flow_state import FlowError, bounded, canonical, redact, clean_json
from .locking import file_lock


class MethodFlow:
    def __init__(self,state,knowledge=None):
        self.state,self.knowledge=state,knowledge

    def _read(self,method_id):
        with self.state.db() as db:
            row=db.execute('SELECT data FROM methods WHERE id=?',(method_id,)).fetchone()
        if not row:
            raise FlowError('方法比较不存在')
        return json.loads(row[0])

    def _save(self,method_id,data,*,block=None):
        with self.state.db() as db:
            if block is not None:
                db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',block)
            db.execute('UPDATE methods SET data=?,updated=? WHERE id=?',(canonical(data),self.state.clock(),method_id))
        return data

    def freeze(self,method_id,*,contract,candidate_sha256,baseline_document,candidate_document,
               author,authorized_scope,authorization_ref):
        pin=contract_fingerprint(contract)
        if (authorized_scope != contract['scope'] or authorized_scope.strip().lower() in ('*','global','all')
                or not author or not authorization_ref or not baseline_document or not candidate_document
                or len(candidate_sha256)!=64):
            raise FlowError('须明确本次授权的有界范围、来源及精确候选版本，不能默认全局采用')
        data={'state':'frozen','contract':contract,'contract_sha256':pin,'candidate_sha256':candidate_sha256,
              'baseline_document':baseline_document,'candidate_document':candidate_document,'author':author,
              'authorized_scope':authorized_scope,'authorization_ref':bounded(redact(authorization_ref),2048),
              'observations':[],'active_document':None,'active_hash':None}
        with self.state.db() as db:
            if db.execute('SELECT 1 FROM methods WHERE id=?',(method_id,)).fetchone():
                raise FlowError('比较已冻结；不能事后改标准，新的假设使用独立比较 ID')
            db.execute('INSERT INTO methods VALUES (?,?,?)',(method_id,canonical(data),self.state.clock()))
        return data

    def assess(self,method_id,*,evidence,evidence_root):
        with file_lock(self.state.directory/'methods.lock'):
            data=self._read(method_id)
            if data['state'] not in ('frozen','evaluated'):
                raise FlowError('当前方法状态不可改写评价')
            result=evaluate(data['contract'],evidence,expected_contract_sha256=data['contract_sha256'],
                            expected_candidate_sha256=data['candidate_sha256'],evidence_root=Path(evidence_root))
            data.update(state='evaluated',evaluation=result,evidence=evidence,evidence_root=str(Path(evidence_root).resolve()))
            self._save(method_id,data)
        return result

    def approve(self,method_id,*,review):
        with file_lock(self.state.directory/'methods.lock'):
            data=self._read(method_id)
            if data['state']!='evaluated' or data['evaluation']['decision']!='eligible_for_review':
                raise FlowError('比较没有获得审阅资格')
            if not self.knowledge or not isinstance(review,dict) or review.get('verdict')!='pass' or not review.get('reviewer') or review['reviewer']==data['author']:
                raise FlowError('需要独立复核和当前原文核对，不以自评直接采用')
            report=Path(review.get('path',''))
            if not report.is_file() or hashlib.sha256(report.read_bytes()).hexdigest()!=review.get('sha256'):
                raise FlowError('独立复核证据缺失或已变化')
            # Re-read every pinned observation. An earlier eligible result is not a reusable permit.
            result=evaluate(data['contract'],data['evidence'],expected_contract_sha256=data['contract_sha256'],
                            expected_candidate_sha256=data['candidate_sha256'],evidence_root=Path(data['evidence_root']))
            if result['decision']!='eligible_for_review':
                raise FlowError('比较证据已经不满足条件')
            current=self.knowledge.resolve(data['candidate_document'])
            baseline=self.knowledge.resolve(data['baseline_document'])
            if (not current['eligible'] or current['content_hash']!=data['candidate_sha256'] or
                    not baseline['eligible'] or baseline['content_hash']!=data['contract']['baseline_sha256']):
                raise FlowError('候选或基线原文版本/状态不符')
            data.update(state='adopted',review=review,active_document=data['candidate_document'],
                        active_hash=current['content_hash'],adopted_at=self.state.clock())
            return self._save(method_id,data)

    def current(self,method_id,*,scope=None):
        data=self._read(method_id)
        if (data['active_document'] and scope!=data['authorized_scope']) or (scope is not None and scope!=data['authorized_scope']):
            raise FlowError('其他项目可以发现方法，但不能自动套用此范围的选择')
        if data['active_document']:
            if not self.knowledge:
                raise FlowError('采用前必须连接知识库核当前版本')
            current=self.knowledge.resolve(data['active_document'])
            if not current['eligible'] or current['content_hash']!=data['active_hash']:
                raise FlowError('已选方法内容已变或失效，重新核对后才能使用')
        return data

    def observe(self,method_id,*,event_id,outcome,evidence,observed_hash=None):
        if outcome not in ('helpful','ineffective','regression','unknown') or not evidence or not event_id:
            raise FlowError('反馈需绑定实际事件、结果及证据')
        with file_lock(self.state.directory/'methods.lock'):
            data=self._read(method_id)
            if observed_hash is not None and observed_hash not in (data['candidate_sha256'],data['contract']['baseline_sha256']):
                raise FlowError('反馈版本不属于这次比较')
            previous=next((x for x in data['observations'] if x['event_id']==event_id),None)
            checked_evidence=json.loads(bounded(canonical(clean_json(evidence)),8192))
            if previous:
                if (previous['outcome']!=outcome or previous['evidence']!=checked_evidence or
                        (observed_hash is not None and observed_hash!=previous.get('active_hash'))):
                    raise FlowError('同一反馈已登记了不同的结果、版本或证据')
                return data
            # Once a rollback has occurred, an unversioned report may refer to either version.
            if observed_hash is None and data['state']=='adopted' and not data.get('withdrawn_hash'):
                observed_hash=data['active_hash']
            observation={'event_id':event_id,'outcome':outcome,'evidence':checked_evidence,
                         'active_hash':observed_hash,'at':self.state.clock()}
            data['observations'].append(observation)
            block=None
            if (outcome=='regression' and data['state'] in ('adopted','rolled_back')
                    and observed_hash==data['active_hash']):
                block=('method-block:'+data['active_document']+':'+data['active_hash'],method_id+':'+event_id)
                data.update(state='withdrawn',withdrawn_hash=data['active_hash'],active_document=None,active_hash=None)
            return self._save(method_id,data,block=block)

    def rollback(self,method_id,*,expected_withdrawn_hash):
        with file_lock(self.state.directory/'methods.lock'):
            data=self._read(method_id)
            if data['state']!='withdrawn' or expected_withdrawn_hash!=data.get('withdrawn_hash') or not self.knowledge:
                raise FlowError('只能回退此次已停用的精确方法版本')
            baseline=self.knowledge.resolve(data['baseline_document'])
            if not baseline['eligible'] or baseline['content_hash']!=data['contract']['baseline_sha256']:
                raise FlowError('旧基线已变/失效，不能盲目恢复')
            data.update(state='rolled_back',active_document=data['baseline_document'],active_hash=baseline['content_hash'])
            return self._save(method_id,data)
