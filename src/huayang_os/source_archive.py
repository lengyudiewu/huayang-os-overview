"""Native source-file receipts inside the existing workflow and writer lock.

Only file identity/hash/status are kept locally. WeKnora stores the bytes.
An immutable evidence version is reused by content, including after a lost reply.
"""
import hashlib
import json
from pathlib import Path
import re

from .flow_state import FlowError, canonical
from .knowledge import KnowledgeError, WriteNotSent, identifier
from .knowledge_lock import writer_lock as file_lock

PREFIX='source-upload:'


def source_documents(rows):
    if not isinstance(rows,list) or len(rows)>30:
        raise KnowledgeError('来源原件引用须为最多30项的列表')
    checked=[]
    for row in rows:
        if not isinstance(row,dict) or set(row)-{'version'}!={'document_id','knowledge_base_id','sha256','title'}:
            raise KnowledgeError('来源原件须含库ID、文档ID、SHA256和标题')
        identifier(row['document_id']); identifier(row['knowledge_base_id'])
        if not isinstance(row['sha256'],str) or not re.fullmatch('[0-9a-f]{64}',row['sha256']):
            raise KnowledgeError('来源原件指纹无效')
        title=row['title']
        if not isinstance(title,str) or not 1<=len(title)<=180 or any(ord(c)<32 for c in title):
            raise KnowledgeError('来源原件标题无效')
        if 'version' in row and (not isinstance(row['version'],str) or not 1<=len(row['version'])<=100):
            raise KnowledgeError('来源版本无效')
        checked.append(dict(row))
    if len({r['document_id'] for r in checked})!=len(checked):
        raise KnowledgeError('来源原件引用重复')
    return checked


def source_link(row):
    # No host/port or filesystem path: same-origin links survive an instance move.
    title=re.sub(r'([\\\[\]])',r'\\\1',row['title'])
    return (f'[{title}](/platform/knowledge-bases/{row["knowledge_base_id"]}?knowledge_id={row["document_id"]})'
            f'（原件 SHA256：{row["sha256"]}）')


def verify_sources(client, rows, kb, *, check_bytes=True, flow=None, consumer=None, validate_target=True):
    legacy_byte_checks=0
    disposed=[]
    for row in source_documents(rows):
        source_kb=row['knowledge_base_id']
        allowed=getattr(client,'source_kb_ids',frozenset()) or {kb}
        if source_kb not in allowed:
            raise FlowError('来源文件不属于本次知识库范围')
        try:
            info=client.document_info(row['document_id'])
        except KnowledgeError as error:
            # Permission/network errors and unplanned absence remain errors.
            if error.http_status == 404 and flow is not None and consumer:
                from .research_disposition import consumed_source
                receipt=consumed_source(flow,row,consumer,validate_target=validate_target)
                if receipt:
                    disposed.append(receipt)
                    continue
            raise
        if info.get('knowledge_base_id')!=source_kb or info.get('type')!='file' or info.get('parse_status')!='completed':
            raise FlowError('来源原件尚未完成或不属于文件，不能提交引用')
        if row.get('version') and info.get('updated_at')!=row['version']:
            raise FlowError('来源版本发生变化，重新核对依据')
        if check_bytes or not row.get('version'):
            if not check_bytes: legacy_byte_checks+=1
            raw,receipt=client._original_bytes(row['document_id'])
            if (receipt['knowledge_base_id']!=source_kb or hashlib.sha256(raw).hexdigest()!=row['sha256']
                    or receipt['updated_at']!=info.get('updated_at')):
                raise FlowError('来源原件字节指纹或版本变化，重新核对依据')
    return {'verified':True,'count':len(rows),'level':'bytes' if check_bytes else 'metadata',
            'legacy_byte_checks':legacy_byte_checks, 'dispositions':disposed}


class SourceArchive:
    def __init__(self, flow):
        self.flow=flow
        self.state=flow.state
        self.client=flow.client

    def _save(self, key, receipt):
        with self.state.db() as db:
            db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                       (key,canonical(receipt)))

    def _failure(self, key, receipt, failure, *, phase=None):
        # All values are a fixed schema, never exception bodies or source text.
        categories={'unknown','permanent_provider_error','auth_or_permission','rate_limited',
                    'dependency_unavailable','request_rejected','native_tool_error','protocol_invalid'}
        row={'category':failure.get('category') if failure.get('category') in categories else 'unknown',
             'phase':phase or 'parse','code':'AllocationQuota.FreeTierOnly' if failure.get('code')=='AllocationQuota.FreeTierOnly' else None,
             'http_status':failure.get('http_status') if type(failure.get('http_status')) is int else None,
             'retryable':failure.get('retryable') is True,'at':self.state.clock()}
        receipt={**receipt,'first_error':receipt.get('first_error',row),'last_error':row,
                 'error_chain':(receipt.get('error_chain',[])+[row])[-8:],
                 'next_action':'只读核对原件及解析状态；永久错误须先修复，提交未明不能重发'}
        self._save(key,receipt)
        return receipt

    def _check(self, key, receipt):
        matches=[]
        if receipt.get('document_id'):
            matches=[receipt['document_id']]
        else:
            for row in self.flow.catalog(receipt['kb']):
                if re.search('-'+receipt['sha256'][:12]+r'\.(?:txt|md)$',str(row.get('title',''))):
                    matches.append(row['id'])
        if len(matches)>1:
            raise FlowError('同指纹来源有多个文档，停止自动认领')
        if not matches:
            return receipt
        document=matches[0]
        try:
            info=self.client.document_info(document)
        except KnowledgeError as error:
            if error.http_status == 404:
                from .research_disposition import source_disposition
                disposition=source_disposition(self.flow,document)
                source=disposition.get('source') if disposition else None
                if (disposition and disposition['cleaned'] and source
                        and source['sha256']==receipt['sha256'] and source['knowledge_base_id']==receipt['kb']
                        and source.get('version')==receipt.get('version')):
                    consumed={**receipt,'state':'consumed','disposition_id':disposition['operation_id']}
                    self._save(key,consumed)
                    return consumed
            raise
        if info.get('type')!='file' or info.get('knowledge_base_id')!=receipt['kb']:
            raise FlowError('来源候选不是当前库的文件')
        raw,verified=self.client._original_bytes(document)
        if verified['knowledge_base_id']!=receipt['kb'] or hashlib.sha256(raw).hexdigest()!=receipt['sha256']:
            raise FlowError('来源候选字节不符，不能按标题认领')
        if info.get('updated_at')!=verified['updated_at']:
            raise FlowError('来源核对期间状态发生变化，重新只读核对')
        receipt={**receipt,'document_id':document,'state':'verified' if info.get('parse_status')=='completed' else 'submitted',
                 'version':verified['updated_at'],'parse_status':info.get('parse_status')}
        if receipt['state']=='verified':
            receipt['source_document']={'document_id':document,'knowledge_base_id':receipt['kb'],
                'sha256':receipt['sha256'],'title':receipt['title'],'version':verified['updated_at']}
        else:
            receipt.pop('source_document',None)
        if info.get('parse_status')=='failed':
            from .retrieval_reliability import classify_parse_failure
            failure=info.get('parse_failure')
            # Legacy/fake clients can expose raw error_message; extract, never store.
            if failure is None and info.get('error_message'):
                failure=classify_parse_failure(info['error_message'])
            if isinstance(failure,dict): receipt=self._failure(key,receipt,failure)
        self._save(key,receipt)
        return receipt

    def retry_parse(self, document_id, expected_version, *, process_config=None, allow_model_cost=False):
        """An explicit bounded retry of a KNOWN failed parse, never a file upload."""
        identifier(document_id)
        if process_config is not None:
            if (not isinstance(process_config,dict) or not process_config
                    or set(process_config)-{'summary_enabled','chunking_config'}
                    or ('summary_enabled' in process_config and process_config['summary_enabled'] is not False)):
                raise FlowError('重解析只允许关闭摘要和有界分块，不启用额外模型处理')
            chunks=process_config.get('chunking_config')
            if 'chunking_config' in process_config and (not isinstance(chunks,dict)
                    or set(chunks)!={'chunk_size','chunk_overlap'}
                    or type(chunks.get('chunk_size')) is not int or not 256<=chunks['chunk_size']<=8192
                    or type(chunks.get('chunk_overlap')) is not int or not 0<=chunks['chunk_overlap']<=128):
                raise FlowError('来源重解析分块大小须为256到8192，重叠为0到128')
            process_config=json.loads(canonical(process_config))
        with file_lock(self.flow.lock):
            self.state.ensure_writable()
            with self.state.db() as db:
                rows=[(r['key'],json.loads(r['value'])) for r in db.execute('SELECT key,value FROM meta WHERE key LIKE ?',(PREFIX+'%',))]
            matches=[(key,r) for key,r in rows if r.get('document_id')==document_id]
            if len(matches)!=1:
                raise FlowError('只恢复已登记的明确来源文件')
            key,receipt=matches[0]
            info=self.client.document_info(document_id)
            self.client._kb(receipt['kb'])
            if (info.get('parse_status')!='failed' or info.get('updated_at')!=expected_version
                    or receipt.get('reparse_version')==expected_version):
                raise FlowError('解析并非已知失败、版本改变或上次重解析未明；不重发')
            receipt=self._check(key,receipt)
            if receipt.get('parse_status')!='failed' or receipt.get('version')!=expected_version:
                raise FlowError('原件核对期间解析状态或版本变化；不重发')
            self.client._write_guard(may_use_model=True,allow_model_cost=allow_model_cost)
            receipt={**receipt,'state':'submitted','reparse_version':expected_version}
            if process_config is not None:
                receipt['reparse_process_config']=process_config
            with self.state.db() as db:
                db.execute('BEGIN IMMEDIATE')
                job=db.execute('SELECT closed FROM jobs WHERE id=?',(receipt['job_id'],)).fetchone()
                if not job or job['closed'] is not None:
                    raise FlowError('来源待办已关闭，不继续解析')
                db.execute('UPDATE meta SET value=? WHERE key=?',(canonical(receipt),key))
            try:
                self.client._request(self.client.base+f'/api/v1/knowledge/{document_id}/reparse',
                    body={} if process_config is None else {'process_config':process_config},
                    method='POST',mutation=True,tag_write=True)
            except WriteNotSent:
                receipt.pop('reparse_version',None)
                self._save(key,receipt)
                raise
            except KnowledgeError as exc:
                receipt=self._failure(key,receipt,exc.failure(),phase='reparse_submission')
            try:
                return self._check(key,receipt)
            except KnowledgeError as exc:
                return self._failure(key,receipt,exc.failure(),phase='reparse_reconcile')

    def archive(self, job_id, kb, path, expected_sha256, reviewed=False, *, allow_model_cost=False):
        self.client._kb(kb)
        if getattr(self.client,'source_kb_ids',None) and kb not in self.client.source_kb_ids:
            raise FlowError('原件须保存至配置的来源库，不混入正式知识库')
        if reviewed is not True:
            raise FlowError('先审阅实际文件内容和授权范围，再保存原件')
        source=Path(path)
        if not source.is_absolute() or source.suffix.lower() not in ('.txt','.md','.json','.py','.ps1'):
            raise FlowError('本入口需要明确的文本来源绝对路径；不上传目录或凭证文件')
        with source.open('rb') as stream:
            raw=stream.read(262145)
        if not 1<=len(raw)<=262144:
            raise FlowError('来源原件须为1–256KiB，不能静默截断')
        sha=hashlib.sha256(raw).hexdigest()
        if expected_sha256!=sha:
            raise FlowError('审阅后来源文件已经变化，未上传')
        text=raw.decode('utf-8-sig')
        if re.search(r'-----BEGIN [^-]*PRIVATE KEY-----|\b(?:sk-|tp-)[A-Za-z0-9_.-]{12,}',text):
            raise FlowError('来源包含凭证材料；请提供已审阅的必要证据副本')
        key=PREFIX+kb+':'+sha
        with file_lock(self.flow.lock):
            self.state.ensure_writable()
            job=self.state.get_job(job_id)
            if not job or job['closed'] is not None:
                raise FlowError('来源上传须关联未关闭的真实待办')
            with self.state.db() as db:
                previous=db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
            if previous:
                receipt=json.loads(previous[0])
                if receipt['state']!='not_sent':
                    return self._check(key,receipt)
            title=source.name[:90]
            suffix=source.suffix if source.suffix in ('.txt','.md') else '.txt'
            filename='来源-'+re.sub(r'[\\/:"\r\n]','_',source.stem[:90])+'-'+sha[:12]+suffix
            receipt={'job_id':job_id,'kb':kb,'sha256':sha,'bytes':len(raw),'title':title,
                'state':'submission_unknown','filename':filename}
            # Look for this evidence in the full native catalog even on a fresh local journal.
            found=self._check(key,receipt)
            if found.get('document_id'):
                return found
            self.client._write_guard(may_use_model=True,allow_model_cost=allow_model_cost)
            with self.state.db() as db:
                # finish does not take the writer lock. Bind intent and a fresh
                # job check in one transaction, then finish sees the intent.
                db.execute('BEGIN IMMEDIATE')
                current=db.execute('SELECT closed FROM jobs WHERE id=?',(job_id,)).fetchone()
                if not current or current['closed'] is not None:
                    raise FlowError('核对期间待办已关闭，未上传来源')
                db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                           (key,canonical(receipt)))
                self.state.advance(db)
            try:
                result=self.client.upload_source_file(kb,filename,raw,allow_model_cost=allow_model_cost)
                receipt={**receipt,'document_id':result['id'],'state':'submitted'}
                self._save(key,receipt)
            except WriteNotSent:
                receipt={**receipt,'state':'not_sent'}
                self._save(key,receipt)
                return receipt
            except KnowledgeError as exc:
                # A failed transport is not evidence that the server did not store the file.
                receipt=self._failure(key,receipt,exc.failure(),phase='upload_submission')
            try:
                return self._check(key,receipt)
            except KnowledgeError as exc:
                return self._failure(key,receipt,exc.failure(),phase='upload_reconcile')

    def recover(self, *, offset=0):
        automatic = offset is None
        if not automatic and (type(offset) is not int or offset<0):
            raise FlowError('来源恢复分页位置无效')
        results=[]
        with file_lock(self.flow.lock):
            with self.state.db() as db:
                pending=[(r['key'],json.loads(r['value'])) for r in db.execute('SELECT key,value FROM meta WHERE key LIKE ? ORDER BY key',(PREFIX+'%',))]
                if automatic:
                    cursor=db.execute("SELECT value FROM meta WHERE key='source-recovery-cursor'").fetchone()
            pending=[(key,r) for key,r in pending if r['state'] in ('submission_unknown','submitted')]
            if automatic:
                after=cursor[0] if cursor else ''
                offset=next((i for i,(key,_) in enumerate(pending) if key>after),0)
            last_attempted=None
            try:
                for key,receipt in pending[offset:offset+10]:
                    last_attempted=key
                    try:
                        results.append(self._check(key,receipt))
                    except KnowledgeError as exc:
                        results.append(self._failure(key,receipt,exc.failure(),phase='recover'))
            finally:
                if automatic and last_attempted:
                    with self.state.db() as db:
                        db.execute("INSERT OR REPLACE INTO meta VALUES ('source-recovery-cursor',?)",(last_attempted,))
            # Return an offset into the remaining queue, since successful reads
            # remove earlier rows from that queue. Unknown rows must not starve later ones.
            remaining_before=sum(r['state']!='verified' for r in results)
            next_offset=offset+remaining_before if offset+len(results)<len(pending) else None
        return {'results':results,'pending_total':len(pending),'next_offset':next_offset}
