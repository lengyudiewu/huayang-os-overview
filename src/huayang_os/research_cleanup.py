"""Once-only native cleanup of an explicitly approved disposable research set.

Routes and local paths come from trusted runtime policy, never model output.
Native absence is only cleanup evidence after a persisted dispatch intent.
"""
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
import errno
import hashlib
import json
import os
import stat
from tempfile import NamedTemporaryFile
import time
from pathlib import Path

from .cli_cleanup import DISPOSAL_ROOT, plain, sha, move_group
from .cli_executor import save_json
from .flow_state import FlowError, canonical, fingerprint
from .knowledge import KnowledgeError, identifier
from .native_user import NativeUserError, NativeWriteNotSent


def _checked_stream(stream, receipt, output=None):
    sha256 = hashlib.sha256()
    size = 0
    while block := stream.read(1048576):
        size += len(block)
        if size > receipt['bytes']:
            return False
        sha256.update(block)
        if output is not None:
            output.write(block)
    return size == receipt['bytes'] and sha256.hexdigest() == receipt['sha256']


def _sync_directory(path):
    descriptor = os.open(path,os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _read_without_replacement(path):
    """Hold a Windows read handle that denies writes and deletion while open."""
    if os.name != 'nt':
        return path.open('rb')
    import ctypes
    from ctypes import wintypes
    import msvcrt

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    open_file = kernel.CreateFileW
    open_file.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                          wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    open_file.restype = wintypes.HANDLE
    # Read access, share only reads, open an existing path without following
    # a leaf reparse point introduced after the path validation.
    handle = open_file(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        kernel.CloseHandle(handle)
        raise
    return os.fdopen(descriptor, 'rb')


def stage_disposable_file(source, destination):
    """Verified single-file move; handles separate container bind mounts.

    Caller proves this exact ordinary file disposable and checks dependencies.
    No directories, links, overwrite, shell or recursive removal are accepted.
    """
    source, destination = plain(source), plain(destination)
    if not source.is_file():
        raise FlowError('归拢须为明确文件')
    before = source.stat()
    expected = sha(source)
    if destination.exists():
        # Resume only the exact already-copied file in this operation's fixed
        # destination; never replace a collision or move an unrelated object.
        if not destination.is_file() or destination.stat().st_size != before.st_size or sha(destination) != expected:
            raise FlowError('归拢目标冲突，不能覆盖')
        current = plain(source).stat()
        if (current.st_dev,current.st_ino,current.st_size,current.st_mtime_ns) != (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns):
            raise FlowError('恢复归拢时原文件变化')
        source.unlink()
        return
    try:
        move_group(source, destination)
    except OSError as error:
        if error.errno != errno.EXDEV:
            raise
        with source.open('rb') as original, destination.open('xb') as output:
            opened = os.fstat(original.fileno())
            if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) != (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns):
                raise FlowError('归拢前原文件变化')
            while raw := original.read(1048576):
                output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        current = plain(source).stat()
        if (current.st_dev,current.st_ino,current.st_size,current.st_mtime_ns) != (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns):
            raise FlowError('归拢期间原文件变化，保留原件')
        if destination.stat().st_size != before.st_size or sha(destination) != expected or sha(source) != expected:
            raise FlowError('归拢副本字节不符，保留原件')
        # Only this exact already-copied disposable file is removed. Never a
        # directory or a computed tree, and never before target fsync/readback.
        source.unlink()
    if source.exists() or destination.stat().st_size != before.st_size or sha(destination) != expected:
        raise FlowError('归拢后原位置或目标指纹不符')


class NativeResearchCleanup:
    def __init__(self, flow, native, *, authorized_sources, local_copies=None, disposal_root=None):
        self.flow, self.native = flow, native
        self.authorized_sources = {r['document_id']:r for r in authorized_sources}
        self.local_copies = local_copies or {}
        # Container caller supplies the explicit approved mount projection.
        self.disposal_root = plain(disposal_root or DISPOSAL_ROOT)

    def _retired_document(self, value):
        """Exact retired manual record, never an active record or user original."""
        from .flow import metadata
        did=identifier(value['document_id'])
        retirement=value.get('retirement',{})
        original=self.flow.client.read_original(did)
        info=self.flow.client.document_info(did)
        allowed=getattr(self.flow.client,'research_kb_ids',getattr(self.flow.client,'kb_ids',frozenset()))
        if (value['state'] not in ('switched','completed') or retirement.get('document_id')!=did
                or original['knowledge_base_id']!=value['before']['knowledge_base_id']
                or original['knowledge_base_id'] not in allowed or info.get('type')!='manual'
                or info.get('parse_status')!='completed'
                or metadata(original['content'])['status']!='superseded'
                or fingerprint(original['content'])!=retirement.get('content_hash')
                or not value.get('native_retirement') and original['updated_at']!=retirement.get('version')
                or self.native.base_url!=self.flow.client.base):
            raise FlowError('原生检索退出须绑定已核退休原修订，不能停用活动资料')
        return original

    def _retirement_chunks(self, value):
        # The pinned upstream types include parent_text, which is context-only.
        # Explicitly include every public type; the default API lists text only.
        types=('text','parent_text','image_ocr','image_caption','summary','entity','relationship',
               'faq','web_search','table_summary','table_column','wiki_page')
        query=''.join('&chunk_type='+kind for kind in types)
        result={};total=None
        for page in range(1,11):
            response=self.native.request('/api/v1/chunks/'+value['document_id']+
                '?page='+str(page)+'&page_size=100'+query)
            count=response.get('total');rows=response.get('data')
            if (response.get('success') is not True or type(count) is not int or not 0<=count<=1000
                    or total is not None and count!=total or not isinstance(rows,list) or len(rows)>100):
                raise FlowError('原生检索块分页或总数未核齐')
            total=count
            for row in rows:
                did=identifier(row.get('id'))
                if (did in result or row.get('knowledge_id')!=value['document_id']
                        or row.get('knowledge_base_id')!=value['before']['knowledge_base_id']
                        or row.get('chunk_type') not in types
                        or type(row.get('is_enabled')) is not bool
                        or type(row.get('content_revision')) is not int or row['content_revision']<0
                        or not isinstance(row.get('content'),str)):
                    raise FlowError('原生检索块身份或精确修订无效')
                result[did]=row
            if len(result)==total:return result
            if not rows:break
        raise FlowError('原生检索块完整清单超出有界核对范围')

    def verify_retirement(self, value, *, guard):
        """Read-only precondition immediately before new cleanup/completion.

        Native UI edits are outside the Flow lock. A prior disabled receipt
        cannot authorize disposal after a chunk was re-enabled or re-indexed.
        Never issue another disable request from this verification path.
        """
        guard('reconcile_read')
        receipt=value.get('native_retirement',{})
        if receipt.get('state')!='disabled':
            raise FlowError('原生检索退出尚未核齐，不能继续清理')
        self._retired_document(value)
        current=self._retirement_chunks(value)
        if set(current)!=set(receipt['chunks']):
            raise FlowError('原生检索块集合变化，不能继续清理')
        for did,row in receipt['chunks'].items():
            actual=current[did]
            if row['state']=='context_only':continue
            if (row['state']!='disabled' or actual['is_enabled'] or actual.get('index_status')!='ready'
                    or actual['content_revision']!=row.get('verified_revision')
                    or fingerprint(actual['content'])!=row['content_hash']):
                raise FlowError('原生检索退出状态已变化，保留来源且不重发停用')
        return receipt

    def retire_chunks(self, value, *, guard, checkpoint):
        """One chunk mutation or reconciliation; persist before sender entry.

        v0.8.2 has versioned text-chunk disabling, not a public document enable
        mutation. Disabling removes retrieval indices and linked image children.
        Unsupported standalone chunk kinds block cleanup rather than disappear.
        """
        guard('native_read')
        original=self._retired_document(value)
        current=self._retirement_chunks(value)
        receipt=value.get('native_retirement')
        if not receipt:
            chunks={}
            for did,row in current.items():
                kind=row['chunk_type']
                if kind not in ('text','parent_text','image_ocr','image_caption') and row['is_enabled']:
                    raise FlowError('原生存在不可由已核文本停用接口覆盖的独立检索块')
                if kind in ('image_ocr','image_caption') and row['is_enabled'] and (
                        row.get('parent_chunk_id') not in current
                        or current[row['parent_chunk_id']]['chunk_type']!='text'):
                    raise FlowError('原生图片块缺少可核文本父块，不清理')
                chunks[did]={'state':'context_only' if kind=='parent_text' else 'pending',
                    'kind':kind,'revision':row['content_revision'],'content_hash':fingerprint(row['content'])}
            value['native_retirement']={'state':'pending','document_id':value['document_id'],
                'document_version':original['updated_at'],'document_hash':fingerprint(original['content']),
                'chunks':chunks}
            checkpoint();return value['native_retirement']
        if set(current)!=set(receipt['chunks']):
            raise FlowError('退休文档的原生检索块集合发生变化，不能覆盖新解析')
        # Native paging order is unspecified. Disable text parents before
        # reconciling their image children, otherwise a leading enabled child
        # would keep returning pending without ever reaching its parent.
        ordered=sorted(receipt['chunks'].items(),key=lambda item:item[1]['kind']!='text')
        for did,row in ordered:
            actual=current[did]
            if row['state']=='context_only':continue
            if fingerprint(actual['content'])!=row['content_hash']:
                raise FlowError('退休原生块正文已变化，不能覆盖')
            if row['state']=='disabled':
                if actual['is_enabled'] or actual.get('index_status')!='ready':
                    raise FlowError('原生检索块已重新启用或索引状态变化')
                continue
            uncertain=row['state'] in ('disable_intent','disable_unknown','disable_submitted')
            if uncertain or row['kind']!='text':
                guard('reconcile_read')
                if not actual['is_enabled'] and actual.get('index_status')=='ready':
                    if actual['content_revision'] not in (row['revision'],row['revision']+1):
                        raise FlowError('原生检索停用后的修订不符')
                    row.update(state='disabled',verified_revision=actual['content_revision'])
                else:
                    row.update(state='disable_unknown' if uncertain else 'pending',
                        reason='index_not_ready' if not actual['is_enabled'] else 'original_still_enabled_no_resend')
                checkpoint();return receipt
            if actual['content_revision']!=row['revision']:
                raise FlowError('退休原生块修订变化，不能发送旧停用意图')
            if not actual['is_enabled'] and actual.get('index_status')=='ready':
                row.update(state='disabled',verified_revision=actual['content_revision'])
                checkpoint();return receipt
            guard('native_write')
            row['state']='disable_intent';checkpoint()
            try:
                # Recheck the original owner immediately before the sender.
                guard('native_write')
            except Exception:
                row['state']='disable_not_sent';checkpoint()
                raise
            try:
                result=self.native.request('/api/v1/chunks/'+value['document_id']+'/'+did,method='PUT',
                    body={'is_enabled':False,'expected_revision':row['revision']})
                row['state']='disable_submitted' if result.get('success') is True else 'disable_unknown'
            except NativeWriteNotSent:
                row['state']='disable_not_sent'
            except NativeUserError:
                row['state']='disable_unknown'
            checkpoint();return receipt
        receipt.update(state='disabled',verified_at=time.time())
        checkpoint();return receipt

    def _check(self, source):
        identifier(source['document_id'])
        if not source.get('version'):
            raise FlowError('清理须有精确来源版本')
        if self.authorized_sources.get(source['document_id']) != source:
            raise FlowError('来源不在用户已授权的可处置研究副本范围')
        if source['knowledge_base_id'] not in getattr(self.flow.client, 'source_kb_ids', ()):
            raise FlowError('仅配置的来源库研究副本可以清理')
        if self.native.base_url != self.flow.client.base:
            raise FlowError('清理与知识实例不一致')

    def intent(self, source, disposition):
        self._check(source)
        from .source_archive import verify_sources
        verify_sources(self.flow.client, [source], disposition['before']['knowledge_base_id'])
        day = datetime.now(timezone(timedelta(hours=8))).date().isoformat()
        batch = plain(self.disposal_root / (day + '-research-' + disposition['id']))
        if batch.parent != self.disposal_root:
            raise FlowError('清理暂存路径越界')
        batch.mkdir(parents=True, exist_ok=True)
        raw, original = self.flow.client._original_bytes(source['document_id'])
        path = plain(batch / (source['document_id'] + '.source'))
        if path.exists():
            if sha(path) != source['sha256']:
                raise FlowError('清理批次既有文件指纹冲突')
        else:
            with path.open('xb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
        if sha(path) != source['sha256'] or original['updated_at'] != source.get('version'):
            raise FlowError('清理前原件暂存未核实')
        local = self.local_copies.get(source['document_id'])
        if local:
            # Trusted policy supplies path and owner root, not analysis payload.
            origin, owner = plain(local['path']), plain(local['owner_root'])
            destination = plain(batch / (source['document_id'] + '.local'))
            save_json(batch / (source['document_id'] + '.local.manifest.json'), {
                'source':str(origin), 'target':str(destination), 'file_count':1,
                'bytes':len(raw), 'sha256':source['sha256'],
                'reason':'充分吸收且无活动依赖的获准本地研究副本'})
            if owner not in origin.parents:
                raise FlowError('本地研究副本归属不可核')
            if not origin.exists() and destination.is_file() and sha(destination) == source['sha256']:
                pass  # Interrupted staging is resumable without a second move.
            elif not origin.is_file() or sha(origin) != source['sha256']:
                raise FlowError('本地研究副本字节不符')
            else:
                stage_disposable_file(origin, destination)
            if origin.exists() or sha(destination) != source['sha256']:
                raise FlowError('本地研究副本归拢未核实')
        receipt = {'state':'delete_staged', 'document_id':source['document_id'],
                   'version':source['version'], 'sha256':source['sha256'],
                   'operation_id':disposition['id'], 'staged_path':str(path), 'bytes':len(raw)}
        save_json(batch / (source['document_id'] + '.manifest.json'), {
            'source':source, 'target':str(path), 'reason':'充分吸收且无活动依赖的获准研究副本',
            'file_count':1, 'bytes':len(raw), 'sha256':source['sha256']})
        return receipt

    def _staged_path(self, source, receipt):
        path = plain(receipt['staged_path'])
        if (path.parent.parent != self.disposal_root or path.name != source['document_id'] + '.source'
                or not path.parent.name.endswith('-research-' + receipt['operation_id'])
                or receipt['sha256'] != source['sha256'] or receipt['version'] != source['version']):
            raise FlowError('清理原意图与保全副本身份不符')
        return path

    @contextmanager
    def _verified_staged_copy(self, source, receipt):
        path = self._staged_path(source,receipt)
        with _read_without_replacement(path) as stream:
            if os.name != 'nt':
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
            before = os.fstat(stream.fileno())
            if (not stat.S_ISREG(before.st_mode)
                    or getattr(before, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)
                    or before.st_size != receipt['bytes']
                    or not _checked_stream(stream,receipt)):
                raise FlowError('清理保全副本不可核')
            after = plain(path).stat()
            if not os.path.samestat(before, after) or (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise FlowError('清理保全副本在核对期间变化')
            yield stream

    def _recovery_path(self, receipt):
        owner = self.flow.state.directory / 'research-cleanup-recovery'
        identity = fingerprint(canonical([receipt[key] for key in ('operation_id','document_id','version','sha256')]))
        return owner / (identity + '.source')

    @staticmethod
    def _copy_matches(path, receipt):
        try:
            path = plain(path)
            if not path.is_file():
                return False
            with path.open('rb') as stream:
                before = os.fstat(stream.fileno())
                if before.st_size != receipt['bytes'] or not _checked_stream(stream,receipt):
                    return False
                after = plain(path).stat()
                return (os.path.samestat(before,after)
                        and (before.st_size,before.st_mtime_ns) == (after.st_size,after.st_mtime_ns))
        except (OSError, ValueError):
            return False

    def _staged_matches(self, source, receipt):
        try:
            return self._copy_matches(self._staged_path(source,receipt),receipt)
        except (OSError, ValueError):
            return False

    def _freeze_recovery_copy(self, stream, receipt):
        path = plain(self._recovery_path(receipt))
        path.parent.mkdir(mode=0o700, exist_ok=True)
        if not path.exists():
            with NamedTemporaryFile(mode='w+b',dir=path.parent,prefix='.incoming-',delete=False) as output:
                temporary = Path(output.name)
                try:
                    stream.seek(0)
                    if not _checked_stream(stream,receipt,output):
                        raise FlowError('发送前原件暂存变化')
                    output.flush()
                    os.fsync(output.fileno())
                    os.replace(temporary,path)
                finally:
                    temporary.unlink(missing_ok=True)
        _sync_directory(path.parent)
        _sync_directory(path.parent.parent)
        if not self._copy_matches(path,receipt):
            raise FlowError('发送前独立保全副本不可核')
        return path

    def release_redundant_recovery(self, source, receipt):
        """After durable confirmation, leave a single copy when staging is intact."""
        if os.name == 'nt' or receipt.get('state') != 'cleaned' or receipt.get('recovery_path'):
            return
        path = self._recovery_path(receipt)
        if self._copy_matches(path,receipt) and self._staged_matches(source,receipt):
            try:
                path.unlink()
            except OSError:
                pass  # Keep a redundant verified copy if release cannot finish.

    def submit(self, source, receipt):
        self._check(source)
        if receipt['state'] != 'delete_intent' or receipt['document_id'] != source['document_id']:
            raise FlowError('原清理发送意图不符')
        # The caller persisted delete_intent before entering this method. Only a
        # typed proven pre-dispatch failure may permit a freshly guarded retry.
        with ExitStack() as held:
            try:
                verified = held.enter_context(self._verified_staged_copy(source,receipt))
                if os.name != 'nt':
                    # Advisory locking cannot prevent Windows or Linux users of
                    # the mounted disposal path from overwriting it mid-send.
                    recovery = self._freeze_recovery_copy(verified,receipt)
                    receipt = {**receipt,'recovery_path':str(recovery)}
            except (OSError, ValueError, KeyError, TypeError):
                return {**receipt, 'state':'delete_not_sent', 'reason':'staged_copy_preflight_not_sent'}
            try:
                info = self.flow.client.document_info(source['document_id'])
            except (KnowledgeError, NativeUserError, OSError):
                # Affirmative local evidence: the DELETE sender was not entered.
                return {**receipt, 'state':'delete_not_sent', 'reason':'source_preflight_read_not_sent'}
            if info.get('knowledge_base_id') != source['knowledge_base_id'] or info.get('updated_at') != receipt['version']:
                raise FlowError('发送清理前来源发生变化')
            try:
                result = self.native.request('/api/v1/knowledge/' + source['document_id'], method='DELETE')
                if result.get('success') is not True:
                    return {**receipt, 'state':'delete_unknown'}
            except NativeWriteNotSent:
                return {**receipt, 'state':'delete_not_sent', 'reason':'native_preflight_not_sent'}
            except (NativeUserError, KnowledgeError):
                return {**receipt, 'state':'delete_unknown'}
            return self.reconcile(source, {**receipt, 'state':'delete_submitted'})

    def reconcile(self, source, receipt):
        self._check(source)
        if (receipt.get('state') not in ('delete_intent', 'delete_unknown', 'delete_submitted', 'cleaned')
                or receipt.get('document_id') != source['document_id']
                or receipt.get('sha256') != source['sha256']
                or receipt.get('version') != source.get('version')):
            raise FlowError('清理原意图或暂存指纹不可核')
        candidate = self._recovery_path(receipt) if os.name != 'nt' else None
        recovery = candidate if candidate and self._copy_matches(candidate,receipt) else None
        if not self._staged_matches(source,receipt) and recovery is None:
            raise FlowError('清理原意图或暂存指纹不可核')
        result = {key:value for key,value in receipt.items() if key != 'recovery_path'}
        try:
            info = self.flow.client.document_info(source['document_id'])
        except KnowledgeError as error:
            if error.http_status == 404:
                result.update(state='cleaned',verified_absent=True)
            else:
                result.update(state='delete_unknown')
        else:
            reason = ('source_changed_after_intent' if info.get('updated_at') != source.get('version')
                      else 'original_still_present_no_resend')
            result.update(state='delete_unknown',reason=reason)
        if not self._staged_matches(source,receipt):
            if recovery is None or not self._copy_matches(recovery,receipt):
                raise FlowError('核对清理结果时保全副本不可核')
            result['recovery_path'] = str(recovery)
        return result

    def collect_retirement_backup(self, disposition):
        """The redundant pre-retirement body is staged, never archived forever."""
        journal = self.flow.records._load()
        entry = journal['records'].get(disposition['before']['identity'], {})
        value = entry.get('backup')
        if not value:
            return {'state':'none'}
        origin = plain(value)
        if origin.parent != plain(self.flow.records.directory):
            raise FlowError('治理原文副本归属不可核')
        day = datetime.now(timezone(timedelta(hours=8))).date().isoformat()
        batch = plain(self.disposal_root / (day + '-research-' + disposition['id']))
        batch.mkdir(parents=True, exist_ok=True)
        destination = plain(batch / 'retired-original.md')
        expected = disposition['before']['content_hash']
        if not origin.exists() and destination.is_file() and sha(destination) == expected:
            return {'state':'staged', 'target':str(destination)}
        if not origin.is_file() or sha(origin) != expected or destination.exists() and sha(destination) != expected:
            raise FlowError('治理原文副本变化，保留待核')
        size = origin.stat().st_size
        save_json(batch / 'retired-original.manifest.json', {'source':str(origin), 'target':str(destination),
            'reason':'充分吸收后的冗余研究正文副本', 'file_count':1, 'bytes':size, 'sha256':expected})
        stage_disposable_file(origin, destination)
        if origin.exists() or sha(destination) != expected:
            raise FlowError('治理原文副本归拢未核实')
        return {'state':'staged', 'target':str(destination)}
