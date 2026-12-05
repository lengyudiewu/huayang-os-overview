"""Verified native skill mirrors; review can detect local drift without networking."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
from datetime import datetime, timezone
from urllib.parse import urlencode
import uuid
import zipfile

from .knowledge_lock import writer_lock as file_lock


class SkillSyncError(Exception):
    pass


def _builder(*args, **kwargs):
    from .skill_packages import build_package
    return build_package(*args, **kwargs)


def _name(name):
    if not isinstance(name,str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,79}',name):
        raise SkillSyncError('技能名称无效')
    return name


def _save(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    temporary=path.with_name(path.name+'.'+uuid.uuid4().hex+'.tmp')
    temporary.write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf8')
    os.replace(temporary,path)


def configured_entries(runtime):
    path=runtime.work_root/'config/skills.json'
    if not path.exists():return []
    data=json.loads(path.read_text(encoding='utf8'))
    if data.get('schema_version')!=1 or not isinstance(data.get('entries'),list):
        raise SkillSyncError('自有技能同步配置无效')
    entries=runtime.knowledge_skill_entries() if hasattr(runtime, 'knowledge_skill_entries') else data['entries']
    names=[_name(x.get('name')) for x in entries]
    if len(entries)>50 or len(names)!=len(set(names)):
        raise SkillSyncError('自有技能范围重复或超限')
    for row in entries:
        if set(row)-{'name','source_root','framework_root'} or not Path(row.get('source_root','')).is_absolute():
            raise SkillSyncError('技能须有明确的绝对维护路径')
    return entries


def local_status(runtime):
    """No native client/login is created by this review-time check."""
    try:
        entries=configured_entries(runtime)
        result=SkillSync(runtime.work_root/'skill-sync',entries).local()
        # Newly installed user-owned packages must be noticed, not silently ignored.
        user_roots=(Path.home()/'.agents/skills', Path(os.environ.get('CODEX_HOME',str(Path.home()/'.codex')))/'skills')
        known={e['name'] for e in entries}
        result['unregistered']=sorted({p.name for user_root in user_roots if user_root.is_dir()
            for p in user_root.iterdir() if p.is_dir() and not p.is_symlink() and not p.name.startswith('.')
            and (p/'SKILL.md').is_file() and p.name not in known})
        result['attention_required']=bool(result['unregistered']) or any(x['status']!='verified_local' for x in result['items'])
        return result
    except (OSError,ValueError,SkillSyncError):
        return {'items':[],'attention_required':True,'status':'unavailable','network_performed':False}


class SkillSync:
    def __init__(self,directory,entries,client=None,*,builder=_builder):
        self.directory=Path(directory);self.client=client;self.builder=builder
        self.entries={_name(x['name']):x for x in entries}
        if len(self.entries)!=len(entries):raise SkillSyncError('技能身份重复')
        self.directory.mkdir(parents=True,exist_ok=True)

    def _package(self,name):
        if name not in self.entries:raise SkillSyncError('技能不在本次配置范围')
        row=self.entries[name]
        return self.builder(name,Path(row['source_root']),framework_root=row.get('framework_root'))

    def _path(self,name):return self.directory/(_name(name)+'.json')

    def _receipt(self,name):
        p=self._path(name)
        return json.loads(p.read_text(encoding='utf8')) if p.exists() else {}

    def local(self):
        items=[]
        for name in self.entries:
            try:
                package=self._package(name);receipt=self._receipt(name)
                status='unverified'
                if receipt.get('state') in ('intent','unknown','received'):status='unknown'
                elif receipt.get('state')=='verified':
                    status='verified_local' if receipt.get('source_hash')==package['source_hash'] else 'changed'
                items.append({'name':name,'status':status,'source_hash':package['source_hash'],
                              'verified_at':receipt.get('verified_at'),'catalog_id':receipt.get('catalog_id')})
            except (OSError,ValueError,SkillSyncError) as exc:
                items.append({'name':name,'status':'unavailable'})
        return {'items':items,'network_performed':False,'note':'本地指纹与最后远端核读回执比较；不代表已实时核远端。'}

    def _catalog(self):
        if self.client is None:raise SkillSyncError('未配置原生用户连接')
        data=self.client.request('/api/v1/skills/catalog')
        rows=data.get('data')
        if data.get('success') is not True or not isinstance(rows,list) or len(rows)>500:
            raise SkillSyncError('原生技能目录无效或超限')
        result={}
        for row in rows:
            if row.get('name') not in self.entries:continue
            name=row['name']
            if name in result or not row.get('id') or not row.get('bundle_sha256'):
                raise SkillSyncError('原生技能身份重复或版本不明')
            result[name]=row
        return result

    def _matches(self,row,package):
        prefix='/api/v1/skills/catalog/'+row['id']+'/files'
        response=self.client.request(prefix)
        entries=response.get('data')
        if response.get('success') is not True or not isinstance(entries,list):
            raise SkillSyncError('原生技能文件目录不完整')
        paths=[x.get('path') for x in entries]
        if len(paths)!=len(set(paths)) or set(paths)!=set(package['files']):return False
        for path,expected in package['files'].items():
            response=self.client.request(prefix+'/content?'+urlencode({'path':path}))
            data=response.get('data',{})
            if response.get('success') is not True or not isinstance(data.get('content'),str):return False
            if data.get('encoding')=='base64':
                try:actual=base64.b64decode(data['content'],validate=True)
                except ValueError:return False
            else:actual=data['content'].encode('utf8')
            if actual!=expected:return False
        # A concurrent native editor cannot turn a mixed read into a verified mirror.
        current=self._catalog().get(package['name'])
        if not current or current['id']!=row['id'] or current['bundle_sha256']!=row['bundle_sha256']:
            raise SkillSyncError('核读期间原生技能发生变化')
        return True

    def inspect(self):
        catalog=self._catalog();items=[]
        for name in self.entries:
            package=self._package(name);row=catalog.get(name)
            items.append({'name':name,'source_hash':package['source_hash'],
                'remote_hash':row['bundle_sha256'] if row else None,'catalog_id':row['id'] if row else None,
                'status':'missing' if not row else 'matching' if self._matches(row,package) else 'different',
                'file_count':len(package['files']), 'source_warnings':package.get('source_warnings',[])})
        return {'items':items,'network_performed':True,'model_calls':0}

    def _verified(self,name,row,package):
        if not self._matches(row,package):raise SkillSyncError('原生文件字节尚未匹配，保留待核回执')
        value={'state':'verified','name':name,'catalog_id':row['id'],'remote_hash':row['bundle_sha256'],
               'source_hash':package['source_hash'],'source_root':package['source_root'],
               'files':[{'path':p,'sha256':hashlib.sha256(b).hexdigest(),'bytes':len(b)} for p,b in sorted(package['files'].items())],
               'verified_at':datetime.now(timezone.utc).isoformat(),'model_calls':0,'sandbox_installed':False}
        _save(self._path(name),value);return value

    def _reconcile(self,name,package,receipt):
        if package['source_hash']!=receipt.get('source_hash'):
            raise SkillSyncError('未明提交对应的本地版本已变化，须先恢复所提交版本后核对')
        row=self._catalog().get(name)
        if not row:raise SkillSyncError('上次写入结果未明，原生身份尚未找到，未重发')
        if receipt.get('previous_id') and row['id']!=receipt['previous_id']:
            raise SkillSyncError('原生技能身份变化，未重发')
        return self._verified(name,row,package)

    def reconcile(self,name):
        with file_lock(self.directory/'writer.lock'):
            return self._reconcile(name,self._package(name),self._receipt(name))

    def sync(self,name,*,expected_source_hash,expected_remote_hash,reviewed,replace_existing=False):
        if reviewed is not True:raise SkillSyncError('先由当前Agent审阅技能内容与范围')
        with file_lock(self.directory/'writer.lock'):
            package=self._package(name);receipt=self._receipt(name)
            if package['source_hash']!=expected_source_hash:raise SkillSyncError('本地技能版本变化，先重新审阅')
            if receipt.get('state') in ('intent','unknown','received'):
                return self._reconcile(name,package,receipt)
            row=self._catalog().get(name)
            if (row['bundle_sha256'] if row else None)!=expected_remote_hash:
                raise SkillSyncError('原生技能版本已变化，停止覆盖')
            if row and self._matches(row,package):return self._verified(name,row,package)
            if row and replace_existing is not True:
                raise SkillSyncError('同名技能内容不同；须审阅差异并明确选择更新原条目')
            stream=io.BytesIO()
            with zipfile.ZipFile(stream,'w',zipfile.ZIP_DEFLATED) as bundle:
                for path,body in sorted(package['files'].items()):
                    if Path(path).is_absolute() or '..' in Path(path).parts:raise SkillSyncError('包路径越界')
                    info=zipfile.ZipInfo(name+'/'+path,date_time=(2026,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
                    bundle.writestr(info,body)
            boundary='huayang-skill-'+uuid.uuid4().hex
            payload=('--'+boundary+'\r\nContent-Disposition: form-data; name="file"; filename="'+name+'.zip"\r\nContent-Type: application/zip\r\n\r\n').encode()+stream.getvalue()+('\r\n--'+boundary+'--\r\n').encode()
            intent={'state':'intent','name':name,'source_hash':package['source_hash'],
                    'previous_id':row['id'] if row else None,'previous_hash':expected_remote_hash}
            _save(self._path(name),intent)
            try:
                answer=self.client.request('/api/v1/skills/catalog',method='POST',raw_body=payload,content_type='multipart/form-data; boundary='+boundary)
                item=answer.get('data',{})
                if answer.get('success') is not True or item.get('name')!=name or not item.get('id'):
                    raise SkillSyncError('原生保存结果未确认')
                if row and row['id']!=item['id']:raise SkillSyncError('同名技能身份发生变化')
                intent.update(state='received',catalog_id=item['id']);_save(self._path(name),intent)
            except Exception as exc:
                from .native_user import NativeWriteNotSent
                if isinstance(exc,NativeWriteNotSent):
                    intent['state']='not_sent';_save(self._path(name),intent)
                    raise SkillSyncError('技能请求发送前已停止，修复原因后重新核版本') from None
                intent['state']='unknown';_save(self._path(name),intent)
                raise SkillSyncError('技能保存结果未明；先核原目录与文件，不重新上传') from None
            current=self._catalog().get(name)
            if not current:raise SkillSyncError('原生条目未出现，保留提交回执')
            return self._verified(name,current,package)
