"""Read actual target-owner receipts; no caller supplied effective boolean."""
import hashlib
import json
from pathlib import Path
import sqlite3
import re

from .flow_state import FlowError, fingerprint


class TargetNoLongerEffective(FlowError):
    """Known target drift ends this disposal judgment while retaining research."""


class ReadOnlyCliReceipts:
    """Container view of the host queue with explicit trusted repository mapping."""
    def __init__(self, directory, repository_projections):
        self.root = Path(directory)
        self.repository_projections = repository_projections

    def status(self, limit=500):
        from .cli_executor import read_status
        return read_status(self.root, limit=limit)['tasks']

    def active(self, limit=500):
        """Complete nonterminal inventory, independent of closed history size.

        Overflow or an unmapped owner stops cleanup; a bounded first page is
        never evidence that no active task needs a source.
        """
        if type(limit) is not int or not 1 <= limit <= 2000:
            raise FlowError('活动CLI依赖查询范围无效')
        database = self.root / 'queue.sqlite3'
        db = sqlite3.connect(database.resolve().as_uri()+'?mode=ro', uri=True, timeout=2)
        try:
            rows = db.execute("SELECT id,repo FROM tasks WHERE phase NOT IN "
                "('effective','rejected','failed','cancelled','conflict','unsupported_route') "
                "ORDER BY created_at,id LIMIT ?", (limit+1,)).fetchall()
        finally:
            db.close()
        if len(rows) > limit:
            raise FlowError('活动CLI依赖超出有界完整核对范围，不能清理')
        allowed = {value['host_repo'] for value in self.repository_projections.values()}
        if any(repo not in allowed for _,repo in rows):
            raise FlowError('活动CLI依赖包含未授权项目，不能声称核对完整')
        return [self.load(task_id) for task_id,_ in rows]

    def load(self, task_id):
        from .cli_executor import canonical, digest
        database = self.root / 'queue.sqlite3'
        db = sqlite3.connect(database.resolve().as_uri()+'?mode=ro', uri=True, timeout=2)
        db.row_factory = sqlite3.Row
        try:
            row = db.execute('SELECT * FROM tasks WHERE id=?', (task_id,)).fetchone()
        finally:
            db.close()
        if not row:
            raise FlowError('CLI原回执不存在')
        spec = json.loads(row['spec'])
        projection = self.repository_projections.get(spec['target_id'])
        if not projection or row['repo'] != projection['host_repo'] or digest(canonical(spec).encode()) != row['fingerprint']:
            raise FlowError('CLI回执目标映射或冻结规格指纹不符')
        return dict(row) | {'spec':spec, 'details':json.loads(row['details'])}


class TrustedTargets:
    def __init__(self, flow, *, skill_sync=None, queue=None, agents_paths=None, repository_roots=None):
        self.flow, self.skill_sync, self.queue = flow, skill_sync, queue
        self.agents_paths = agents_paths or {}
        self.repository_roots = repository_roots or {}

    def resolve(self, target):
        if not isinstance(target, dict):
            raise FlowError('吸收目标须有稳定身份及现有生效回执')
        kind = target.get('kind')
        if kind == 'knowledge' and set(target) == {'kind', 'document_id'}:
            from .flow import metadata
            from .published_units import PublishedUnits
            did = target['document_id']
            info = self.flow.client.document_info(did)
            allowed = getattr(self.flow.client, 'default_search_kb_ids', self.flow.client.kb_ids)
            if info.get('knowledge_base_id') not in allowed:
                raise FlowError('工作知识目标不属于当前明确工作读取范围')
            original = self.flow.client.read_original(did)
            record = metadata(original['content'])
            identity = self.flow.records._key(record['project'], record['record_id'])
            content_hash = fingerprint(original['content'])
            with self.flow.state.db() as db:
                receipt = db.execute('SELECT * FROM identities WHERE identity=?', (identity,)).fetchone()
                blocked = PublishedUnits._consumption_block(db, record['project'], record['record_id'], did,
                    content_hash=content_hash, version=original['updated_at'], knowledge_base_id=original['knowledge_base_id'])
                from .knowledge_migration import active_move
                migrating = active_move(db, identity)
                withdrawn = db.execute('SELECT 1 FROM meta WHERE key=?',
                    ('method-block:'+did+':'+content_hash,)).fetchone()
                verified = any(json.loads(row[0]).get('document_id') == did
                    and json.loads(row[0]).get('content_hash') == content_hash
                    and json.loads(row[0]).get('version') == original['updated_at']
                    for row in db.execute("SELECT result FROM proposals WHERE state='verified'"))
            if (record['status'] != 'adopted' or info.get('parse_status') != 'completed'
                    or info['updated_at'] != original['updated_at'] or not receipt or not verified or blocked or migrating or withdrawn
                    or original['knowledge_base_id'] != info['knowledge_base_id']
                    or receipt['status'] != 'adopted' or receipt['document'] != did
                    or receipt['kb'] != original['knowledge_base_id']
                    or receipt['version'] != original['updated_at'] or receipt['content_hash'] != content_hash):
                raise FlowError('工作知识目标缺少当前verified采用回执或已停用')
            from .source_archive import verify_sources
            verify_sources(self.flow.client, record.get('source_documents', []), original['knowledge_base_id'],
                           check_bytes=False, flow=self.flow, consumer=did, validate_target=False)
            return {'identity':identity, 'version':original['updated_at'], 'content_hash':content_hash, 'kind':kind}
        if kind in ('skill', 'agents') and set(target) == {'kind', 'name'} and self.skill_sync:
            name = target['name']
            package = self.skill_sync._package(name)
            receipt = self.skill_sync._receipt(name)
            native = self.skill_sync._catalog().get(name)
            if (receipt.get('state') != 'verified' or receipt.get('source_hash') != package['source_hash']
                    or not native or native['id'] != receipt.get('catalog_id')
                    or native['bundle_sha256'] != receipt.get('remote_hash')
                    or not self.skill_sync._matches(native, package)):
                if receipt.get('state') == 'verified' and receipt.get('source_hash') != package['source_hash']:
                    raise TargetNoLongerEffective('target_revision_changed')
                raise FlowError('技能目标缺少当前同字节原生核读回执')
            if kind == 'agents':
                from .cli_cleanup import plain, sha
                active = self.agents_paths.get(name)
                if not active or package['files'].get('references/AGENTS.md') != plain(active).read_bytes():
                    raise FlowError('AGENTS活动入口与已核原生规则快照不符')
            return {'kind':kind, 'identity':kind+':'+name, 'version':receipt['remote_hash'], 'content_hash':package['source_hash']}
        if kind == 'code' and set(target) in ({'kind', 'target_id', 'path'},
                {'kind', 'target_id', 'path', 'task_id', 'content_hash'}) and self.queue:
            pinned = 'task_id' in target
            if pinned and (not isinstance(target['task_id'],str) or not 1 <= len(target['task_id']) <= 200
                    or not isinstance(target['content_hash'],str) or not re.fullmatch('[a-f0-9]{64}',target['content_hash'])):
                raise FlowError('代码目标的原任务或采用指纹无效')
            from .cli_cleanup import plain, sha
            candidates = [r for r in self.queue.status(limit=500) if r['target_id'] == target['target_id']]
            for row in candidates:
                task = self.queue.load(row['id'])
                if target['path'] not in task['spec']['allowed_paths']:
                    continue
                if pinned and task['id'] != target['task_id']:
                    raise TargetNoLongerEffective('target_replaced_by_another_task')
                if (task['phase'] != 'effective' or task['details'].get('activation_verified') is not True
                        or task['details'].get('checked') is not True or task['details'].get('reviewed') is not True):
                    raise FlowError('代码目标最新任务尚未实际生效或已停用')
                adoption = task['details'].get('adoption', {})
                adopted_file = adoption.get('files', {}).get(target['path'])
                expected = adopted_file.get('after') if isinstance(adopted_file, dict) else adopted_file
                if not expected and task['spec']['route'] == 'defect' and adoption.get('phase') == 'adopted':
                    from .improvements import _git, _relative
                    path = _relative(target['path'])
                    commit = adoption.get('commit')
                    if not isinstance(commit, str) or len(commit) != 40 or any(c not in 'abcdef0123456789' for c in commit):
                        raise FlowError('代码目标缺少精确Git采用版本')
                    repo = self.repository_roots.get(target['target_id'], task['repo'])
                    expected = hashlib.sha256(_git(repo, 'show', commit+':'+path)).hexdigest()
                if not expected:
                    raise FlowError('代码目标无精确采用文件回执')
                if pinned and expected != target['content_hash']:
                    raise FlowError('代码目标原任务采用指纹发生变化')
                root = plain(self.repository_roots.get(target['target_id'], task['repo']))
                path = plain(root / target['path'])
                if root not in path.parents or sha(path) != expected:
                    raise TargetNoLongerEffective('target_revision_changed')
                return {'kind':kind, 'identity':'code:'+target['target_id']+':'+target['path'],
                        'version':task['id'], 'content_hash':expected}
            raise FlowError('代码目标未找到现有生效任务回执')
        raise FlowError('目标类型或可信回执读取器尚未配置')
