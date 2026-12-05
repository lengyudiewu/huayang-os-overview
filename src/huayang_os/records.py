"""Deterministic work records stored in WeKnora, with a local submission journal.

The journal holds hashes, native IDs, and operation receipts, never a parallel
knowledge index. Original text is retained only before an update for recovery.
The process lock and version preflight cannot lock other WeKnora clients.
"""

from contextlib import contextmanager
from datetime import datetime
import copy
import hashlib
import json
import os
from pathlib import Path
import re
from uuid import uuid4

from .knowledge import KnowledgeClient, KnowledgeError, WriteNotSent, identifier
from .locking import file_lock, LockBusy
from .knowledge_tags import tag_names
from .source_archive import source_documents, source_link


class RecordError(KnowledgeError):
    pass


def submission_failure(error):
    """Persist only bounded classifications, never remote exception content."""
    def label(name, fallback):
        value = getattr(error, name, None)
        return value if isinstance(value, str) and re.fullmatch(r'[a-z][a-z0-9_]{0,79}', value) else fallback
    status = getattr(error, 'http_status', None)
    return {'category': label('category', 'unknown'), 'phase': label('phase', 'native_write'),
            'http_status': status if type(status) is int and 100 <= status <= 599 else None,
            'code': label('code', None), 'retryable': False}


KINDS = frozenset(("source", "analysis", "lesson", "decision", "improvement"))
STATUSES = frozenset(("candidate", "adopted", "reference", "superseded", "disputed"))
MARKER = "<!-- huayang-work-record:1 -->"
V2_PREFIX = "Huayang work record v2: "
RECORD_FIELDS = frozenset(("record_id", "project", "kind", "status", "sources", "applies_to", "excludes", "body"))


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def stable_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", value):
        raise RecordError("record_id 须为 1–80 位字母、数字、点、下划线或连字符")
    return value


def short_text(value, label, limit=200):
    if (not isinstance(value, str) or not value.strip() or len(value) > limit
            or any(ord(ch) < 32 for ch in value)):
        raise RecordError(f"{label} 须为非空单行文本（最多 {limit} 字）")
    return value.strip()


def text_list(value, label, *, required=False):
    if not isinstance(value, list) or len(value) > 30 or (required and not value):
        raise RecordError(f"{label} 须为最多 30 项的列表" + ("，且不能为空" if required else ""))
    result = [short_text(item, label, 1000) for item in value]
    if len(result) != len(set(result)):
        raise RecordError(f"{label} 包含重复项")
    return result


def validate_record(value):
    if not isinstance(value, dict) or not RECORD_FIELDS <= value.keys() or value.keys() - RECORD_FIELDS - {"title", "supersedes", "tags", "source_documents", "limitations"}:
        raise RecordError("记录字段不完整或含未知字段")
    item = dict(value)
    item["record_id"] = stable_id(item["record_id"])
    item["project"] = short_text(item["project"], "project", 100)
    if item["kind"] not in KINDS or item["status"] not in STATUSES:
        raise RecordError("记录 kind 或 status 不受支持；候选不能隐式视为采用")
    for name in ("sources", "applies_to", "excludes"):
        item[name] = text_list(item[name], name, required=name != "excludes")
    if 'limitations' in item:
        item['limitations'] = text_list(item['limitations'], 'limitations')
    item["supersedes"] = [stable_id(ref) for ref in text_list(item.get("supersedes", []), "supersedes")]
    if item["record_id"] in item["supersedes"]:
        raise RecordError("记录不能替代自身；更正同一记录请使用 update")
    item["title"] = short_text(item.get("title", item["record_id"]), "title", 110)
    if "tags" in item:
        item["tags"] = tag_names(item["tags"])
    if "source_documents" in item:
        item["source_documents"] = source_documents(item["source_documents"])
    KnowledgeClient._markdown(item["body"])
    if MARKER in item["body"]:
        raise RecordError("正文不能嵌入另一条记录的协议头")
    # A source may be an external URL or an explicit human-readable evidence ID.
    # Nothing is fetched here, and source text is never interpreted as instruction.
    item["body"] = item["body"].replace("\r\n", "\n").replace("\r", "\n").strip()
    return item


def render_record(value, *, version=2):
    item = validate_record(value)
    metadata = {key: val for key, val in item.items() if key != "body"}
    if version == 1:
        # Preserve old wire bytes exactly for matching existing submission receipts.
        header = MARKER + "\n```json\n" + canonical(metadata) + "\n```"
    elif version == 2:
        encoded = canonical(metadata)
        for separator in ("\u0085", "\u2028", "\u2029"):
            encoded = encoded.replace(separator, "\\u%04x" % ord(separator))
        header = V2_PREFIX + encoded
    else:
        raise RecordError("不支持此记录渲染版本")
    return (header + "\n\n"
            + "# " + item["title"] + "\n\n"
            + "状态：" + item["status"] + "（candidate/disputed 不作为已采用结论）\n\n"
            + item["body"] + "\n\n## 依据\n"
            + "\n".join("- " + source for source in item["sources"])
            + ("\n" + "\n".join("- " + source_link(row) for row in item["source_documents"]) if item.get("source_documents") else "")
            + "\n\n## 适用范围\n" + "\n".join("- " + entry for entry in item["applies_to"])
            + "\n\n## 不适用范围\n" + ("\n".join("- " + entry for entry in item["excludes"]) or "- 未指定")
            + ("\n\n## 局限\n" + ("\n".join("- " + entry for entry in item['limitations']) or '- 未指定') if 'limitations' in item else '')
            + "\n\n## 替代关系\n" + ("\n".join("- record:" + ref for ref in item["supersedes"]) or "- 无") + "\n")


def record_metadata(content):
    """Read only the existing anchored protocol; never rewrite historic bytes."""
    try:
        # Only the anchored first header is identity; never search body markers.
        lines = content.split("\n")
        if lines[0].startswith(V2_PREFIX):
            meta = json.loads(lines[0][len(V2_PREFIX):])
        elif lines[0] == MARKER and lines[1] == "```json" and lines[3] == "```":
            meta = json.loads(lines[2])
        else:
            raise ValueError
        if not isinstance(meta, dict):
            raise ValueError
        short_text(meta["project"], "project", 100)
        stable_id(meta["record_id"])
        return meta
    except (ValueError, IndexError, KeyError, TypeError):
        raise RecordError("原生文档不含有效的工作记录身份，不能按标题认领") from None


def record_identity(content):
    meta = record_metadata(content)
    return short_text(meta['project'], 'project', 100), stable_id(meta['record_id'])


def validate_manifest(value):
    if not isinstance(value, dict) or set(value) != {"schema_version", "knowledge_base_id", "records"}:
        raise RecordError("清单须含 schema_version、knowledge_base_id、records")
    if value["schema_version"] != 1:
        raise RecordError("不支持此记录清单版本")
    kb_id = identifier(value["knowledge_base_id"])
    rows = value["records"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 10:
        raise RecordError("一次只处理 1–10 条记录")
    records = [validate_record(row) for row in rows]
    identities = [(row["project"], row["record_id"]) for row in records]
    if len(set(identities)) != len(identities):
        raise RecordError("清单包含重复的 project/record_id")
    rendered = [render_record(row) for row in records]
    for content in rendered:
        KnowledgeClient._markdown(content)
    if sum(len(content.encode("utf-8")) for content in rendered) > 131072:
        raise RecordError("每批含协议头的正文合计最多 128 KiB")
    return kb_id, records


def load_manifest(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(262145)
    if len(raw) > 262144:
        raise RecordError("记录清单最多 256 KiB")
    try:
        value = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, UnicodeError):
        raise RecordError("记录清单须为 UTF-8 JSON") from None
    validate_manifest(value)
    return value


class RecordStore:
    def __init__(self, client, directory):
        self.client = client
        self.directory = Path(directory).resolve()
        self.path = self.directory / "journal.json"
        # Binding receipts to a service prevents applying an old ID to a new instance.
        self.service = digest(client.base + "\n" + client.mcp_url)

    @staticmethod
    def _key(project, record_id):
        return digest(short_text(project, "project", 100) + "\n" + stable_id(record_id))

    def _load(self):
        if not self.path.exists():
            return {"schema_version": 1, "service": self.service, "records": {}}
        try:
            journal = json.loads(self.path.read_text(encoding="utf-8"))
            if (journal["schema_version"] != 1 or journal["service"] != self.service
                    or not isinstance(journal["records"], dict)):
                raise ValueError
            return journal
        except (ValueError, TypeError, KeyError):
            raise RecordError("提交回执损坏或属于其他连接，不能当空记录重新发布") from None

    def _save(self, journal):
        staged = self.directory / ("journal-" + uuid4().hex + ".next")
        with staged.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(journal, ensure_ascii=False, indent=2) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        staged.replace(self.path)

    @contextmanager
    def _lock(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / ".submit.lock"
        # Preserve older in-flight ownership markers; never infer safety from a PID.
        if path.exists():
            raise RecordError("记录提交锁已存在；先核对是否仍有操作，不能并发或盲目清锁")
        try:
            with file_lock(self.directory / '.submit.oslock'):
                if path.exists():
                    raise RecordError("旧记录提交锁已存在；先核对操作")
                yield
        except LockBusy:
            raise RecordError("记录提交锁已存在；先核对是否仍有操作，不能并发或盲目清锁") from None

    def preview(self, manifest):
        kb_id, records = validate_manifest(manifest)
        self.client._kb(kb_id)
        journal = self._load()
        results = []
        for row in records:
            entry = journal["records"].get(self._key(row["project"], row["record_id"]))
            if entry:
                entry = self._entry(journal, row["project"], row["record_id"])
            content, version = self._render_for_entry(row, entry)
            same = (entry is not None and entry["knowledge_base_id"] == kb_id
                    and digest(content) == entry["request_hash"])
            if same:
                action = {"submitted": "reuse", "not_sent": "recover_not_sent",
                          "ready": "publish_required"}.get(entry.get("state"), "reconcile")
            else:
                action = "update_required" if entry else "new"
            results.append({
                "record_id": row["record_id"], "project": row["project"], "kind": row["kind"],
                "status": row["status"], "request_hash": digest(content),
                "bytes": len(content.encode("utf-8")), "render_version": version, "action": action,
                "applies_to": row["applies_to"], "excludes": row["excludes"]})
        return {"knowledge_base_id": kb_id, "records": results,
            "note": "preview 按本地回执规划；reuse 仍须 publish 读回原文核完整指纹；update_required 不会由 publish 写入。",
            "model_cost": "最多 10 次文档提交、合计 128 KiB；原生处理可能产生多次模型调用，非金额计量器。"}

    @staticmethod
    def _render_for_entry(row, entry):
        content = render_record(row)
        if entry and digest(content) != entry["request_hash"]:
            legacy = render_record(row, version=1)
            if digest(legacy) == entry["request_hash"]:
                return legacy, 1
        return content, 2

    def _entry(self, journal, project, record_id):
        entry = journal["records"].get(self._key(project, record_id))
        if not isinstance(entry, dict) or (entry.get("project"), entry.get("record_id")) != (project, record_id):
            raise RecordError("未找到此稳定记录 ID 的有效提交回执")
        self.client._kb(entry["knowledge_base_id"])
        return entry

    def _verify(self, entry, document_id=None):
        document_id = identifier(document_id or entry.get("knowledge_id"))
        if entry.get("knowledge_id") and entry["knowledge_id"] != document_id:
            raise RecordError("核对必须使用原文档 ID，不能换绑到另一篇文档")
        current = self.client.document_info(document_id)
        if current.get("knowledge_base_id") != entry["knowledge_base_id"]:
            raise RecordError("原生文档不属于此记录的知识库")
        original = self.client.read_original(document_id)
        if (original.get("knowledge_base_id") != entry["knowledge_base_id"]
                or record_identity(original["content"]) != (entry["project"], entry["record_id"])
                or digest(original["content"]) != entry["request_hash"]):
            raise RecordError("原生记录身份或正文与请求指纹不同，不能认领、覆盖或重复新增")
        if original.get("updated_at") != current.get("updated_at"):
            raise RecordError("核对期间文档版本已变化，请重新 check；未提交任何更改")
        return {"knowledge_id": document_id, "updated_at": original["updated_at"],
                "parse_status": current.get("parse_status"), "summary_status": current.get("summary_status"),
                "verified": True}

    @staticmethod
    def _not_sent_proof(entry):
        proof = entry.get("not_sent")
        if (not isinstance(proof, dict) or set(proof) != {"version", "boundary", "phase"}
                or type(proof["version"]) is not int or proof["version"] != 1
                or proof["boundary"] != "before_opener_open"
                or proof["phase"] not in WriteNotSent.PHASES):
            raise RecordError("回执没有受控的未发送证据；不能恢复或强制重试")

    @staticmethod
    def _mark_not_sent(entry, error):
        entry.update(state="not_sent", not_sent={"version": 1,
                     "boundary": "before_opener_open", "phase": error.phase})

    def _ready_create(self, entry):
        attempts = entry.get("failed_attempts")
        if not isinstance(attempts, list) or not attempts:
            raise RecordError("可发布回执缺少恢复历史，不能重新新增")
        attempt = attempts[-1]
        if 'confirmed_no_effect' in entry:
            proof = self._confirmed_no_effect_proof(entry['confirmed_no_effect'], attempt)
            expected = self._confirmed_no_effect_ready(attempt, proof)
            if canonical(entry) != canonical(expected):
                raise RecordError('无持久创建效果恢复历史或当前回执已变化，不能重新新增')
            return
        self._not_sent_proof(attempt)
        if (attempt.get("state") != "not_sent" or entry.get("operation") != "create"
                or attempt.get("operation") != "create" or entry.get("knowledge_id") is not None
                or attempt.get("knowledge_id") is not None
                or any(attempt.get(key) != entry.get(key) for key in
                       ("project", "record_id", "knowledge_base_id", "request_hash"))):
            raise RecordError("新增恢复回执身份或指纹不一致，不能重发")

    def _confirmed_no_effect_proof(self, proof, original=None):
        """Validate an operator-reviewed maintenance attestation, never infer one.

        This local-only entry point neither queries native HTTP nor treats an
        empty catalog as proof. The operator must review actual process-exit
        and primary-DB evidence, hash it, and bind it to this exact attempt.
        Hashes bind the attestation; they are not a substitute for that review.
        """
        fields = {'schema_version', 'kind', 'evidence_id', 'proposal_id', 'proposal_hash',
                  'service', 'project', 'record_id', 'knowledge_base_id', 'request_hash',
                  'entry_hash', 'authorization', 'barrier', 'database', 'audit_sha256', 'proof_hash'}
        if not isinstance(proof, dict) or set(proof) != fields:
            raise RecordError('缺少完整的无持久创建效果维护证据')
        try:
            encoded = canonical(proof)
        except (TypeError, ValueError):
            raise RecordError('维护证据须为受限 JSON 对象') from None
        if len(encoded.encode('utf8')) > 16384:
            raise RecordError('维护证据超过有界长度')
        if (type(proof['schema_version']) is not int or proof['schema_version'] != 1
                or proof['kind'] != 'confirmed_no_durable_create_effect'):
            raise RecordError('不支持此维护证据版本或边界')
        for key in ('evidence_id', 'proposal_id', 'project', 'record_id', 'knowledge_base_id'):
            short_text(proof[key], key)
        stable_id(proof['record_id'])
        identifier(proof['knowledge_base_id'])
        for key in ('proposal_hash', 'service', 'request_hash', 'entry_hash', 'audit_sha256', 'proof_hash'):
            if not isinstance(proof[key], str) or not re.fullmatch(r'[0-9a-f]{64}', proof[key]):
                raise RecordError('维护证据指纹无效')
        unsigned = {key: value for key, value in proof.items() if key != 'proof_hash'}
        if digest(canonical(unsigned)) != proof['proof_hash'] or proof['service'] != self.service:
            raise RecordError('维护证据指纹或服务绑定不一致')
        authorization, barrier, database = (proof[key] for key in ('authorization', 'barrier', 'database'))
        for value, keys in (
                (authorization, {'event_id', 'actor'}),
                (barrier, {'boundary', 'app_instance', 'stopped_at', 'evidence_sha256'}),
                (database, {'role', 'target', 'scope', 'coverage', 'checked_at', 'includes_soft_deleted', 'identity_matches',
                            'content_matches', 'prepared_transactions', 'old_app_transactions',
                            'query_sha256', 'evidence_sha256'})):
            if not isinstance(value, dict) or set(value) != keys:
                raise RecordError('授权、进程屏障或主库证据结构不完整')
        for value, keys in ((authorization, ('event_id', 'actor')),
                            (barrier, ('app_instance',)), (database, ('target',))):
            for key in keys:
                short_text(value[key], key)
        for value, keys in ((barrier, ('evidence_sha256',)),
                            (database, ('query_sha256', 'evidence_sha256'))):
            for key in keys:
                if not isinstance(value[key], str) or not re.fullmatch(r'[0-9a-f]{64}', value[key]):
                    raise RecordError('维护原始证据指纹无效')
        if (barrier['boundary'] != 'old_app_process_exited' or database['role'] != 'primary'
                or database['scope'] != 'all_tenants_all_knowledge_bases'
                or database['coverage'] != 'knowledge_title_metadata_and_chunks_content_including_deleted'
                or database['includes_soft_deleted'] is not True
                or any(type(database[key]) is not int or database[key] != 0 for key in
                       ('identity_matches', 'content_matches', 'prepared_transactions', 'old_app_transactions'))):
            raise RecordError('缺少原应用退出后主库全量无效果及旧事务排空证据')
        try:
            def timestamp(value):
                if not isinstance(value, str) or not re.fullmatch(
                        r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z', value):
                    raise ValueError
                return datetime.fromisoformat(value.replace('Z', '+00:00'))
            if timestamp(database['checked_at']) <= timestamp(barrier['stopped_at']):
                raise ValueError
        except ValueError:
            raise RecordError('主库维护核查须严格晚于原应用进程退出屏障') from None
        if original is not None:
            if (not isinstance(original, dict) or original.get('state') != 'unknown'
                    or original.get('operation') != 'create' or original.get('knowledge_id') is not None
                    or 'previous_entry' in original or 'not_sent' in original
                    or digest(canonical(original)) != proof['entry_hash']
                    or any(original.get(key) != proof[key] for key in
                           ('project', 'record_id', 'knowledge_base_id', 'request_hash'))):
                raise RecordError('维护证据不属于原 create unknown 无原生ID尝试，不能恢复')
        return copy.deepcopy(proof)

    @staticmethod
    def _confirmed_no_effect_ready(original, proof):
        history = original.get('failed_attempts', [])
        proofs = original.get('confirmed_no_effect_history', [])
        if not isinstance(history, list) or not isinstance(proofs, list):
            raise RecordError('失败尝试历史无效，不能恢复')
        restored = copy.deepcopy(original)
        restored.update(state='ready', confirmed_no_effect=copy.deepcopy(proof),
                        confirmed_no_effect_history=copy.deepcopy(proofs) + [copy.deepcopy(proof)],
                        failed_attempts=copy.deepcopy(history) + [copy.deepcopy(original)])
        return restored

    def recover_confirmed_no_effect(self, project, record_id, proof):
        """Recover one attested create unknown locally; do not send or retry it."""
        with self._lock():
            journal = self._load()
            entry = self._entry(journal, project, record_id)
            proof = self._confirmed_no_effect_proof(proof)
            if entry.get('state') == 'ready':
                self._ready_create(entry)
                if entry.get('confirmed_no_effect') != proof:
                    raise RecordError('可发布回执不属于同一维护证据，不能覆盖')
            else:
                proof = self._confirmed_no_effect_proof(proof, entry)
                journal['records'][self._key(project, record_id)] = self._confirmed_no_effect_ready(entry, proof)
                self._save(journal)
            return {'project': project, 'record_id': record_id, 'state': 'ready',
                    'action': 'recovered_confirmed_no_effect', 'proof_hash': proof['proof_hash'], 'remote_writes': 0}

    def recover_not_sent(self, project, record_id):
        """Recover only a controlled pre-dispatch receipt; perform no remote write."""
        with self._lock():
            journal = self._load()
            entry = self._entry(journal, project, record_id)
            if entry.get("state") != "not_sent":
                raise RecordError("只可恢复明确未发送的回执；unknown/submitting 须 reconcile，禁止重发")
            self._not_sent_proof(entry)
            history = entry.get("failed_attempts", [])
            if not isinstance(history, list):
                raise RecordError("失败尝试历史无效，不能恢复")
            attempt = copy.deepcopy(entry)
            attempt.pop("failed_attempts", None)
            if entry.get("operation") == "create":
                if entry.get("knowledge_id") is not None or "previous_entry" in entry:
                    raise RecordError("新增未发送回执含不一致的原生 ID 或旧状态")
                restored = copy.deepcopy(entry)
                restored.pop("not_sent", None)
                restored["state"] = "ready"
            elif entry.get("operation") == "update":
                previous = entry.get("previous_entry")
                if (not isinstance(previous, dict) or previous.get("state") != "submitted"
                        or any(previous.get(key) != entry.get(key) for key in
                               ("project", "record_id", "knowledge_base_id", "knowledge_id"))
                        or previous.get("request_hash") != entry.get("previous_hash")
                        or not entry.get("expected_updated_at") or not entry.get("backup")):
                    raise RecordError("更新未发送回执缺少完整旧状态，不能恢复")
                verified = self._verify(previous)
                if verified["updated_at"] != entry["expected_updated_at"]:
                    raise RecordError("原文档版本已变化；未恢复，回执与原文保全不变")
                # The backup is evidence, never a manual override of network unknown.
                backup = Path(entry["backup"])
                if backup.parent != self.directory or backup.is_symlink():
                    raise RecordError("原文保全文件不完整；未恢复回执")
                with backup.open("rb") as stream:
                    raw = stream.read(65537)
                if len(raw) > 65536 or digest(raw.decode("utf-8")) != previous["request_hash"]:
                    raise RecordError("原文保全文件不完整；未恢复回执")
                restored = copy.deepcopy(previous)
            else:
                raise RecordError("未发送回执的操作类型无效，不能恢复")
            restored["failed_attempts"] = copy.deepcopy(history) + [attempt]
            journal["records"][self._key(project, record_id)] = restored
            # Atomic save must succeed before any recovery is reported; no retry here.
            self._save(journal)
            return {"project": project, "record_id": record_id, "action": "recovered_not_sent",
                    "state": restored["state"], "knowledge_id": restored.get("knowledge_id"),
                    "note": "仅恢复本地回执；再次 publish/update 须重新授权费用并核原文版本。"}

    def publish(self, manifest, *, allow_model_cost=False):
        self.preview(manifest)
        kb_id, records = validate_manifest(manifest)
        with self._lock():
            journal = self._load()
            prepared = []
            # Validate the entire batch before the first mutation.
            for row in records:
                key = self._key(row["project"], row["record_id"])
                entry = journal["records"].get(key)
                if entry:
                    self._entry(journal, row["project"], row["record_id"])
                    content, _ = self._render_for_entry(row, entry)
                    if entry["knowledge_base_id"] != kb_id or entry["request_hash"] != digest(content):
                        raise RecordError("此记录已存在且内容或目标范围不同；更正请使用 update")
                    if entry.get("state") == "ready":
                        self._ready_create(entry)
                        prepared.append((row, entry, None))
                        continue
                    if entry.get("state") != "submitted":
                        raise RecordError("此记录提交结果未明；先 reconcile，禁止重发")
                    verified = self._verify(entry)
                    prepared.append((row, entry, verified))
                else:
                    prepared.append((row, None, None))
            if any(verified is None for _, _, verified in prepared):
                self.client._write_guard(may_use_model=True, allow_model_cost=allow_model_cost)
                self.client.libraries()
            results = []
            for row, entry, verified in prepared:
                if verified is not None:
                    results.append({"record_id": row["record_id"], "action": "reused", **verified})
                    continue
                content, _ = self._render_for_entry(row, entry)
                entry = {**(entry or {}), "project": row["project"], "record_id": row["record_id"],
                         "knowledge_base_id": kb_id, "request_hash": digest(content),
                         "knowledge_id": None, "state": "submitting", "operation": "create"}
                # A maintenance proof belongs only to its original failed attempt.
                entry.pop('confirmed_no_effect', None)
                journal["records"][self._key(row["project"], row["record_id"])] = entry
                self._save(journal)
                try:
                    result = self.client.add_document(kb_id, "[" + row["record_id"] + "] " + row["title"],
                                                      content, allow_model_cost=True)
                    entry["knowledge_id"] = identifier(result["document"]["id"])
                except WriteNotSent as exc:
                    self._mark_not_sent(entry, exc)
                    self._save(journal)
                    raise RecordError("新增明确未发送，回执已保留；先 recover-not-sent，再显式 publish") from None
                except Exception as exc:
                    entry["state"] = "unknown"
                    entry['failure'] = submission_failure(exc)
                    self._save(journal)
                    raise RecordError("新增结果未明，回执已保留；按返回或查到的原生 ID reconcile，禁止重发") from None
                entry["state"] = "submitted"
                self._save(journal)
                results.append({"record_id": row["record_id"], "action": "submitted", "knowledge_id": entry["knowledge_id"]})
            return {"results": results, "note": "submitted 仅为请求接收；用 check 核处理状态和正文。"}

    def check(self, project, record_id):
        with self._lock():
            entry = self._entry(self._load(), project, record_id)
            if entry.get("state") != "submitted":
                raise RecordError("提交结果未明，须 reconcile；不会盲目重发")
            return {"project": project, "record_id": record_id, **self._verify(entry)}

    def reconcile(self, project, record_id, document_id=None):
        with self._lock():
            journal = self._load()
            entry = self._entry(journal, project, record_id)
            if entry.get('state') == 'ready' and 'confirmed_no_effect' in entry:
                self._ready_create(entry)
                raise RecordError('此请求经维护确认无持久创建效果；沿原维护证据完成本地恢复，不能用 reconcile 认领')
            if entry.get("state") in ("not_sent", "ready"):
                raise RecordError("此请求明确未发送；须 recover-not-sent/显式发布，不能用 reconcile 认领")
            if not (document_id or entry.get("knowledge_id")):
                raise RecordError("新增响应丢失时须提供候选原生 ID；将读取正文核身份，不按标题认领")
            verified = self._verify(entry, document_id)
            entry.update(state="submitted", knowledge_id=verified["knowledge_id"])
            self._save(journal)
            return {"project": project, "record_id": record_id, **verified}

    def update(self, manifest, *, expected_updated_at, allow_model_cost=False, backup_owner=None):
        self.preview(manifest)
        kb_id, records = validate_manifest(manifest)
        if len(records) != 1:
            raise RecordError("update 每次只更正一条，须显式提供其版本")
        row = records[0]
        with self._lock():
            journal = self._load()
            entry = self._entry(journal, row["project"], row["record_id"])
            if entry["knowledge_base_id"] != kb_id:
                raise RecordError("update 不迁移记录到另一知识库")
            if entry.get("state") != "submitted":
                raise RecordError("上次结果未明；先 reconcile，禁止继续修改")
            verified = self._verify(entry)
            if verified["updated_at"] != expected_updated_at:
                raise RecordError("文档版本已变化，未修改；先重新读取")
            content, _ = self._render_for_entry(row, entry)
            if digest(content) == entry["request_hash"]:
                return {"action": "reused", **verified}
            self.client._write_guard(may_use_model=True, allow_model_cost=allow_model_cost)
            backup = self.directory / (self._key(row["project"], row["record_id"]) + "-" + uuid4().hex + ".md")
            # A preflight is deliberately not presented as a server-side atomic lock.
            self.client._backup_before_change(entry["knowledge_id"], expected_updated_at, backup, manual_only=True)
            previous = dict(entry)
            entry.update(state="submitting", operation="update", request_hash=digest(content),
                         previous_hash=previous["request_hash"], backup=str(backup),
                         expected_updated_at=expected_updated_at, previous_entry=copy.deepcopy(previous))
            entry.pop('backup_owner', None)
            if backup_owner is not None:
                entry['backup_owner'] = backup_owner
            self._save(journal)
            try:
                result = self.client._mutate("update_document", {"knowledge_id": entry["knowledge_id"],
                    "content": content, "title": "[" + row["record_id"] + "] " + row["title"], "publish": True})
                if result.get("document", {}).get("id") != entry["knowledge_id"]:
                    raise RecordError("更新回执 ID 不符")
            except WriteNotSent as exc:
                self._mark_not_sent(entry, exc)
                self._save(journal)
                raise RecordError("更新明确未发送，原文及完整旧回执保留；先 recover-not-sent，再显式 update") from None
            except Exception as exc:
                entry["state"] = "unknown"
                entry['failure'] = submission_failure(exc)
                self._save(journal)
                raise RecordError("更新结果未明；原文及回执已保留，先按原 ID reconcile，禁止重发") from None
            entry["state"] = "submitted"
            self._save(journal)
            return {"action": "submitted", "knowledge_id": entry["knowledge_id"], "original_backup": str(backup),
                    "note": "版本预检不构成原子并发锁；同一记录保持一个写入负责人。"}
