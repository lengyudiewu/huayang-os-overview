"""Import a small, frozen note batch through the existing native client.

The receipt is only an operation/ID mapping; WeKnora remains authoritative.
No automatic update, deletion, or retry of an uncertain creation is supported.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from huayang_os.credentials import CredentialError
from huayang_os.config import RuntimeConfig
from huayang_os.knowledge import KnowledgeClient, KnowledgeError, identifier


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def batch_file(directory, relative):
    if not isinstance(relative, str) or Path(relative).is_absolute():
        raise KnowledgeError("批次文件须使用批次目录内的相对路径")
    path = (directory / relative).resolve()
    if not path.is_relative_to(directory.resolve()) or not path.is_file():
        raise KnowledgeError("批次文件不存在或越出批次目录")
    return path


def load_batch(path):
    raw = path.read_bytes()
    batch = json.loads(raw)
    if batch.get("schema_version") != 1 or not batch.get("target_knowledge_base_name"):
        raise KnowledgeError("批次版本或目标知识库名称无效")
    items, sources = batch.get("items", []), batch.get("sources", [])
    if not 1 <= len(items) <= 10 or not 1 <= len(sources) <= 10:
        raise KnowledgeError("小批承接每次只处理1–10篇摘录及其来源")
    source_ids = set()
    for source in sources:
        source_path = batch_file(path.parent, source["file"])
        if source_path.stat().st_size > 5 * 1024 * 1024:
            raise KnowledgeError("此入口的单份来源快照最多5MiB")
        content = source_path.read_bytes()
        if digest(content) != source["sha256"] or len(content) != source["bytes"]:
            raise KnowledgeError("来源快照已变化，请先重新核对批次")
        if source["id"] in source_ids:
            raise KnowledgeError("批次来源标识重复")
        source_ids.add(source["id"])
    seen = set()
    total_bytes = 0
    for item in items:
        asset = item["asset_id"]
        if not re.fullmatch(r"[a-z][a-z0-9-]{5,79}", asset) or asset in seen:
            raise KnowledgeError("资产标识无效或重复")
        seen.add(asset)
        note = batch_file(path.parent, item["file"])
        if note.stat().st_size > 65536:
            raise KnowledgeError("每篇摘录最多64KiB")
        content = note.read_bytes()
        text = content.decode("utf-8")
        if (digest(content) != item["sha256"] or len(content) != item["bytes"]
                or item["source_id"] not in source_ids
                or f"资产标识：{asset}\n" not in text
                or not item["title"].startswith(f"[{asset}] ")):
            raise KnowledgeError("摘录内容、来源、标题或版本指纹不匹配")
        KnowledgeClient._markdown(text, item["title"])
        total_bytes += len(content)
        item["content"] = text
    if total_bytes > 131072:
        raise KnowledgeError("本入口每批摘录合计最多128KiB")
    return batch, digest(raw)


def save_receipt(path, data):
    # A torn receipt must never silently become an empty receipt on resumption.
    staged = path.with_suffix(".next")
    with staged.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    staged.replace(path)


def import_batch(client, batch, batch_hash, kb_id, receipt_path, *, apply=False, allow_model_cost=False):
    kb_id = identifier(kb_id)
    libraries = client.libraries()["knowledge_bases"]
    if (len(libraries) != 1 or libraries[0]["id"] != kb_id
            or libraries[0]["name"] != batch["target_knowledge_base_name"]):
        raise KnowledgeError("连接必须明确限定本批目标业务库，不能写入验证库或其他库")
    receipt = {"manifest_sha256": batch_hash, "knowledge_base_id": kb_id, "items": {}}
    if receipt_path.exists():
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        if (receipt.get("manifest_sha256") != batch_hash or receipt.get("knowledge_base_id") != kb_id
                or not isinstance(receipt.get("items"), dict)):
            raise KnowledgeError("承接记录与批次或目标库不一致，未写入")
    documents = []
    for page in range(1, 21):
        rows = client.documents(kb_id, page=page, page_size=100)["documents"]
        documents.extend(rows)
        if len(rows) < 100:
            break
    else:
        raise KnowledgeError("文档列表超过本入口上限，未据不完整列表新增")
    results = []
    for item in batch["items"]:
        asset = item["asset_id"]
        saved = receipt["items"].get(asset, {})
        matches = [doc for doc in documents if doc.get("title", "").startswith(f"[{asset}] ")
                   or doc["id"] == saved.get("knowledge_id")]
        if len(matches) > 1:
            raise KnowledgeError("同一资产出现多个文档，请先处理重复，未继续新增")
        if matches:
            document_id = matches[0]["id"]
            if saved.get("knowledge_id") and saved["knowledge_id"] != document_id:
                raise KnowledgeError("已记录文档编号与当前匹配结果不同，未继续新增")
            # Reuse the client's scoped, version-checked source download.
            with tempfile.TemporaryDirectory(prefix="note-read-", dir=ROOT / ".build") as folder:
                exported = client.export_original(document_id, Path(folder) / "source.md")
            if exported["sha256"] != item["sha256"]:
                raise KnowledgeError("同一资产的当前正文已变化，未覆盖或重复新增")
            receipt["items"][asset] = {"knowledge_id": document_id, "sha256": item["sha256"], "state": "present"}
            if apply:
                save_receipt(receipt_path, receipt)
            results.append({"asset_id": asset, "action": "reused", "knowledge_id": document_id})
            continue
        if saved:
            raise KnowledgeError("已提交或已承接资产暂未找到，请先核结果；不会自动重新新增")
        if not apply:
            results.append({"asset_id": asset, "action": "would_add"})
            continue
        if allow_model_cost is not True:
            raise KnowledgeError("新增会产生模型处理，须在已有预算内明确允许")
        receipt["items"][asset] = {"sha256": item["sha256"], "state": "submitting"}
        save_receipt(receipt_path, receipt)
        result = client.add_document(kb_id, item["title"], item["content"], allow_model_cost=True)
        document_id = result["document"]["id"]
        receipt["items"][asset] = {"knowledge_id": document_id, "sha256": item["sha256"], "state": "submitted"}
        save_receipt(receipt_path, receipt)
        documents.append({"id": document_id, "title": item["title"]})
        results.append({"asset_id": asset, "action": "added", "knowledge_id": document_id})
    return {"knowledge_base_id": kb_id, "results": results,
            "note": "added仅表示接收成功；须用info核解析/摘要完成并读回。present不代表业务质量验收。"}


def main():
    parser = argparse.ArgumentParser(description="有来源、版本和重复保护的小批历史摘录承接")
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--check-only", action="store_true", help="只核本地来源与摘录，不访问服务")
    parser.add_argument("--knowledge-base-id")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--allow-model-cost", action="store_true")
    args = parser.parse_args()
    try:
        runtime = RuntimeConfig.load(ROOT)
        work = runtime.work_root
        path = args.manifest.resolve()
        if not path.is_relative_to((work / "collections").resolve()):
            raise KnowledgeError("承接批次须保存在本实例work/collections内")
        batch, fingerprint = load_batch(path)
        if args.check_only:
            if args.apply:
                raise KnowledgeError("本地检查不能同时提交")
            result = {"valid": True, "sources": len(batch["sources"]), "notes": len(batch["items"]),
                      "note_bytes": sum(row["bytes"] for row in batch["items"]), "model_calls": 0}
        else:
            if not args.knowledge_base_id:
                raise KnowledgeError("请明确本批业务库ID")
            client = KnowledgeClient(runtime.knowledge_config(), runtime.vault())
            lock = path.parent / ".import.lock"
            if args.apply:
                with lock.open("x", encoding="utf-8") as stream:
                    stream.write(fingerprint)
            try:
                result = import_batch(client, batch, fingerprint, args.knowledge_base_id, path.parent / "receipt.json",
                                      apply=args.apply, allow_model_cost=args.allow_model_cost)
            finally:
                if args.apply:
                    lock.unlink()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (KnowledgeError, CredentialError) as exc:
        message = str(exc)
    except (OSError, ValueError, KeyError, TypeError):
        message = "批次/承接记录不可读或不完整，或已有执行锁；未自动重新提交，请核对文件和先前结果"
    print(json.dumps({"error": message}, ensure_ascii=False), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
