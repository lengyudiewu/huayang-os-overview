"""Publish bounded, identified work records through the existing knowledge connection."""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from huayang_os.config import RuntimeConfig
from huayang_os.credentials import CredentialError
from huayang_os.knowledge import KnowledgeClient, KnowledgeError
from huayang_os.records import RecordStore, load_manifest


def main():
    parser = argparse.ArgumentParser(description="有来源、范围与稳定身份的工作记录；知识仍只保存在 WeKnora")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("preview", "publish", "update"):
        sub = commands.add_parser(command)
        sub.add_argument("manifest", type=Path)
        if command != "preview":
            sub.add_argument("--allow-model-cost", action="store_true",
                             help="仅在已批准预算内允许本批原生处理；不是金额计量器")
        if command == "update":
            sub.add_argument("--expected-updated-at", required=True)
    for command in ("check", "reconcile", "recover-not-sent"):
        sub = commands.add_parser(command)
        sub.add_argument("project")
        sub.add_argument("record_id")
        if command == "reconcile":
            sub.add_argument("--document-id", help="新增响应丢失时提供候选 ID，读取正文验证身份")
    args = parser.parse_args()
    try:
        runtime = RuntimeConfig.load(ROOT)
        client = KnowledgeClient(runtime.knowledge_config(), runtime.vault())
        records = RecordStore(client, runtime.work_root / "records")
        if args.command == "preview":
            result = records.preview(load_manifest(args.manifest))
        elif args.command == "publish":
            result = records.publish(load_manifest(args.manifest), allow_model_cost=args.allow_model_cost)
        elif args.command == "update":
            result = records.update(load_manifest(args.manifest), expected_updated_at=args.expected_updated_at,
                                    allow_model_cost=args.allow_model_cost)
        elif args.command == "reconcile":
            result = records.reconcile(args.project, args.record_id, args.document_id)
        elif args.command == "recover-not-sent":
            result = records.recover_not_sent(args.project, args.record_id)
        else:
            result = records.check(args.project, args.record_id)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (KnowledgeError, CredentialError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
    except (OSError, ValueError, TypeError, KeyError):
        print(json.dumps({"error": "记录清单、连接配置或提交回执无效；未自动重试"}, ensure_ascii=False), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
