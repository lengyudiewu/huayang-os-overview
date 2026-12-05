"""Conversation entry point for scoped native WeKnora access."""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from huayang_os.credentials import CredentialError
from huayang_os.config import RuntimeConfig
from huayang_os.flow_state import FlowError
from huayang_os.knowledge import KnowledgeClient, KnowledgeError
from huayang_os.locking import LockBusy


def main():
    parser = argparse.ArgumentParser(description="通过原生 WeKnora 接口读写指定知识库；检索核索引，变更前保全原文")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status")
    commands.add_parser("libraries")
    wiki=commands.add_parser('wiki',help='只读Wiki；生成内容仍需核知识原文与引用')
    wiki.add_argument('action',choices=('index','search','read'))
    wiki.add_argument('--knowledge-base-id')
    wiki.add_argument('--query')
    wiki.add_argument('--slug')
    source=commands.add_parser('sources',help='明确按标题查来源目录，不参与默认知识检索')
    source.add_argument('knowledge_base_id')
    source.add_argument('--keyword',default='')
    source.add_argument('--page',type=int,default=1)
    tags = commands.add_parser("tags", help="读取完整原生标签目录，供分类复用；不调用模型")
    tags.add_argument("knowledge_base_id")
    info = commands.add_parser("info")
    info.add_argument("knowledge_id")
    documents = commands.add_parser("documents")
    documents.add_argument("knowledge_base_id")
    documents.add_argument("--page", type=int, default=1)
    documents.add_argument("--page-size", type=int, default=20)
    search = commands.add_parser("search")
    search.add_argument("query")
    search.add_argument("--limit", type=int, default=10)
    search.add_argument("--mode", choices=("keyword", "semantic", "hybrid"), default="keyword")
    search.add_argument("--knowledge-base-id", action="append", dest="knowledge_base_ids")
    search.add_argument("--allow-model-cost", action="store_true")
    search.add_argument("--purpose", choices=("adoption", "reference"), default="adoption",
                        help="默认只返回当前可采用知识；研究时显式选reference与研究库")
    read = commands.add_parser("read")
    read.add_argument("knowledge_id")
    read.add_argument("--offset", type=int, default=0)
    read.add_argument("--limit", type=int, default=10)
    read.add_argument("--all", action="store_true")
    export = commands.add_parser("export")
    export.add_argument("knowledge_id")
    export.add_argument("--output", type=Path, required=True)
    add = commands.add_parser("add", help="在已授权预算内发布 Markdown，后续处理可能计费")
    add.add_argument("knowledge_base_id")
    add.add_argument("--title", required=True)
    add.add_argument("--file", type=Path, required=True)
    add.add_argument("--allow-model-cost", action="store_true")
    update = commands.add_parser("update", help="先保全当前原文，再替换手工 Markdown")
    update.add_argument("knowledge_id")
    update.add_argument("--file", type=Path, required=True)
    update.add_argument("--title")
    update.add_argument("--expected-updated-at", required=True)
    update.add_argument("--backup", type=Path, required=True)
    update.add_argument("--allow-model-cost", action="store_true")
    delete = commands.add_parser("delete", help="先保全原文，再执行原生删除；重新入库会产生新ID")
    delete.add_argument("knowledge_id")
    delete.add_argument("--expected-updated-at", required=True)
    delete.add_argument("--backup", type=Path, required=True)
    delete.add_argument("--confirm-delete", action="store_true")
    args = parser.parse_args()
    try:
        runtime = RuntimeConfig.load(ROOT)
        client = KnowledgeClient(runtime.knowledge_config(), runtime.vault())
        if args.command == "status":
            result = client.connect()
        elif args.command == "libraries":
            result = client.libraries()
        elif args.command == 'wiki':
            result=client.wiki(args.action,knowledge_base_id=args.knowledge_base_id,query=args.query,slug=args.slug)
        elif args.command == 'sources':
            result=client.source_documents(args.knowledge_base_id,keyword=args.keyword,page=args.page)
        elif args.command == "tags":
            from huayang_os.knowledge_tags import KnowledgeTags
            result = {"tags":KnowledgeTags(client).list(args.knowledge_base_id)}
        elif args.command == "info":
            result = client.document_info(args.knowledge_id)
        elif args.command == "documents":
            result = client.documents(args.knowledge_base_id, page=args.page, page_size=args.page_size)
        elif args.command == "search":
            from huayang_os.flow_state import FlowState
            from huayang_os.flow import KnowledgeFlow
            from huayang_os.knowledge_maintenance import KnowledgeMaintenance
            state = FlowState.open_existing(runtime.work_root / 'knowledge-flow')
            with state.database_wait(20):
                flow = KnowledgeFlow(state, client, read_only=True)
                result = KnowledgeMaintenance(flow).search_current(
                    args.query, limit=args.limit, mode=args.mode, purpose=args.purpose,
                    knowledge_base_ids=args.knowledge_base_ids, allow_model_cost=args.allow_model_cost)
        elif args.command == "read":
            if args.all and args.offset:
                raise KnowledgeError("完整追读从零开始；接续时请使用 --offset 并省略 --all")
            result = (client.read_all(args.knowledge_id, limit=args.limit) if args.all else
                      client.read(args.knowledge_id, offset=args.offset, limit=args.limit))
        elif args.command == "export":
            result = client.export_original(args.knowledge_id, args.output)
        elif args.command == "add":
            result = client.add_document(args.knowledge_base_id, args.title, read_markdown(args.file),
                                         allow_model_cost=args.allow_model_cost)
        elif args.command == "update":
            result = client.update_document(args.knowledge_id, read_markdown(args.file), title=args.title,
                                            expected_updated_at=args.expected_updated_at, backup_path=args.backup,
                                            allow_model_cost=args.allow_model_cost)
        else:
            result = client.delete_document(args.knowledge_id, expected_updated_at=args.expected_updated_at,
                                            backup_path=args.backup, confirm_delete=args.confirm_delete)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (KnowledgeError, CredentialError, FlowError, LockBusy) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError):
        print(json.dumps({"error": "无法读取本机配置/凭证或保存导出，请检查路径与权限"}, ensure_ascii=False), file=sys.stderr)
        return 1
    return 0


def read_markdown(path):
    with path.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise KnowledgeError("本入口每次最多接收65536字节正文")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise KnowledgeError("Markdown文件须使用UTF-8编码") from None


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
