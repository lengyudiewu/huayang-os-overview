"""Prepare a new native knowledge connection without contacting any service.

Create the scoped endpoint and retrieve-only API key in WeKnora first. Native
tag writes may reference a separate KB-scoped ingest key. This
entry only references existing enabled API credentials or saves newly entered
keys in the already initialized Vault. It never migrates keys or initializes
the vault, and never replaces an existing connection file.
"""

import argparse
import getpass
import json
import os
from pathlib import Path
import re
import sys
import warnings

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from huayang_os.config import RuntimeConfig
from huayang_os.credentials import CredentialError
from huayang_os.knowledge import KnowledgeClient, KnowledgeError, identifier


class SetupError(ValueError):
    pass


def credential_reference(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", value):
        raise SetupError("请使用凭证中心已有条目的 ID，不要在参数中传密钥。")
    return value


def enabled_reference(vault, value):
    value = credential_reference(value)
    record = vault.get(value)
    if record.get("kind") != "api" or record.get("enabled") is not True:
        raise SetupError("指定条目须为已启用的其他 API 凭证。")
    return value


def prompt_key(label, prompt):
    try:
        # getpass normally falls back to echoing stdin on an unsuitable terminal.
        # Stop before that fallback instead of accepting an exposed key.
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            value = prompt(label)
    except (Exception, KeyboardInterrupt):
        raise SetupError("无法安全读取密钥或输入已取消；未继续保存。请使用支持隐藏输入的终端。") from None
    if (not isinstance(value, str) or not value.strip() or len(value) > 16384
            or any(ord(character) < 32 for character in value)):
        raise SetupError("密钥为空或格式无效；未继续保存。")
    return value.strip()


def setup_connection(runtime, *, endpoint_id, knowledge_base_ids, mcp_credential_id=None,
                     api_credential_id=None, tag_credential_id=None, source_knowledge_base_ids=None,
                     wiki_enabled=None, write_enabled=None, prompt=None):
    # Validate every non-secret argument before opening the Vault or prompting.
    endpoint_id = identifier(endpoint_id)
    if (not isinstance(knowledge_base_ids, list) or not knowledge_base_ids
            or len(knowledge_base_ids) != len(set(knowledge_base_ids))):
        raise SetupError("请明确列出不重复的知识库 UUID。")
    library_ids = sorted(identifier(value) for value in knowledge_base_ids)
    source_ids = []
    if source_knowledge_base_ids is not None:
        if (not isinstance(source_knowledge_base_ids, list)
                or len(source_knowledge_base_ids) != len(set(source_knowledge_base_ids))):
            raise SetupError("来源库须为不重复的 UUID 列表。")
        source_ids = sorted(identifier(value) for value in source_knowledge_base_ids)
    for name, value in (("wiki_enabled", wiki_enabled), ("write_enabled", write_enabled)):
        if value is not None and type(value) is not bool:
            raise SetupError(f"{name} 须为明确布尔值。")
    references = {"mcp_credential_id": mcp_credential_id, "api_credential_id": api_credential_id}
    if tag_credential_id is not None:
        references["tag_credential_id"] = tag_credential_id
    for value in references.values():
        if value is not None:
            credential_reference(value)
    connection = {"mcp_endpoint_id": endpoint_id, "knowledge_base_ids": library_ids,
                  "source_knowledge_base_ids": source_ids,
                  "wiki_enabled": wiki_enabled if wiki_enabled is not None else False,
                  "write_enabled": write_enabled if write_enabled is not None else False,
                  **{name: value or "pending-credential" for name, value in references.items()}}
    base_url = runtime.remote_base_url or runtime.url("frontend")
    KnowledgeClient({**connection, "base_url": base_url}, None)  # Static contract only.
    destination = runtime.work_root / "config/knowledge.json"

    if destination.exists() or destination.is_symlink():
        try:
            existing = runtime.knowledge_config()
            KnowledgeClient(existing, None)
            optional = {"source_knowledge_base_ids": source_knowledge_base_ids,
                        "wiki_enabled": wiki_enabled, "write_enabled": write_enabled}
            saved = {key: existing[key] for key in connection if key not in optional}
            saved["knowledge_base_ids"] = sorted(saved["knowledge_base_ids"])
            saved["source_knowledge_base_ids"] = sorted(existing.get("source_knowledge_base_ids", []))
            saved["wiki_enabled"] = existing.get("wiki_enabled", False)
            saved["write_enabled"] = existing.get("write_enabled", False)
            expected = {**connection, **{name: value if value is not None else saved[name]
                                        for name, value in references.items()}}
            # Omitted flags preserve existing roles and switches; new files use
            # the disabled defaults above. Explicit differences still refuse.
            expected.update({name: saved[name] for name, value in optional.items() if value is None})
            if existing["base_url"] != base_url or saved != expected:
                raise SetupError("已有知识连接与请求不同，已保留原配置；本入口不覆盖或更换连接。")
        except (OSError, ValueError, KeyError, TypeError, KnowledgeError):
            raise SetupError("已有知识连接不同或无效，已保留原文件；请核对后处理，本入口不会覆盖。") from None
        vault = runtime.vault()
        for name in references:
            enabled_reference(vault, saved[name])
        return destination

    vault = runtime.vault()  # Must already exist; never initialize or rotate keys here.
    for value in references.values():
        if value is not None:
            enabled_reference(vault, value)
    prompt = prompt or getpass.getpass
    keys = {}
    for name, label in (("mcp_credential_id", "WeKnora MCP 端点密钥（隐藏输入）："),
                        ("api_credential_id", "WeKnora 原文读取 API Key（隐藏输入）：")):
        if references[name] is None:
            keys[name] = prompt_key(label, prompt)
    # Collect both inputs before any save, then reserve the path before making
    # credentials. A competing setup cannot create orphan entries or overwrite.
    try:
        stream = destination.open("x", encoding="utf-8", newline="\n")
    except FileExistsError:
        raise SetupError("准备期间知识配置已出现，未保存新凭证或覆盖文件；请先核对现有连接。") from None
    try:
        with stream:
            for name, title in (("mcp_credential_id", "WeKnora 会话接口"),
                                ("api_credential_id", "WeKnora 原文读取")):
                if name in keys:
                    record = vault.save({"name": title, "kind": "api", "service": "WeKnora",
                                         "secret": keys[name], "enabled": True}, actor="local-knowledge-setup")
                    connection[name] = record["id"]
            stream.write(json.dumps(connection, ensure_ascii=False, indent=2) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        # Cross-store failures cannot be claimed atomic. Preserve the reserved
        # file and any created credentials; the next run refuses to overwrite.
        raise SetupError("准备中断；已保留配置文件及可能保存的凭证。请核对凭证中心和文件，不要盲目重试。") from None
    finally:
        keys.clear()
    return destination


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, "参数无效；请用 --help 查看所需 ID 参数，勿在命令行传密钥。\n")


def main(argv=None, *, runtime=None, prompt=None):
    parser = SafeParser(description="准备限定范围的 WeKnora 连接；不联网、不调用模型、不覆盖已有配置。")
    parser.add_argument("--endpoint-id", required=True)
    parser.add_argument("--knowledge-base-id", action="append", dest="knowledge_base_ids", required=True)
    parser.add_argument("--source-knowledge-base-id", action="append", dest="source_knowledge_base_ids",
                        help="仅用于原件 REST 读取的来源库 UUID，可重复；不能与正式知识库重叠")
    parser.add_argument("--mcp-credential-id")
    parser.add_argument("--api-credential-id")
    parser.add_argument("--tag-credential-id", help="已保存的独立标签 ingest 凭证引用；须限定目标知识库")
    parser.add_argument("--wiki-enabled", action=argparse.BooleanOptionalAction, default=None,
                        help="启用三个 Wiki 只读工具；省略时新连接关闭，已有连接保持")
    parser.add_argument("--write-enabled", action="store_true", default=None,
                        help="允许已授权的写入；省略时新连接关闭，已有连接保持")
    args = parser.parse_args(argv)
    try:
        runtime = runtime or RuntimeConfig.load(ROOT)
        path = setup_connection(runtime, endpoint_id=args.endpoint_id, knowledge_base_ids=args.knowledge_base_ids,
                                mcp_credential_id=args.mcp_credential_id, api_credential_id=args.api_credential_id,
                                tag_credential_id=args.tag_credential_id,
                                source_knowledge_base_ids=args.source_knowledge_base_ids,
                                wiki_enabled=args.wiki_enabled,
                                write_enabled=args.write_enabled, prompt=prompt)
        print(json.dumps({"status": "配置已准备好，连接尚待只读核对", "config_path": str(path),
                          "next_commands": ["python tools/knowledge.py status", "python tools/knowledge.py libraries"]},
                         ensure_ascii=False, indent=2))
        return 0
    except (SetupError, CredentialError, KnowledgeError) as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=False), file=sys.stderr)
    except Exception:
        print(json.dumps({"error": "无法准备连接，请检查实例配置和已有凭证中心；未自动重试。"}, ensure_ascii=False), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
