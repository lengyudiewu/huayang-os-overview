"""Scoped native Codex MCP configuration; no proxy or model calls."""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import tempfile
import tomllib

from .knowledge import KnowledgeClient


SERVER_NAME = "huayang_knowledge"
READ_TOOLS = ("search_knowledge", "read_document", "list_documents", "list_knowledge_bases")
WIKI_READ_TOOLS = ("wiki_search", "wiki_read_page", "wiki_index")
BEGIN = "# BEGIN HUAYANG_OS_MANAGED_MCP huayang_knowledge sha256="
END = "# END HUAYANG_OS_MANAGED_MCP huayang_knowledge"
RELOAD_NOTE = "项目须在 Codex 中可信；安装后重新加载或新建会话。本入口不修改全局配置或信任，也不验证服务器连接。"
USER_RELOAD_NOTE = "用户级连接适用于本机各项目；安装后重新加载或新建会话。本入口不修改项目信任，也不验证服务器连接。"


class CodexConnectionError(Exception):
    """A configuration conflict that must not overwrite the user's changes."""


def helper_command(python_executable, helper_path, *, instance_file=None, connection_sha256=None, windows=None):
    """Quote for Codex 0.160's cmd.exe /D /C or sh -c helper runner."""
    values = [str(python_executable), "-X", "utf8", str(helper_path)]
    if instance_file is not None:
        values.extend(("--instance-file", str(instance_file)))
    if connection_sha256 is not None:
        values.extend(("--connection-sha256", str(connection_sha256)))
    if any(any(ord(char) < 32 or ord(char) == 127 for char in value) for value in values):
        raise CodexConnectionError("取钥程序路径含不支持的控制字符")
    if windows is None:
        windows = os.name == "nt"
    if windows:
        # cmd expands percent variables even within quotes; delayed expansion can
        # similarly alter exclamation marks. Refuse such installation paths.
        if any(any(char in value for char in '\"%!') for value in values):
            raise CodexConnectionError("Windows 取钥程序路径不能包含双引号、百分号或感叹号")
        command = f'"{values[0]}" -X utf8 "{values[3]}"'
        for index in range(4, len(values), 2):
            command += f' {values[index]} "{values[index + 1]}"'
        return command
    return shlex.join(values)


def connection_binding(config):
    """Bind the cached Codex target to its credential reference, not its value."""
    url = KnowledgeClient(config, None).mcp_url
    selected = {"url": url, "credential_id": config["mcp_credential_id"]}
    return hashlib.sha256(json.dumps(selected, sort_keys=True).encode("utf-8")).hexdigest()


def mcp_headers(runtime, *, expected_binding):
    """Read the currently enabled API credential once per helper invocation."""
    config = runtime.knowledge_config()
    if expected_binding != connection_binding(config):
        raise CodexConnectionError("知识连接目标或凭证引用已变化，请重新安装项目连接")
    secret = runtime.vault().api_secret(config["mcp_credential_id"], actor="codex-mcp")
    if not isinstance(secret, str) or not secret or any(not 33 <= ord(char) <= 126 for char in secret):
        raise CodexConnectionError("知识连接凭证不可用于 HTTP Bearer 鉴权")
    return {"Authorization": "Bearer " + secret}


def _digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _parse(text):
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        # TOML parser messages can echo user-authored values, including secrets.
        raise CodexConnectionError("项目 Codex 配置不是有效 TOML，未修改") from None


def _without_server(parsed):
    result = dict(parsed)
    servers = result.get("mcp_servers", {})
    if not isinstance(servers, dict):
        raise CodexConnectionError("现有 mcp_servers 配置不能安全合并，未修改")
    servers = dict(servers)
    servers.pop(SERVER_NAME, None)
    if servers:
        result["mcp_servers"] = servers
    else:
        result.pop("mcp_servers", None)
    return result


@dataclass(frozen=True)
class ConnectionPlan:
    path: Path
    original: bytes | None
    updated: bytes
    section: str
    url: str
    scope: str = "project"
    enabled_tools: tuple = READ_TOOLS

    @property
    def changed(self):
        return self.original != self.updated

    def describe(self):
        return {
            "config_path": str(self.path),
            "server": SERVER_NAME,
            "url": self.url,
            "enabled_tools": list(self.enabled_tools),
            "configuration_matches": not self.changed,
            "connection_tested": False,
            "global_config_modified": False,
            "configuration_scope": self.scope,
            "trust_modified": False,
            "note": USER_RELOAD_NOTE if self.scope == "user" else RELOAD_NOTE,
        }


class CodexConnection:
    """Manage exactly one hash-protected section in one project's config."""

    def __init__(self, runtime, project_root, *, python_executable, helper_path, config_home=None):
        self.runtime = runtime
        self.project_root = Path(project_root).resolve()
        self.python = Path(python_executable).resolve()
        self.helper = Path(helper_path).resolve()
        selected = getattr(runtime, "instance_file", None)
        self.instance_file = Path(selected).resolve() if selected is not None else None
        self.scope = "user" if config_home is not None else "project"
        directory = Path(config_home).absolute() if config_home is not None else self.project_root / ".codex"
        self.path = directory / "config.toml"

    def _validate_paths(self):
        if not self.project_root.is_dir() or not self.python.is_file() or not self.helper.is_file():
            raise CodexConnectionError("项目、Python 或取钥程序路径不存在，未修改配置")
        if self.instance_file is not None and not self.instance_file.is_file():
            raise CodexConnectionError("选定运行配置文件不存在，未修改 Codex 配置")
        # A project .codex junction/symlink must not redirect the installer to a
        # global config or a different project. The project root itself is explicit.
        for path in (self.path.parent, self.path):
            if path.is_symlink() or path.resolve() != path:
                raise CodexConnectionError("项目 Codex 配置路径被重定向，拒绝修改")
        if self.path.exists() and not self.path.is_file():
            raise CodexConnectionError("项目 Codex 配置路径不是普通文件")

    def _section(self):
        # Reuse the native client's origin, endpoint and scope validation. Its
        # constructor performs no request and does not read the supplied vault.
        config = self.runtime.knowledge_config()
        url = KnowledgeClient(config, None).mcp_url
        selected_tools = READ_TOOLS + (WIKI_READ_TOOLS if config.get("wiki_enabled", False) else ())
        command = helper_command(self.python, self.helper, instance_file=self.instance_file,
                                 connection_sha256=connection_binding(config))
        lines = [
            f"[mcp_servers.{SERVER_NAME}]",
            "url = " + json.dumps(url, ensure_ascii=False),
            "http_headers_helper = " + json.dumps(command, ensure_ascii=False),
            "enabled = true",
            "enabled_tools = " + json.dumps(selected_tools),
            'default_tools_approval_mode = "prompt"',
            "startup_timeout_sec = 15",
            "tool_timeout_sec = 30",
            "required = false",
            "",
        ]
        return "\n".join(lines), url, selected_tools

    def plan(self):
        self._validate_paths()
        body, url, selected_tools = self._section()
        original = self.path.read_bytes() if self.path.exists() else None
        raw = original or b""
        bom = raw.startswith(b"\xef\xbb\xbf")
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise CodexConnectionError("项目 Codex 配置须为 UTF-8，未修改") from None
        parsed = _parse(text)
        newline = "\r\n" if "\r\n" in text else "\n"
        body = body.replace("\n", newline)
        block = BEGIN + _digest(body) + newline + body + END + newline
        marker = re.compile(r"^" + re.escape(BEGIN) + r"([0-9a-f]{64})\r?\n", re.MULTILINE)
        starts = list(marker.finditer(text))
        ends = list(re.finditer(r"^" + re.escape(END) + r"(?:\r?\n|$)", text, re.MULTILINE))
        servers = parsed.get("mcp_servers", {})
        if not isinstance(servers, dict):
            raise CodexConnectionError("现有 mcp_servers 配置不能安全合并，未修改")
        if BEGIN in text or END in text:
            if len(starts) != 1 or len(ends) != 1 or starts[0].end() > ends[0].start():
                raise CodexConnectionError("受管 Codex 配置标记缺失或重复，未修改")
            start, end = starts[0], ends[0]
            existing_body = text[start.end():end.start()]
            if _digest(existing_body) != start.group(1):
                raise CodexConnectionError("受管 Codex 配置已被手工修改，请先核对差异")
            owned = _parse(existing_body)
            if (set(owned) != {"mcp_servers"}
                    or set(owned["mcp_servers"]) != {SERVER_NAME}
                    or servers.get(SERVER_NAME) != owned["mcp_servers"][SERVER_NAME]):
                raise CodexConnectionError("受管区段与其他 Codex 配置交叠，未修改")
            remaining = text[:start.start()] + text[end.end():]
            remaining_parsed = _parse(remaining)
            if (SERVER_NAME in remaining_parsed.get("mcp_servers", {})
                    or _without_server(remaining_parsed) != _without_server(parsed)):
                raise CodexConnectionError("受管区段影响其他 Codex 配置，未修改")
            candidate = text[:start.start()] + block + text[end.end():]
        else:
            if SERVER_NAME in servers:
                raise CodexConnectionError("已有同名 huayang_knowledge 配置不归本入口管理，未覆盖")
            separator = "" if not text else (newline if text.endswith("\n") else newline * 2)
            candidate = text + separator + block
        next_parsed = _parse(candidate)
        if _without_server(next_parsed) != _without_server(parsed):
            raise CodexConnectionError("合并会改变其他 Codex 配置，未修改")
        updated = (b"\xef\xbb\xbf" if bom else b"") + candidate.encode("utf-8")
        return ConnectionPlan(self.path, original, updated, block, url, self.scope, selected_tools)

    def preview(self):
        plan = self.plan()
        return {**plan.describe(), "managed_section": plan.section}

    def check(self):
        return self.plan().describe()

    def install(self):
        plan = self.plan()
        if not plan.changed:
            return {**plan.describe(), "changed": False}
        self.path.parent.mkdir(exist_ok=True)
        self._validate_paths()
        lock = self.path.parent / ".huayang-knowledge.install.lock"
        try:
            lock_file = lock.open("xb")
        except FileExistsError:
            raise CodexConnectionError("另一个连接安装正在进行，请检查后重试") from None
        temporary = None
        try:
            with lock_file:
                current = self.path.read_bytes() if self.path.exists() else None
                if current != plan.original:
                    raise CodexConnectionError("Codex 配置在预检后发生变化，未覆盖")
                with tempfile.NamedTemporaryFile(dir=self.path.parent, prefix=".huayang-mcp-", delete=False) as stream:
                    temporary = Path(stream.name)
                    stream.write(plan.updated)
                    stream.flush()
                    os.fsync(stream.fileno())
                if self.path.exists():
                    temporary.chmod(stat.S_IMODE(self.path.stat().st_mode))
                self._validate_paths()
                current = self.path.read_bytes() if self.path.exists() else None
                if current != plan.original:
                    raise CodexConnectionError("Codex 配置在预检后发生变化，未覆盖")
                os.replace(temporary, self.path)
                temporary = None
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
            lock.unlink(missing_ok=True)
        return {**plan.describe(), "configuration_matches": True, "changed": True,
                "global_config_modified": self.scope == "user"}
