"""Read-only native Codex -> WeKnora check; no model turn or search request."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import queue
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tomllib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from huayang_os.codex import CodexConnection, READ_TOOLS, SERVER_NAME
from huayang_os.config import RuntimeConfig


class VerificationError(Exception):
    """Messages contain only fixed diagnostic labels, never upstream payloads."""


class NativeRuntime:
    METHODS = frozenset(("initialize", "thread/start", "mcpServerStatus/list", "mcpServer/tool/call"))
    TOOLS = frozenset(("list_knowledge_bases", "list_documents"))

    def __init__(self, executable, *, cwd, env):
        self.messages = queue.Queue()
        self.sequence = 0
        self.calls = []
        options = ({"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt"
                   else {"start_new_session": True})
        self.process = subprocess.Popen(
            [str(executable), "app-server", "--listen", "stdio://"], cwd=cwd, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-8", errors="replace", **options)
        self.reader = threading.Thread(target=self._receive, daemon=True)
        self.reader.start()

    def _receive(self):
        try:
            for line in self.process.stdout:
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, dict):
                    self.messages.put(item)
        finally:
            self.messages.put({"process_ended": True})

    def _send(self, item):
        try:
            self.process.stdin.write(json.dumps(item, ensure_ascii=False) + "\n")
            self.process.stdin.flush()
        except (OSError, ValueError):
            raise VerificationError("native_process_unavailable") from None

    def initialized(self):
        self._send({"method": "initialized"})

    def call(self, method, params, *, timeout=35):
        if method not in self.METHODS:
            raise VerificationError("rpc_method_outside_read_only_probe")
        if method == "mcpServer/tool/call" and params.get("tool") not in self.TOOLS:
            raise VerificationError("tool_outside_read_only_probe")
        self.sequence += 1
        request_id = self.sequence
        self.calls.append(params["tool"] if method == "mcpServer/tool/call" else method)
        self._send({"id": request_id, "method": method, "params": params})
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                item = self.messages.get(timeout=max(0.01, deadline - time.monotonic()))
            except queue.Empty:
                break
            if item.get("process_ended"):
                raise VerificationError("native_process_ended")
            if "method" in item and "id" in item:
                # Never silently approve a server-initiated request. This probe
                # intentionally has no model turn or interactive permission flow.
                self._send({"id": item["id"], "error": {"code": -32601,
                            "message": "Interactive requests are unsupported by this read-only probe"}})
                raise VerificationError("native_interactive_request_requires_user")
            if item.get("id") == request_id:
                if "error" in item:
                    raise VerificationError("native_rpc_rejected_" + method)
                if isinstance(item.get("result"), dict):
                    return item["result"]
                raise VerificationError("native_rpc_result_invalid")
        raise VerificationError("native_rpc_timeout_" + method)

    def close(self):
        try:
            if self.process.stdin:
                self.process.stdin.close()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/PID", str(self.process.pid), "/T", "/F"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   creationflags=subprocess.CREATE_NO_WINDOW, timeout=10, check=False)
                else:
                    os.killpg(self.process.pid, signal.SIGTERM)
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    if os.name != "nt":
                        os.killpg(self.process.pid, signal.SIGKILL)
                    self.process.kill()
                    self.process.wait(timeout=5)
        finally:
            self.reader.join(timeout=2)
            if self.process.stdout:
                self.process.stdout.close()
        return self.process.poll() is not None


def check_helper(command, cwd, env):
    """Exercise the exact generated command without surfacing its output."""
    options = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
    try:
        completed = subprocess.run(command, shell=True, cwd=cwd, env=env,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, timeout=10, **options)
        if completed.returncode or len(completed.stdout) > 65536:
            raise VerificationError("header_helper_failed")
        headers = json.loads(completed.stdout.decode("utf-8"))
        if (not isinstance(headers, dict) or set(headers) != {"Authorization"}
                or not isinstance(headers["Authorization"], str)
                or not headers["Authorization"].startswith("Bearer ")
                or len(headers["Authorization"]) <= len("Bearer ")):
            raise VerificationError("header_helper_invalid_output")
    except (OSError, subprocess.TimeoutExpired, UnicodeError, ValueError):
        raise VerificationError("header_helper_failed") from None


def structured_result(value):
    if value.get("isError") or not isinstance(value.get("structuredContent"), dict):
        raise VerificationError("native_tool_result_invalid")
    return value["structuredContent"]


def verify(executable):
    result = {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "passed": False,
        "model_turn_started": False,
        "search_called": False,
        "knowledge_mutated": False,
        "project_config_modified": False,
        "global_config_modified": False,
        "trust_modified": False,
        "isolated_runtime_home": True,
        "stages": {},
        "note": "此结果验证临时原生运行时；当前桌面已有会话不会自动加载新连接，请重新加载或新建会话核对。",
    }
    stage = "configuration"
    native = None
    try:
        runtime = RuntimeConfig.load(ROOT)
        connection = CodexConnection(runtime, ROOT, python_executable=sys.executable,
                                     helper_path=ROOT / "tools/mcp_headers.py")
        plan = connection.plan()
        table = tomllib.loads(plan.section)["mcp_servers"][SERVER_NAME]
        if set(table["enabled_tools"]) != set(READ_TOOLS):
            raise VerificationError("generated_tool_scope_invalid")
        expected_scope = set(runtime.knowledge_config()["knowledge_base_ids"])
        if not 1 <= len(expected_scope) <= 20:
            raise VerificationError("configured_library_count_outside_probe_bound")
        result["project_configuration_matches"] = not plan.changed
        result["stages"][stage] = "passed"
        build = ROOT / ".build"
        if not build.resolve().is_relative_to(ROOT.resolve()):
            raise VerificationError("temporary_directory_outside_project")
        build.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="codex-native-check-", dir=build) as temporary:
            temporary_root = Path(temporary).resolve()
            if not temporary_root.is_relative_to(build.resolve()):
                raise VerificationError("temporary_directory_outside_project")
            home, workspace = temporary_root / "home", temporary_root / "workspace"
            home.mkdir()
            workspace.mkdir()
            marker = ".huayang-codex-probe-root"
            (workspace / marker).touch()
            configuration = '\n'.join([
                'project_root_markers = ["' + marker + '"]',
                'project_doc_max_bytes = 0',
                '[features]', 'hooks = false', 'plugins = false', 'apps = false',
                '[analytics]', 'enabled = false',
                '[history]', 'persistence = "none"', '', plan.section,
            ])
            (home / "config.toml").write_text(configuration, encoding="utf-8")
            environment = dict(os.environ)
            environment["CODEX_HOME"] = str(home)
            # No provider authentication is needed for this model-free check.
            for key in ("OPENAI_API_KEY", "CODEX_API_KEY", "HUAYANG_INSTANCE_FILE"):
                environment.pop(key, None)
            stage = "header_helper"
            check_helper(table["http_headers_helper"], workspace, environment)
            result["stages"][stage] = "passed"
            try:
                stage = "native_initialize"
                native = NativeRuntime(executable, cwd=workspace, env=environment)
                initialized = native.call("initialize", {
                    "clientInfo": {"name": "huayang-native-read-check", "version": "0.1"},
                    "capabilities": {"experimentalApi": True},
                })
                if Path(initialized.get("codexHome", "")).resolve() != home.resolve():
                    raise VerificationError("native_runtime_home_not_isolated")
                result["runtime"] = initialized.get("userAgent")
                native.initialized()
                thread = native.call("thread/start", {"cwd": str(workspace), "ephemeral": True,
                                                      "approvalPolicy": "never"})
                thread_id = thread["thread"]["id"]
                result["stages"][stage] = "passed"
                stage = "native_mcp"
                status = native.call("mcpServerStatus/list", {"threadId": thread_id,
                                     "serverName": SERVER_NAME, "detail": "full"})
                rows = [row for row in status.get("data", []) if row.get("name") == SERVER_NAME]
                if len(rows) != 1:
                    raise VerificationError("native_mcp_server_missing")
                server = rows[0]
                state = server.get("runtimeStatus") or server.get("status")
                actual_tools = set(server.get("tools") or {})
                result["connection_status"] = state
                result["exposed_tools"] = sorted(actual_tools)
                if state != "connected" or actual_tools != set(READ_TOOLS):
                    raise VerificationError("native_connection_or_tool_scope_mismatch")
                result["stages"][stage] = "passed"
                stage = "knowledge_scope"
                value = native.call("mcpServer/tool/call", {"threadId": thread_id,
                                    "server": SERVER_NAME, "tool": "list_knowledge_bases", "arguments": {}})
                libraries = structured_result(value).get("knowledge_bases", [])
                actual_scope = {row["id"] for row in libraries}
                result["scope_matches_configuration"] = actual_scope == expected_scope
                result["knowledge_base_count"] = len(actual_scope)
                if actual_scope != expected_scope:
                    raise VerificationError("knowledge_scope_mismatch")
                result["stages"][stage] = "passed"
                stage = "document_listing"
                checked = 0
                for library_id in sorted(expected_scope):
                    value = native.call("mcpServer/tool/call", {"threadId": thread_id,
                        "server": SERVER_NAME, "tool": "list_documents",
                        "arguments": {"knowledge_base_id": library_id, "page": 1, "page_size": 1}})
                    if not isinstance(structured_result(value).get("documents"), list):
                        raise VerificationError("document_listing_invalid")
                    checked += 1
                result["document_lists_checked"] = checked
                result["stages"][stage] = "passed"
            finally:
                if native is not None:
                    result["rpc_calls"] = native.calls
                    result["runtime_process_closed"] = native.close()
        result["temporary_runtime_removed"] = not temporary_root.exists()
        result["passed"] = True
    except Exception as error:
        result["stages"][stage] = "failed"
        result["failure_stage"] = stage
        result["failure"] = str(error) if isinstance(error, VerificationError) else "verification_failed_check_configuration_and_runtime"
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="使用临时 Codex 原生运行时列出已配置知识库及各库一页文档；不搜索、不调用模型")
    parser.add_argument("--codex-executable", type=Path, help="Codex 可执行文件；省略时从 PATH 发现")
    parser.add_argument("--output", type=Path, help="把无凭证、无知识正文的验证结果写入新文件")
    args = parser.parse_args(argv)
    try:
        found = args.codex_executable or shutil.which("codex")
        if found is None or not Path(found).is_file():
            raise VerificationError("codex_executable_not_found")
        if args.output is not None and args.output.exists():
            raise VerificationError("output_file_already_exists")
        result = verify(Path(found).resolve())
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["passed"] else 1
    except Exception as error:
        failure = str(error) if isinstance(error, VerificationError) else "verification_setup_or_output_failed"
        print(json.dumps({"passed": False, "failure": failure}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
