"""Read-only, secret-safe inventory of configured Codex project integrations."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import tomllib


OWNED_SKILLS = (
    "huayang-agents", "huayang-cleanup", "huayang-experiments",
    "huayang-global-rules", "huayang-improve", "huayang-knowledge",
    "huayang-research", "huayang-ui-design",
)
FRAMEWORK_SKILLS = ("huayang-improve", "huayang-knowledge", "huayang-research")
MCP_SERVER = "huayang_knowledge"
_SAFE_TOOL = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def _fingerprint(path: Path) -> dict:
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return {"status": "missing", "sha256": None}
    except OSError:
        return {"status": "unreadable", "sha256": None}
    return {"status": "present", "sha256": hashlib.sha256(raw).hexdigest()}


def _read_config(path: Path) -> tuple[dict | None, str]:
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "unreadable"
    try:
        parsed = tomllib.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        # Parser details can contain the original, possibly secret, TOML value.
        return None, "malformed_toml"
    servers = parsed.get("mcp_servers", {})
    if not isinstance(servers, dict):
        return None, "invalid_mcp_servers"
    row = servers.get(MCP_SERVER)
    if row is None:
        return {}, "available_without_server"
    if not isinstance(row, dict):
        return None, "invalid_server_config"
    # Only return a copy of a small safe-key projection; never expose arbitrary TOML.
    safe = {}
    if isinstance(row.get("enabled"), bool):
        safe["enabled"] = row["enabled"]
    elif "enabled" in row:
        return None, "invalid_server_config"
    tools = row.get("enabled_tools")
    if isinstance(tools, list):
        safe["enabled_tools"] = [x for x in tools if isinstance(x, str) and _SAFE_TOOL.fullmatch(x)][:100]
    elif tools is not None:
        return None, "invalid_server_config"
    return safe, "configured"


def _agents_chain(project_root: Path) -> list[dict]:
    """Read only AGENTS.md paths directly along the explicit project ancestry."""
    root = project_root.absolute()
    chain = []
    for directory in (root, *root.parents):
        path = directory / "AGENTS.md"
        result = _fingerprint(path)
        if result["status"] != "missing":
            chain.append({"scope": "project" if directory == root else "ancestor", **result})
    return chain


def _skills_status(skills_root: Path, framework_root: Path) -> dict:
    entrypoints = {}
    for name in OWNED_SKILLS:
        entrypoints[name] = _fingerprint(skills_root / name / "SKILL.md")
    targets = {}
    for name in OWNED_SKILLS:
        if name not in FRAMEWORK_SKILLS:
            targets[name] = {"status": "not_applicable", "sha256": None}
        else:
            target_path = framework_root / ".agents" / "skills" / name / "SKILL.md"
            target = _fingerprint(target_path)
            entry_path = skills_root / name / "SKILL.md"
            reference = "missing"
            if target["status"] == "present":
                try:
                    entry = entry_path.read_text(encoding="utf-8")
                    reference = "matches" if target_path.resolve().as_posix() in entry else "mismatch"
                except FileNotFoundError:
                    reference = "entrypoint_missing"
                except (OSError, UnicodeDecodeError):
                    reference = "unreadable"
            targets[name] = {**target, "entrypoint_reference": reference}
    return {
        "scope": "user_global",
        "entrypoints": entrypoints,
        "visible_count": sum(row["status"] == "present" for row in entrypoints.values()),
        "framework_targets": targets,
    }


def audit_integrations(project_roots, *, codex_home=None, skills_root=None, framework_root=None):
    """Audit explicitly supplied project roots without walking project trees."""
    home = Path.home()
    codex = Path(codex_home) if codex_home is not None else Path(os.environ.get("CODEX_HOME", home / ".codex"))
    skills = Path(skills_root) if skills_root is not None else Path(os.environ.get("USERPROFILE", home)) / ".agents" / "skills"
    framework = Path(framework_root) if framework_root is not None else Path(__file__).resolve().parents[2]
    user_config, user_state = _read_config(codex / "config.toml")
    user_mcp = user_config if user_state == "configured" else None
    result = []
    for supplied in project_roots:
        project = Path(supplied).absolute()
        if not project.is_dir():
            result.append({
                "project_root": str(project),
                "status": "missing_project_root",
                "runtime_status": "runtime_not_verified",
                "mcp": {"status": "not_a_project", "source": "none", "enabled": None,
                        "enabled_tools": None, "read_tools": None},
                "agents": {"user_global": _fingerprint(codex / "AGENTS.md"), "project_chain": []},
                "skills": _skills_status(skills, framework),
            })
            continue
        local_config, local_state = _read_config(project / ".codex" / "config.toml")
        if local_state == "configured":
            effective = dict(user_mcp or {})
            effective.update(local_config)
            source = "project+user" if user_mcp else "project"
            status = "configured"
        elif local_state in ("malformed_toml", "unreadable", "invalid_mcp_servers", "invalid_server_config"):
            effective, source, status = None, "project", local_state
        elif user_mcp is not None:
            # Codex project config overrides a matching user server table. A project
            # table that exists but omits a field inherits that field from user scope.
            effective = dict(user_mcp)
            if local_config:
                effective.update(local_config)
            source, status = "project+user" if local_config else "user", "configured"
        else:
            effective, source, status = None, "none", "not_configured"
            if local_state in ("missing", "available_without_server") and user_state in (
                    "malformed_toml", "unreadable", "invalid_mcp_servers", "invalid_server_config"):
                source, status = "user", user_state
        if effective is None:
            enabled, tools = None, None
        else:
            enabled = effective.get("enabled", True)
            tools = effective.get("enabled_tools")
        audit_status = status
        result.append({
            "project_root": str(project),
            "status": audit_status,
            "runtime_status": "runtime_not_verified",
            "mcp": {
                "status": status,
                "source": source,
                "enabled": enabled,
                "enabled_tools": tools,
                "read_tools": tools,
            },
            "agents": {
                "user_global": _fingerprint(codex / "AGENTS.md"),
                "project_chain": _agents_chain(project),
            },
            "skills": _skills_status(skills, framework),
        })
    return result
