"""Bounded local fingerprints for current global rules and owned skills."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from .global_agents import linked_global_agents
from .integration_audit import FRAMEWORK_SKILLS, OWNED_SKILLS

MAX_FILE_BYTES = 2 * 1024 * 1024


def _digest(path: Path, *, allow_global_link=False) -> str:
    try:
        if path.is_symlink():
            if not allow_global_link:
                return "unavailable"
            path = linked_global_agents(path)
        with path.open("rb") as stream:
            raw = stream.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            return "unavailable"
        return hashlib.sha256(raw).hexdigest()
    except (OSError, RuntimeError, ValueError):
        return "unavailable"


def snapshot(*, codex_home=None, skills_root=None, framework_root=None) -> dict[str, str]:
    """Fingerprint only the fixed AGENTS and owned skill entrypoint paths."""
    home = Path.home()
    codex = Path(codex_home) if codex_home is not None else Path(os.environ.get("CODEX_HOME", home / ".codex"))
    skills = Path(skills_root) if skills_root is not None else Path(os.environ.get("USERPROFILE", home)) / ".agents" / "skills"
    framework = Path(framework_root) if framework_root is not None else Path(__file__).resolve().parents[2]
    result = {"global/AGENTS.md": _digest(codex / "AGENTS.md", allow_global_link=True)}
    for name in OWNED_SKILLS:
        result[f"skill/{name}"] = _digest(skills / name / "SKILL.md")
    for name in FRAMEWORK_SKILLS:
        result[f"framework-skill/{name}"] = _digest(framework / ".agents" / "skills" / name / "SKILL.md")
    return result


