"""Build bounded, locally verifiable snapshots of user-owned Codex skills."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import unquote, urlsplit


_MAX_FILES = 150
_MAX_BYTES = 5 * 1024 * 1024
_BINARY_ASSETS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".pdf"}
_SECRET_PARTS = {".env", "secret", "secrets", "credential", "credentials", "private", "key", "token", "password", "id_rsa", "id_ed25519"}
_MARKDOWN = {".md", ".markdown", ".mdown"}
_LINK = re.compile(r"(?<!!)\[[^\]]*\]\(\s*(?:<([^>]+)>|([^\s)]+))[^)]*\)")
_REFERENCE_ONLY = b"<!-- huayang-skill-package: reference-only -->"


def _is_link(path: Path) -> bool:
    if path.is_symlink():
        return True
    if os.name == "nt":
        try:
            return bool(path.lstat().st_file_attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))
        except OSError:
            return False
    return False


def _safe_name(path: Path) -> None:
    lowered = path.name.casefold()
    tokens = set(re.split(r"[^a-z0-9]+", lowered))
    if lowered in _SECRET_PARTS or tokens & _SECRET_PARTS or any(part in lowered for part in ("credential", "secret", "private_key")):
        raise ValueError(f"sensitive-looking filename is not packageable: {path.name}")
    if lowered.startswith(".env") or lowered.endswith((".pem", ".key", ".p12", ".pfx")):
        raise ValueError(f"sensitive-looking filename is not packageable: {path.name}")


def _read_file(path: Path, *, allow_reference_only=False) -> bytes | None:
    if _is_link(path) or not path.is_file():
        raise ValueError(f"linked or non-regular file is not packageable: {path}")
    _safe_name(path)
    if path.stat().st_size > _MAX_BYTES:
        raise ValueError(f"file exceeds package byte limit: {path.name}")
    with path.open("rb") as stream:
        if allow_reference_only:
            first_line = stream.readline(len(_REFERENCE_ONLY) + 6)
            if first_line.removeprefix(b"\xef\xbb\xbf").removesuffix(b"\n").removesuffix(b"\r") == _REFERENCE_ONLY:
                return None
            stream.seek(0)
        data = stream.read()
    if path.suffix.casefold() not in _BINARY_ASSETS:
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError(f"non-UTF-8 file is not an allowed fixed asset: {path.name}") from None
    return data


def _files_under(root: Path) -> dict[str, bytes]:
    result = {}
    for current, dirs, names in os.walk(root, topdown=True, followlinks=False):
        parent = Path(current)
        kept = []
        for name in dirs:
            child = parent / name
            low = name.casefold()
            relative_parts = child.relative_to(root).parts
            if low == "__pycache__":
                continue
            if low == "runtime":
                raise ValueError(f"runtime directory is not packageable: {child}")
            _safe_name(child)
            if _is_link(child):
                raise ValueError(f"directory link is not packageable: {child}")
            kept.append(name)
        dirs[:] = kept
        for name in names:
            path = parent / name
            if path.suffix.casefold() == ".pyc":
                continue
            # CliExecutor retains a per-task recovery copy beside an adopted file.
            # It is not part of the executable skill or its native backup package.
            if re.fullmatch(r'.+\.huayang-[0-9a-f]{32}\.original', name):
                continue
            rel = path.relative_to(root).as_posix()
            result[rel] = _read_file(path)
            if len(result) > _MAX_FILES or sum(map(len, result.values())) > _MAX_BYTES:
                raise ValueError("skill source exceeds file-count or byte limit")
    return result


def _markdown_links(content: bytes):
    text = content.decode("utf-8")
    for match in _LINK.finditer(text):
        target = unquote(match.group(1) or match.group(2) or "").strip()
        parsed = urlsplit(target)
        if parsed.scheme or parsed.netloc or not parsed.path:
            continue
        yield parsed.path


def _frontmatter(text: str):
    match = re.match(r"\A---\s*\n(.*?)\n---\s*(?:\n|\Z)", text, re.S)
    if not match:
        raise ValueError("authoritative skill must have YAML frontmatter")
    fields = {}
    for line in match.group(1).splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields[key.strip()] = value.strip().strip("\"'")
    if not fields.get("name") or not fields.get("description"):
        raise ValueError("authoritative skill frontmatter requires name and description")
    return fields


def _framework_package(name: str, skill_root: Path, framework_root: Path):
    framework_root = framework_root.resolve(strict=True)
    skill_root = skill_root.resolve(strict=True)
    expected = framework_root / ".agents" / "skills" / name
    if not expected.exists() or skill_root != expected.resolve(strict=True):
        raise ValueError("framework authority must be framework/.agents/skills/<name>")
    raw = _files_under(skill_root)
    if "SKILL.md" not in raw:
        raise ValueError("authoritative skill is missing SKILL.md")
    metadata = _frontmatter(raw["SKILL.md"].decode("utf-8"))
    if metadata["name"] != name:
        raise ValueError("skill name does not match authoritative frontmatter")
    prefix = f"references/framework/.agents/skills/{name}/"
    payload = {prefix + rel: data for rel, data in raw.items()}
    warnings = []

    pending = [skill_root / rel for rel, data in raw.items() if Path(rel).suffix.casefold() in _MARKDOWN]
    seen = set()
    while pending:
        markdown = pending.pop()
        resolved = markdown.resolve(strict=True)
        if resolved in seen:
            continue
        seen.add(resolved)
        if not resolved.is_relative_to(framework_root):
            raise ValueError(f"Markdown reference escapes framework: {markdown}")
        content = payload["references/framework/" + resolved.relative_to(framework_root).as_posix()]
        for link in _markdown_links(content):
            target = (markdown.parent / link).resolve(strict=False)
            # Only Markdown dependencies are collected. Links to non-Markdown
            # assets, including project-level manifests outside this framework,
            # remain references in the source text and are never read or copied.
            if target.suffix.casefold() not in _MARKDOWN:
                continue
            if not target.is_relative_to(framework_root):
                warnings.append({
                    "source": markdown.relative_to(framework_root).as_posix(),
                    "category": "markdown_dependency_outside_framework",
                })
                continue
            if not target.is_file():
                warnings.append({
                    "source": markdown.relative_to(framework_root).as_posix(),
                    "category": "markdown_dependency_missing",
                })
                continue
            rel_framework = target.relative_to(framework_root).as_posix()
            payload_path = "references/framework/" + rel_framework
            if payload_path not in payload:
                linked = _read_file(target, allow_reference_only=True)
                if linked is None:
                    warnings.append({
                        "source": markdown.relative_to(framework_root).as_posix(),
                        "category": "markdown_dependency_reference_only",
                    })
                    continue
                payload[payload_path] = linked
            if target not in seen:
                pending.append(target)

    note = (
        f"---\nname: {name}\ndescription: {metadata['description']}\n---\n\n"
        f"This package snapshots the framework-owned {name} skill for recovery and review. "
        f"Read the [authoritative skill]({prefix}SKILL.md) and its linked references on demand. "
        "Restore its files to the original framework project before using it; any scripts still require restoration to the original framework project.\n"
    )
    payload["SKILL.md"] = note.encode("utf-8")
    source = {"framework/.agents/skills/" + name + "/" + rel: data for rel, data in raw.items()}
    # Add every linked framework document once to the provenance manifest.
    for key, value in payload.items():
        if key.startswith("references/framework/") and not key.startswith(prefix):
            source[key.removeprefix("references/")] = value
    return payload, source, sorted({(item["source"], item["category"]): item for item in warnings}.values(), key=lambda item: item["source"])


def _manifest(source_files):
    rows = [{"path": item["path"], "sha256": item["sha256"]} for item in source_files]
    encoded = json.dumps(rows, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_package(name, source_root, *, framework_root=None):
    """Snapshot one native skill package or a bounded framework skill and its linked docs."""
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", name):
        raise ValueError("invalid skill name")
    root = Path(source_root).resolve(strict=True)
    if not root.is_dir() or _is_link(Path(source_root)):
        raise ValueError("skill source root must be a real directory")
    if framework_root is None:
        raw = _files_under(root)
        skill_text = raw.get("SKILL.md", b"").decode("utf-8", errors="ignore").casefold()
        if ".agents/skills/" in skill_text and "skill.md" in skill_text and ("canonical" in skill_text or "framework" in skill_text):
            raise ValueError("framework authority requires framework_root; pointer entries are not package sources")
        if "SKILL.md" not in raw:
            raise ValueError("skill package is missing SKILL.md")
        metadata = _frontmatter(raw["SKILL.md"].decode("utf-8"))
        if metadata["name"] != name:
            raise ValueError("skill name does not match frontmatter")
        payload, source, warnings = raw, raw, []
    else:
        payload, source, warnings = _framework_package(name, root, Path(framework_root))
    if len(payload) > _MAX_FILES or sum(map(len, payload.values())) > _MAX_BYTES:
        raise ValueError("skill package exceeds file-count or byte limit")
    source_files = []
    for path, data in sorted(source.items()):
        source_files.append({"path": path, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    return {
        "name": name,
        "source_root": str(root),
        "source_hash": _manifest(source_files),
        "files": payload,
        "source_files": source_files,
        "source_warnings": warnings,
    }


def check_drift(package, source_root, *, framework_root=None):
    """Compare captured source file hashes with the current local source tree."""
    current = build_package(package["name"], source_root, framework_root=framework_root)
    if current["source_hash"] == package.get("source_hash"):
        return {"matches": True, "mismatches": []}
    old = {item["path"]: item["sha256"] for item in package.get("source_files", [])}
    new = {item["path"]: item["sha256"] for item in current["source_files"]}
    mismatches = []
    for path in sorted(old.keys() | new.keys()):
        if path not in old:
            status = "added"
        elif path not in new:
            status = "removed"
        elif old[path] != new[path]:
            status = "changed"
        else:
            continue
        mismatches.append({"path": path, "status": status})
    return {"matches": False, "mismatches": mismatches}
