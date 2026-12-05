"""Install the existing knowledge connection and skill entrypoints for this user."""
import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from huayang_os.codex import CodexConnection, CodexConnectionError
from huayang_os.config import RuntimeConfig
from huayang_os.project_skills import SKILL_NAMES, project_installation


def skill_entries(framework_root, skills_root, python_executable):
    entries = []
    for name in SKILL_NAMES:
        source = framework_root / ".agents" / "skills" / name / "SKILL.md"
        text = source.read_text(encoding="utf-8")
        if not text.startswith("---\n") or "\n---\n" not in text[4:]:
            raise CodexConnectionError("权威技能的元数据格式无效")
        frontmatter = text[:text.index("\n---\n", 4) + 5]
        body = (
            "\n这是花漾OS在本机各项目中的技能入口。使用时先读取完整的"
            f"[权威技能](<{source.as_posix()}>)，遵循其中已验证的工作流程。\n\n"
            "技能正文和配套文档只在原工程维护；本入口是普通文件，没有目录链接。"
            "原文中涉及SKILL.md路径解析时，传入上面权威技能的完整路径，"
            "不要传入本入口路径。\n\n"
            f"工程根：`{framework_root.as_posix()}`。"
            f"执行工程工具时使用Python：`{python_executable.as_posix()}`。"
            "相对工具和文档路径从工程根定位，业务项目和知识适用范围仍按当前用户任务判断。\n"
        )
        path = skills_root / name / "SKILL.md"
        expected = (frontmatter + body).encode("utf-8")
        for candidate in (skills_root, path.parent, path):
            if candidate.resolve() != candidate.absolute() or candidate.is_symlink():
                raise CodexConnectionError("用户技能目录被重定向，未修改")
        original = path.read_bytes() if path.is_file() else None
        if path.exists() and original is None:
            raise CodexConnectionError("用户技能槽位不是普通文件，未修改")
        if original is not None and original != expected:
            raise CodexConnectionError("已有同名用户技能与当前入口不同，保留原文件")
        entries.append((path, expected, original))
    return entries


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("preview", "install", "check"))
    args = parser.parse_args(argv)
    try:
        user_root = Path(os.environ.get("USERPROFILE", str(Path.home()))).absolute()
        config_home = Path(os.environ.get("CODEX_HOME", str(user_root / ".codex"))).absolute()
        skills_root = user_root / ".agents" / "skills"
        runtime = RuntimeConfig.load(ROOT)
        python = Path(sys.executable).resolve()
        connection = CodexConnection(runtime, ROOT, python_executable=python,
                                     helper_path=ROOT / "tools/mcp_headers.py", config_home=config_home)
        # Both sides are validated before writing either. The existing MCP merge
        # preserves unrelated settings and checks managed-content fingerprints.
        connection.plan()
        entries = skill_entries(ROOT, skills_root, python)
        if args.command == "install":
            created = []
            directories = []
            with project_installation(user_root):
                connection.plan()
                entries = skill_entries(ROOT, skills_root, python)
                try:
                    for path, content, original in entries:
                        if original is not None:
                            continue
                        for directory in (skills_root.parent, skills_root, path.parent):
                            if not directory.exists():
                                directory.mkdir()
                                directories.append(directory)
                        with path.open("xb") as stream:
                            created.append((path, content))
                            stream.write(content)
                        if path.read_bytes() != content:
                            raise CodexConnectionError("用户技能写入核对失败")
                    result = connection.install()
                except Exception:
                    for path, content in reversed(created):
                        if path.is_file() and path.read_bytes() == content:
                            path.unlink()
                    for directory in reversed(directories):
                        if directory.is_dir() and not any(directory.iterdir()):
                            directory.rmdir()
                    raise
            entries = skill_entries(ROOT, skills_root, python)
        else:
            result = getattr(connection, args.command)()
        result["skills"] = {
            "scope": "user", "root": str(skills_root), "mode": "regular-file-entrypoints",
            "paths": [str(path) for path, _, _ in entries],
            "skills_match": all(original == content for _, content, original in entries),
            "authoritative_source": str(ROOT / ".agents" / "skills"),
        }
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 2 if args.command == "check" and (not result["configuration_matches"] or not result["skills"]["skills_match"]) else 0
    except CodexConnectionError as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=False), file=sys.stderr)
    except Exception:
        print(json.dumps({"error": "用户级知识接入未完成；请检查知识配置、路径和写入权限"}, ensure_ascii=False), file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
