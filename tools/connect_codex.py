"""Configure framework MCP and skills for one explicitly selected Codex project."""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from huayang_os.codex import CodexConnection, CodexConnectionError
from huayang_os.knowledge import KnowledgeError
from huayang_os.project_skills import ProjectSkills, project_installation


def load_runtime(framework_root):
    """Always resolve application settings from the framework checkout."""
    from huayang_os.config import RuntimeConfig

    return RuntimeConfig.load(framework_root)


def main(argv=None, *, runtime_loader=None, stdout=None, stderr=None):
    parser = argparse.ArgumentParser(
        description=("预览、安装或核对framework的Codex原生知识连接和三项技能；"
                     "默认安装到framework自身，也可用--project-root选择桌面项目根；不改全局配置、不调用模型")
    )
    parser.add_argument("command", choices=("preview", "install", "check"))
    parser.add_argument("--project-root", type=Path,
                        help="Codex桌面项目的primary folder；缺省为本framework根目录")
    args = parser.parse_args(argv)
    output = stdout if stdout is not None else sys.stdout
    errors = stderr if stderr is not None else sys.stderr
    project_root = (args.project_root or ROOT).resolve()
    try:
        runtime = (runtime_loader or load_runtime)(ROOT)
        connection = CodexConnection(runtime, project_root, python_executable=sys.executable,
                                     helper_path=ROOT / "tools/mcp_headers.py")
        skills = ProjectSkills(ROOT, project_root)
        if args.command == "install":
            # The same selected-project lock covers both preflights, both writes
            # and rollback. Other complete installs cannot enter this window.
            with project_installation(project_root) as transaction:
                connection.plan()
                skills.plan()
                skill_result = skills.install(transaction=transaction)
                directories = skill_result.pop("_created_directories", [])
                try:
                    connection_result = connection.install()
                except Exception:
                    skills.rollback_created(skill_result.get("links_created", []), directories,
                                            transaction=transaction)
                    raise
        else:
            connection_result = getattr(connection, args.command)()
            skill_result = getattr(skills, args.command)()
        result = {
            **connection_result,
            "project_root": str(project_root),
            "skills": skill_result,
        }
        print(json.dumps(result, ensure_ascii=False, indent=2), file=output)
        if args.command == "check" and (
                not connection_result["configuration_matches"]
                or not skill_result["skills_match"]):
            return 2
        return 0
    except (CodexConnectionError, KnowledgeError) as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=False), file=errors)
    except Exception:
        print(json.dumps({"error": "无法读取framework运行配置或保存所选项目的Codex连接与技能，请检查配置、依赖与路径权限"},
                         ensure_ascii=False), file=errors)
    return 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
