"""Small Git candidate lifecycle; trusted local validation, no model calls."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from huayang_os.improvements import Improvement, ImprovementError


def main(argv=None):
    parser = argparse.ArgumentParser(description="冻结外部验证标准，检查Git候选，再采用或有记录地恢复；本地命令不是安全沙盒")
    parser.add_argument("--repo", type=Path, required=True, help="干净、已有基线提交的Git根目录")
    parser.add_argument("--state-dir", type=Path, required=True, help="仓库外独占工作目录；不复用已有状态")
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare", help="冻结允许路径、验证argv/外部文件、超时与检查次数")
    prepare.add_argument("--policy", type=Path, required=True, help="调用方提供的JSON标准，位于候选目录外")
    for command in ("baseline", "check", "adopt", "rollback", "status"):
        commands.add_parser(command)
    commands.add_parser("reconcile", help="核对已执行但结果不明的采用；不重新合并或执行验证")
    args = parser.parse_args(argv)
    try:
        operation = Improvement(args.repo, args.state_dir)
        if args.command == "prepare":
            _path = args.policy.resolve()
            if _path == operation.root or operation.root in _path.parents:
                raise ImprovementError("验证标准必须来自状态/候选目录之外")
            specification = json.loads(_path.read_text(encoding="utf-8-sig"))
            result = operation.prepare(specification)
        else:
            result = getattr(operation, args.command)()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 2 if args.command in ("baseline", "check") and not result["passed"] else 0
    except (ImprovementError, OSError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        print(json.dumps({"error": str(exc), "action": "Inspect status and original result; no automatic retry performed"}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
