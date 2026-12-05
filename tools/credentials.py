"""List public credential references for local configuration; never reveal keys."""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from huayang_os.config import RuntimeConfig
from huayang_os.credentials import CredentialError


def references(vault, kind=None):
    fields = ("id", "name", "kind", "service", "enabled", "usage")
    return [{field: row.get(field) for field in fields} for row in vault.list()
            if kind is None or row["kind"] == kind]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["list"])
    parser.add_argument("--kind", choices=["model_api", "api", "website", "application"])
    args = parser.parse_args()
    try:
        print(json.dumps(references(RuntimeConfig.load(ROOT).vault(), args.kind), ensure_ascii=False, indent=2))
        return 0
    except (OSError, ValueError, CredentialError):
        print("无法读取本机凭证引用，请先完成凭证中心初始化。", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
