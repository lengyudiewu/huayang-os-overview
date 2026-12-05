"""One-shot entry called solely by the existing Windows CLI supervisor."""
import argparse
from pathlib import Path
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--framework-root', required=True, type=Path)
    parser.add_argument('--request-id', required=True)
    parser.add_argument('--request-sha256', required=True)
    parser.add_argument('--launch-id', required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.framework_root / 'src'))
    from huayang_os.config import RuntimeConfig
    from huayang_os.weknora_upgrade_host import execute
    try:
        result = execute(RuntimeConfig.load(args.framework_root), args.request_id,
                         args.request_sha256, args.launch_id)
        return 0 if result['status'] == 'completed' else 2
    except Exception:
        # Launch intent remains unknown. Never retry from missing process alone.
        return 3


if __name__ == '__main__':
    raise SystemExit(main())
