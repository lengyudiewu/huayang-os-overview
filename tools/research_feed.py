"""Bounded JSON research feed entry for an active Codex conversation only."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from huayang_os.config import RuntimeConfig
from huayang_os.flow_state import FlowError, FlowState, redact
from huayang_os.research_feed import ResearchFeed, dispatch_feed, strict_json


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('check', 'verify', 'prepare-screen', 'receipt', 'final-review', 'pending'))
    parser.add_argument('--input', type=Path, help='UTF-8 JSON; otherwise stdin')
    parser.add_argument('--instance', type=Path, help='Existing non-secret instance configuration')
    parser.add_argument('--limit', type=int, default=100, help='pending page size, 1–100')
    parser.add_argument('--offset', type=int, default=0)
    args = parser.parse_args(argv)
    try:
        runtime = RuntimeConfig.load(ROOT, instance_file=args.instance)
        feed = ResearchFeed(FlowState(runtime.work_root / 'knowledge-flow'))
        request = {}
        if args.command != 'pending':
            if args.input:
                with args.input.open('rb') as stream:
                    raw = stream.read(2097153)
            else:
                raw = sys.stdin.buffer.read(2097153)
            if len(raw) > 2097152:
                raise FlowError('研究请求最多 2 MiB；不静默截断')
            request = strict_json(raw.decode('utf-8-sig'))
            if not isinstance(request, dict):
                raise FlowError('研究请求须为 JSON 对象')
        if args.command == 'pending':
            request = {'limit': args.limit, 'offset': args.offset}
        result = dispatch_feed(feed, 'inspect' if args.command == 'check' else args.command, request, runtime=runtime)
        print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
        return 0
    except Exception as exc:
        print(json.dumps({'error': redact(str(exc)), 'automatic_retry': False, 'model_calls': 0}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf8')
    sys.stderr.reconfigure(encoding='utf8')
    raise SystemExit(main())
