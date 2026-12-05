"""Inspect or CAS-save the same non-secret settings used by the workbench."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from huayang_os.config import RuntimeConfig
from huayang_os.model_bindings import load_config, save_config, catalog, ensure_api_route


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('get', 'save', 'catalog', 'route'))
    parser.add_argument('--file', type=Path)
    parser.add_argument('--expected-revision', type=int)
    parser.add_argument('--actor')
    parser.add_argument('--connection-id')
    parser.add_argument('--provider-model')
    parser.add_argument('--gateway-model')
    parser.add_argument('--refresh', action='store_true')
    parser.add_argument('--instance-file')
    args = parser.parse_args()
    runtime = RuntimeConfig.load(ROOT, instance_file=args.instance_file)
    if args.command == 'get':
        result = load_config(runtime)
    elif args.command == 'catalog':
        result = catalog(runtime, connection_id=args.connection_id, refresh=args.refresh)
    elif args.command == 'route':
        if not all((args.actor, args.connection_id, args.provider_model, args.gateway_model)):
            parser.error('route requires actor, connection-id, provider-model and gateway-model')
        result = ensure_api_route(runtime, args.connection_id, args.provider_model, args.gateway_model, args.actor)
    else:
        if args.file is None or args.expected_revision is None or not args.actor:
            parser.error('save requires file, expected-revision and actor')
        result = save_config(runtime, json.loads(args.file.read_text(encoding='utf-8-sig')),
                             expected_revision=args.expected_revision, actor=args.actor)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf8')
    raise SystemExit(main())
