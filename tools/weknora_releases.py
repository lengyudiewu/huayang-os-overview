"""Metadata-only public WeKnora release CLI. Never pulls or runs images."""
import argparse
import json
from pathlib import Path
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("discover", "freeze"))
    parser.add_argument("--framework-root", required=True, type=Path)
    parser.add_argument("--cache-dir", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--version")
    parser.add_argument("--include-prerelease", action="store_true")
    parser.add_argument("--allow-stale", action="store_true", help="Discovery only; visibly stale offline cache")
    parser.add_argument("--max-pages", type=int, default=3)
    parser.add_argument("--per-page", type=int, default=30)
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--baseline-commit", help="Compare immutable source tree; no compatibility approval")
    args = parser.parse_args()
    # Explicit framework source; existing project config only, no Vault calls.
    sys.path.insert(0, str(args.framework_root / "src"))
    from huayang_os.config import RuntimeConfig
    from huayang_os.weknora_releases import ReleaseCatalog, PublicFetcher, ReleaseError, atomic_json
    RuntimeConfig.load(args.framework_root)
    try:
        catalog = ReleaseCatalog(PublicFetcher(args.cache_dir, timeout=args.timeout),
                                 max_pages=args.max_pages, per_page=args.per_page)
        if args.action == "discover":
            result = catalog.discover(include_prerelease=args.include_prerelease,
                                      version=args.version, allow_stale=args.allow_stale)
        else:
            if not args.version or args.allow_stale:
                parser.error("freeze requires --version and disallows --allow-stale")
            result = catalog.freeze(args.version, baseline_commit=args.baseline_commit)
        if args.output:
            atomic_json(args.output, result)
        # Receipts can be large; stdout is a concise public result.
        summary = {key: result[key] for key in ("status", "target", "candidates", "blocked", "manifest_sha256", "bounded_listing") if key in result}
        if "candidates" in summary:
            summary["candidate_count"] = len(summary["candidates"])
            summary["candidates"] = summary["candidates"][:5]
        if args.output:
            summary["output"] = str(args.output.absolute())
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 2 if result["status"] == "blocked" else 0
    except ReleaseError as exc:
        print(json.dumps({"status": "blocked", "reason": str(exc)}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
