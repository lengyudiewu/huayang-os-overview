"""Plan-first maintenance; production execution requires a separate exact contract."""
import argparse
import json
from pathlib import Path
import sys


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--framework-root", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--operation-id")
    parser.add_argument("--backup-operation")
    parser.add_argument("--execute", action="store_true", help="Execute isolated action or separately authorized production contract")
    parser.add_argument("--expected-manifest-sha256", help="Required for execution; exact reviewed manifest fingerprint")
    parser.add_argument("--release-version")
    parser.add_argument("--release-cache", type=Path)
    parser.add_argument("--freeze-output", type=Path)
    parser.add_argument("--baseline-commit")
    parser.add_argument("--slot", choices=("old", "new"))
    parser.add_argument("--maintenance-authorization", type=Path)
    parser.add_argument("--authorization-sha256")
    parser.add_argument("action", nargs="?", default="plan", choices=("plan", "discover", "check", "seal", "backup",
        "freeze", "inventory", "api-read-probe", "api-write-probe", "restore-old", "restore-new", "migrate", "verify-old", "verify-new", "activate-old", "read-active", "cutover", "rollback", "commit-writes", "abort-maintenance", "activate-ingress", "status"))
    args = parser.parse_args(argv)
    sys.path.insert(0, str(args.framework_root.resolve() / "src"))
    from huayang_os.weknora_maintenance import Maintenance, MaintenanceError, TARGET, read_json, require
    from huayang_os.locking import LockBusy
    try:
        manifest = read_json(args.manifest)
        production = manifest.get('scope') == 'production' and bool(manifest.get('production_execution'))
        if production:
            from huayang_os.weknora_production import ProductionMaintenance, ACTION_NAMES
            from huayang_os.weknora_maintenance import file_hash, no_links
            authorization = None
            if args.maintenance_authorization is not None:
                require(args.authorization_sha256 is not None and file_hash(no_links(args.maintenance_authorization)) == args.authorization_sha256,
                        'reviewed_production_authorization_hash_required')
                authorization = read_json(args.maintenance_authorization)
            maintenance = ProductionMaintenance(args.framework_root, manifest, authorization=authorization)
            if args.execute or args.action.startswith('verify-'):
                require(args.action in ACTION_NAMES and args.operation_id is not None, 'production_action_operation_required')
                require(args.expected_manifest_sha256 == maintenance.fingerprint, 'reviewed_manifest_hash_required')
                maintenance.authorize_action(args.action, args.operation_id)
        else:
            maintenance = Maintenance(args.framework_root, manifest)
        read_only = {"plan", "discover", "freeze", "inventory", "check", "verify-old", "verify-new", "read-active", "status"}
        if args.action not in read_only and not args.execute:
            result = {**maintenance.plan(), "requested_action": args.action, "status": "plan_only"}
        elif args.action == "plan":
            result = maintenance.plan()
        elif args.action in ("discover", "freeze"):
            from huayang_os.weknora_releases import ReleaseCatalog, PublicFetcher
            from huayang_os.weknora_maintenance import inside, atomic_json
            require(args.release_cache is not None, "explicit_release_cache_required")
            inside(args.release_cache, args.framework_root / ".build/experiments")
            catalog = ReleaseCatalog(PublicFetcher(args.release_cache))
            if args.action == "discover":
                result = catalog.discover(version=args.release_version)
            else:
                require(args.release_version is not None and args.freeze_output is not None, "explicit_target_and_freeze_output_required")
                inside(args.freeze_output, args.framework_root / ".build/experiments")
                baseline = args.baseline_commit or read_json(args.framework_root / "upstream/weknora.lock.json")["commit"]
                result = catalog.freeze(args.release_version, baseline_commit=baseline)
                atomic_json(args.freeze_output, result)
        elif args.action == "inventory":
            result = maintenance.inventory()
        elif args.action == "check":
            result = maintenance.check()
        elif args.action == "status":
            require(args.operation_id is not None, "operation_id_required")
            result = maintenance.status(args.operation_id)
        elif args.action == "read-active":
            result = maintenance.read_active()
        elif args.action.startswith("verify-"):
            require(args.backup_operation is not None, "backup_operation_required")
            result = maintenance.verify(args.action.split("-")[1], args.backup_operation)
        elif args.action == 'activate-ingress':
            require(production and args.execute, 'production_ingress_activation_contract_required')
            result = maintenance.activate_ingress(args.operation_id)
        elif args.action == 'commit-writes':
            require(production and args.execute, 'production_write_commit_contract_required')
            result = maintenance.commit_writes(args.operation_id)
        elif args.action == 'abort-maintenance':
            require(production and args.execute, 'production_abort_contract_required')
            result = maintenance.abort_maintenance(args.operation_id, args.backup_operation)
        else:
            require(args.operation_id is not None, "operation_id_required")
            require(args.expected_manifest_sha256 == maintenance.fingerprint, "reviewed_manifest_hash_required")
            if args.action in ("seal", "backup"):
                result = getattr(maintenance, args.action)(args.operation_id)
            elif args.action == "api-write-probe":
                result = maintenance.api_write_probe(args.operation_id)
            else:
                require(args.backup_operation is not None, "backup_operation_required")
                if args.action.startswith("restore-"):
                    result = maintenance.restore(args.operation_id, args.backup_operation, args.action.split("-")[1])
                elif args.action == "api-read-probe":
                    require(args.slot is not None, "explicit_api_probe_slot_required")
                    result = maintenance.api_read_probe(args.operation_id, args.backup_operation, args.slot)
                elif args.action == "migrate":
                    result = maintenance.migrate(args.operation_id, args.backup_operation)
                elif production:
                    require(args.action in ('cutover','rollback'), 'production_action_not_supported')
                    result = getattr(maintenance,args.action)(args.operation_id,args.backup_operation)
                else:
                    result = maintenance.pointer(args.operation_id, args.backup_operation, rollback=args.action == "rollback",
                                                 initialize_old=args.action == "activate-old")
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (MaintenanceError, LockBusy) as error:
        print(json.dumps({"status": "blocked", "code": str(error)}, ensure_ascii=False))
        return 2
    except Exception:
        # Never print private paths, env, SQL, database response or subprocess exceptions.
        print(json.dumps({"status": "blocked", "code": "maintenance_internal_error_no_automatic_retry"}))
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
