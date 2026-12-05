"""Check frozen paired measurements; never execute, publish or adopt a candidate."""

import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from huayang_os.evaluation import ContractError, evaluate, load_json


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("contract", type=Path)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--contract-sha256", required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--rrsi-selection", type=Path, help="Frozen method-comparison selection policy; omitted for ordinary defect fixes")
    parser.add_argument("--rrsi-selection-sha256", help="Trusted caller's pre-observation pin of selection policy bytes")
    args = parser.parse_args(argv)
    try:
        if bool(args.rrsi_selection) != bool(args.rrsi_selection_sha256):
            raise ValueError("RRSI selection and its frozen SHA256 are required together")
        if args.rrsi_selection:
            from huayang_os.rrsi_selection import recommend, SelectionPolicy
            with args.rrsi_selection.open('rb') as stream:
                raw = stream.read(262145)
            if len(raw) > 262144 or hashlib.sha256(raw).hexdigest() != args.rrsi_selection_sha256:
                raise ValueError("Frozen RRSI selection changed or exceeds bound")
            selection = load_json(args.rrsi_selection)
            with args.rrsi_selection.open('rb') as stream:
                unchanged = stream.read(262145) == raw
            if not unchanged:
                raise ValueError("RRSI selection changed during read")
            selection["policy"] = SelectionPolicy(**selection.pop("policy", {}))
            result = recommend(load_json(args.contract), load_json(args.evidence),
                expected_contract_sha256=args.contract_sha256,
                expected_candidate_sha256=args.candidate_sha256,
                evidence_root=args.evidence_root, **selection)
            print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
            return 0 if result["recommendation"] == "eligible_for_existing_adoption_review" else 2
        result = evaluate(load_json(args.contract), load_json(args.evidence),
                          expected_contract_sha256=args.contract_sha256,
                          expected_candidate_sha256=args.candidate_sha256,
                          evidence_root=args.evidence_root)
    except (ContractError, OSError, ValueError, TypeError) as exc:
        print(json.dumps({"kind": "invalid_input", "error": str(exc)[:500],
                          "adoption_authorized": False, "runtime_changed": False},
                         ensure_ascii=False))
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
    return 0 if result["decision"] == "eligible_for_review" else 2


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
