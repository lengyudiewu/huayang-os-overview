"""Evaluate a frozen, bounded paired experiment; never run or adopt a candidate.

The trusted caller freezes contract_fingerprint(contract) before observing results,
and freezes the candidate fingerprint before opening the holdout. Keep both pins
outside candidate control. Hashes establish byte identity, not timing, authorship,
semantic correctness, absence of leakage, or statistical significance.

Contract metrics have role (quality/resource/complexity), direction (higher/lower),
unit, minimum, maximum and max_regression in that unit. The task owner explicitly
freezes each permitted regression; use zero for an inviolable metric. Every
candidate case must satisfy every hard boundary and declared regression limit.
At least one preregistered benefit must pass on holdout means; its positive absolute
threshold is mandatory and its optional relative threshold must also pass. This
permits unchanged quality with materially lower cost/time. It does not turn an
engineering threshold into a statistical significance claim.

Evidence measurements are finite bounded numbers or null; missing is unknown.
Each baseline/candidate observation has input_sha256, method_sha256, execution_class, metrics and
refs. refs bind locally retained evidence bytes, not the truth of authored metrics.
Only complete, reviewed, declared-real holdouts can be eligible_for_review. That
decision never authorizes Git adoption, service activation, or knowledge writes.
The reported relative_gain is a JSON number when representable, a decimal string
outside float range, or null when undefined (zero baseline); it is never infinity.
"""
from __future__ import annotations

from decimal import Context, Decimal, ROUND_HALF_EVEN, localcontext
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path, PurePosixPath
import re

SCHEMA = "huayang-evaluation-contract-v1"
MAX_EVIDENCE_BYTES = 4 * 1024 * 1024
MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_TOTAL_EVIDENCE_BYTES = 64 * 1024 * 1024


class ContractError(ValueError):
    """Malformed frozen input, distinct from a measured candidate rejection."""


def load_json(path):
    """Read one bounded UTF-8 JSON input, rejecting ambiguous keys and numbers."""
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _require(key not in result, "duplicate JSON key: " + key[:120])
            result[key] = value
        return result

    def invalid_constant(value):
        raise ContractError("non-finite JSON number: " + value)

    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_INPUT_BYTES + 1)
    _require(len(raw) <= MAX_INPUT_BYTES, "JSON input exceeds 4 MiB limit")
    try:
        return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique,
                          parse_constant=invalid_constant)
    except ContractError:
        raise
    except RecursionError as exc:
        raise ContractError("JSON input nesting exceeds parser limit") from exc
    except (UnicodeError, ValueError) as exc:
        raise ContractError("invalid UTF-8 JSON input") from exc


def _require(condition, message):
    if not condition:
        raise ContractError(message)


def _number(value):
    # Bound arithmetic too; finite inputs near float max can overflow differences.
    return type(value) in (int, float) and abs(value) <= 1e100 and math.isfinite(value)


def _hash(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _exact(value):
    # Exact arithmetic on the supplied int/float's decimal representation.
    # Decimal's ambient precision must not round away a failed gate or a loss.
    return Fraction(str(value))


def _json_number(value):
    """Presentation only: never use a rounded display value for a decision."""
    if value is None:
        return None
    try:
        converted = float(value)
    except OverflowError:
        converted = math.inf
    if math.isfinite(converted) and (converted != 0 or value == 0):
        return converted
    with localcontext(Context(prec=28, rounding=ROUND_HALF_EVEN)):
        return str(Decimal(value.numerator) / Decimal(value.denominator))


def contract_fingerprint(contract):
    """Canonical JSON SHA256; the expected pin must be retained independently."""
    validate_contract(contract)
    raw = json.dumps(contract, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def validate_contract(contract):
    _require(isinstance(contract, dict), "contract must be an object")
    fields = {"schema", "id", "scope", "baseline_sha256", "metrics", "benefits",
              "development_inputs", "holdout_inputs", "min_holdout_pairs"}
    _require(set(contract) == fields, "unexpected or missing contract fields")
    _require(contract["schema"] == SCHEMA, "unsupported contract schema")
    _require(_text(contract["id"]) and _text(contract["scope"]), "id and scope required")
    _require(_hash(contract["baseline_sha256"]), "baseline fingerprint required")
    metrics = contract["metrics"]
    _require(isinstance(metrics, dict) and 1 <= len(metrics) <= 32, "1..32 metrics required")
    for name, metric in metrics.items():
        _require(_text(name) and isinstance(metric, dict), "named metric required")
        _require(set(metric) == {"role", "direction", "unit", "minimum", "maximum", "max_regression"},
                 "unexpected metric fields: " + name)
        _require(metric["role"] in ("quality", "resource", "complexity"), "invalid metric role")
        _require(metric["direction"] in ("higher", "lower") and _text(metric["unit"]), "metric direction/unit required")
        _require(all(_number(metric[k]) for k in ("minimum", "maximum", "max_regression")), "finite metric bounds required")
        _require(metric["minimum"] <= metric["maximum"] and metric["max_regression"] >= 0, "invalid metric bounds")
    _require(any(m["role"] == "quality" for m in metrics.values()), "at least one quality metric required")
    benefits = contract["benefits"]
    _require(isinstance(benefits, list) and 1 <= len(benefits) <= 32, "preregister benefits")
    for benefit in benefits:
        _require(isinstance(benefit, dict) and {"metric", "min_absolute"} <= set(benefit)
                 and set(benefit) <= {"metric", "min_absolute", "min_relative"}, "invalid benefit fields")
        _require(_text(benefit["metric"]) and benefit["metric"] in metrics and _number(benefit["min_absolute"])
                 and benefit["min_absolute"] > 0, "positive absolute benefit required")
        if "min_relative" in benefit:
            _require(_number(benefit["min_relative"]) and 0 < benefit["min_relative"] <= 1,
                     "relative threshold must be in (0,1]")
    dev, holdout = contract["development_inputs"], contract["holdout_inputs"]
    _require(isinstance(dev, list) and isinstance(holdout, list) and dev and holdout,
             "nonempty development and holdout sets required")
    _require(len(dev) + len(holdout) <= 1000 and all(_hash(h) for h in dev + holdout), "bounded SHA256 input sets required")
    _require(len(set(dev + holdout)) == len(dev + holdout), "development/holdout input identities must be disjoint and unique")
    minimum = contract["min_holdout_pairs"]
    _require(type(minimum) is int and 1 <= minimum <= len(holdout), "invalid minimum holdout sample size")
    return contract


class _EvidenceReader:
    """Per-evaluation IO bound; even invalid file bytes consume this allowance."""

    def __init__(self, root):
        self.root = Path(root).resolve()
        self.remaining = MAX_TOTAL_EVIDENCE_BYTES

    def verify(self, refs):
        if not isinstance(refs, list) or not refs or len(refs) > 32:
            return ["missing_or_invalid_evidence_refs"]
        problems = []
        for ref in refs:
            if not isinstance(ref, dict) or set(ref) != {"path", "sha256", "bytes"}:
                problems.append("invalid_evidence_ref")
                continue
            relative = ref["path"]
            if (not isinstance(relative, str) or not relative or "\\" in relative or ":" in relative
                    or PurePosixPath(relative).is_absolute() or any(p in ("", ".", "..") for p in relative.split("/"))):
                problems.append("unsafe_evidence_path")
                continue
            if not _hash(ref["sha256"]) or type(ref["bytes"]) is not int or not 0 < ref["bytes"] <= MAX_EVIDENCE_BYTES:
                problems.append("invalid_evidence_identity")
                continue
            if ref["bytes"] > self.remaining:
                problems.append("evidence_read_budget_exceeded")
                continue
            path = self.root.joinpath(*relative.split("/"))
            try:
                if any(p.is_symlink() or getattr(p, "is_junction", lambda: False)()
                       for p in (path, *path.parents) if p != self.root.parent):
                    raise ValueError("redirected evidence path")
                if not path.resolve().is_relative_to(self.root) or not path.is_file():
                    raise ValueError("evidence outside root or missing")
                with path.open("rb") as stream:
                    raw = stream.read(min(MAX_EVIDENCE_BYTES + 1, self.remaining + 1))
                self.remaining -= len(raw)
                if self.remaining < 0:
                    problems.append("evidence_read_budget_exceeded")
                    continue
                if len(raw) != ref["bytes"] or hashlib.sha256(raw).hexdigest() != ref["sha256"]:
                    raise ValueError("evidence bytes changed")
            except (OSError, ValueError):
                problems.append("unavailable_or_changed_evidence:" + relative)
        return problems


def evaluate(contract, evidence, *, expected_contract_sha256, expected_candidate_sha256, evidence_root):
    """Return reject/inconclusive/eligible_for_review, with scoped evidence details.

    All preregistered holdouts are required, even if min_holdout_pairs is smaller;
    this avoids selecting a favorable subset. Development results never contribute
    to holdout benefit estimates. Repeated input hashes do not increase sample size.
    """
    fingerprint = contract_fingerprint(contract)
    _require(_hash(expected_contract_sha256) and _hash(expected_candidate_sha256), "trusted external pins required")
    _require(fingerprint == expected_contract_sha256, "frozen contract fingerprint changed")
    _require(expected_candidate_sha256 != contract["baseline_sha256"], "distinct candidate fingerprint required")
    _require(isinstance(evidence, dict), "evidence must be an object")
    reader = _EvidenceReader(evidence_root)
    rejected, unknown = [], []
    if evidence.get("contract_sha256") != fingerprint:
        rejected.append("evidence_contract_binding_mismatch")
    if evidence.get("candidate_sha256") != expected_candidate_sha256:
        rejected.append("evidence_candidate_binding_mismatch")
    review = evidence.get("separation_review", {})
    if not isinstance(review, dict):
        review = {}
    review_status = review.get("status")
    if review_status == "fail":
        rejected.append("holdout_separation_review_failed")
    elif review_status != "pass":
        unknown.append("holdout_separation_not_reviewed")
    unknown.extend(reader.verify(review.get("refs")))
    rows = evidence.get("pairs", [])
    _require(isinstance(rows, list) and len(rows) <= 1000, "bounded evidence pair list required")
    seen, observed_holdout, complete_holdout, execution_classes = set(), set(), [], set()
    per_case = []
    for pair in rows:
        _require(isinstance(pair, dict), "pair must be an object")
        identity, split = pair.get("input_sha256"), pair.get("split")
        _require(_hash(identity), "pair input fingerprint required")
        if identity in seen:
            rejected.append("duplicate_input_pair:" + identity)
            continue
        seen.add(identity)
        if split not in ("development", "holdout") or identity not in contract[split + "_inputs"]:
            rejected.append("unregistered_input_or_split:" + identity)
            continue
        if split == "holdout":
            observed_holdout.add(identity)
        baseline, candidate = pair.get("baseline", {}), pair.get("candidate", {})
        _require(isinstance(baseline, dict) and isinstance(candidate, dict), "run observations required")
        complete = True
        for label, run, pin in (("baseline", baseline, contract["baseline_sha256"]),
                                ("candidate", candidate, expected_candidate_sha256)):
            if run.get("input_sha256") != identity:
                rejected.append("run_input_binding_mismatch:" + identity + ":" + label)
                complete = False
            if run.get("method_sha256") != pin:
                rejected.append("run_method_binding_mismatch:" + identity + ":" + label)
                complete = False
            ref_errors = reader.verify(run.get("refs"))
            unknown.extend(identity + ":" + label + ":" + reason for reason in ref_errors)
            complete = complete and not ref_errors
            if run.get("execution_class") not in ("real_task", "replay", "synthetic"):
                unknown.append("unknown_execution_class:" + identity + ":" + label)
                complete = False
        if baseline.get("execution_class") != candidate.get("execution_class"):
            rejected.append("paired_execution_class_mismatch:" + identity)
            complete = False
        if split == "holdout":
            execution_classes.add(str(candidate.get("execution_class")))
        a, b = baseline.get("metrics", {}), candidate.get("metrics", {})
        _require(isinstance(a, dict) and isinstance(b, dict), "metric observations must be objects")
        deltas = {}
        for name, metric in contract["metrics"].items():
            before, after = a.get(name), b.get(name)
            if before is not None and not _number(before) or after is not None and not _number(after):
                rejected.append("invalid_numeric_measurement:" + identity + ":" + name)
                complete = False
                continue
            # A known candidate failure remains a failure even if its baseline is
            # unknown. Never let missing measurements hide an observed hard gate.
            if after is not None and not _exact(metric["minimum"]) <= _exact(after) <= _exact(metric["maximum"]):
                rejected.append("candidate_hard_bound_failed:" + identity + ":" + name)
            if before is None or after is None:
                unknown.append("unknown_measurement:" + identity + ":" + name)
                complete = False
                continue
            gain = _exact(after) - _exact(before) if metric["direction"] == "higher" else _exact(before) - _exact(after)
            deltas[name] = _json_number(gain)
            if gain < -_exact(metric["max_regression"]):
                rejected.append("metric_regression:" + identity + ":" + name)
        per_case.append({"input_sha256": identity, "split": split, "oriented_gains": deltas, "complete": complete})
        if split == "holdout" and complete:
            complete_holdout.append((a, b))
    missing = set(contract["holdout_inputs"]) - observed_holdout
    if missing:
        unknown.append("missing_preregistered_holdout_pairs")
    if len(complete_holdout) < contract["min_holdout_pairs"]:
        unknown.append("insufficient_complete_holdout_pairs")
    if execution_classes != {"real_task"}:
        unknown.append("real_holdout_evidence_not_established")
    benefit_results = []
    if complete_holdout:
        for benefit in contract["benefits"]:
            name = benefit["metric"]
            before = sum(_exact(a[name]) for a, _ in complete_holdout) / len(complete_holdout)
            after = sum(_exact(b[name]) for _, b in complete_holdout) / len(complete_holdout)
            gain = after - before if contract["metrics"][name]["direction"] == "higher" else before - after
            relative = gain / abs(before) if before else None
            relative_ok = "min_relative" not in benefit or relative is not None and relative >= _exact(benefit["min_relative"])
            passed = gain >= _exact(benefit["min_absolute"]) and relative_ok
            if gain >= _exact(benefit["min_absolute"]) and "min_relative" in benefit and relative is None:
                passed = None
            benefit_results.append({"metric": name, "baseline_mean": _json_number(before), "candidate_mean": _json_number(after),
                                    "absolute_gain": _json_number(gain), "relative_gain": _json_number(relative),
                                    "passed": passed})
    if not any(b["passed"] for b in benefit_results) and any(b["passed"] is None for b in benefit_results):
        unknown.append("required_relative_benefit_undefined_at_zero_baseline")
    if not unknown and not any(b["passed"] for b in benefit_results):
        rejected.append("no_preregistered_material_benefit")
    decision = "reject" if rejected else "inconclusive" if unknown else "eligible_for_review"
    level = ("synthetic_only" if execution_classes == {"synthetic"} else "replay_only" if execution_classes == {"replay"}
             else "incomplete_or_mixed" if unknown else "single_real_case" if len(complete_holdout) == 1 else "bounded_real_holdout")
    return {"schema": "huayang-evaluation-decision-v1", "decision": decision,
            "contract_sha256": fingerprint, "candidate_sha256": expected_candidate_sha256,
            "scope": contract["scope"], "rejections": sorted(set(rejected)), "unknowns": sorted(set(unknown)),
            "evidence_level": level, "planned_holdout_pairs": len(contract["holdout_inputs"]),
            "complete_holdout_pairs": len(complete_holdout), "benefits": benefit_results, "per_case": per_case,
            "adoption_authorized": False, "runtime_changed": False,
            "limits": ["Evidence classes and measurements are caller attestations; byte checks are not semantic authentication.",
                       "No statistical significance, cross-project generalization, or long-term RSI claim.",
                       "No candidate execution, Git adoption, service activation or knowledge write is performed."]}
