"""Experimental bridge, not an evaluator, queue, adopter or execution service.

All upstream files remain unmodified. Existing evaluation owns every evidence and
hard-boundary check. RRSI provides a second, pure recommendation filter only.
Score is an explicitly selected quality metric in [0,1]. C is the explicitly
selected resource unit, not automatically token cost or cash expenditure.
"""
from dataclasses import dataclass
import math
from statistics import fmean

from huayang_os import evaluation
from .vendor.rrsi.evaluate import EvalResult
from .vendor.rrsi.schedule import edit_budget
from .vendor.rrsi.selection import Candidate, select_round


@dataclass(frozen=True)
class SelectionPolicy:
    beta0: float = 0.0
    beta1: float = 0.0
    w_s: float = 1.0
    w_c: float = 1.0
    w_n: float = 0.0


def recommend(contract, evidence, *, expected_contract_sha256,
              expected_candidate_sha256, evidence_root, quality_metric,
              cost_metric, edits, round_index=0, total_rounds=1,
              minimum_edits=1, maximum_edits=1, best_score=None,
              noise_band=0.0, policy=SelectionPolicy()):
    """Return a non-authorizing recommendation bound to the existing evaluation.

    Caller freezes policy/metrics/round and pins before seeing candidate results.
    Existing improvement adoption/rollback remains the sole mutation path.
    Do not use for routine defect fixes: this is optional method selection.
    """
    result = {"schema": "huayang-rrsi-recommendation-experiment-v1",
              "recommendation": "retain_incumbent", "adoption_authorized": False,
              "runtime_changed": False, "upstream_commit": "be50316e1db05914068a973f322770ef08ed7ba1"}
    def stop(reason):
        return dict(result, reason=reason)
    if (any(type(v) is not int for v in (round_index, total_rounds, minimum_edits, maximum_edits))
            or total_rounds < 1 or not 0 <= round_index <= total_rounds
            or not 1 <= minimum_edits <= maximum_edits):
        raise ValueError("invalid bounded edit schedule")
    if any(type(v) not in (int, float) or not math.isfinite(v) or v < 0
           for v in (noise_band, policy.beta0, policy.beta1, policy.w_s, policy.w_c, policy.w_n)):
        raise ValueError("invalid selection policy")
    if policy.w_n != 0:
        raise ValueError("novelty bonus disabled: no verified local component history")
    if not isinstance(edits, list) or not edits or any(not isinstance(e, dict) for e in edits):
        raise ValueError("explicit independent edit list required")
    metrics = contract["metrics"]
    q, c = metrics[quality_metric], metrics[cost_metric]
    if (q["role"] != "quality" or q["direction"] != "higher"
            or q["minimum"] < 0 or q["maximum"] > 1
            or c["role"] != "resource" or c["direction"] != "lower"):
        raise ValueError("explicit normalized quality and lower-is-better resource required")
    report = evaluation.evaluate(contract, evidence,
        expected_contract_sha256=expected_contract_sha256,
        expected_candidate_sha256=expected_candidate_sha256,
        evidence_root=evidence_root)
    result["evaluation"] = report
    result["cost_unit"] = c["unit"]
    result["edit_budget"] = edit_budget(round_index, total_rounds, minimum_edits, maximum_edits)
    if report["decision"] != "eligible_for_review":
        return stop("existing_evaluation_" + report["decision"])
    if len(edits) > result["edit_budget"]:
        return stop("independent_edit_budget_exceeded")
    # Projection only, after existing evaluator checks every planned holdout.
    # No trial execution, upstream aggregation or second evidence validator.
    pairs = [p for p in evidence["pairs"] if p["split"] == "holdout"]
    def projection(label):
        score = fmean(p[label]["metrics"][quality_metric] for p in pairs)
        cost = fmean(p[label]["metrics"][cost_metric] for p in pairs)
        return EvalResult(contract["id"], 1, {}, score, cost, len(pairs), 0)
    incumbent, candidate = projection("baseline"), projection("candidate")
    if incumbent.C <= 0 or candidate.C < 0:
        return stop("relative_resource_cost_undefined")
    historical = incumbent.S if best_score is None else best_score
    if type(historical) not in (int, float) or not math.isfinite(historical) or not incumbent.S <= historical <= 1:
        raise ValueError("best score must be a verified incumbent history maximum")
    winner, decisions = select_round(
        [Candidate(expected_candidate_sha256, edits, candidate)], incumbent,
        historical, noise_band, policy, {})
    result["upstream_decisions"] = [d.to_json() for d in decisions]
    return dict(result, recommendation="eligible_for_existing_adoption_review" if winner else "retain_incumbent",
                reason="upstream_select_round", candidate_sha256=expected_candidate_sha256)

