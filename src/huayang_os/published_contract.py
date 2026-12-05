"""Strict knowledge-v1 shapes, canonical identities, and local error locations.

This is a standard-library companion to schemas/knowledge-v1.schema.json.
Python additionally enforces ordering, local references and review bindings;
neither shape validation nor a digest proves semantic truth or Git authenticity.
"""
import hashlib
import re
import unicodedata
from calendar import monthrange
from datetime import date, datetime

# Vendored shape/review contract from example-org/research-workbench
# commit 3693c70a7348a3aaa8c54d3cd03e714235fe2099, tools/knowledge_schema.py.
# This validates local consistency; it does not authenticate Git or resolve evidence.
import json


class ContractError(ValueError):
    pass


def canonical_json_bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf8")
    except (ValueError, TypeError, UnicodeError, RecursionError) as error:
        raise ContractError("invalid canonical JSON value") from error


MAX_REVISION = 2**63 - 1
FEED_ID = "muxi-knowledge"
STATES = {"active", "contested", "withdrawn", "retired"}
LANES = {"durable", "event", "process"}
KINDS = {"source_fact", "derived_analysis", "experiment_observation", "proposed_change"}
REASONS = {"initial", "evidence_added", "correction", "scope_changed", "lifecycle_changed",
           "relations_changed", "presentation_changed", "reinstated"}
CHECKS = {"reference_binding", "claim_support", "scope_and_limits", "lifecycle_and_relations"}
CHECK_VALUES = {"pass", "fail", "not_assessed", "not_applicable"}
EVIDENCE_ROLES = {"supports", "contradicts", "correction_review", "verification_review", "process_record"}
LINK_ROLES = {"supports", "corrected_by", "review_of", "process_of", "related"}
_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,95}\Z")


class KnowledgeError(ValueError):
    """Expected invalid input, with a stable category and precise local path."""
    def __init__(self, code: str, path: str, message: str):
        self.code = code
        self.path = path
        super().__init__(code + " at " + path + ": " + message)


def require(condition, path, message, code="schema_error"):
    if not condition:
        raise KnowledgeError(code, path, message)


def canonical_bytes(value: object) -> bytes:
    """UTF-8 canonical JSON; reject non-JSON keys, nonfinite numbers and surrogates."""
    try:
        encoded = canonical_json_bytes(value)
    except ContractError as error:
        raise KnowledgeError("schema_error", "$", "invalid canonical JSON value") from error
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            require(all(isinstance(key, str) for key in item), "$", "object keys must be strings")
            pending.extend(item.values())
        elif isinstance(item, (list, tuple)):
            pending.extend(item)
    return encoded


def digest(value: object) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def review_subject(unit: dict) -> str:
    require(isinstance(unit, dict), "unit", "must be an object")
    return digest({key: value for key, value in unit.items() if key != "review"})


def unit_payload(unit: dict) -> str:
    return digest(unit)


def keys(value, required, optional=(), *, path):
    require(isinstance(value, dict), path, "must be an object")
    missing = set(required) - value.keys()
    extra = value.keys() - set(required) - set(optional)
    require(not missing and not extra, path,
            "invalid keys; missing=" + repr(sorted(missing, key=repr)) +
            ", unknown=" + repr(sorted(extra, key=repr)))


def string(value, path):
    require(isinstance(value, str) and any(not char.isspace() and
            unicodedata.category(char)[0] not in ("C", "Z") for char in value),
            path, "must contain a meaningful nonblank character")
    try:
        value.encode("utf-8")
    except UnicodeError as error:
        raise KnowledgeError("schema_error", path, "invalid Unicode string") from error


def identifier(value, path):
    string(value, path)
    require(_ID.fullmatch(value) is not None, path, "invalid identifier")


def integer(value, path, *, minimum=1):
    require(type(value) is int and minimum <= value <= MAX_REVISION, path,
            "must be an integer in [" + str(minimum) + ", 2^63-1], never boolean")


def hash_value(value, path, *, length=64):
    string(value, path)
    require(re.fullmatch("[0-9a-f]{" + str(length) + "}", value) is not None,
            path, "must be lowercase hexadecimal length " + str(length))


def repository_path(value, path):
    string(value, path)
    require("\\" not in value and "\0" not in value and not value.startswith("/")
            and re.match(r"^[A-Za-z]:", value) is None
            and all(part not in ("", ".", "..") for part in value.split("/")),
            path, "unsafe or noncanonical relative path")


def choice(value, choices, path):
    string(value, path)
    require(value in choices, path, "invalid enum value")


def array(value, path, *, minimum=0):
    require(isinstance(value, list) and len(value) >= minimum, path,
            "must be an array with at least " + str(minimum) + " entries")


def ordered(value, key, path):
    values = [key(item) for item in value]
    require(values == sorted(values) and len(set(values)) == len(values),
            path, "set must be sorted and unique")


def string_set(value, path, *, ids=False, minimum=0):
    array(value, path, minimum=minimum)
    for index, item in enumerate(value):
        (identifier if ids else string)(item, path + "[" + str(index) + "]")
    ordered(value, lambda item: item, path)


def identity(value, path):
    require(type(value["schema_version"]) is int and value["schema_version"] == 1,
            path + ".schema_version", "must be integer 1")
    require(value["feed_id"] == FEED_ID, path + ".feed_id", "must be muxi-knowledge")


def validate_report_ref(ref, path):
    keys(ref, {"result_id", "revision", "payload_sha256"}, {"results_commit"}, path=path)
    identifier(ref["result_id"], path + ".result_id")
    integer(ref["revision"], path + ".revision")
    hash_value(ref["payload_sha256"], path + ".payload_sha256")
    if "results_commit" in ref:
        hash_value(ref["results_commit"], path + ".results_commit", length=40)


def validate_evidence_refs(refs, path, *, permanent=False):
    array(refs, path, minimum=1)
    for index, ref in enumerate(refs):
        p = path + "[" + str(index) + "]"
        keys(ref, {"evidence_id", "report_ref", "selector", "source_ids", "role"},
             {"independence_group", "original_label"}, path=p)
        identifier(ref["evidence_id"], p + ".evidence_id")
        validate_report_ref(ref["report_ref"], p + ".report_ref")
        if permanent:
            require("results_commit" in ref["report_ref"], p + ".report_ref.results_commit",
                    "permanent evidence requires explicit historical commit", "reference_error")
        selector = ref["selector"]
        require(isinstance(selector, dict), p + ".selector", "must be an object")
        kind = selector.get("kind")
        if kind == "claim":
            keys(selector, {"kind", "claim_id", "selected_sha256"}, path=p + ".selector")
            identifier(selector["claim_id"], p + ".selector.claim_id")
        elif kind == "report_lines":
            keys(selector, {"kind", "start_line", "end_line", "selected_sha256"}, path=p + ".selector")
            for field in ("start_line", "end_line"):
                integer(selector[field], p + ".selector." + field)
            require(selector["start_line"] <= selector["end_line"], p + ".selector", "reversed line range")
        else:
            raise KnowledgeError("schema_error", p + ".selector.kind", "invalid selector kind")
        hash_value(selector["selected_sha256"], p + ".selector.selected_sha256")
        string_set(ref["source_ids"], p + ".source_ids", ids=True)
        choice(ref["role"], EVIDENCE_ROLES, p + ".role")
        if "independence_group" in ref:
            identifier(ref["independence_group"], p + ".independence_group")
        if "original_label" in ref:
            string(ref["original_label"], p + ".original_label")
    ordered(refs, lambda ref: ref["evidence_id"], path)


def _basis_refs(value, evidence_ids, path):
    string_set(value, path, ids=True, minimum=1)
    require(set(value) <= evidence_ids, path, "unknown local evidence ID", "reference_error")


def _date(value, path, *, timestamp=False):
    string(value, path)
    day = re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value)
    instant = re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z", value)
    require(bool(instant) if timestamp else bool(day or instant), path, "must be an ISO date or UTC RFC3339 time")
    try:
        if day:
            date.fromisoformat(value)
        else:
            parsed = value
            if value[17:19] == "60":
                calendar_day = date.fromisoformat(value[:10])
                require(value[11:16] == "23:59" and calendar_day.day == monthrange(
                    calendar_day.year, calendar_day.month)[1], path,
                    "UTC leap-second spelling must be at month end 23:59")
                # Validate all other calendar/time fields without claiming
                # independently to authenticate a leap-second announcement.
                parsed = value[:17] + "59" + value[19:]
            datetime.fromisoformat(parsed[:-1] + "+00:00")
    except ValueError as error:
        raise KnowledgeError("schema_error", path, "invalid calendar date or UTC time") from error


def validate_unit_shape(unit: dict, *, path="unit") -> None:
    keys(unit, {"schema_version", "feed_id", "unit_id", "revision", "state", "lane", "title",
        "question", "statement", "scope", "limitations", "kind", "normative_status",
        "evidence_refs", "review", "change", "replacements", "relations"},
        {"method_disposition", "temporal"}, path=path)
    identity(unit, path)
    identifier(unit["unit_id"], path + ".unit_id")
    integer(unit["revision"], path + ".revision")
    choice(unit["state"], STATES, path + ".state")
    choice(unit["lane"], LANES, path + ".lane")
    choice(unit["kind"], KINDS, path + ".kind")
    require(unit["normative_status"] == "reference_only", path + ".normative_status", "must be reference_only")
    for field in ("title", "question", "statement", "scope", "limitations"):
        string(unit[field], path + "." + field)
    validate_evidence_refs(unit["evidence_refs"], path + ".evidence_refs")
    evidence_ids = {ref["evidence_id"] for ref in unit["evidence_refs"]}
    change = unit["change"]
    keys(change, {"previous_revision", "reason", "summary"}, path=path + ".change")
    integer(change["previous_revision"], path + ".change.previous_revision", minimum=0)
    require(change["previous_revision"] < unit["revision"], path + ".change.previous_revision", "must precede revision")
    require((change["previous_revision"] == 0) == (unit["revision"] == 1),
            path + ".change.previous_revision", "zero is used only at first revision 1")
    choice(change["reason"], REASONS, path + ".change.reason")
    require((change["reason"] == "initial") == (unit["revision"] == 1), path + ".change.reason", "initial is first revision only")
    string(change["summary"], path + ".change.summary")
    string_set(unit["replacements"], path + ".replacements", ids=True)
    require(bool(unit["replacements"]) == (unit["state"] == "retired"),
            path + ".replacements", "only retired state has nonempty replacements", "lifecycle_error")
    require(unit["unit_id"] not in unit["replacements"], path + ".replacements", "self replacement", "lifecycle_error")
    array(unit["relations"], path + ".relations")
    for index, relation in enumerate(unit["relations"]):
        p = path + ".relations[" + str(index) + "]"
        keys(relation, {"type", "target_unit_id", "scope", "reason"}, path=p)
        choice(relation["type"], {"supports", "extends", "contradicts", "related"}, p + ".type")
        identifier(relation["target_unit_id"], p + ".target_unit_id")
        require(relation["target_unit_id"] != unit["unit_id"], p + ".target_unit_id", "self relation")
        string(relation["scope"], p + ".scope")
        string(relation["reason"], p + ".reason")
    ordered(unit["relations"], lambda row: (row["type"], row["target_unit_id"], row["scope"]), path + ".relations")
    require(unit["kind"] != "proposed_change" or "method_disposition" in unit,
            path + ".method_disposition", "proposed_change requires method disposition")
    if "method_disposition" in unit:
        method = unit["method_disposition"]
        keys(method, {"status", "scope", "basis_refs"}, path=path + ".method_disposition")
        choice(method["status"], {"not_run", "deferred", "rejected", "tested_in_stated_scope", "adopted"}, path + ".method_disposition.status")
        string(method["scope"], path + ".method_disposition.scope")
        _basis_refs(method["basis_refs"], evidence_ids, path + ".method_disposition.basis_refs")
    require(unit["lane"] != "event" or "temporal" in unit, path + ".temporal", "event requires reliable as_of")
    if "temporal" in unit:
        temporal = unit["temporal"]
        keys(temporal, {"as_of"}, {"event_date", "valid_until", "review_after"}, path=path + ".temporal")
        _date(temporal["as_of"], path + ".temporal.as_of")
        if "event_date" in temporal:
            value = temporal["event_date"]
            require(isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value) is not None,
                    path + ".temporal.event_date", "must be YYYY-MM-DD")
            _date(value, path + ".temporal.event_date")
        for field in ("valid_until", "review_after"):
            if field in temporal:
                _date(temporal[field], path + ".temporal." + field, timestamp=True)
    review = unit["review"]
    p = path + ".review"
    keys(review, {"status", "subject_sha256", "reviewer", "scope", "basis_refs", "checks", "finding"}, path=p)
    choice(review["status"], {"accepted", "pending", "rejected"}, p + ".status")
    hash_value(review["subject_sha256"], p + ".subject_sha256")
    for field in ("reviewer", "scope", "finding"):
        string(review[field], p + "." + field)
    _basis_refs(review["basis_refs"], evidence_ids, p + ".basis_refs")
    checks = review["checks"]
    keys(checks, CHECKS, path=p + ".checks")
    for field in CHECKS:
        choice(checks[field], CHECK_VALUES, p + ".checks." + field)
    require(review["subject_sha256"] == review_subject(unit), p + ".subject_sha256",
            "review is not bound to the current subject", "review_binding_error")
    state, status = unit["state"], review["status"]
    if status == "accepted":
        require("fail" not in checks.values(), p + ".checks", "accepted review contains failure", "lifecycle_error")
    if state == "active":
        require(status == "accepted" and set(checks.values()) == {"pass"}, p,
                "active requires accepted and all checks pass", "lifecycle_error")
    elif state in {"withdrawn", "retired"}:
        require(status == "accepted" and checks["claim_support"] == "not_applicable"
                and all(checks[key] == "pass" for key in CHECKS - {"claim_support"}), p,
                "withdrawn/retired requires accepted disposition review", "lifecycle_error")
    elif status == "accepted":
        require(all(checks[key] == "pass" for key in CHECKS - {"claim_support"}), p,
                "accepted contested review requires three non-support checks pass", "lifecycle_error")
    canonical_bytes(unit)


def _endpoints(value, path):
    array(value, path, minimum=1)
    for index, row in enumerate(value):
        p = path + "[" + str(index) + "]"
        keys(row, {"unit_id", "revision", "payload_sha256"}, path=p)
        identifier(row["unit_id"], p + ".unit_id")
        integer(row["revision"], p + ".revision")
        hash_value(row["payload_sha256"], p + ".payload_sha256")
    ordered(value, lambda row: (row["unit_id"], row["revision"]), path)
    require(len({row["unit_id"] for row in value}) == len(value), path, "endpoint IDs must be unique")


def validate_manifest_shape(manifest, *, path="manifest"):
    keys(manifest, {"schema_version", "feed_id", "report_catalog_sha256", "report_map", "units",
                    "change_groups", "invalidated_revisions"}, path=path)
    identity(manifest, path)
    hash_value(manifest["report_catalog_sha256"], path + ".report_catalog_sha256")
    locator = manifest["report_map"]
    keys(locator, {"path", "sha256"}, path=path + ".report_map")
    repository_path(locator["path"], path + ".report_map.path")
    require(locator["path"] == "knowledge/report-map.json", path + ".report_map.path", "fixed report map path required")
    hash_value(locator["sha256"], path + ".report_map.sha256")
    array(manifest["units"], path + ".units")
    for index, row in enumerate(manifest["units"]):
        p = path + ".units[" + str(index) + "]"
        keys(row, {"unit_id", "revision", "state", "lane", "path", "payload_sha256"}, path=p)
        identifier(row["unit_id"], p + ".unit_id")
        integer(row["revision"], p + ".revision")
        choice(row["state"], STATES, p + ".state")
        choice(row["lane"], LANES, p + ".lane")
        repository_path(row["path"], p + ".path")
        require(row["path"] == "knowledge/units/" + row["unit_id"] + ".json", p + ".path", "path must match unit ID")
        hash_value(row["payload_sha256"], p + ".payload_sha256")
    ordered(manifest["units"], lambda row: row["unit_id"], path + ".units")
    array(manifest["change_groups"], path + ".change_groups")
    for index, group in enumerate(manifest["change_groups"]):
        p = path + ".change_groups[" + str(index) + "]"
        keys(group, {"group_id", "kind", "from_units", "to_units", "retired_units", "reason", "evidence_refs"}, path=p)
        identifier(group["group_id"], p + ".group_id")
        choice(group["kind"], {"merge", "split"}, p + ".kind")
        for field in ("from_units", "to_units", "retired_units"):
            _endpoints(group[field], p + "." + field)
        from_ids = {row["unit_id"] for row in group["from_units"]}
        to_ids = {row["unit_id"] for row in group["to_units"]}
        require(not from_ids & to_ids, p, "from/to IDs overlap", "lifecycle_error")
        require((group["kind"] == "merge" and len(from_ids) >= 2 and len(to_ids) == 1)
                or (group["kind"] == "split" and len(from_ids) == 1 and len(to_ids) >= 2),
                p, "wrong merge/split cardinality", "lifecycle_error")
        retired = {row["unit_id"]: row for row in group["retired_units"]}
        require(set(retired) == from_ids, p + ".retired_units", "must equal from IDs", "lifecycle_error")
        for row in group["from_units"]:
            require(retired[row["unit_id"]]["revision"] > row["revision"], p + ".retired_units",
                    "retirement revision must follow from revision", "lifecycle_error")
        string(group["reason"], p + ".reason")
        validate_evidence_refs(group["evidence_refs"], p + ".evidence_refs", permanent=True)
    ordered(manifest["change_groups"], lambda row: row["group_id"], path + ".change_groups")
    array(manifest["invalidated_revisions"], path + ".invalidated_revisions")
    for index, row in enumerate(manifest["invalidated_revisions"]):
        p = path + ".invalidated_revisions[" + str(index) + "]"
        keys(row, {"invalidation_id", "unit_id", "from_revision", "through_revision", "introduced_revision",
                   "introduced_payload_sha256", "reason", "evidence_refs"}, path=p)
        identifier(row["invalidation_id"], p + ".invalidation_id")
        identifier(row["unit_id"], p + ".unit_id")
        for field in ("from_revision", "through_revision", "introduced_revision"):
            integer(row[field], p + "." + field)
        require(row["from_revision"] <= row["through_revision"] < row["introduced_revision"],
                p, "invalid closed range or introduced revision", "lifecycle_error")
        hash_value(row["introduced_payload_sha256"], p + ".introduced_payload_sha256")
        string(row["reason"], p + ".reason")
        validate_evidence_refs(row["evidence_refs"], p + ".evidence_refs", permanent=True)
    ordered(manifest["invalidated_revisions"], lambda row: row["invalidation_id"], path + ".invalidated_revisions")
    canonical_bytes(manifest)


def validate_report_map_shape(report_map, *, path="report-map"):
    keys(report_map, {"schema_version", "feed_id", "records"}, path=path)
    identity(report_map, path)
    array(report_map["records"], path + ".records")
    for index, row in enumerate(report_map["records"]):
        p = path + ".records[" + str(index) + "]"
        keys(row, {"result_id", "revision", "payload_sha256", "disposition", "coverage",
                   "unit_links", "remaining_scope", "reason"}, path=p)
        identifier(row["result_id"], p + ".result_id")
        integer(row["revision"], p + ".revision")
        hash_value(row["payload_sha256"], p + ".payload_sha256")
        choice(row["disposition"], {"mapped", "duplicate", "event_only", "process_only", "no_reusable_claim", "pending_review"}, p + ".disposition")
        choice(row["coverage"], {"full", "partial", "none"}, p + ".coverage")
        array(row["unit_links"], p + ".unit_links")
        for link_index, link in enumerate(row["unit_links"]):
            lp = p + ".unit_links[" + str(link_index) + "]"
            keys(link, {"unit_id", "role"}, path=lp)
            identifier(link["unit_id"], lp + ".unit_id")
            choice(link["role"], LINK_ROLES, lp + ".role")
        ordered(row["unit_links"], lambda link: (link["unit_id"], link["role"]), p + ".unit_links")
        string_set(row["remaining_scope"], p + ".remaining_scope")
        string(row["reason"], p + ".reason")
        require(bool(row["remaining_scope"]) == (row["coverage"] != "full"),
                p + ".remaining_scope", "partial/none requires stated scope, full requires empty", "lifecycle_error")
        disposition = row["disposition"]
        if disposition in {"mapped", "duplicate"}:
            require(bool(row["unit_links"]), p + ".unit_links", "mapped/duplicate requires links", "lifecycle_error")
        if disposition == "no_reusable_claim":
            require(row["coverage"] == "full" and not row["unit_links"], p,
                    "no_reusable_claim requires full coverage and no links", "lifecycle_error")
        if disposition == "pending_review":
            require(row["coverage"] in {"none", "partial"}, p + ".coverage",
                    "pending review cannot claim full coverage", "lifecycle_error")
    ordered(report_map["records"], lambda row: row["result_id"], path + ".records")
    canonical_bytes(report_map)
