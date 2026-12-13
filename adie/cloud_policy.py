"""Generate a bounded policy explanation table from public logic and apply it locally."""
from itertools import combinations
import json
from time import monotonic
from typing import Literal

import httpx
from pydantic import Field, ValidationError

from .cloud_reasoning import CloudError, MODEL, request_tool
from .compliance import ControlException, built_in_controls, control_applicability, control_digest, evaluate, evaluate_value
from .models import Contract, Snapshot

CHECK_STATES = ("PASS", "FAIL", "UNKNOWN")
CheckState = Literal["PASS", "FAIL", "UNKNOWN"]
TOOL = "submit_policy_table"
TABLE_VERSION = 1
PATTERNS = {frozenset(states) for size in range(1, 4) for states in combinations(CHECK_STATES, size)}
BASELINE_STATUS = {"PASS": "COMPLIANT", "FAIL": "NON_COMPLIANT", "UNKNOWN": "UNKNOWN"}


class PolicyRow(Contract):
    states_present: list[CheckState] = Field(min_length=1, max_length=3)
    result: CheckState
    cite_checks_with_state: CheckState


class PolicyTable(Contract):
    rows: list[PolicyRow] = Field(min_length=7, max_length=7)


def deterministic_result(pattern: frozenset[str]) -> str:
    return next(status for status in ("FAIL", "UNKNOWN", "PASS") if status in pattern)


def qualified_rows(table: PolicyTable) -> dict:
    rows = {frozenset(row.states_present): row for row in table.rows}
    valid_shape = len(rows) == len(PATTERNS) and all(len(set(row.states_present)) == len(row.states_present) for row in table.rows)
    correct_status = sum(row.result == deterministic_result(pattern) for pattern, row in rows.items())
    correct_attribution = sum(row.cite_checks_with_state == deterministic_result(pattern) for pattern, row in rows.items())
    return {
        "patterns": len(PATTERNS), "unique_patterns": len(rows), "correct_status": correct_status,
        "correct_attribution": correct_attribution,
        "accepted": valid_shape and correct_status == correct_attribution == len(PATTERNS),
    }


def public_policy_payload() -> dict:
    return {
        "model": MODEL,
        "provider": {"only": ["NVIDIA"], "allow_fallbacks": False, "require_parameters": True},
        "temperature": 0,
        "max_tokens": 1700,
        "messages": [
            {"role": "system", "content": (
                "Build a decision table for a fictional conjunction of checks. PASS means an observed check passed. "
                "FAIL means an observed check failed. UNKNOWN means the result of a check is unavailable. "
                "The overall result is FAIL if any check failed, otherwise UNKNOWN if any result is unavailable, "
                "otherwise PASS. Attribute the result to exactly the checks whose state equals the overall result. "
                "For each supplied pattern return one row. List each input state once per row. "
                "Return the complete table in the supplied function and call it once."
            )},
            {"role": "user", "content": json.dumps(sorted(sorted(pattern) for pattern in PATTERNS))},
        ],
        "tools": [{"type": "function", "function": {
            "name": TOOL, "description": "Submit seven decision rows for the public patterns",
            "parameters": PolicyTable.model_json_schema(),
        }}],
        "tool_choice": {"type": "function", "function": {"name": TOOL}},
    }


def generate_policy_table() -> dict:
    started = monotonic()
    result = {"model": MODEL, "table_version": TABLE_VERSION, "http_status": None, "validation": None, "table": None}
    try:
        table = request_tool(public_policy_payload(), TOOL, PolicyTable, max_arguments=2048)
        checked = qualified_rows(table)
        result.update(http_status=200, validation=checked, outcome="VERIFIED" if checked["accepted"] else "REJECTED")
        if checked["accepted"]:
            result["table"] = table.model_dump(mode="json")
    except CloudError as exc:
        result.update(outcome=str(exc), http_status=exc.http_status)
    except httpx.RequestError:
        result.update(outcome="PROVIDER_TRANSPORT_ERROR")
    return result | {"latency_ms": round((monotonic() - started) * 1000)}


def apply_policy_table(snapshot: Snapshot, record: dict | None, *, exceptions: list[ControlException] | None = None) -> dict:
    result = {"snapshot_id": snapshot.id, "table_id": None, "model": MODEL, "controls": []}
    if (not record or record.get("outcome") != "VERIFIED" or record.get("model") != MODEL
            or record.get("table_version") != TABLE_VERSION):
        return result
    try:
        table = PolicyTable.model_validate(record["table"])
    except (KeyError, ValidationError):
        return result
    if not qualified_rows(table)["accepted"]:
        return result
    result["table_id"] = record["id"]
    by_pattern = {frozenset(row.states_present): row for row in table.rows}
    controls = built_in_controls()
    for rule, finding in zip(controls, evaluate(snapshot, controls, exceptions=exceptions), strict=True):
        if not rule.predicates or control_applicability(snapshot, rule) is not True:
            continue
        checks = []
        for predicate in rule.predicates:
            key = predicate.section + "/" + predicate.key
            truth = evaluate_value(finding.observed[key], predicate.operator, predicate.value)
            state = "PASS" if truth is True else "FAIL" if truth is False else "UNKNOWN"
            section = snapshot.sections.get(predicate.section)
            checks.append({"predicate": key, "state": state, "evidence_id": section.evidence.id if section else None})
        row = by_pattern[frozenset(check["state"] for check in checks)]
        expected_status = "NON_COMPLIANT" if finding.status == "APPROVED_EXCEPTION" else finding.status
        if BASELINE_STATUS[row.result] != expected_status:
            continue
        result["controls"].append({"id": rule.id, "title": rule.title, "status": finding.status,
                                   "control_digest": control_digest(rule), "exception_id": finding.exception_id,
                                   "basis": [check for check in checks if check["state"] == row.cite_checks_with_state]})
    return result
