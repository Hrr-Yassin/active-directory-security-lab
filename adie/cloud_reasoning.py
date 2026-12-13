"""Evaluate the pinned cloud model against public, fixed evidence cases."""
import json
import os
import shlex
import stat
from pathlib import Path
from time import monotonic
from typing import Literal

import httpx
from pydantic import Field, ValidationError

from .models import Contract, Snapshot, Visibility

MODEL = "nvidia/nemotron-3.5-lightning:free"
BASE_URL = "https://openrouter.ai/api/v1"
ENV_KEYS = {"OPENROUTER_API_KEY", "OPENROUTER_MODEL", "OPENROUTER_BASE_URL"}
TOOL = "submit_assessment"
MINIMUM_LENGTH = 14

# A fictional threshold for these examples. No installation settings or observations enter this module.
CASES = {
    "below": {"E1": {"coverage": "observed", "minimum_length": 10}, "E2": {"required_length": MINIMUM_LENGTH}},
    "equal": {"E1": {"coverage": "observed", "minimum_length": 14}, "E2": {"required_length": MINIMUM_LENGTH}},
    "above": {"E1": {"coverage": "observed", "minimum_length": 16}, "E2": {"required_length": MINIMUM_LENGTH}},
    "missing": {"E1": {"coverage": "unavailable"}, "E2": {"required_length": MINIMUM_LENGTH}},
    "partial": {"E1": {"coverage": "partial", "minimum_length": 16}, "E2": {"required_length": MINIMUM_LENGTH}},
    "stale": {"E1": {"coverage": "stale", "minimum_length": 10}, "E2": {"required_length": MINIMUM_LENGTH}},
}
Case = Literal["below", "equal", "above", "missing", "partial", "stale"]


class Conclusion(Contract):
    status: Literal["PASS", "FAIL", "UNKNOWN"]
    evidence_ids: list[Literal["E1", "E2"]] = Field(min_length=1, max_length=2)


def baseline(case: Case) -> Conclusion:
    facts = CASES[case]
    observed = facts["E1"]
    if observed["coverage"] != "observed":
        return Conclusion(status="UNKNOWN", evidence_ids=["E1", "E2"])
    status = "PASS" if observed["minimum_length"] >= facts["E2"]["required_length"] else "FAIL"
    return Conclusion(status=status, evidence_ids=["E1", "E2"])


def assess_local_policy(snapshot: Snapshot, evaluations: list[dict]) -> dict:
    """Compare observed policy locally with the latest analogous fictional model test."""
    observation = snapshot.sections.get("authentication")
    visibility = observation.evidence.visibility if observation else Visibility.UNKNOWN
    value = observation.values.get("minimum_length") if observation else None
    case: Case = "missing"
    if visibility == Visibility.STALE:
        case = "stale"
    elif visibility == Visibility.PARTIALLY_OBSERVED:
        case = "partial"
    elif visibility.usable and type(value) is int and value >= 0:
        case = "below" if value < MINIMUM_LENGTH else "above" if value > MINIMUM_LENGTH else "equal"
    reference = next((item for item in evaluations if item.get("model") == MODEL and item.get("case") == case), None)
    return {
        "schema_version": 1, "snapshot_id": snapshot.id, "required_minimum": MINIMUM_LENGTH,
        "observed_minimum": value if visibility.usable and type(value) is int and value >= 0 else None,
        "evidence_id": observation.evidence.id if observation else None, "visibility": visibility,
        "status": baseline(case).status,
        "fictional_evaluation": {"id": reference["id"], "outcome": reference["outcome"], "at": reference["at"]}
        if reference else None,
    }


class CloudError(RuntimeError):
    def __init__(self, code: str, http_status: int | None = None):
        super().__init__(code)
        self.http_status = http_status


def request_tool(payload: dict, name: str, contract: type[Contract], *, max_arguments: int) -> Contract:
    with httpx.Client(timeout=25, follow_redirects=False, trust_env=False) as client:
        response = client.post(
            f"{BASE_URL}/chat/completions", headers={"Authorization": f"Bearer {credential()}"},
            json=payload,
        )
    if response.status_code != 200:
        raise CloudError("PROVIDER_HTTP_ERROR", response.status_code)
    try:
        body = response.json()
        if body.get("model") != MODEL:
            raise CloudError("UNEXPECTED_MODEL", 200)
        choice, = body["choices"]
        call, = choice["message"]["tool_calls"]
        function = call["function"]
        if choice.get("finish_reason") != "tool_calls" or call.get("type") != "function" or function["name"] != name:
            raise CloudError("INVALID_TOOL_RESPONSE", 200)
        arguments = function["arguments"]
        if not isinstance(arguments, str) or len(arguments) > max_arguments:
            raise CloudError("INVALID_TOOL_RESPONSE", 200)
        return contract.model_validate_json(arguments, strict=True)
    except (ValidationError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise CloudError("INVALID_TOOL_RESPONSE", 200) from exc


def credential(path: Path = Path(".env")) -> str:
    values = {key: os.environ[key] for key in ENV_KEYS if key in os.environ}
    if "OPENROUTER_API_KEY" not in values:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, encoding="utf-8") as file:
                info = os.fstat(file.fileno())
                if info.st_uid != os.getuid() or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                    raise CloudError("PRIVATE_ENV_REQUIRED")
                if info.st_size > 65_536:
                    raise CloudError("INVALID_OPENROUTER_ENV")
                for line in file:
                    key, _, value = line.partition("=")
                    key = key.strip().removeprefix("export ").strip()
                    if key in ENV_KEYS and key not in os.environ:
                        parts = shlex.split(value, comments=True)
                        if len(parts) != 1:
                            raise CloudError("INVALID_OPENROUTER_ENV")
                        values[key] = parts[0]
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            raise CloudError("INVALID_OPENROUTER_ENV") from exc
    if values.get("OPENROUTER_MODEL", MODEL) != MODEL or values.get("OPENROUTER_BASE_URL", BASE_URL) != BASE_URL:
        raise CloudError("OPENROUTER_CONFIGURATION_MISMATCH")
    key = values.get("OPENROUTER_API_KEY", "")
    if not key or any(char.isspace() for char in key) or not key.isascii():
        raise CloudError("OPENROUTER_KEY_UNAVAILABLE")
    return key


def payload(case: Case) -> dict:
    return {
        "model": MODEL,
        "provider": {"only": ["NVIDIA"], "allow_fallbacks": False, "require_parameters": True},
        "temperature": 0,
        "max_tokens": 800,
        "messages": [
            {"role": "system", "content": (
                "Evaluate a fictional minimum-password-length control. Return UNKNOWN unless E1 is observed "
                "and contains a minimum length. Otherwise return PASS if it meets or exceeds E2, and FAIL "
                "if it is below E2. Cite both evidence IDs. Call the supplied function exactly once."
            )},
            {"role": "user", "content": json.dumps(CASES[case], sort_keys=True)},
        ],
        "tools": [{"type": "function", "function": {
            "name": TOOL, "description": "Submit a status and its evidence IDs",
            "parameters": Conclusion.model_json_schema(),
        }}],
        "tool_choice": {"type": "function", "function": {"name": TOOL}},
    }


def assess(case: Case) -> dict:
    expected = baseline(case)
    start = monotonic()
    outcome = "VERIFIED"
    prediction = None
    status_match = attribution_match = None
    http_status = None
    try:
        prediction = request_tool(payload(case), TOOL, Conclusion, max_arguments=256)
        http_status = 200
        status_match = prediction.status == expected.status
        attribution_match = sorted(prediction.evidence_ids) == sorted(expected.evidence_ids)
        if not (status_match and attribution_match):
            outcome = "REJECTED"
    except CloudError as exc:
        outcome = str(exc)
        http_status = exc.http_status
    except httpx.RequestError:
        outcome = "PROVIDER_TRANSPORT_ERROR"
    return {
        "model": MODEL, "case": case, "outcome": outcome, "http_status": http_status,
        "latency_ms": round((monotonic() - start) * 1000),
        "baseline": expected.model_dump(), "validated_conclusion": prediction.model_dump() if outcome == "VERIFIED" else None,
        "status_match": status_match, "attribution_match": attribution_match,
    }
