"""Reviewed Windows controls shared by discovery, apply and independent measurement."""

from datetime import datetime
from typing import Literal

from pydantic import model_validator

from .discovery import ConnectorError, RawSection, evidence, invoke
from .ldap_directory import DirectoryError
from .models import Contract, Key, Observation, Snapshot, Visibility, WindowsControl, WindowsOperation, WindowsState, WindowsValue
from .settings import Profile, Settings


class ControlResult(Contract):
    id: Key
    status: Literal["OBSERVED", "ACCESS_DENIED", "UNAVAILABLE", "UNKNOWN"]
    code: str | None = None
    state: WindowsState | None = None

    @model_validator(mode="after")
    def state_when_observed(self) -> "ControlResult":
        if (self.status == "OBSERVED") != (self.state is not None):
            raise ValueError("Inconsistent Windows control result")
        return self


class ControlResponse(Contract):
    source: str
    captured_at: datetime
    controls: list[ControlResult]


def query(settings: Settings, profile: Profile, controls: list[WindowsControl], scope_id: str, *,
          expected: WindowsState | None = None, value: WindowsValue = None, expires_at: datetime | None = None):
    endpoint = profile.windows_execution if expected is not None else profile.endpoint
    if not endpoint:
        raise ConnectorError(Visibility.ACCESS_DENIED, "WINDOWS_WRITER_UNAVAILABLE")
    payload = {
        "expected_domain": profile.expected_domain, "scope_dn": profile.scope_dn, "scope_id": scope_id,
        "controls": [item.model_dump(mode="json") for item in controls], "mode": "inspect",
    }
    if expected is not None:
        payload.update(mode="write", expected=expected.model_dump(mode="json", exclude={"capture"}),
                       value=value, expires_at=expires_at.isoformat())
    result = invoke(settings, endpoint, "controls", payload)
    try:
        response = ControlResponse.model_validate(result)
        if sorted(item.id for item in response.controls) != sorted(item.id for item in controls):
            raise ValueError("Unexpected Windows control identities")
        return response
    except ValueError as exc:
        raise ConnectorError(Visibility.UNAVAILABLE, "INVALID_WINDOWS_CONTROL_RESPONSE") from exc


def collect(settings: Settings, profile: Profile, snapshot: Snapshot, controls: list[WindowsControl]) -> None:
    scope = snapshot.sections.get("scope")
    try:
        if not scope or not scope.evidence.visibility.usable or scope.values.get("exists") is not True:
            raise ConnectorError(Visibility.UNAVAILABLE, "WINDOWS_SCOPE_UNAVAILABLE")
        response = query(settings, profile, controls, scope.values["guid"])
        results = {item.id: item for item in response.controls}
        source, stamp = response.source, response.captured_at
    except ConnectorError as exc:
        results = {control.id: ControlResult(id=control.id, status=exc.visibility.value, code=exc.code) for control in controls}
        source, stamp = profile.endpoint.host, snapshot.collected_at
    for control in controls:
        result = results[control.id]
        name = f"native.{control.id}"
        section = RawSection(status=result.status, method="Enrolled Windows control measurement", note=result.code)
        values = {"family": control.target.kind}
        if result.state is not None:
            values["state"] = result.state.model_dump(mode="json")
            values["value"] = result.state.value
        snapshot.sections[name] = Observation(evidence=evidence(snapshot, source, stamp, name, section), values=values)


class WindowsDirectory:
    def __init__(self, settings: Settings, profile: Profile, scope_id: str):
        self.settings = settings
        self.profile = profile
        self.scope_id = scope_id
        self.enrolled = {item.id: item for item in profile.windows_controls}

    def check_control(self, operation: WindowsOperation) -> None:
        if self.enrolled.get(operation.control.id) != operation.control:
            raise DirectoryError("WINDOWS_CONTROL_OUTSIDE_APPROVED_PROFILE")

    def read(self, operations: list[WindowsOperation]) -> ControlResponse:
        for operation in operations:
            self.check_control(operation)
        return query(self.settings, self.profile, [op.control for op in operations], self.scope_id)

    def write(self, operation: WindowsOperation, expected: WindowsState, value: WindowsValue,
              expires_at: datetime) -> WindowsState:
        self.check_control(operation)
        if not operation.control.allows(value):
            raise DirectoryError("UNSUPPORTED_CONTROL_VALUE")
        try:
            response = query(self.settings, self.profile, [operation.control], self.scope_id,
                             expected=expected, value=value, expires_at=expires_at)
        except ConnectorError as exc:
            if exc.code in {"AUTHENTICATION_FAILED", "CREDENTIAL_UNREADABLE", "CREDENTIAL_UNAVAILABLE", "WINDOWS_WRITER_UNAVAILABLE"}:
                raise DirectoryError(exc.code) from exc
            raise DirectoryError(f"WINDOWS_OUTCOME_UNKNOWN_{exc.code}") from exc
        result = response.controls[0]
        if result.status == "UNKNOWN":
            raise DirectoryError(f"WINDOWS_OUTCOME_UNKNOWN_{result.code}")
        after = result.state
        if after is None:
            raise DirectoryError(result.code or "WINDOWS_CONTROL_UNAVAILABLE")
        if (
            after.identity != expected.identity or after.unrelated != expected.unrelated
            or type(after.value) is not type(value) or after.value != value
        ):
            raise DirectoryError("WINDOWS_OUTCOME_UNKNOWN_VERIFICATION")
        return after
