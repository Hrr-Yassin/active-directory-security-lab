"""Exercise native control code on disposable Windows assets, preserving a private recovery journal."""

import argparse
import json
import os
from pathlib import Path
import secrets
from datetime import timedelta
from itertools import groupby
import re

from adie.models import WindowsControl, WindowsState, utcnow
from adie.settings import load_settings
from tools import windows_behavior
from tools.windows_v3_readiness import management


ROOT = Path(__file__).resolve().parents[1]


def directory_runs(capture, sid=None):
    sddl = json.loads(capture)
    rows = re.findall(r"\(([^()]*)\)", sddl)
    if not rows or "".join(f"({row})" for row in rows) != sddl[sddl.find("("):]:
        raise ValueError("Unsupported directory backup structure")
    managed = f"OA;CIIO;CR;00299570-246d-11d0-a768-00aa006e0529;bf967aba-0de6-11d0-a285-00aa003049e2;{sid}"
    entries = [row for row in rows if not sid or row.casefold() != managed.casefold()]

    def rank(row):
        form, flags, *fields = row.split(";")
        if form not in {"A", "D", "OA", "OD"} or len(fields) != 4:
            raise ValueError("Unsupported directory ACE structure")
        return form in {"A", "OA"}, "ID" in flags

    return sddl.split("(", 1)[0], [(key, sorted(values)) for key, values in groupby(entries, rank)]


def controls(record):
    gpo = {"gpo_id": record["gpo_id"], "name": record["gpo_name"], "pilot_ou": record["policy_dn"],
           "pilot_ou_id": record["policy_id"]}
    group = {"guid": record["group_id"], "sid": record["group_sid"]}
    resource = {"share": record["share"], "local_path": record["local_path"], "trustee": group, "rights": "read"}
    return [
        (WindowsControl(id="registry", target=gpo | {"kind": "gpo_registry", "setting": "pilot_marker"}), 1),
        (WindowsControl(id="link", target=gpo | {"kind": "gpo_link"}), True),
        (WindowsControl(id="share", target=resource | {"kind": "smb_share"}), True),
        (WindowsControl(id="ntfs", target=resource | {"kind": "ntfs"}), True),
        (WindowsControl(id="delegation", target={"kind": "ou_delegation", "pilot_ou": record["staff_dn"],
                                                 "pilot_ou_id": record["staff_id"], "trustee": group}), True),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--journal", type=Path, required=True)
    parser.add_argument("--recover", action="store_true", help="Reconcile pending pilot values and verify cleanup")
    parser.add_argument("--only", choices=("registry", "link", "share", "ntfs", "delegation"))
    parser.add_argument("--behavior", action="store_true", help="Check scoped password-reset rights and SMB with fictional identities")
    args = parser.parse_args()
    os.umask(0o077)
    settings = load_settings()
    profile = max((item for project in settings.projects for item in project.profiles), key=lambda item: len(item.sections))
    paths = (ROOT / "tools/windows_controls_pilot.ps1", ROOT / "adie/windows/controls.ps1")
    setup, handler = [path.read_text(encoding="utf-8") for path in paths]
    journal = json.loads(args.journal.read_text()) if args.recover else {"tag": secrets.token_hex(4), "operations": {}}
    endpoint = assertion_control = None
    if args.behavior and not args.recover:
        endpoint, assertion_control = windows_behavior.ldaps_endpoint(settings, profile)

    def save():
        tmp = args.journal.with_suffix(".tmp")
        tmp.write_text(json.dumps(journal, indent=2) + "\n")
        tmp.replace(args.journal)

    def setup_call(mode, **extra):
        return management(settings, profile, setup, {
            "mode": mode, "domain": profile.expected_domain, "tag": journal["tag"],
        } | extra)

    if not args.recover:
        with args.journal.open("x") as stream:
            stream.write(json.dumps(journal))
        print("Preparing isolated Windows pilot assets", flush=True)
        journal["build"] = setup_call("create", behavior=args.behavior)
        save()
    if "build" not in journal:
        raise RuntimeError("Pilot identity receipt is unavailable. Preserve the journal for inspection.")
    if journal.get("cleanup", {}).get("restored"):
        print("The dedicated pilot was already cleaned up.", flush=True)
        return
    enrollment = controls(journal["build"])
    if args.only and not args.recover:
        enrollment = [entry for entry in enrollment if entry[0].id == args.only]
    elif args.behavior and not args.recover:
        enrollment = [entry for entry in enrollment if entry[0].id in {"share", "ntfs", "delegation"}]

    def call(control, *, mode="inspect", **extra):
        response = management(settings, profile, handler, {
            "mode": mode, "expected_domain": profile.expected_domain,
            "scope_dn": journal["build"]["scope_dn"], "scope_id": journal["build"]["scope_id"],
            "controls": [control.model_dump(mode="json")], "diagnostics": mode == "inspect",
        } | extra)
        item = response["controls"][0]
        if item["id"] != control.id:
            raise RuntimeError("Windows returned an unexpected control identity")
        return item

    def change(control, expected, value):
        return call(control, mode="write", expected=expected.model_dump(mode="json", exclude={"capture"}), value=value,
                    expires_at=(utcnow() + timedelta(minutes=2)).isoformat())

    def observation(item):
        return WindowsState.model_validate(item["state"]) if item["status"] == "OBSERVED" else None

    def restored_state(control, observed, before):
        if control.id == "delegation" and observed:
            return observed.revision == before.revision and observed.identity == before.identity and observed.value == before.value
        return observed == before

    baseline = subjects = credentials = None
    if endpoint:
        behavior = journal.setdefault("behavior", {"certificate_validated": True, "assertion_advertised": assertion_control})
        stage = "enrollment"
        try:
            subjects, credentials = windows_behavior.enroll_test_users(settings, endpoint, journal["build"])
            stage = "baseline_discovery"
            baseline = windows_behavior.snapshot_for_behavior(settings, profile, journal["build"], enrollment)
            netbios = baseline.sections["domain"].values["netbios"]
            stage = "baseline_behavior"
            behavior.update(
                before_reset=windows_behavior.measure_reset(settings, endpoint, profile, subjects, credentials, "inside"),
                before_access=windows_behavior.measure_share(endpoint, netbios, journal["build"], subjects, credentials),
                calculated_before=windows_behavior.assessment(baseline, journal["build"], subjects),
                simulation=windows_behavior.preview(baseline, journal["build"]["scope_dn"], enrollment, subjects, journal["build"]["share"]),
            )
        except Exception as exc:
            error = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
            behavior["baseline_error"] = {"stage": stage, "code": error}
            print("Native behavior baseline", behavior["baseline_error"], flush=True)
            if exc.__cause__:
                behavior["private_details"] = str(exc.__cause__)
        save()

    if not args.recover:
        for control, value in enrollment:
            record = journal["operations"].setdefault(control.id, {})
            try:
                before = observation(result := call(control))
                if before is None:
                    record["inspect_failure"] = result["code"]
                    record["diagnostic"] = result.get("diagnostic")
                    continue
                record["before"] = before.model_dump(mode="json")
                save()
                result = change(control, before.model_copy(update={"revision": "0" * 64}), value)
                record["stale_rejected"] = result.get("code") == "LIVE_CONTROL_STALE" and observation(call(control)) == before
                if not record["stale_rejected"]:
                    continue
                record["attempted"] = True
                save()
                result = change(control, before, value)
                record["apply_status"] = result.get("code") or result["status"]
                observed = observation(result)
                independent = observation(call(control))
                record["verified"] = bool(observed and independent == observed and independent.value == value)
                if independent:
                    record["after"] = independent.model_dump(mode="json")
            except Exception as exc:
                record["error"] = type(exc).__name__
                if exc.__cause__:
                    record["private_details"] = str(exc.__cause__)
            finally:
                save()
                print(control.id, {key: record[key] for key in ("inspect_failure", "stale_rejected", "apply_status", "verified", "error")
                                   if key in record}, flush=True)

    if baseline and credentials and not behavior.get("baseline_error"):
        try:
            measured = windows_behavior.snapshot_for_behavior(settings, profile, journal["build"], enrollment)
            behavior.update(
                inside_reset=windows_behavior.measure_reset(settings, endpoint, profile, subjects, credentials, "inside"),
                outside_reset=windows_behavior.measure_reset(settings, endpoint, profile, subjects, credentials, "outside"),
                access=windows_behavior.measure_share(endpoint, netbios, journal["build"], subjects, credentials),
                calculated_after=windows_behavior.assessment(measured, journal["build"], subjects),
                native_drift=windows_behavior.summarize(baseline, measured),
            )
        except Exception as exc:
            behavior["measurement_error"] = type(exc).__name__
        save()
        print("Resource access and delegation behavior measured", flush=True)

    for control, value in reversed(enrollment):
        record = journal["operations"].get(control.id, {})
        if not record.get("before"):
            continue
        before = WindowsState.model_validate(record["before"])
        try:
            live = observation(call(control))
            prior_capture = record.get("after", {}).get("capture")
            migrate_directory_capture = (
                args.recover and control.id == "delegation" and live and prior_capture
                and live.capture == prior_capture and live.identity == before.identity and live.value is True
                and directory_runs(live.capture, journal["build"]["group_sid"]) == directory_runs(before.capture)
            )
            if restored_state(control, live, before):
                record["restored"] = True
            elif migrate_directory_capture:
                result = change(control, live, before.value)
                observed = observation(call(control))
                record["rollback_status"] = result.get("code") or result["status"]
                record["restored"] = bool(observed and observed.value is False
                                          and directory_runs(observed.capture) == directory_runs(before.capture))
            elif (record.get("attempted") and live and live.value == value and live.identity == before.identity
                  and live.unrelated == before.unrelated and ("after" not in record or live.model_dump(mode="json") == record["after"])):
                result = change(control, live, before.value)
                record["rollback_status"] = result.get("code") or result["status"]
                record["restored"] = (restored_state(control, observation(result), before)
                                      and restored_state(control, observation(call(control)), before))
        except Exception as exc:
            record["rollback_error"] = type(exc).__name__
            if exc.__cause__:
                record["private_rollback_details"] = str(exc.__cause__)
        finally:
            save()
            print(control.id, "restored" if record.get("restored") else "requires reconciliation", flush=True)
    if baseline and credentials and not behavior.get("baseline_error"):
        try:
            behavior["restored_reset"] = windows_behavior.measure_reset(settings, endpoint, profile, subjects, credentials, "inside")
            behavior["restored_access"] = windows_behavior.measure_share(endpoint, netbios, journal["build"], subjects, credentials)
        except Exception as exc:
            behavior["restored_error"] = type(exc).__name__
        save()
    if all(row.get("restored") for row in journal["operations"].values() if row.get("before")):
        try:
            journal["cleanup"] = setup_call("cleanup", expected=journal["build"])
        except Exception as exc:
            journal["cleanup_error"] = type(exc).__name__
            if exc.__cause__:
                journal["private_cleanup_details"] = str(exc.__cause__)
        save()
    print({"configured_and_verified": sum(bool(row.get("verified")) for row in journal["operations"].values()),
           "restored": sum(bool(row.get("restored")) for row in journal["operations"].values()),
           "enrolled": len(enrollment), "cleanup": journal.get("cleanup", {}).get("restored", False)}, flush=True)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from None
