"""Validate two independent AD-compatible forests through one private ADIE workspace."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
from secrets import token_hex, token_urlsafe
import select
import socket
import socketserver
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep

from fastapi.testclient import TestClient

from adie.api import create_app
from adie.discovery import discover
from adie.ldap_discovery import FOREST_DOMAINS
from adie.models import Snapshot
from adie.recovery import backup, restore
from adie.service import record_snapshot
from adie.settings import LdapEndpoint, Profile, ProjectSettings, Settings, load_settings
from adie.storage import Binding
from tools.ldap_execution_acceptance import ORIGIN, PROJECT, call, expect, wait
from tools.samba_directory_fixture import HOST, PARENT_GROUP, PILOT_GROUP, READER, REALM, SUBJECT

IMAGE = "quay.io/samba.org/samba-ad-server@sha256:81110901f7e7e6af2e80581611729fb99a54522bd500065002550f2f5e1b38f9"
FIXTURE = Path(__file__).with_name("samba_directory_fixture.py").read_text(encoding="utf-8")
RELAY = """
import os, select, socket, sys
with socket.create_connection(('127.0.0.1', 636), timeout=10) as peer:
    while ready := select.select([0, peer], [], [], 30)[0]:
        for source in ready:
            if source == 0:
                data = os.read(0, 65536)
                if not data:
                    sys.exit(0)
                peer.sendall(data)
            else:
                data = peer.recv(65536)
                if not data:
                    sys.exit(0)
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
"""


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        if not self.server.available.is_set():
            return
        with subprocess.Popen(self.server.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as child:
            try:
                self.request.settimeout(30)
                while ready := select.select([self.request, child.stdout], [], [], 30)[0]:
                    for source in ready:
                        if source is self.request:
                            data = self.request.recv(65536)
                            if not data:
                                return
                            child.stdin.write(data)
                            child.stdin.flush()
                        else:
                            data = os.read(child.stdout.fileno(), 65536)
                            if not data:
                                return
                            self.request.sendall(data)
            except (ConnectionError, TimeoutError):
                pass
            finally:
                if child.poll() is None:
                    child.terminate()


@contextmanager
def sandbox_directory(storage, output, password):
    command = ["/usr/bin/podman", "--root", str(storage / "images"), "--runroot", str(storage / "run")]
    rootless = subprocess.check_output([*command, "info", "--format", "{{.Host.Security.Rootless}}"], timeout=15)
    if rootless.strip() != b"true":
        raise RuntimeError("The portability fixture requires the unprivileged Podman runtime")
    container = subprocess.check_output([
        *command, "run", "--detach", "--rm", "--name", "adie-portability-" + token_hex(6), "--pull", "never",
        "--network", "none", "--hostname", HOST, "--http-proxy=false", "--security-opt=no-new-privileges",
        "--cap-drop", "NET_RAW", "--memory", "768m", "--cpus", "1", "--pids-limit", "128", "--read-only",
        "--tmpfs", "/var/tmp:rw,nodev,nosuid,mode=1777,size=256m", "--entrypoint", "/bin/sh", IMAGE,
        "-c", "trap 'exit 0' TERM INT; sleep infinity & wait",
    ], timeout=45).decode().strip()
    shell = [*command, "exec", container]
    try:
        description, = json.loads(subprocess.check_output([*command, "inspect", container], timeout=15))
        host = description["HostConfig"]
        assert host["NetworkMode"] == "none" and not host["Privileged"] and not host["PortBindings"]
        assert not any(mount["Type"] != "tmpfs" for mount in description["Mounts"])
        with (output / "samba-provision.log").open("wb") as log:
            subprocess.run([*command, "exec", "-i", container, "/usr/bin/python3", "-c", FIXTURE, "provision"],
                           input=(password + "\n").encode(), stdout=log, stderr=log, check=True, timeout=120)
        subprocess.run([*command, "exec", "-d", container, "/bin/sh", "-c",
                        "exec samba -i -s /var/tmp/adie-portability/smb.conf > /var/tmp/adie-portability/start.log 2>&1"],
                       check=True, stdout=subprocess.DEVNULL, timeout=15)
        ca_file = output / "samba-ca.pem"
        deadline = monotonic() + 30
        while True:
            cert = subprocess.run([*shell, "cat", "/var/tmp/adie-portability/private/tls/ca.pem"],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
            if cert.returncode == 0 and cert.stdout.startswith(b"-----BEGIN CERTIFICATE-----"):
                ca_file.write_bytes(cert.stdout)
                break
            if monotonic() >= deadline:
                raise RuntimeError("The isolated Samba controller did not generate its TLS CA")
            sleep(.25)
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Relay) as forwarding:
            forwarding.command = [*command, "exec", "-i", container, "/usr/bin/python3", "-c", RELAY]
            available = forwarding.available = Event()
            available.set()
            thread = Thread(target=forwarding.serve_forever, daemon=True)
            thread.start()
            try:
                address = forwarding.server_address
                context = ssl.create_default_context(cafile=ca_file)
                deadline = monotonic() + 30
                while True:
                    try:
                        with socket.create_connection(address, timeout=10) as stream, context.wrap_socket(stream, server_hostname=HOST):
                            break
                    except ssl.SSLCertVerificationError:
                        raise
                    except OSError:
                        if monotonic() >= deadline:
                            raise
                        sleep(.25)
                yield ca_file, address[1], shell, available
            finally:
                forwarding.shutdown()
                thread.join()
    finally:
        log = subprocess.run([*shell, "cat", "/var/tmp/adie-portability/start.log"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
        if log.returncode == 0:
            (output / "samba-service.log").write_bytes(log.stdout)
        subprocess.run([*command, "stop", "--time", "3", container], stdout=subprocess.DEVNULL, check=True, timeout=15)
        assert subprocess.run([*command, "container", "exists", container], timeout=10).returncode == 1


def samba_oracle(shell):
    return json.loads(subprocess.check_output([*shell, "/usr/bin/python3", "-c", FIXTURE, "measure"], timeout=20))


def sign_in(client, username, password):
    return expect(client.post("/api/v1/auth/login", json={"organization": "lab", "username": username, "password": password}))


def capture(client, profile, output, suffix=""):
    started = monotonic()
    task = wait(client, call(client, "POST", f"/profiles/{profile.id}/discover", 202))
    assert task["status"] in ("COMPLETED", "PARTIAL"), task
    snapshot = Snapshot.model_validate(call(client, "GET", f"/snapshots/{task['result_id']}"))
    proof = call(client, "GET", f"/snapshots/{snapshot.id}/evidence")
    observed = snapshot.sections[FOREST_DOMAINS]
    assert observed.evidence.visibility.usable and proof["unresolved_relationships"] == 0
    assert proof["records"][observed.evidence.id]["evidence"]["visibility"] == observed.evidence.visibility
    (output / (profile.id + suffix + ".json")).write_text(snapshot.model_dump_json(indent=2))
    return snapshot, {"seconds": round(monotonic() - started, 3), "status": task["status"],
                      "entities": len(snapshot.entities), "relationships": len(snapshot.relationships),
                      "forest_domains": observed.values["domains"]}


def exercise(config, windows, samba, wrong, output, oracle, windows_names, previous, available):
    binding = Binding("lab", "identity")
    restricted = Binding("lab", "sandbox-only")
    app = create_app(config)
    passwords = {name: token_urlsafe(24) for name in ("analyst", "auditor", "restricted")}
    app.state.store.set_user(binding, "analyst", passwords["analyst"], "architect")
    app.state.store.set_user(binding, "auditor", passwords["auditor"], "auditor")
    app.state.store.set_user(restricted, "restricted", passwords["restricted"], "auditor")
    if previous:
        assert previous.mode == "native" and previous.native_transport == "ldaps"
        assert previous.profile == samba.id and previous.domain == samba.expected_domain
        assert previous.domain_sid and previous.domain_sid != oracle["sid"]
        with app.state.store.db(write=True) as conn:
            record_snapshot(app.state.store, conn, binding, previous, samba, "prior-capture")
    options = {"base_url": ORIGIN, "headers": {"Origin": ORIGIN}}
    with ExitStack() as stack:
        analyst = stack.enter_context(TestClient(app, **options))
        auditor, isolated = (TestClient(app, **options) for _ in range(2))
        for client in (auditor, isolated):
            stack.callback(client.close)
        sign_in(analyst, "analyst", passwords["analyst"])
        sign_in(auditor, "auditor", passwords["auditor"])
        sign_in(isolated, "restricted", passwords["restricted"])

        call(auditor, "POST", f"/profiles/{samba.id}/discover", 403)
        win, win_info = capture(analyst, windows, output)
        alternate, samba_info = capture(analyst, samba, output)
        assert win_info["forest_domains"] == windows_names
        assert alternate.domain == oracle["domain"] and samba_info["forest_domains"] == [oracle["domain"]]
        assert alternate.sections["domain"].values["sid"] == oracle["sid"]
        assert alternate.sections["authentication"].values["minimum_length"] == oracle["minimum_length"]
        assert {key: alternate.sections[key].values["count"] for key in oracle["counts"]} == oracle["counts"], oracle["counts"]
        assert oracle["ordinary_reader"]

        failed = wait(analyst, call(analyst, "POST", f"/profiles/{wrong.id}/discover", 202))
        assert failed["status"] == "FAILED" and failed["detail"] == "LDAP_NAMING_CONTEXT_MISMATCH", failed
        catalog = call(auditor, "GET", "/directory-domains")
        for snapshot, profile in ((win, windows), (alternate, samba)):
            entry = catalog[snapshot.domain]
            assert entry["profiles"][0]["snapshot_id"] == snapshot.id
            assert entry["profiles"][0]["domain_sid"] == snapshot.sections["domain"].values["sid"]
            forest, = entry["reported_forests"].values()
            assert forest["membership_sources"][0]["evidence_id"] == snapshot.sections[FOREST_DOMAINS].evidence.id
        rejected_profile, = catalog[wrong.expected_domain]["profiles"]
        assert rejected_profile["snapshot_id"] is None and rejected_profile["latest_discovery"]["id"] == failed["id"]
        assert rejected_profile["latest_discovery"]["detail"] == "LDAP_NAMING_CONTEXT_MISMATCH"
        assert win.sections["domain"].values["sid"] != oracle["sid"]
        call(isolated, "GET", "/directory-domains", 404)
        expect(isolated.get(f"/api/v1/projects/{restricted.project}/snapshots/{alternate.id}"), 404)
        call(analyst, "GET", f"/snapshots/{alternate.id}/changes", 422, params={"previous": win.id})
        if previous:
            rejected = call(analyst, "GET", f"/snapshots/{alternate.id}/changes", 422, params={"previous": previous.id})
            assert rejected["detail"] == "Snapshots have different observed domain SIDs"
            event, = [item for item in call(auditor, "GET", "/audit") if item["action"] == "directory.identity_changed"]
            assert event["target"] == alternate.id and event["detail"] == {"previous_snapshot_id": previous.id}
            assert not call(auditor, "GET", "/workspace", params={"profile": samba.id})["drift"]

        principal = next(item for item in alternate.entities if item.kind == "user" and item.name == SUBJECT)
        namesake = next(item for item in win.entities if item.kind == "user" and item.name == SUBJECT)
        group = next(item for item in alternate.entities if item.kind == "group" and item.name == PILOT_GROUP)
        parent = next(item for item in alternate.entities if item.kind == "group" and item.name == PARENT_GROUP)
        assert principal.id != namesake.id and principal.sid != namesake.sid
        assert [principal.dn.casefold()] == oracle["pilot_members"] and [group.dn.casefold()] == oracle["parent_members"]
        links = {(edge.source_id, edge.target_id) for edge in alternate.relationships
                 if edge.kind == "member_of" and edge.attributes.get("primary") is False}
        assert links.issuperset({(principal.id, group.id), (group.id, parent.id)})
        path = f"/snapshots/{alternate.id}/simulations"
        call(analyst, "POST", path, 422, json={"member_id": namesake.id, "group_id": group.id})
        simulation = call(analyst, "POST", path, 201, json={"member_id": principal.id, "group_id": group.id})
        assert simulation["rollback_verified"] and simulation["evidence_ids"]
        assert call(analyst, "GET", f"/snapshots/{alternate.id}") == alternate.model_dump(mode="json")

        available.clear()
        try:
            outage = wait(analyst, call(analyst, "POST", f"/profiles/{samba.id}/discover", 202))
            assert outage["status"] == "FAILED" and outage["detail"] == "LDAP_TRANSPORT_UNAVAILABLE", outage
            profile, = call(auditor, "GET", "/directory-domains")[samba.expected_domain]["profiles"]
            assert profile["latest_discovery"]["id"] == outage["id"] and profile["snapshot_id"] == alternate.id
        finally:
            available.set()
        resumed, resumed_info = capture(analyst, samba, output, "-after-outage")
        assert resumed.id != alternate.id and resumed.domain_sid == alternate.domain_sid
        assert call(analyst, "GET", f"/snapshots/{resumed.id}/changes", params={"previous": alternate.id}) == []
        catalog = call(auditor, "GET", "/directory-domains")
        profile, = catalog[samba.expected_domain]["profiles"]
        assert profile["snapshot_id"] == resumed.id and profile["latest_discovery"]["status"] == resumed_info["status"]

    archive = output / "workspace.zip"
    manifest = backup(config.root, archive)
    recovered = output / "restored"
    recovery = restore(archive, recovered)
    restored_app = create_app(config.model_copy(update={"root": recovered}), enable_worker=False)
    with TestClient(restored_app, **options) as client:
        sign_in(client, "auditor", passwords["auditor"])
        assert call(client, "GET", "/directory-domains") == catalog
        assert call(client, "GET", path) == [simulation]
    return {"windows": win_info, "samba": samba_info, "wrong_naming_context": failed["detail"],
            "isolated_project": True, "same_name_identities_distinct": True, "mixed_snapshot_drift_rejected": True,
            "recreated_directory_history_separated": bool(previous),
            "transport_outage": {"failure": outage["detail"], "previous_snapshot_preserved": True, "retry": resumed_info},
            "twin_rollback_verified": simulation["rollback_verified"], "database_schema": manifest["database_schema"],
            "restored_catalog_and_simulation": True, "recovery": recovery, "catalog": catalog}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--storage", type=Path, required=True, help="Private Podman image and runtime storage")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--previous-samba", type=Path, help="Compare with a native Samba snapshot from an earlier fixture")
    args = parser.parse_args()
    os.umask(0o077)
    output = args.output.resolve()
    output.mkdir(mode=0o700)
    previous = Snapshot.model_validate_json(args.previous_samba.read_bytes()) if args.previous_samba else None
    settings = load_settings()
    profiles = settings.profile_map("lab", "identity")
    reference = profiles["identity-lab"].model_copy(update={"sections": ["domain", "forest"], "windows_controls": []})
    independent = discover(settings, reference)
    assert independent.domain == reference.expected_domain and independent.sections["forest"].evidence.visibility.usable
    windows_names = sorted(name.casefold() for name in independent.sections["forest"].values["domains"])
    windows = profiles["lab-ldap-only"].model_copy(update={"interval_seconds": 0})
    password = token_urlsafe(40) + "-Qz7!"
    with sandbox_directory(args.storage.resolve(), output, password) as (ca_file, port, shell, available):
        samba = Profile(id="samba-directory", label="Samba portability fixture", expected_domain=REALM,
                        expected_forest=REALM, approved_endpoints=[HOST, "127.0.0.1"],
                        ldap_discovery=LdapEndpoint(host=HOST, address="127.0.0.1", port=port, ca_file=ca_file,
                                                   username=f"{READER}@{REALM}", credential_ref="samba-reader"))
        wrong = samba.model_copy(update={"id": "incorrect-realm", "label": "Rejected naming context fixture",
                                         "expected_domain": "uncollected.example.test"})
        oracle = samba_oracle(shell)
        with TemporaryDirectory(prefix="adie-portability-credentials-") as credentials:
            secret_directory = Path(credentials)
            win_ref = windows.ldap_discovery.credential_ref
            (secret_directory / win_ref).write_text(settings.secret(win_ref) + "\n")
            (secret_directory / "samba-reader").write_text(password + "\n")
            config = Settings(root=output / "workspace", secret_directory=secret_directory, projects=[
                ProjectSettings(organization="lab", project="identity", profiles=[windows, samba, wrong]),
                ProjectSettings(organization="lab", project="sandbox-only", profiles=[samba]),
            ])
            result = exercise(config, windows, samba, wrong, output, oracle, windows_names, previous, available)
        assert samba_oracle(shell) == oracle
        result.update(independent_samba_counts=oracle["counts"], samba_directory_unchanged=True, samba_image=IMAGE)
    result["isolated_container_removed"] = True
    (output / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
