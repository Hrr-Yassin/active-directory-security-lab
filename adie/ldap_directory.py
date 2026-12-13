import ssl
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator, Protocol
from uuid import UUID

from ldap3 import BASE, MODIFY_ADD, MODIFY_DELETE, MODIFY_REPLACE, NONE, LEVEL, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from .models import ObjectRef, Operation
from .planning import managed_dn
from .settings import LdapEndpoint, Settings

GROUP_GLOBAL_SECURITY = -2147483646


class DirectoryError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class DirectoryObject:
    guid: str
    kind: str
    description: str | None
    revision: str
    account_flags: int | None = None
    group_type: int | None = None
    protected: bool = False

    @property
    def enabled(self) -> bool | None:
        return self.account_flags & 2 == 0 if self.account_flags is not None else None

    @property
    def initial_state(self) -> dict:
        values = {"kind": self.kind, "description": self.description}
        if self.kind == "group":
            values["group_type"] = "GlobalSecurity" if self.group_type == GROUP_GLOBAL_SECURITY else "Other"
        if self.kind == "user":
            values["enabled"] = self.enabled
        return values


class Directory(Protocol):
    def read(self, dn: str) -> DirectoryObject | None: ...
    def check_scope(self, dn: str, guid: str) -> None: ...
    def member_present(self, group_dn: str, member_dn: str) -> bool: ...
    def create(self, dn: str, operation: Operation) -> None: ...
    def describe(self, dn: str, value: str | None) -> None: ...
    def set_member(self, group_dn: str, member_dn: str, present: bool) -> None: ...
    def set_account_flags(self, dn: str, value: int) -> None: ...
    def delete_owned(self, dn: str, ref: ObjectRef, guid: str, revision: str) -> None: ...


def _value(item: dict, attribute: str):
    value = item.get("attributes", {}).get(attribute)
    if isinstance(value, list):
        return value[0] if value else None
    return value


def verify_tls_peer(connection: Connection, hostname: str) -> None:
    # ldap3 accepts the connection address in addition to valid_names. Enforce
    # the configured certificate name separately before performing any bind.
    ssl.match_hostname(connection.socket.getpeercert(), hostname)


@contextmanager
def open_ldap(endpoint: LdapEndpoint, settings: Settings, *, username=None, password=None, read_only=False) -> Iterator[Connection]:
    try:
        credential = password if password is not None else settings.secret(endpoint.credential_ref)
    except (OSError, ValueError) as exc:
        raise DirectoryError("LDAP_CREDENTIAL_UNAVAILABLE") from exc
    tls = Tls(
        validate=ssl.CERT_REQUIRED, ca_certs_file=str(endpoint.ca_file) if endpoint.ca_file else None,
        valid_names=[endpoint.host], sni=endpoint.host,
    )
    connection = Connection(
        Server(endpoint.address or endpoint.host, port=endpoint.port, use_ssl=True,
               tls=tls, get_info=NONE, connect_timeout=endpoint.timeout),
        user=username or endpoint.username, password=credential,
        auto_referrals=False, auto_range=False, read_only=read_only, receive_timeout=endpoint.timeout,
        return_empty_attributes=False, fast_decoder=False,
    )
    try:
        connection.open(read_server_info=False)
        verify_tls_peer(connection, endpoint.host)
        if not connection.bind(read_server_info=False):
            raise DirectoryError(f"LDAP_BIND_{connection.result.get('result', 'FAILED')}")
        yield connection
    except (LDAPException, ssl.SSLError, OSError) as exc:
        raise DirectoryError("LDAP_TRANSPORT_UNAVAILABLE") from exc
    finally:
        if not connection.closed:
            try:
                connection.unbind()
            except (LDAPException, OSError):
                pass


class LdapDirectory:
    def __init__(self, connection: Connection, scope_dn: str):
        self.connection = connection
        self.scope_dn = scope_dn

    def _checked(self, success: bool) -> None:
        if not success:
            raise DirectoryError(f"LDAP_{self.connection.result.get('result', 'FAILED')}")

    def _guard_dn(self, dn: str) -> None:
        if not dn.casefold().endswith("," + self.scope_dn.casefold()):
            raise DirectoryError("OUTSIDE_MANAGED_SCOPE")

    def _search(self, dn: str, filter_expression: str, attributes: list[str], scope=BASE):
        ok = self.connection.search(dn, filter_expression, search_scope=scope, attributes=attributes, size_limit=4)
        code = self.connection.result.get("result")
        # A negative filter on an existing base can have zero results and status success.
        if code == 32:
            return []
        if code != 0:
            self._checked(ok)
        return [item for item in self.connection.response if item.get("type") == "searchResEntry"]

    def read(self, dn: str) -> DirectoryObject | None:
        if dn.casefold() != self.scope_dn.casefold():
            self._guard_dn(dn)
        rows = self._search(dn, "(objectClass=*)", [
            "objectGUID", "objectClass", "description", "uSNChanged", "userAccountControl", "groupType", "adminCount",
        ])
        if not rows:
            return None
        entry = rows[0]
        classes = {item.lower() for item in entry["attributes"]["objectClass"]}
        kind = next((name for label, name in (
            ("computer", "computer"), ("msds-groupmanagedserviceaccount", "service_identity"),
            ("organizationalunit", "ou"), ("group", "group"), ("user", "user"),
        ) if label in classes), "other")
        guid = str(UUID(bytes_le=entry["raw_attributes"]["objectGUID"][0]))
        flags = _value(entry, "userAccountControl")
        group_type = _value(entry, "groupType")
        return DirectoryObject(
            guid=guid, kind=kind, description=_value(entry, "description"),
            revision=str(_value(entry, "uSNChanged")), account_flags=int(flags) if flags is not None else None,
            group_type=int(group_type) if group_type is not None else None,
            protected=str(_value(entry, "adminCount")) == "1",
        )

    def check_scope(self, dn: str, guid: str) -> None:
        if dn.casefold() != self.scope_dn.casefold():
            raise DirectoryError("SCOPE_DN_CHANGED")
        scope = self.read(dn)
        if not scope or scope.kind != "ou" or scope.guid.casefold() != guid.casefold():
            raise DirectoryError("SCOPE_IDENTITY_CHANGED")

    def member_present(self, group_dn: str, member_dn: str) -> bool:
        self._guard_dn(group_dn)
        self._guard_dn(member_dn)
        return bool(self._search(group_dn, f"(member={escape_filter_chars(member_dn)})", ["objectGUID"]))

    def create(self, dn: str, operation: Operation) -> None:
        self._guard_dn(dn)
        if managed_dn(operation.target, self.scope_dn).casefold() != dn.casefold():
            raise DirectoryError("TARGET_DN_CHANGED")
        attributes = {}
        if operation.after.get("description"):
            attributes["description"] = operation.after["description"]
        name = operation.target.name
        match operation.target.kind:
            case "ou":
                classes = ["top", "organizationalUnit"]
                attributes["ou"] = name
            case "group":
                classes = ["top", "group"]
                attributes.update(cn=name, sAMAccountName=name, groupType=str(GROUP_GLOBAL_SECURITY))
            case "user":
                classes = ["top", "person", "organizationalPerson", "user"]
                attributes.update(cn=name, sAMAccountName=name, userAccountControl="514")
        self._checked(self.connection.add(dn, classes, attributes))

    def describe(self, dn: str, value: str | None) -> None:
        self._guard_dn(dn)
        self._checked(self.connection.modify(dn, {"description": [(MODIFY_REPLACE, [value] if value else [])]}))

    def set_member(self, group_dn: str, member_dn: str, present: bool) -> None:
        self._guard_dn(group_dn)
        self._guard_dn(member_dn)
        action = MODIFY_ADD if present else MODIFY_DELETE
        self._checked(self.connection.modify(group_dn, {"member": [(action, [member_dn])]}))

    def set_account_flags(self, dn: str, value: int) -> None:
        self._guard_dn(dn)
        self._checked(self.connection.modify(dn, {"userAccountControl": [(MODIFY_REPLACE, [str(value)])]}))

    def delete_owned(self, dn: str, ref: ObjectRef, guid: str, revision: str) -> None:
        self._guard_dn(dn)
        current = self.read(dn)
        if not current or current.guid != guid or current.revision != revision or current.kind != ref.kind:
            raise DirectoryError("ROLLBACK_REVISION_CHANGED")
        if self._search(dn, "(|(member=*)(memberOf=*))", ["objectGUID"]):
            raise DirectoryError("ROLLBACK_OBJECT_HAS_LINKS")
        if self._search(dn, "(objectClass=*)", ["objectGUID"], scope=LEVEL):
            raise DirectoryError("ROLLBACK_OBJECT_HAS_CHILDREN")
        self._checked(self.connection.delete(dn))
