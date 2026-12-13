import ipaddress
import os
import re
import stat
import tomllib
from decimal import Decimal
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, model_validator

from .models import Contract, Key, Sha256, WindowsControl

HOST = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
DN_LABEL = re.compile(r"^(?:OU=[A-Za-z0-9 _-]+,)+(?:DC=[A-Za-z0-9-]+,)*DC=[A-Za-z0-9-]+$", re.I)
LDAP_DISCOVERY_SECTIONS = frozenset({"domain", "forest", "ou", "user", "computer", "group", "membership", "authentication"})


class Endpoint(Contract):
    host: str
    username: str = Field(min_length=1, max_length=200)
    credential_ref: Key
    port: int = Field(default=5986, ge=1, le=65535)
    auth: str = "negotiate"
    tls: bool = True
    ca_file: Path | None = None
    timeout: int = Field(default=20, ge=5, le=90)
    isolated_lab_network: str | None = None
    configuration_name: str = Field(default="Microsoft.PowerShell", pattern=r"^[A-Za-z0-9._-]{1,80}$")

    @model_validator(mode="after")
    def secure_endpoint(self) -> "Endpoint":
        if not HOST.fullmatch(self.host) or self.auth not in {"negotiate", "kerberos", "ntlm"}:
            raise ValueError("Expected an approved hostname or IPv4 address and integrated authentication")
        if not self.tls:
            if not self.isolated_lab_network:
                raise ValueError("WSMan encryption without TLS requires an explicit isolated lab profile")
            address = ipaddress.IPv4Address(self.host)
            network = ipaddress.IPv4Network(self.isolated_lab_network)
            private = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
            if address not in network or not any(network.subnet_of(ipaddress.IPv4Network(n)) for n in private):
                raise ValueError("Isolated endpoint must be a literal address in the approved RFC1918 subnet")
        return self


class LdapEndpoint(Contract):
    host: str
    address: str | None = None
    username: str = Field(min_length=1, max_length=200)
    credential_ref: Key
    port: int = Field(default=636, ge=1, le=65535)
    ca_file: Path | None = None
    timeout: int = Field(default=15, ge=5, le=60)

    @model_validator(mode="after")
    def validate_addresses(self) -> "LdapEndpoint":
        if not HOST.fullmatch(self.host) or "." not in self.host:
            raise ValueError("LDAPS requires the server DNS certificate name")
        if self.address:
            ipaddress.IPv4Address(self.address)
        return self


class Profile(Contract):
    id: Key
    label: str = Field(min_length=1, max_length=80)
    endpoint: Endpoint | None = None
    ldap_discovery: LdapEndpoint | None = None
    approved_endpoints: list[str] = Field(min_length=1)
    expected_domain: str
    expected_forest: str | None = None
    collection_base: str | None = None
    collection_depth: str = "subtree"
    query_limit: int = Field(default=5000, ge=100, le=25000)
    sections: list[str] = Field(default_factory=list)
    resource_shares: list[str] = Field(default_factory=list, max_length=50)
    delegation_bases: list[str] = Field(default_factory=list, max_length=12)
    scope_dn: str | None = None
    execution: LdapEndpoint | None = None
    ldap_verification: LdapEndpoint | None = None
    windows_execution: Endpoint | None = None
    windows_controls: list[WindowsControl] = Field(default_factory=list, max_length=40)
    interval_seconds: int = Field(default=0, ge=0, le=86_400)

    @model_validator(mode="after")
    def validate_scope(self) -> "Profile":
        if not HOST.fullmatch(self.expected_domain) or "." not in self.expected_domain:
            raise ValueError("Expected a DNS domain")
        if self.expected_forest and not HOST.fullmatch(self.expected_forest):
            raise ValueError("Expected a DNS forest")
        if self.collection_depth not in {"base", "one", "subtree"}:
            raise ValueError("Invalid collection depth")
        reader = self.ldap_discovery or self.endpoint
        if reader is None or (self.ldap_discovery and self.endpoint):
            raise ValueError("Configure exactly one discovery transport")
        if reader.host not in self.approved_endpoints:
            raise ValueError("Discovery endpoint must be explicitly approved")
        if self.ldap_discovery:
            if self.ldap_discovery.address and self.ldap_discovery.address not in self.approved_endpoints:
                raise ValueError("LDAP discovery address must be explicitly approved")
            if self.execution or self.windows_execution or self.windows_controls:
                raise ValueError("LDAP-only discovery profiles cannot enroll execution")
            if set(self.sections) - LDAP_DISCOVERY_SECTIONS:
                raise ValueError("LDAP-only discovery sections must be supported by LDAP")
            if "membership" in self.sections and not {"group", "user", "computer"} <= set(self.sections):
                raise ValueError("LDAP membership discovery requires user, computer, and group inventory")
        if self.interval_seconds and self.interval_seconds < 60:
            raise ValueError("Scheduled discovery interval must be zero or at least 60 seconds")
        if self.scope_dn and not DN_LABEL.fullmatch(self.scope_dn):
            raise ValueError("Execution root must be an explicitly scoped OU")
        if self.ldap_verification:
            reader = self.ldap_verification
            if reader.host not in self.approved_endpoints or (reader.address and reader.address not in self.approved_endpoints):
                raise ValueError("LDAP verification requires an approved endpoint")
            for writer in (self.execution, self.windows_execution):
                if writer and (reader.credential_ref == writer.credential_ref
                               or reader.username.casefold() == writer.username.casefold()):
                    raise ValueError("LDAP verification and execution credentials must be separate")
        if self.execution and (
            not self.scope_dn or self.execution.host not in self.approved_endpoints
            or (self.execution.address and self.execution.address not in self.approved_endpoints)
        ):
            raise ValueError("Execution needs an approved endpoint and OU scope")
        if self.execution and (
            self.execution.credential_ref == self.endpoint.credential_ref
            or self.execution.username.casefold() == self.endpoint.username.casefold()
        ):
            raise ValueError("Execution and discovery credentials must be separate")
        if self.windows_execution and (
            not self.windows_controls or self.windows_execution.host != self.endpoint.host
            or self.windows_execution.credential_ref == self.endpoint.credential_ref
            or self.windows_execution.username.casefold() == self.endpoint.username.casefold()
        ):
            raise ValueError("Windows writes require enrolled controls and a separate identity on the approved read endpoint")
        if self.windows_controls:
            if not self.scope_dn or len({control.id.casefold() for control in self.windows_controls}) != len(self.windows_controls):
                raise ValueError("Windows controls require a managed OU and unique identifiers")
            scope = self.scope_dn.casefold()
            for control in self.windows_controls:
                ou = getattr(control.target, "pilot_ou", self.scope_dn).casefold()
                if ou != scope and not ou.endswith("," + scope):
                    raise ValueError("Windows control OU is outside the managed root")
        if any(not re.fullmatch(r"[A-Za-z0-9 _.-]{1,80}", name) for name in self.resource_shares):
            raise ValueError("Resource share must be explicitly named")
        return self

    def enabled_for(self, operations) -> bool:
        return bool(operations) and all(
            self.windows_execution if operation.kind == "windows_control" else self.execution for operation in operations
        )


class ModelProvider(Contract):
    id: Key
    base_url: str = Field(max_length=240)
    model: str = Field(min_length=1, max_length=120, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:/-]*$")
    mode: Literal["local", "remote"] = "local"
    protocol: Literal["openai", "ollama"] = "openai"
    credential_ref: Key | None = None
    allow_remote: bool = False
    allow_reviewed_remote_documents: bool = False
    remote_document_digests: list[Sha256] = Field(default_factory=list, max_length=500)
    paid_usage_allowed: bool = False
    input_usd_per_million: Decimal = Field(default=Decimal(0), ge=0, le=1000)
    output_usd_per_million: Decimal = Field(default=Decimal(0), ge=0, le=1000)
    daily_tokens: int = Field(default=30_000, ge=1000, le=10_000_000)
    daily_cost_micros: int = Field(default=0, ge=0, le=100_000_000)
    timeout: int = Field(default=20, ge=2, le=60)
    retries: int = Field(default=0, ge=0, le=2)

    @model_validator(mode="after")
    def validate_provider(self) -> "ModelProvider":
        url = urlsplit(self.base_url)
        if (not url.hostname or url.username or url.password or url.path.rstrip("/") != "/v1"
                or url.query or url.fragment):
            raise ValueError("Configure the exact provider API base URL ending in /v1")
        if self.mode == "local" and (
            url.hostname not in {"127.0.0.1", "::1"} or url.scheme not in {"http", "https"}
        ):
            raise ValueError("Local models require a literal loopback address")
        if self.mode == "remote" and (not self.allow_remote or url.scheme != "https"):
            raise ValueError("Remote models require explicit authorization and HTTPS")
        if self.protocol == "ollama" and self.mode != "local":
            raise ValueError("The Ollama transport is limited to a local provider")
        if (self.input_usd_per_million or self.output_usd_per_million) and (
            not self.paid_usage_allowed or not self.daily_cost_micros
        ):
            raise ValueError("Billable models require explicit authorization and a daily cost limit")
        return self


class RequirementPrecedence(Contract):
    higher: str = Field(min_length=1, max_length=120)
    lower: str = Field(min_length=1, max_length=120)


class AriaReadSource(Contract):
    base_url: str = Field(max_length=240)
    session_id: Key
    credential_ref: Key
    allow_remote: bool = False

    @model_validator(mode="after")
    def exact_destination(self) -> "AriaReadSource":
        target = urlsplit(self.base_url)
        if (
            not target.hostname or target.username or target.password or target.query or target.fragment
            or target.path.rstrip("/") != "/api/team"
            or (target.hostname in {"127.0.0.1", "::1"} and target.scheme not in {"http", "https"})
            or (target.hostname not in {"127.0.0.1", "::1"} and (target.scheme != "https" or not self.allow_remote))
        ):
            raise ValueError("Enroll an exact loopback or approved HTTPS ARIA Team API endpoint")
        return self


class OidcAccount(Contract):
    subject: str = Field(min_length=1, max_length=240)
    username: Key


class OidcProvider(Contract):
    organization: Key
    issuer: str = Field(max_length=500)
    authorization_endpoint: str = Field(max_length=500)
    token_endpoint: str = Field(max_length=500)
    jwks_uri: str = Field(max_length=500)
    client_id: str = Field(min_length=1, max_length=180)
    credential_ref: Key
    accounts: list[OidcAccount] = Field(min_length=1, max_length=1000)

    @model_validator(mode="after")
    def endpoints_and_identities(self) -> "OidcProvider":
        issuer = urlsplit(self.issuer)
        exact = (issuer.scheme, issuer.netloc)
        for text in (self.issuer, self.authorization_endpoint, self.token_endpoint, self.jwks_uri):
            target = urlsplit(text)
            if (
                not target.hostname or target.username or target.password or target.query or target.fragment
                or exact != (target.scheme, target.netloc)
                or (target.scheme != "https" and (target.scheme != "http" or target.hostname not in {"127.0.0.1", "::1"}))
            ):
                raise ValueError("Configure pinned OIDC URLs on the exact HTTPS issuer origin")
        if len({item.subject for item in self.accounts}) != len(self.accounts):
            raise ValueError("Each external OIDC subject needs one local mapping")
        return self


class ProjectSettings(Contract):
    organization: Key
    project: Key
    profiles: list[Profile] = Field(default_factory=list)
    model_provider: ModelProvider | None = None
    event_signing_ref: Key | None = None
    requirement_precedence: list[RequirementPrecedence] = Field(default_factory=list, max_length=100)
    aria_read: AriaReadSource | None = None

    @model_validator(mode="after")
    def validate_precedence(self) -> "ProjectSettings":
        pairs = {(item.higher.casefold(), item.lower.casefold()) for item in self.requirement_precedence}
        if len(pairs) != len(self.requirement_precedence):
            raise ValueError("Duplicate precedence")
        parents: dict[str, set[str]] = {}
        for higher, lower in pairs:
            parents.setdefault(lower, set()).add(higher)
        while parents:
            roots = {item for item, authorities in parents.items() if not authorities.intersection(parents)}
            if not roots:
                raise ValueError("Requirement precedence cannot be cyclic")
            for root in roots:
                del parents[root]
        return self


class Settings(Contract):
    root: Path
    origin: str = "http://127.0.0.1:5173"
    secure_cookies: bool = False
    projects: list[ProjectSettings] = Field(default_factory=list)
    frontend: Path | None = None
    secret_directory: Path | None = None
    oidc: list[OidcProvider] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def validate_origin(self) -> "Settings":
        url = urlsplit(self.origin)
        if (
            url.scheme not in {"http", "https"} or not url.hostname
            or url.path or url.query or url.fragment or url.username or url.password
        ):
            raise ValueError("Origin must be an exact HTTP(S) origin")
        if url.scheme != "https" and (url.hostname not in {"127.0.0.1", "localhost", "::1"} or self.secure_cookies):
            raise ValueError("Plain HTTP is permitted only for loopback development")
        if url.scheme == "https" and not self.secure_cookies:
            raise ValueError("HTTPS deployments require Secure session cookies")
        bindings = [(item.organization, item.project) for item in self.projects]
        if len(bindings) != len(set(bindings)):
            raise ValueError("Duplicate project settings")
        for item in self.projects:
            if len({profile.id for profile in item.profiles}) != len(item.profiles):
                raise ValueError("Duplicate infrastructure profile")
        if len({item.organization for item in self.oidc}) != len(self.oidc):
            raise ValueError("Configure one OIDC issuer per organization")
        if self.secure_cookies and any(urlsplit(item.issuer).scheme != "https" for item in self.oidc):
            raise ValueError("HTTPS deployments require HTTPS OIDC issuers")
        return self

    def profile_map(self, organization: str, project: str) -> dict[str, Profile]:
        return {
            profile.id: profile for entry in self.projects
            if (entry.organization, entry.project) == (organization, project)
            for profile in entry.profiles
        }

    def model_provider(self, organization: str, project: str) -> ModelProvider | None:
        return next((entry.model_provider for entry in self.projects
                     if (entry.organization, entry.project) == (organization, project)), None)

    def event_signing_ref(self, organization: str, project: str) -> str | None:
        return next((entry.event_signing_ref for entry in self.projects
                     if (entry.organization, entry.project) == (organization, project)), None)

    def requirement_precedence(self, organization: str, project: str) -> list[RequirementPrecedence]:
        return next((entry.requirement_precedence for entry in self.projects
                     if (entry.organization, entry.project) == (organization, project)), [])

    def aria_source(self, organization: str, project: str) -> AriaReadSource | None:
        return next((entry.aria_read for entry in self.projects
                     if (entry.organization, entry.project) == (organization, project)), None)

    def secret(self, reference: str) -> str:
        directory = self.secret_directory or self.root / "secrets"
        directory_stat = directory.lstat()
        if not stat.S_ISDIR(directory_stat.st_mode) or directory_stat.st_uid != os.getuid() or directory_stat.st_mode & 0o077:
            raise PermissionError("Secrets directory must be owned by the service user and private")
        fd = os.open(directory / reference, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, encoding="utf-8") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise PermissionError("Credential reference must be an owner-only regular file")
            value = file.read(4097).rstrip("\r\n")
        if not value or len(value) > 4096 or "\n" in value or "\r" in value:
            raise ValueError("Invalid credential reference")
        return value


def load_settings() -> Settings:
    path = Path(os.getenv("ADIE_CONFIG", ".adie/settings.toml"))
    if path.is_file():
        with path.open("rb") as file:
            return Settings.model_validate(tomllib.load(file))
    return Settings(root=Path(".adie"))
