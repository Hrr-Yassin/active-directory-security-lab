"""Plan a new AD DS forest from reviewed names, topology and prerequisites."""

from ipaddress import IPv4Address, IPv4Network
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, model_validator

from .models import BusinessIntent, Contract, Description, DesiredState, Guid, Key, new_id, utcnow
from .planning import digest

DnsName = Annotated[str, StringConstraints(
    to_lower=True, max_length=253, pattern=r"(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
)]
Netbios = Annotated[str, StringConstraints(to_upper=True, min_length=1, max_length=15, pattern=r"^[A-Za-z][A-Za-z0-9-]*$")]


class DomainDesign(Contract):
    dns_name: DnsName
    netbios: Netbios
    parent: DnsName | None = None


class SiteDesign(Contract):
    name: Key
    subnets: list[IPv4Network] = Field(min_length=1, max_length=30)


class ControllerDesign(Contract):
    hostname: Netbios
    address: IPv4Address
    domain: DnsName
    site: Key
    machine_id: Guid | None = None
    placement: Literal["physical", "kvm", "hyper-v", "vmware", "proxmox", "azure-vm", "aws-ec2", "other"]


class GreenfieldDesign(Contract):
    name: Description = Field(min_length=1)
    desired_id: str | None = None
    forest: DnsName | None = None
    domains: list[DomainDesign] = Field(default_factory=list, max_length=20)
    sites: list[SiteDesign] = Field(default_factory=list, max_length=30)
    controllers: list[ControllerDesign] = Field(default_factory=list, max_length=60)
    first_controller: Netbios | None = None
    functional_level: Literal["WinThreshold"] | None = None
    dns_forwarders: list[IPv4Address] = Field(default_factory=list, max_length=8)
    dns_design_reviewed: bool = False
    recovery_owner: Description | None = None
    recovery_objective_hours: int | None = Field(default=None, ge=1, le=720)
    availability: Literal["single_site_pilot", "redundant", "multi_site"] | None = None
    authorization_scope: Literal["dedicated_new_server"] | None = None

    @model_validator(mode="after")
    def validate_topology(self) -> "GreenfieldDesign":
        domains = {item.dns_name: item for item in self.domains}
        sites = {item.name.casefold(): item for item in self.sites}
        if len(domains) != len(self.domains) or len({item.netbios for item in self.domains}) != len(self.domains):
            raise ValueError("Domain DNS and NetBIOS names must be unique")
        if len(sites) != len(self.sites):
            raise ValueError("Site names must be unique")
        if self.forest and self.domains and (self.forest not in domains or domains[self.forest].parent):
            raise ValueError("Name the root domain with the selected forest name")
        for item in self.domains:
            if item.parent and (item.parent not in domains or item.dns_name.partition(".")[2] != item.parent):
                raise ValueError("Each child domain requires its immediate DNS parent in the design")
            if self.forest and item.dns_name != self.forest and not item.parent:
                raise ValueError("Additional domain trees require a separate provisioning design")
        seen = []
        for site in self.sites:
            for subnet in site.subnets:
                if any(subnet.overlaps(other) for other in seen):
                    raise ValueError("Subnets must map to one site without overlap")
                seen.append(subnet)
        if (len({item.hostname for item in self.controllers}) != len(self.controllers)
            or len({item.address for item in self.controllers}) != len(self.controllers)):
            raise ValueError("Controller hosts and static IPs must be unique")
        ids = [item.machine_id.casefold() for item in self.controllers if item.machine_id]
        if len(set(ids)) != len(ids):
            raise ValueError("Provisioning target identities must be unique")
        for controller in self.controllers:
            site = sites.get(controller.site.casefold())
            if not site or controller.domain not in domains or not any(
                controller.address in network and controller.address not in {network.network_address, network.broadcast_address}
                for network in site.subnets
            ):
                raise ValueError("Place each controller's static address in a usable subnet in its approved domain and site")
        return self


def design_plan(design: GreenfieldDesign, desired: DesiredState | None = None) -> dict:
    primary = next((item for item in design.controllers if item.hostname == design.first_controller), None)
    missing = []
    checks = {
        "Approve the forest and root domain names.": bool(design.forest and design.domains),
        "Provide approved sites and non-overlapping subnets.": bool(design.sites),
        "Enroll a dedicated first controller in the root domain with its machine identity and static IP.": (
            bool(primary and primary.domain == design.forest and primary.machine_id and design.authorization_scope)
        ),
        "Approve the DNS design and explicit AD DS functional level.": bool(design.dns_design_reviewed and design.functional_level),
        "Identify the backup owner and recovery time objective.": bool(design.recovery_owner and design.recovery_objective_hours),
        "Confirm the intended availability and controller placement.": bool(design.availability) and (
            design.availability == "single_site_pilot" or len(design.controllers) >= 2
        ) and (design.availability != "multi_site" or len({item.site.casefold() for item in design.controllers}) >= 2),
    }
    missing.extend(message for message, present in checks.items() if not present)
    stages = [
        ("assess", [], "Verify target identity, Windows role, static addressing, DNS and isolation."),
        ("install-role", ["assess"], "Install AD DS tools on the dedicated server using separate authorization."),
        ("test-prerequisites", ["install-role"], "Run Microsoft prerequisite checks with the intended forest parameters."),
        ("promote-forest-root", ["test-prerequisites"], "Authorize and promote the first forest root controller."),
        ("reboot-and-verify", ["promote-forest-root"], "Verify naming contexts, DNS SRV records and DC services after reboot."),
        ("finish-topology", ["reboot-and-verify"], "Review sites, DNS forwarders, extra domains, and additional controller placement."),
        ("configure-managed-scope", ["finish-topology"], "Enroll delegated credentials and deploy separately approved desired state."),
        ("verify-recovery", ["reboot-and-verify"], "Capture system state and independently exercise the approved recovery procedure."),
    ]
    architecture = [item.model_dump(mode="json") for item in desired.requirements] if desired else []
    plan = {
        "schema_version": 1, "id": new_id(), "created_at": utcnow().isoformat(), "design": design.model_dump(mode="json"),
        "primary": primary.model_dump(mode="json") if primary else None,
        "missing": missing, "status": "MISSING_INPUTS" if missing else "AWAITING_NATIVE_AUTHORIZATION",
        "desired_requirements": architecture,
        "source_architecture_requirements": [
            item.requirement_id for item in desired.requirements
            if isinstance(item.intent, BusinessIntent) and item.intent.family == "architecture"
        ] if desired else [],
        "stages": [{"id": name, "dependencies": dependencies, "description": description, "status": "PLANNED"}
                   for name, dependencies, description in stages],
    }
    return plan | {"digest": digest(plan)}
