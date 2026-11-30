import re
from collections import Counter, defaultdict
from typing import Literal

from pydantic import Field, StringConstraints
from typing import Annotated

from .compliance import evaluate
from .documents import Document, Requirement
from .models import Contract, DesiredState, MembershipIntent, ObjectIntent, ObjectRef, SafePath, Snapshot
from .planning import compare, reachable


class Answer(Contract):
    summary: str
    facts: list[dict]
    limitations: list[str]


def answer(snapshot: Snapshot, question: str, approved: list[Requirement],
           desired: DesiredState | None = None, scope_dn: str | None = None) -> Answer:
    query = question.strip().casefold()
    terms = {
        term for term in query.replace("?", " ").split()
        if len(term) > 2 and term not in {
            "what", "which", "where", "who", "does", "have", "with", "from", "for", "the", "show", "about", "and",
            "are", "how", "many", "there", "current", "our", "can",
        }
    }
    controller_question = bool(re.search(r"\bdomain controllers?\b", query)) and not {
        "group", "groups", "member", "members", "ou", "organizational",
    }.intersection(terms)
    exact = [
        entity for entity in snapshot.entities
        if (entity.kind == "controller" if controller_question else len(entity.name) >= 3 and entity.name.casefold() in query)
    ]
    facts = []
    ids = {item.id: item for item in snapshot.entities}
    adjacency = defaultdict(set)
    membership = snapshot.sections.get("membership")
    if query:
        for edge in snapshot.relationships:
            if edge.kind == "member_of":
                adjacency[edge.source_id].add(edge.target_id)

    for item in exact[:8]:
        values = {"observed": f"{item.name} is an observed {item.kind.replace('_', ' ')}.",
                  "evidence_id": item.evidence.id, "visibility": item.evidence.visibility}
        if "member" in query or "group" in terms or "access" in terms:
            if item.kind == "group":
                reversed_members = defaultdict(set)
                for member, groups in adjacency.items():
                    for group in groups:
                        reversed_members[group].add(member)
                values["calculated_members"] = sorted(ids[ref].name for ref in reachable(item.id, reversed_members))[:25]
            else:
                values["calculated_groups"] = sorted(ids[ref].name for ref in reachable(item.id, adjacency))[:25]
            if membership:
                values["membership_evidence_id"] = membership.evidence.id
                values["membership_visibility"] = membership.evidence.visibility
        if controller_question:
            values["values"] = {key: item.attributes[key] for key in ("site", "global_catalog", "os")
                                if key in item.attributes}
        facts.append(values)
    if not facts and desired and {"comparison", "difference", "differences", "gap", "drift"}.intersection(terms):
        for item in compare(snapshot, desired, scope_dn):
            if item.status == "MATCH" or not item.evidence_ids:
                continue
            facts.append({"observed": item.target, "values": {"status": item.status, "requirement": item.requirement_id},
                          "evidence_id": item.evidence_ids[0]})
            if len(facts) == 8:
                break
    if not facts and {"compliance", "baseline", "noncompliant", "controls"}.intersection(terms):
        for item in evaluate(snapshot):
            if item.status in {"NON_COMPLIANT", "UNKNOWN"} and item.evidence_id:
                facts.append({"observed": item.title, "values": {"status": item.status, "control": item.id},
                              "evidence_id": item.evidence_id})
            if len(facts) == 8:
                break
    if not facts and terms:
        names = {
            "forest": ("forest",), "domain": ("domain", "functional"), "controller": ("controller", "controllers", "health"),
            "replication": ("replication",), "gpo": ("gpo", "gpos", "policy", "policies"),
            "user": ("user", "users", "identities"), "group": ("group", "groups"),
            "ou": ("organizational", "unit", "ous"), "authentication": ("password", "lockout", "authentication"),
            "resource": ("share", "shares", "resources"), "host.sysmon": ("sysmon",),
            "host.services": ("wazuh", "services"), "laps": ("laps",),
        }
        for key, words in names.items():
            section = snapshot.sections.get(key)
            if terms.intersection(words) and section:
                vals = {k: v for k, v in section.values.items() if type(v) in (str, int, float, bool)}
                if key == "host.services":
                    services = section.values.get("rows", [])
                    filters = {"wazuh", "sysmon"}.intersection(terms)
                    vals["services"] = [row for row in services if isinstance(row, dict) and
                                        (not filters or any(word in str(row.get("name", "")).casefold() for word in filters))]
                facts.append({"observed": key, "values": vals, "evidence_id": section.evidence.id,
                              "visibility": section.evidence.visibility})

    for req in approved:
        if len(facts) >= 10:
            break
        if req.state == "APPROVED" and req.intent and terms.intersection(req.original.casefold().split()):
            facts.append({"approved_requirement": req.requirement_id, "source": req.source_ref,
                          "evidence_id": f"document/{req.document_id}#{req.source_ref}",
                          "intent": req.intent.model_dump(mode="json")})
    limitations = ["Observed or calculated memberships do not establish effective application or resource access."]
    unresolved = sum(not section.evidence.visibility.usable for section in snapshot.sections.values())
    if unresolved:
        limitations.append(f"{unresolved} discovery sections have limited visibility or no evidence.")
    return Answer(
        summary=f"Found {len(facts)} relevant evidence records." if facts else "No recorded evidence matches this question.",
        facts=facts, limitations=limitations,
    )


class HRRow(Contract):
    event: Literal["joiner", "mover", "leaver", "review"]
    identity: SafePath
    owner: Annotated[str, StringConstraints(min_length=1, max_length=120)]
    from_group: SafePath | None = None
    to_group: SafePath | None = None
    decision: Literal["keep", "revoke"] | None = None


class LifecycleResult(Contract):
    requirements: list[Requirement]
    exceptions: list[dict]


def lifecycle(document: Document) -> LifecycleResult:
    requirements: list[Requirement] = []
    errors = []
    seen = Counter()
    parsed = []
    row_references = {}
    columns = ("event", "identity", "owner", "from_group", "to_group", "decision")
    for segment in document.segments:
        data = [part.strip() for part in (segment.cells or segment.text.split(" | "))]
        sheet = segment.reference.split("!")[0] if "!" in segment.reference else "csv"
        if data and data[0].casefold() == "event":
            header = [field.casefold() for field in data]
            if not {"event", "identity", "owner"} <= set(header) or len(set(header)) != len(header) or not set(header) <= set(columns):
                errors.append({"source": segment.reference, "issue": "Invalid lifecycle columns."})
                row_references[sheet] = []
            else:
                row_references[sheet] = header
            continue
        header = row_references.get(sheet, columns)
        if len(data) > len(header):
            errors.append({"source": segment.reference, "issue": "Too many lifecycle columns."})
            continue
        try:
            row = HRRow.model_validate({name: item for name, item in zip(header, data) if item})
        except ValueError:
            errors.append({"source": segment.reference, "issue": "Incomplete or unsupported lifecycle data."})
            continue
        if row.from_group and row.to_group and row.from_group.casefold() == row.to_group.casefold():
            errors.append({"source": segment.reference, "issue": "Old and new groups are the same."})
            continue
        seen[row.identity.casefold()] += 1
        parsed.append((segment, row))

    for number, (segment, row) in enumerate(parsed, 1):
        if seen[row.identity.casefold()] > 1:
            errors.append({"source": segment.reference, "issue": "Duplicate or contradictory lifecycle events for an identity."})
            continue
        user = ObjectRef(kind="user", path=row.identity)
        intents = []
        if row.event == "review":
            if not row.from_group or row.to_group or not row.decision:
                errors.append({"source": segment.reference, "issue": "An access review needs one group and a keep or revoke decision."})
                continue
            intents.append(MembershipIntent(member=user, group=ObjectRef(kind="group", path=row.from_group),
                                            present=row.decision == "keep", require_existing=row.decision == "keep"))
        elif row.decision or (row.event == "joiner" and row.from_group) or (row.event == "leaver" and row.to_group):
            errors.append({"source": segment.reference, "issue": "The row combines fields from incompatible lifecycle events."})
            continue
        elif row.event == "joiner":
            intents.append(ObjectIntent(target=user, disabled=True))
        elif row.event == "leaver":
            intents.append(ObjectIntent(target=user, disabled=True, require_existing=True))
        elif not (row.from_group and row.to_group):
            errors.append({"source": segment.reference, "issue": "A mover needs both the previous and approved new group."})
            continue
        if row.from_group and row.event in {"mover", "leaver"}:
            intents.append(MembershipIntent(member=user, group=ObjectRef(kind="group", path=row.from_group), present=False))
        if row.to_group and row.event in {"joiner", "mover"}:
            intents.append(MembershipIntent(member=user, group=ObjectRef(kind="group", path=row.to_group), present=True))

        for index, intent in enumerate(intents, 1):
            requirements.append(Requirement(
                requirement_id=f"{document.id[:8]}-hr-{number}-{index}", document_id=document.id,
                source_ref=segment.reference, original=segment.text, owner=row.owner, scope="managed-OU",
                intent=intent, state="NEEDS_CLARIFICATION", priority="high",
                questions=["Verify identity, access owner, effective time and approval before deployment."],
            ))
    return LifecycleResult(requirements=requirements, exceptions=errors)
