"""Project-scoped requirement relationships and publication review."""

from collections import defaultdict
from typing import Literal

from pydantic import Field

from .documents import Requirement
from .models import Contract, Key, new_id
from .planning import contradictions, digest


class LinkReview(Contract):
    source_id: Key
    target_id: Key
    relation: Literal["depends_on", "references", "exception_to", "supersedes"]
    reason: str = Field(min_length=8, max_length=1000, pattern=r"\S")


def fingerprint(item: Requirement) -> str:
    return digest(item.model_dump(mode="json", include={"intent", "owner", "scope", "source", "document_id"}))


def project_knowledge(requirements: list[Requirement], reviews: list[dict]) -> dict:
    index = {item.requirement_id: item for item in requirements if item.state != "REJECTED"}
    links = []
    for review in reviews:
        left, right = index.get(review["source_id"]), index.get(review["target_id"])
        if left and right and fingerprint(left) == review["source_digest"] and fingerprint(right) == review["target_digest"]:
            links.append(review)
    retired = {item["target_id"] for item in links if item["relation"] == "supersedes"}
    active = [item for item in index.values() if item.requirement_id not in retired]
    targets: dict[str, list[str]] = defaultdict(list)
    for item in active:
        ref = getattr(item.intent, "target", None)
        if ref:
            targets[ref.key].append(item.requirement_id)
    dependencies = [
        {"source_id": item.requirement_id, "target_id": target, "relation": "depends_on"}
        for item in active for key in item.dependencies for target in targets.get(key, [])
        if item.requirement_id != target
    ]
    return {
        "conflicts": contradictions(active), "links": links + dependencies, "superseded": sorted(retired),
        "requirements": [
            {"requirement_id": item.requirement_id, "document_id": item.document_id, "owner": item.owner,
             "source_ref": item.source_ref, "state": item.state, "original": item.original}
            for item in index.values()
        ],
    }


def make_link(review: LinkReview, requirements: list[Requirement], records: list[dict], reviewer: str, precedence) -> dict:
    index = {item.requirement_id: item for item in requirements if item.state != "REJECTED"}
    left, right = index.get(review.source_id), index.get(review.target_id)
    if not left or not right or left.requirement_id == right.requirement_id:
        raise ValueError("Select two distinct requirements from current document versions")
    knowledge = project_knowledge(requirements, records)
    if review.relation in {"supersedes", "exception_to"} and (
        left.state != "APPROVED" or not left.reviewer or not left.owner or not right.owner
        or right.requirement_id in knowledge["superseded"] or left.requirement_id in knowledge["superseded"]
    ):
        raise ValueError("Approve the source requirement and identify both owners before recording a resolution")
    if review.relation == "supersedes" and precedence and left.owner.casefold() != right.owner.casefold():
        pair = (left.owner.casefold(), right.owner.casefold())
        if not any(pair == (entry.higher.casefold(), entry.lower.casefold()) for entry in precedence):
            raise ValueError("The configured requirement authorities do not authorize this precedence")
    outgoing = defaultdict(list)
    for link in knowledge["links"]:
        if link["relation"] == review.relation:
            outgoing[link["source_id"]].append(link["target_id"])
    if review.target_id in outgoing[review.source_id]:
        raise ValueError("This requirement relationship already exists")
    if review.relation in {"supersedes", "depends_on", "exception_to"}:
        remaining, seen = [review.target_id], set()
        while remaining:
            identifier = remaining.pop()
            if identifier == review.source_id:
                raise ValueError("The requirement relationship would introduce a cycle")
            if identifier not in seen:
                seen.add(identifier)
                remaining.extend(outgoing[identifier])
    return review.model_dump(mode="json") | {
        "id": new_id(), "reviewer": reviewer, "source_digest": fingerprint(left), "target_digest": fingerprint(right),
    }


def enforce_publication(requirements: list[Requirement], knowledge: dict) -> None:
    selected = {item.requirement_id for item in requirements}
    available = {item["requirement_id"] for item in knowledge["requirements"]}
    if selected - available or selected.intersection(knowledge["superseded"]):
        raise ValueError("Select current requirements with active approval")
    if any(selected.intersection(ids) for ids in knowledge["conflicts"].values()):
        raise ValueError("Resolve conflicting source requirements before publishing")
    missing = {
        link["target_id"] for link in knowledge["links"] if link["relation"] == "depends_on"
        and link.get("reviewer") and link["source_id"] in selected and link["target_id"] not in selected
    }
    if missing:
        raise ValueError("Include the explicitly required dependencies in the desired state")
