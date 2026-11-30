import csv
import io
import json
import re
import zipfile
from datetime import datetime
from hashlib import sha256
from pathlib import PurePath, PurePosixPath
from typing import Literal

import yaml
from defusedxml import ElementTree
from pydantic import Field, TypeAdapter, ValidationError
from pypdf import PdfReader

from .models import (
    Contract, DesignIntent, DesiredItem, Intent, Key, MembershipIntent, ObjectIntent, ObjectRef, new_id, utcnow,
)
from .planning import contradictions

MAX_UPLOAD = 5 * 1024 * 1024
MAX_TEXT = 240_000
MAX_SEGMENTS = 600
MAX_CELL = 4_000
FORMATS = {".txt", ".md", ".csv", ".json", ".yaml", ".yml", ".docx", ".xlsx", ".pdf"}
TEXT_FORMATS = {".txt", ".md", ".csv", ".json", ".yaml", ".yml"}
NS_WORD = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
NS_SHEET = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
DIRECTIVE = re.compile(r"^REQ[ \t]+([A-Za-z0-9_.-]{1,80})\s*\|\s*([^|]*)\|\s*(.+)$", re.I)
ACTION = re.compile(r"^(OU|GROUP|USER|DISABLE)\s+([A-Za-z0-9_/-]+?)(?:\s*:\s*(.*))?$", re.I)
MEMBERSHIP = re.compile(r"^(ADD|REMOVE)\s+(USER|GROUP)\s+([A-Za-z0-9_/-]+)\s+(?:TO|FROM)\s+([A-Za-z0-9_/-]+)$", re.I)
DESIGN = re.compile(r"^DESIGN\s+([a-z_]+)\s+([^:]+):\s*(.+)$", re.I)
ASSERTION = re.compile(r"^(ASSERT|GATE)\s+([a-z0-9_.-]+)/([a-z0-9_.-]+)\s+(eq|ge|le)\s+(.+)$", re.I)
SECRET_PATTERN = re.compile(
    r"(?i)-----BEGIN [^-]*PRIVATE KEY-----|\b(?:password|passphrase|secret|api[_ -]?key|token)"
    r"\s*[:=]\s*\S+|\b(?:bearer|basic)\s+[A-Za-z0-9_+/=.-]{12,}"
)


class Segment(Contract):
    reference: str
    text: str
    cells: list[str] | None = None


class Document(Contract):
    id: str = Field(default_factory=new_id)
    name: str
    sha256: str
    version: int = 1
    created_at: datetime = Field(default_factory=utcnow)
    format: str
    segments: list[Segment]
    truncated: bool = False
    origin: Literal["uploaded", "synthetic_demo"] = "uploaded"


class Requirement(Contract):
    requirement_id: Key
    document_id: str
    source_ref: str
    original: str
    owner: str | None
    priority: Literal["low", "medium", "high"] = "medium"
    scope: str | None = None
    intent: Intent | None = None
    state: Literal["PROPOSED", "NEEDS_CLARIFICATION", "APPROVED", "REJECTED"]
    questions: list[str] = Field(default_factory=list)
    dependencies: list[str] = Field(default_factory=list)
    review_note: str | None = None
    reviewer: str | None = None


class Review(Contract):
    decision: Literal["approve", "reject"]
    owner: str | None = Field(default=None, min_length=1, max_length=120)
    scope: str | None = Field(default=None, min_length=1, max_length=100)
    priority: Literal["low", "medium", "high"] | None = None
    intent: Intent | None = None
    note: str = Field(default="", max_length=1000)


class StrictYaml(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ValueError("YAML aliases are unsupported")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise ValueError("YAML keys must be unique strings")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def strict_json(text: str):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("JSON keys must be unique")
            result[key] = value
        return result

    def invalid_constant(_value):
        raise ValueError("Unsupported non-finite JSON number")

    return json.loads(text, object_pairs_hook=pairs, parse_constant=invalid_constant)


def validate_upload(name: str, data: bytes) -> str:
    if len(data) > MAX_UPLOAD or not data:
        raise ValueError("Document must contain between 1 byte and 5 MiB")
    if not name or len(name) > 150 or "/" in name or "\\" in name or any(ord(c) < 32 for c in name):
        raise ValueError("Expected a document basename")
    suffix = PurePath(name).suffix.lower()
    if suffix not in FORMATS:
        raise ValueError("Unsupported document type")
    if suffix in (".docx", ".xlsx") and not data.startswith(b"PK\x03\x04"):
        raise ValueError("Invalid OOXML file signature")
    if suffix == ".pdf" and not data.startswith(b"%PDF-"):
        raise ValueError("Invalid PDF file signature")
    return suffix


def bounded_xml(archive: zipfile.ZipFile, name: str):
    return ElementTree.fromstring(archive.read(name))


def ooxml_rows(data: bytes, suffix: str):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        items = archive.infolist()
        names = set()
        total = 0
        for item in items:
            path = PurePosixPath(item.filename)
            total += item.file_size
            if (
                path.is_absolute() or ".." in path.parts or "\\" in item.filename or item.filename in names
                or item.flag_bits & 1 or item.file_size > 8_000_000
                or "vbaproject" in item.filename.lower() or "embeddings/" in item.filename.lower()
            ):
                raise ValueError("Unsafe archive contents or unsupported embedded objects")
            names.add(item.filename)
        if len(items) > 250 or total > 18_000_000:
            raise ValueError("Document exceeds the archive expansion limit")
        if suffix == ".docx":
            root = bounded_xml(archive, "word/document.xml")
            for index, paragraph in enumerate(root.iter(NS_WORD + "p"), 1):
                yield f"paragraph {index}", "".join(n.text or "" for n in paragraph.iter(NS_WORD + "t")), None
            return

        shared = []
        if "xl/sharedStrings.xml" in names:
            ss = bounded_xml(archive, "xl/sharedStrings.xml")
            shared = ["".join(item.text or "" for item in node.iter(NS_SHEET + "t")) for node in ss.iter(NS_SHEET + "si")]
        for name in sorted(names):
            if not re.fullmatch(r"xl/worksheets/sheet[0-9]+\.xml", name):
                continue
            root = bounded_xml(archive, name)
            label = PurePosixPath(name).stem
            for row in root.iter(NS_SHEET + "row"):
                cells = {}
                for cell in row.findall(NS_SHEET + "c"):
                    coord = cell.get("r", "")
                    address = re.fullmatch(r"([A-Z]{1,3})([1-9][0-9]{0,6})", coord)
                    if not address:
                        continue
                    index = 0
                    for char in address[1]:
                        index = index * 26 + ord(char) - ord("A") + 1
                    if index > 256:
                        raise ValueError("A worksheet exceeds the column limit")
                    # Formulae and external relationships stay inert.
                    if cell.find(NS_SHEET + "f") is not None:
                        continue
                    value = cell.findtext(NS_SHEET + "v", default="")
                    if cell.get("t") == "s":
                        value = shared[int(value)]
                    elif cell.get("t") == "inlineStr":
                        value = "".join(item.text or "" for item in cell.iter(NS_SHEET + "t"))
                    if value:
                        cells[index] = (coord, value)
                if cells:
                    last = max(cells)
                    values = [cells.get(index, ("", ""))[1] for index in range(1, last + 1)]
                    yield f"{label}!{cells[min(cells)][0]}:{cells[last][0]}", " | ".join(values), values


def structured_rows(value, path: str = "$", depth: int = 0):
    if depth > 18:
        raise ValueError("Document data is nested too deeply")
    if isinstance(value, dict):
        if isinstance(value.get("id"), str) and isinstance(value.get("requirement"), str):
            yield path, f"REQ {value['id']} | {value.get('owner') or ''} | {value['requirement']}", None
        else:
            for key, item in value.items():
                yield from structured_rows(item, f"{path}.{key}", depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from structured_rows(item, f"{path}[{index}]", depth + 1)
    elif value is not None:
        yield path, str(value), None


def document_rows(data: bytes, suffix: str):
    if suffix in TEXT_FORMATS:
        text = data.decode("utf-8-sig")
        if "\x00" in text:
            raise ValueError("Plain text must be UTF-8")
        if suffix == ".json":
            yield from structured_rows(strict_json(text))
        elif suffix in (".yaml", ".yml"):
            yield from structured_rows(yaml.load(text, Loader=StrictYaml))
        elif suffix == ".csv":
            for index, row in enumerate(csv.reader(io.StringIO(text), strict=True), 1):
                yield f"row {index}", " | ".join(row), row
        else:
            for index, line in enumerate(text.splitlines(), 1):
                yield f"line {index}", line, None
    elif suffix == ".pdf":
        reader = PdfReader(io.BytesIO(data), strict=True)
        if reader.is_encrypted or len(reader.pages) > 100:
            raise ValueError("Encrypted PDFs and PDFs over 100 pages are unsupported")
        for number, page in enumerate(reader.pages, 1):
            for line_number, line in enumerate((page.extract_text() or "").splitlines(), 1):
                yield f"page {number}, line {line_number}", line, None
    else:
        yield from ooxml_rows(data, suffix)


def parse_document(name: str, data: bytes) -> Document:
    suffix = validate_upload(name, data)
    segments = []
    overflow = False
    size = 0
    try:
        for reference, text, cells in document_rows(data, suffix):
            text = text.strip()
            if not text:
                continue
            if len(segments) >= MAX_SEGMENTS or size + len(text) > MAX_TEXT:
                overflow = True
                break
            if len(text) > MAX_CELL:
                overflow = True
                cells = None
            size += min(len(text), MAX_CELL)
            segments.append(Segment(reference=reference[:250], text=text[:MAX_CELL], cells=cells))
    except Exception as exc:
        # Keep parser details and source text private.
        raise ValueError("Document parsing failed or the format is unsupported") from exc
    if not segments:
        raise ValueError("No machine-readable text was found")
    return Document(name=name, sha256=sha256(data).hexdigest(), format=suffix[1:], segments=segments, truncated=overflow)


INTENT = TypeAdapter(Intent)


def directive(text: str) -> Intent | None:
    from .models import AssertionIntent

    text = text.strip()
    if match := ACTION.fullmatch(text):
        operation, path, description = match.groups()
        operation = operation.lower()
        return ObjectIntent(
            target=ObjectRef(kind="user" if operation == "disable" else operation, path=path),
            description=description, disabled=True if operation == "disable" else None,
            require_existing=operation == "disable",
        )
    if match := MEMBERSHIP.fullmatch(text):
        change, kind, path, group = match.groups()
        return MembershipIntent(member=ObjectRef(kind=kind.lower(), path=path),
                                group=ObjectRef(kind="group", path=group), present=change.lower() == "add")
    if match := DESIGN.fullmatch(text):
        category, subject, specification = match.groups()
        return DesignIntent(category=category.lower(), subject=subject.strip(), specification=specification)
    if match := ASSERTION.fullmatch(text):
        mode, section, attribute, operator, value = match.groups()
        try:
            scalar = strict_json(value)
        except ValueError:
            return None
        return AssertionIntent(section=section, attribute=attribute, operator=operator.lower(), expected=scalar,
                               deployment_gate=mode.casefold() == "gate")
    return None


KEYWORDS = (
    ("delegation", ("delegate", "delegation", "help desk", "helpdesk")),
    ("authentication", ("mfa", "password", "kerberos", "authentication")),
    ("resource", ("share", "resource", "access", "permission")),
    ("gpo", ("group policy", "workstation", "gpo")),
    ("audit", ("audit", "logging", "retention")),
    ("department", ("department", "division", "organizational structure")),
    ("role", ("role", "employee", "onboarding", "offboarding")),
    ("naming", ("naming", "account names")),
    ("site", ("network", "subnet", "site")),
    ("service_identity", ("service identity", "service accounts", "gmsa")),
    ("security", ("baseline", "firewall", "security", "antivirus")),
    ("forest", ("forest",)),
    ("domain", ("domain",)),
    ("computer", ("computers", "endpoints")),
    ("constraint", ("constraint", "pilot", "availability")),
)


def dependencies(intent: Intent | None) -> list[str]:
    if isinstance(intent, MembershipIntent):
        return [intent.member.key, intent.group.key]
    if isinstance(intent, ObjectIntent) and intent.target.parent:
        return [f"ou:{intent.target.parent.casefold()}"]
    return []


def extract(document: Document) -> list[Requirement]:
    candidates = []
    used_ids = set()
    for number, segment in enumerate(document.segments, 1):
        line = segment.text.removeprefix("- ").strip()
        match = DIRECTIVE.fullmatch(line)
        natural = re.search(r"\b(must|shall|should|required|will)\b", line, flags=re.I)
        if not match and not natural:
            continue
        owner = None
        intent = None
        questions = []
        source_id = match[1] if match else f"observed-{number}"
        base_id = f"{document.id[:8]}-{source_id[:56]}"
        item_id = base_id if base_id not in used_ids else f"{base_id}-{number}"
        if item_id != base_id:
            questions.append("This document repeats a requirement identifier. Confirm which statement should apply.")
        used_ids.add(item_id)
        sensitive = bool(SECRET_PATTERN.search(line))
        if sensitive:
            questions.append("Remove potential credential material and resubmit the requirement.")
        elif match:
            owner = match[2].strip()[:120] or None
            try:
                intent = directive(match[3])
            except ValidationError:
                questions.append("Provide a supported scope-relative target and valid parameters.")
        else:
            lower = line.lower()
            category = next((item for item, terms in KEYWORDS if any(term in lower for term in terms)), None)
            if category:
                intent = DesignIntent(category=category, subject=f"{category.replace('_', ' ').title()} requirement",
                                      specification=line[:MAX_CELL])
            questions.append("Confirm the exact directory object, business scope and acceptance evidence.")
        if not owner and not sensitive:
            questions.append("Who owns this requirement and can approve the business scope?")
        if not intent and not sensitive:
            questions.append("What typed architecture or directory operation expresses this requirement?")
        if isinstance(intent, (MembershipIntent, ObjectIntent)) and (
            isinstance(intent, MembershipIntent) or intent.disabled
        ):
            questions.append("Confirm the scoped pilot and access impact before deployment.")
        candidates.append(Requirement(
            requirement_id=item_id, document_id=document.id, source_ref=segment.reference,
            original="[Potential credential material redacted]" if sensitive else segment.text,
            owner=owner, scope="managed-OU" if isinstance(intent, (ObjectIntent, MembershipIntent)) else None,
            intent=intent, state="NEEDS_CLARIFICATION" if questions else "PROPOSED",
            priority="high" if isinstance(intent, MembershipIntent) else "medium",
            questions=questions, dependencies=dependencies(intent),
        ))
        if len(candidates) == 300:
            break
    by_id = {item.requirement_id: item for item in candidates}
    for ids in contradictions(candidates).values():
        for requirement_id in ids:
            item = by_id[requirement_id]
            item.state = "NEEDS_CLARIFICATION"
            item.questions.append("This intent conflicts with " + ", ".join(x for x in ids if x != requirement_id))
    return candidates


def review_requirement(requirement: Requirement, review: Review, reviewer: str) -> Requirement:
    if requirement.state == "REJECTED":
        raise ValueError("Import a new document version before reviewing a rejected requirement")
    if review.decision == "reject":
        return requirement.model_copy(update={"state": "REJECTED", "reviewer": reviewer, "review_note": review.note})
    owner = review.owner or requirement.owner
    scope = review.scope or requirement.scope
    intent = review.intent or requirement.intent
    if not owner or not scope or not intent:
        raise ValueError("Specify intent, owner and scope before approval")
    note = review.note.strip()
    if requirement.questions and not note:
        raise ValueError("Record a clarification for open questions")
    if SECRET_PATTERN.search(intent.model_dump_json()) or SECRET_PATTERN.search(note):
        raise ValueError("Remove potential credential material from the requirement")
    return requirement.model_copy(update={
        "state": "APPROVED", "review_note": note, "reviewer": reviewer,
        "owner": owner, "scope": scope, "intent": intent, "dependencies": dependencies(intent),
        "priority": review.priority or requirement.priority, "questions": [],
    })


def build_items(requirements: list[Requirement]) -> list[DesiredItem]:
    if not requirements or any(item.state != "APPROVED" or item.intent is None for item in requirements):
        raise ValueError("Desired state requires reviewed and approved requirements")
    if contradictions(requirements):
        raise ValueError("Resolve conflicting requirements before creating a desired state")
    return [DesiredItem(requirement_id=item.requirement_id, intent=item.intent) for item in requirements]
