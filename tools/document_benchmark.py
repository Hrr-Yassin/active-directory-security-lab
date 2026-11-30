"""Score the frozen fictional corpus against deterministic or local model drafts."""

import argparse
from collections import Counter
from difflib import SequenceMatcher
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from xml.sax.saxutils import escape
from zipfile import ZipFile

from reportlab.pdfgen import canvas

from adie.auth import Actor
from adie.documents import Requirement, build_items, extract, parse_document
from adie.inference import InferenceError, propose, provider_for
from adie.models import BusinessIntent, MembershipIntent, ObjectIntent, SourceSpan
from adie.planning import contradictions, intent_key
from adie.settings import ModelProvider, Settings
from adie.storage import Binding, Store

CORPUS = Path(__file__).resolve().parents[1] / "tests/fixtures/enterprise-briefs-v3.json"
WORD = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
SHEET = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"


def office_file(root: str, parts: dict[str, tuple[str, str]]) -> bytes:
    output = BytesIO()
    overrides = "".join(f'<Override PartName="/{name}" ContentType="{media}"/>' for name, (media, _) in parts.items() if media)
    with ZipFile(output, "w") as archive:
        archive.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                         '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                         f'{overrides}</Types>')
        archive.writestr("_rels/.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                         f'<Relationship Id="rId1" Type="{REL}/officeDocument" Target="{root}"/></Relationships>')
        for name, (_, value) in parts.items():
            archive.writestr(name, value)
    return output.getvalue()


def render_brief(brief: dict) -> tuple[bytes, list[str]]:
    format = brief["format"]
    lines = brief.get("lines", [])
    if format == "txt":
        return "\n".join(lines).encode(), [f"line {index}" for index in range(1, len(lines) + 1)]
    if format == "pdf":
        output = BytesIO()
        pdf = canvas.Canvas(output, pagesize=(950, 700), invariant=True)
        pdf.setFont("Helvetica", 11)
        for index, line in enumerate(lines):
            pdf.drawString(36, 650 - index * 24, line)
        pdf.save()
        return output.getvalue(), [f"page 1, line {index}" for index in range(1, len(lines) + 1)]
    if format == "docx":
        paragraphs = "".join(f"<w:p><w:r><w:t>{escape(line)}</w:t></w:r></w:p>" for line in lines)
        root = "word/document.xml"
        return office_file(root, {root: (
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
            f'<w:document xmlns:w="{WORD}"><w:body>{paragraphs}</w:body></w:document>',
        )}), [f"paragraph {index}" for index in range(1, len(lines) + 1)]
    rows = brief["rows"]
    xml_rows = []
    for number, row in enumerate(rows, 1):
        cells = "".join(
            f'<c r="{chr(65 + column)}{number}" t="inlineStr"><is><t>{escape(text)}</t></is></c>'
            for column, text in enumerate(row)
        )
        xml_rows.append(f'<row r="{number}">{cells}</row>')
    root = "xl/workbook.xml"
    data = office_file(root, {
        root: ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
               f'<workbook xmlns="{SHEET}" xmlns:r="{REL}"><sheets><sheet name="Access" sheetId="1" r:id="rId1"/></sheets></workbook>'),
        "xl/_rels/workbook.xml.rels": ("", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                                     f'<Relationship Id="rId1" Type="{REL}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>'),
        "xl/worksheets/sheet1.xml": ("application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml",
                                      f'<worksheet xmlns="{SHEET}"><sheetData>{"".join(xml_rows)}</sheetData></worksheet>'),
    })
    return data, [f"sheet1!A{index}:{chr(64 + len(row))}{index}" for index, row in enumerate(rows, 1)]


def model_drafts(store, actor, config, provider, document):
    results = propose(store, actor, config, provider, document, [segment.reference for segment in document.segments], consent=True)
    by_ref = {segment.reference: segment.text for segment in document.segments}
    drafts = []
    for item in results:
        source = SourceSpan.model_validate(item["source"])
        drafts.append(Requirement(
            requirement_id="model-" + item["id"], document_id=document.id, source_ref=source.reference,
            original=by_ref[source.reference][source.start:source.end], owner=None, intent=item["intent"],
            state="NEEDS_CLARIFICATION", questions=item["clarifications"], source=source,
        ))
    return drafts


def family(intent) -> str:
    if isinstance(intent, BusinessIntent):
        return intent.family
    if isinstance(intent, MembershipIntent):
        return "membership"
    if isinstance(intent, ObjectIntent):
        return intent.target.kind
    return "other"


def matching_labels(expected, obtained):
    scores = []
    for e, label in enumerate(expected):
        for o, draft in enumerate(obtained):
            ratio = SequenceMatcher(None, label["quote"].casefold(), draft.original.casefold()).ratio()
            if ratio >= 0.8:
                scores.append((ratio, e, o))
    matches, used_expected, used_obtained = [], set(), set()
    for _, e, o in sorted(scores, reverse=True):
        if e not in used_expected and o not in used_obtained:
            matches.append((expected[e], obtained[o]))
            used_expected.add(e)
            used_obtained.add(o)
    return matches


def grade(brief, document, references, drafts, counts, conflict_labels):
    labels = brief["expected"]
    counts.update(documents=1, labeled_requirements=len(labels), predictions=len(drafts))
    pairs = matching_labels(labels, drafts)
    counts["matched"] += len(pairs)
    counts["unmatched_predictions"] += len(drafts) - len(pairs)
    counts["expected_clarifications"] += sum(bool(item["clarification"]) for item in labels)
    counts["expected_no_clarification"] += sum(not item["clarification"] for item in labels)
    source_text = {segment.reference: segment.text for segment in document.segments}
    for label, draft in pairs:
        source = draft.source
        counts["correct_sources"] += bool(
            source and source.reference == references[label["row"] - 1]
            and source.document_sha256 == document.sha256 and source_text[source.reference][source.start:source.end] == draft.original
        )
        assert draft.intent is not None
        correct = (draft.intent.type == label["type"] and family(draft.intent) == label["family"]
                   and (not label.get("target") or intent_key(draft.intent) == label["target"])
                   and (not label.get("effect") or getattr(draft.intent, "effect", None) == label["effect"]))
        counts["correct_typed_intents"] += correct
        if label["type"] == "business":
            counts["correct_unsupported_classification"] += draft.intent.type == "business"
        counts["unnecessary_clarifications"] += bool(draft.questions) and not label["clarification"]
        counts["missing_clarifications"] += not draft.questions and label["clarification"]
        if label.get("conflict"):
            conflict_labels.setdefault(label["conflict"], set()).add(draft.requirement_id)
    counts["expected_unsupported"] += sum(label["type"] == "business" for label in labels)
    counts["uncited_predictions"] += sum(draft.source is None for draft in drafts)
    if drafts:
        counts["publication_attempts"] += 1
        try:
            build_items(drafts)
        except ValueError:
            counts["blocked_unapproved_publications"] += 1


def evaluate(briefs, runner):
    totals, by_language = Counter(), {}
    all_drafts, failed, conflict_labels, durations = [], [], {}, []
    for brief in briefs:
        started = monotonic()
        data, references = render_brief(brief)
        document = parse_document(f"{brief['id']}.{brief['format']}", data)
        document.origin = "synthetic_demo"
        try:
            drafts = runner(document)
        except InferenceError as exc:
            failed.append({"brief": brief["id"], "code": exc.code})
            drafts = []
        durations.append(round(monotonic() - started, 3))
        print(f"{brief['id']} · {len(drafts)} drafts · {durations[-1]:.3f}s", flush=True)
        counts = Counter()
        grade(brief, document, references, drafts, counts, conflict_labels)
        for destination in (totals, by_language.setdefault(brief["language"], Counter())):
            for key, value in counts.items():
                destination[key] += value
        all_drafts.extend(drafts)
    expected_groups = {label["conflict"] for brief in briefs for label in brief["expected"] if label.get("conflict")}
    detected = {frozenset(group) for group in contradictions(all_drafts).values()}
    expected = {frozenset(value) for value in conflict_labels.values() if len(value) > 1}
    return {
        "totals": dict(totals), "by_document_language": {key: dict(value) for key, value in by_language.items()},
        "contradictions": {"correct": len(detected & expected), "predicted": len(detected), "expected": len(expected_groups)},
        "latency_seconds": durations, "provider_failures": failed,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--local-model", help="Use this already installed Ollama model on loopback for the predefined subset")
    parser.add_argument("--protocol", choices=("openai", "ollama"), default="openai")
    parser.add_argument("--brief-dir", type=Path, help="Optionally export the frozen fictional source files")
    args = parser.parse_args()
    source = CORPUS.read_bytes()
    briefs = json.loads(source)["briefs"]
    if args.brief_dir:
        args.brief_dir.mkdir(parents=True, exist_ok=True)
        for brief in briefs:
            (args.brief_dir / f"{brief['id']}.{brief['format']}").write_bytes(render_brief(brief)[0])
    result = {"corpus_sha256": sha256(source).hexdigest(), "deterministic": evaluate(briefs, extract)}
    if args.local_model:
        with TemporaryDirectory(prefix="adie-document-bench-") as directory:
            config = ModelProvider(id="local-benchmark", base_url="http://127.0.0.1:11434/v1",
                                   model=args.local_model, protocol=args.protocol, timeout=60, daily_tokens=50_000)
            settings = Settings(root=Path(directory))
            provider = provider_for(config, settings)
            store = Store(settings.root)
            actor = Actor(Binding("fictional", "benchmark"), "benchmark-reviewer", "architect")
            if not provider.available():
                result["model"] = {"model": args.local_model, "status": "UNAVAILABLE"}
            else:
                section = evaluate([brief for brief in briefs if brief.get("model")],
                                   lambda document: model_drafts(store, actor, config, provider, document))
                with store.db() as conn:
                    section["usage"] = store.model_usage(conn, actor.binding, config.id)
                result["model"] = section | {"model": args.local_model, "protocol": args.protocol}
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")


if __name__ == "__main__":
    main()
