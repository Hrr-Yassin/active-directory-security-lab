from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

import pytest
from reportlab.pdfgen import canvas

from adie.analysis import lifecycle
from adie.documents import build_items, extract, parse_document


def zipped(parts):
    output = BytesIO()
    with ZipFile(output, "w") as archive:
        for name, value in parts.items():
            archive.writestr(name, value)
    return output.getvalue()


def sample_pdf():
    output = BytesIO()
    document = canvas.Canvas(output)
    document.drawString(40, 760, "REQ R1 | Design Owner | OU Northerly")
    document.save()
    return output.getvalue()


@pytest.mark.parametrize("name,data,ref", [
    ("spec.txt", b"REQ R1 | Design Owner | OU Northerly", "line 1"),
    ("spec.md", b"# Scope\nREQ R1 | Design Owner | OU Northerly", "line 2"),
    ("spec.csv", b"REQ R1,Design Owner,OU Northerly", "row 1"),
    ("spec.json", b'{"id":"R1","owner":"Design Owner","requirement":"OU Northerly"}', "$"),
    ("spec.yaml", b"id: R1\nowner: Design Owner\nrequirement: OU Northerly", "$"),
    ("spec.pdf", sample_pdf(), "page 1, line 1"),
    ("spec.docx", zipped({
        "word/document.xml": '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                             '<w:body><w:p><w:r><w:t>REQ R1 | Design Owner | OU Northerly</w:t></w:r></w:p></w:body></w:document>'
    }), "paragraph 1"),
    ("spec.xlsx", zipped({
        "xl/worksheets/sheet1.xml": '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                                   '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>REQ R1 | Design Owner | OU Northerly</t>'
                                   '</is></c></row></sheetData></worksheet>'
    }), "sheet1!A1:A1"),
])
def test_document_formats_produce_requirements_with_source(name, data, ref):
    requirements = extract(parse_document(name, data))
    assert len(requirements) == 1
    assert requirements[0].source_ref == ref and requirements[0].intent.target.path == "Northerly"


def test_fictional_enterprise_requirements_have_expected_source_spans_and_conflicts():
    path = Path("tests/fixtures/enterprise-requirements.md")
    items = extract(parse_document(path.name, path.read_bytes()))
    expected = {7, 8, 9, 10, 11, 15, 16, 17, 18, 22, 23, 24, 26}
    assert {int(item.source_ref.split()[1]) for item in items} == expected
    assert sorted(item.requirement_id.split("-", 1)[1] for item in items
                  if any("conflicts" in question for question in item.questions)) == ["ACC-01", "ACC-02"]


def test_prose_keeps_language_conditions_and_clause_citations():
    data = ("Créez l’unité d’organisation Agence. Les stagiaires ne doivent pas accéder au partage Dossiers.\n"
            "Archive staff must have read access to the Records share except for trainees.").encode()
    document = parse_document("procedures.txt", data)
    root, denial, access = extract(document)
    assert root.intent.target.path == "Agence"
    assert denial.intent.effect == "deny" and denial.source.language == "fr"
    assert access.intent.exceptions == ["except for trainees"]
    assert access.intent.modality == "conditional" and access.source.language == "en"
    for item in (root, denial, access):
        segment = next(line for line in document.segments if line.reference == item.source_ref)
        assert segment.text[item.source.start:item.source.end] == item.original
        assert item.source.document_sha256 == document.sha256
    with pytest.raises(ValueError, match="approved requirements"):
        build_items([root, denial, access])


def test_french_approval_points_to_the_authority_and_supporting_resource():
    document = parse_document("validation.txt", (
        "Les équipes doivent pouvoir accéder au partage Catalogue.\n"
        "Toute nouvelle attribution doit être approuvée par la responsable des stocks."
    ).encode())
    access, approval = extract(document)
    assert approval.intent.effect == "require"
    assert approval.intent.resource == "Catalogue"
    assert approval.intent.approval_authorities == ["la responsable des stocks"]
    assert approval.supporting_sources == [access.source]


@pytest.mark.parametrize("name,data", [
    ("bad.yaml", b"a: &anchor build\nb: *anchor"),
    ("bad.json", b'{"requirement":"OU One","requirement":"OU Two"}'),
    ("bad.docx", zipped({"word/document.xml": "<root/>", "../escape": "text"})),
    ("bad.docx", zipped({"word/document.xml": "<root/>", "word/vbaProject.bin": "macro"})),
    ("bad.pdf", b"fake"),
])
def test_unsafe_or_unsupported_documents_are_rejected(name, data):
    with pytest.raises(ValueError):
        parse_document(name, data)


def test_lifecycle_keeps_empty_columns_and_requires_review_decision():
    data = b"""event,identity,owner,from_group,to_group,decision
joiner,Ops/Jo,A business | owner,,Ops/Read,
review,Ops/Lia,Review Owner,Ops/Read,,keep
leaver,Ops/Pat,Review Owner,Ops/Write,,
review,Ops/Unclear,Review Owner,Ops/Read,,
"""
    result = lifecycle(parse_document("events.csv", data))
    assert len(result.requirements) == 5
    assert result.requirements[0].owner == "A business | owner"
    assert result.requirements[2].intent.require_existing is True
    assert result.requirements[3].intent.require_existing is True
    assert result.exceptions[0]["source"] == "row 5"


def test_lifecycle_keeps_blank_xlsx_positions():
    items = {
        "xl/worksheets/sheet1.xml": '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        + '<row r="1">' + "".join(
            f'<c r="{i}1" t="inlineStr"><is><t>{x}</t></is></c>'
            for i, x in zip("ABCDE", ("event", "identity", "owner", "from_group", "to_group"))
        ) + '</row><row r="2">' + "".join(
            f'<c r="{i}2" t="inlineStr"><is><t>{x}</t></is></c>'
            for i, x in zip("ABCE", ("joiner", "Ops/Jo", "People Owner", "Ops/Read"))
        ) + '</row></sheetData></worksheet>',
    }
    result = lifecycle(parse_document("roster.xlsx", zipped(items)))
    assert len(result.requirements) == 2 and not result.exceptions
    assert result.requirements[1].intent.group.path == "Ops/Read"
    assert result.requirements[1].source_ref == "sheet1!A2:E2"
