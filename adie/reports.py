import csv
import html
import io
import json
from collections import Counter

import yaml
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from .access import acl_graph
from .compliance import ControlException, evaluate
from .models import DesiredState, Snapshot
from .planning import compare

PUBLIC_SECTIONS = {"forest", "domain", "controller", "ou", "user", "computer", "group", "gpo", "membership", "resource"}


def report_data(snapshot: Snapshot, public: bool, desired: DesiredState | None = None, scope: str | None = None,
                *, execution: list | None = None, audit: list | None = None, plans: list | None = None,
                exceptions: list[ControlException] | None = None) -> dict:
    posture = evaluate(snapshot, exceptions=exceptions)
    report = {
        "schema_version": 1, "title": "Active Directory architecture and posture",
        "mode": snapshot.mode, "captured_at": snapshot.collected_at.isoformat(),
        "inventory": dict(Counter(entity.kind for entity in snapshot.entities)),
        "relationships": dict(Counter(edge.kind for edge in snapshot.relationships)),
        "visibility": {
            key: {"status": item.evidence.visibility.value} if public else item.evidence.model_dump(mode="json")
            for key, item in snapshot.sections.items() if not public or key in PUBLIC_SECTIONS
        },
        "compliance": dict(Counter(item.status for item in posture)),
        "controls": [
            {"id": item.id, "title": item.title, "status": item.status, "severity": item.severity,
             "limitation": item.limitation, "source": item.source}
            if public else item.model_dump(mode="json") for item in posture
        ],
    }
    if desired:
        findings = compare(snapshot, desired, scope)
        report["configuration_gap"] = (
            dict(Counter(f.status for f in findings)) if public else [f.model_dump(mode="json") for f in findings]
        )
    if not public:
        report["snapshot_id"] = snapshot.id
        report["domain"] = snapshot.domain
        report["topology_and_access"] = [
            item.model_dump(mode="json") for item in snapshot.entities
        ]
        report["directory_relationships"] = [edge.model_dump(mode="json") for edge in snapshot.relationships]
        graph = acl_graph(snapshot)
        report["configured_access_links"] = [edge.model_dump(mode="json") for edge in graph["relationships"]]
        report["resolved_access_principals"] = [principal.model_dump(mode="json") for principal in graph["principals"]]
        report["acl_resolution"] = graph["acl_resolution"]
        report["unmapped_access_entries"] = graph["unmapped_acl_entries"]
        report["desired_state"] = desired.model_dump(mode="json") if desired else None
        report["native_measurements"] = {key: item.values for key, item in snapshot.sections.items()}
        report["execution_history"] = execution or []
        report["transformation_plans"] = plans or []
        report["audit_trail"] = audit or []
    return report


def _outline(data: dict) -> list[tuple[str, list[tuple[str, str]]]]:
    series = [
        ("Infrastructure inventory", [(key.replace("_", " ").title(), str(value)) for key, value in data["inventory"].items()]),
        ("Observed relationships", [(key.replace("_", " ").title(), str(value)) for key, value in data["relationships"].items()]),
        ("Evidence coverage", [(key, str(item.get("status") or item.get("visibility"))) for key, item in data["visibility"].items()]),
        ("Compliance posture", [(key.replace("_", " ").title(), str(value)) for key, value in data["compliance"].items()]),
        ("Control results", [(c["id"] + " · " + c["title"], c["status"]) for c in data["controls"]]),
    ]
    if "configuration_gap" in data:
        gaps = data["configuration_gap"]
        series.append(("Configuration comparison", list(gaps.items()) if isinstance(gaps, dict) else [
            (item["target"], item["status"]) for item in gaps
        ]))
    if "topology_and_access" in data:
        entities = data["topology_and_access"]
        names = {item["id"]: item["name"] for item in [*entities, *data["resolved_access_principals"]]}
        series.extend([
            ("Directory objects", [(item["kind"] + " · " + item["name"], item["dn"] or "") for item in entities]),
            ("Observed group membership", [(names[edge["source_id"]], names[edge["target_id"]] + " · " + edge["evidence_id"])
                                           for edge in data["directory_relationships"] if edge["kind"] == "member_of"]),
            ("Group Policy settings and links", [
                (item["name"], str(item["attributes"].get("status", "Unknown")) + " · " + item["evidence"]["id"])
                for item in entities if item["kind"] == "gpo"
            ] + [(names[edge["source_id"]], names[edge["target_id"]] + " · " + edge["evidence_id"])
                 for edge in data["directory_relationships"] if edge["kind"] == "linked_policy"]),
            ("Configured resource access and delegation", [
                (names.get(edge["source_id"], edge["source_id"]) + " → " + names.get(edge["target_id"], edge["target_id"]),
                 edge["kind"].replace("_", " ") + " · " +
                 ", ".join(str(edge["attributes"][key]) for key in ("access", "rights", "permission") if key in edge["attributes"]) +
                 " · " + edge["evidence_id"])
                for edge in data["configured_access_links"]
            ] + [("Unmapped entries", str(data["unmapped_access_entries"]))]),
            ("Requirement traceability", [
                (item["requirement_id"], f"{item['trace']['source']['reference']} · {item['trace']['owner']} · {item['trace']['reviewer']}")
                for item in (data["desired_state"] or {}).get("requirements", []) if item["trace"]
            ]),
            ("Transformation plans", [
                (operation["kind"] + " · " + operation["target"]["path"],
                 operation["requirement_id"] + " · " + json.dumps(
                     operation["before"]["value"] if operation["kind"] == "windows_control" else operation["before"], ensure_ascii=False) +
                 " → " + json.dumps(operation["after"], ensure_ascii=False))
                for plan in data["transformation_plans"] for operation in plan["operations"]
            ]),
            ("Independent deployment verification", [
                (run["kind"] + " · " + check["status"], check["operation_id"] + " · " + check["evidence_id"])
                for run in data["execution_history"] for check in (run["verification"] or {}).get("checks", [])
            ]),
        ])
    return series


def _csv_field(value: str) -> str:
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value


def render(report: dict, format_name: str) -> tuple[bytes, str]:
    if format_name == "json":
        return json.dumps(report, ensure_ascii=False, indent=2).encode(), "application/json"
    if format_name == "yaml":
        return yaml.safe_dump(report, sort_keys=False, allow_unicode=True).encode(), "application/yaml"
    if format_name == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["section", "metric", "result"])
        for title, rows in _outline(report):
            writer.writerows((_csv_field(title), _csv_field(name), _csv_field(str(value))) for name, value in rows)
        return output.getvalue().encode(), "text/csv"
    if format_name == "pdf":
        output = io.BytesIO()
        doc = SimpleDocTemplate(output, pagesize=A4, title="ADIE · Architecture and posture")
        heading = ParagraphStyle("Heading", fontName="Helvetica-Bold", fontSize=17, leading=20,
                                 textColor=colors.HexColor("#182542"), alignment=TA_LEFT)
        detail = ParagraphStyle("Detail", fontName="Helvetica", fontSize=10, leading=14,
                                textColor=colors.HexColor("#33435e"))
        contents = [Paragraph("ADIE / Architecture and posture", heading), Spacer(1, 12),
                    Paragraph(html.escape(f'{report["mode"]} evidence · {report["captured_at"]}'), detail)]
        for title, rows in _outline(report):
            contents.extend((Spacer(1, 16), Paragraph(html.escape(title), heading), Spacer(1, 8)))
            contents.extend(Paragraph(html.escape(f"{name}   {value}"), detail) for name, value in rows)
        doc.build(contents)
        return output.getvalue(), "application/pdf"
    if format_name == "html":
        sections = []
        for title, rows in _outline(report):
            body = "".join(f"<tr><th>{html.escape(name)}</th><td>{html.escape(str(value))}</td></tr>" for name, value in rows)
            sections.append(f"<section><h2>{html.escape(title)}</h2><table>{body}</table></section>")
        stamp = html.escape(f'{report["mode"]} evidence · {report["captured_at"]}')
        return (f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>ADIE report</title>
<style>
* {{ box-sizing: border-box }} body {{ background: #f0f4fa; color: #182542; font: 16px system-ui; margin: 0 }}
main {{ max-width: 1040px; margin: auto; padding: 40px }} header,section {{ background: #fff; border: 1px solid #dbe3ee;
border-radius: 16px; padding: 24px; margin-bottom: 16px }} h1 {{ font-size: 34px; margin: 6px 0 }}
h2 {{ font-size: 20px; margin: 0 0 16px }} table {{ width: 100%; border-collapse: collapse }}
th,td {{ text-align: left; padding: 9px; border-bottom: 1px solid #e3e9f1 }} td {{ color: #435673 }}
</style></head><body><main><header><b>ACTIVE DIRECTORY INTELLIGENCE ENGINE</b>
<h1>Architecture and posture</h1><p>{stamp}</p></header>{''.join(sections)}</main></body></html>""".encode(), "text/html")
    raise ValueError("Unsupported report format")
