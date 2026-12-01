"""Report formatting: plain text for the CLI, and JSON."""
import json


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2)


def to_text(report: dict, verbose: bool = False) -> str:
    lines = [
        f"URL        : {report['normalized_url']}",
        f"Verdict    : {report['verdict'].upper()}",
        f"Risk score : {report['score']} / 100",
        "",
    ]

    if report["reasons"]:
        lines.append("Reasons:")
        for r in report["reasons"]:
            lines.append(f"  [+{r['weight']}] {r['name']}: {r['explanation']}")
    elif report.get("decided_by") != "allowlist":
        lines.append("No rules were triggered.")

    for note in report.get("notes", []):
        lines.append(f"Note: {note}")

    if verbose and report["checks"]:
        lines += ["", "All checks:"]
        for c in report["checks"]:
            mark = "HIT" if c["triggered"] else "ok "
            lines.append(f"  [{mark}] {c['name']}: {c['explanation']}")

    return "\n".join(lines)