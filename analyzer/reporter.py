"""Report formatting: plain text for the CLI, and JSON."""
import json


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2)


def to_text(report: dict, verbose: bool = False) -> str:
    lines = [
        f"URL     : {report['normalized_url']}",
        f"Verdict : {report['verdict'].upper()}",
        f"Score   : {report['score']} / 100",
        "",
    ]

    if report["reasons"]:
        lines.append("Reasons:")
        for r in report["reasons"]:
            lines.append(f"  [+{r['weight']}] {r['name']}: {r['explanation']}")
    else:
        lines.append("No rules were triggered.")

    if verbose:
        lines += ["", "All checks:"]
        for c in report["checks"]:
            mark = "HIT" if c["triggered"] else "ok "
            lines.append(f"  [{mark}] {c['name']}: {c['explanation']}")

    return "\n".join(lines)