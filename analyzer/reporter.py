"""Format laporan: teks untuk CLI dan JSON."""
import json


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2)


def to_text(report: dict, verbose: bool = False) -> str:
    lines = [
        f"URL      : {report['normalized_url']}",
        f"Verdict  : {report['verdict'].upper()}",
        f"Skor     : {report['score']} / 100",
        "",
    ]

    if report["reasons"]:
        lines.append("Alasan:")
        for r in report["reasons"]:
            lines.append(f"  [+{r['weight']}] {r['name']}: {r['explanation']}")
    else:
        lines.append("Tidak ada rule yang terpicu.")

    if verbose:
        lines += ["", "Semua pengecekan:"]
        for c in report["checks"]:
            mark = "KENA" if c["triggered"] else "ok  "
            lines.append(f"  [{mark}] {c['name']}: {c['explanation']}")

    return "\n".join(lines)