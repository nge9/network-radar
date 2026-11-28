"""Export selected inventory and history without executing spreadsheet formulas."""
import csv
import html
import json
from pathlib import Path


def redact(report):
    return {
        "generated": report["generated"],
        "network": {"connection": report["network"].get("connection")},
        "devices": [{key: row.get(key) for key in ("category", "confidence", "status", "trusted")}
                    for row in report["devices"]],
        "alerts": [{key: row.get(key) for key in ("severity", "title", "ts")}
                   for row in report["alerts"]],
        "history": [{key: row.get(key) for key in ("kind", "ts")} for row in report["history"]],
        "scans": [{key: row.get(key) for key in ("ts", "total", "online", "offline", "latency")}
                  for row in report["scans"]],
    }


def safe_cell(value):
    if value is None:
        return ""
    if isinstance(value, (list, dict)):
        value = json.dumps(value, ensure_ascii=False)
    value = str(value)
    if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\r", "\n", "\t")):
        return "'" + value
    return value


def export(destination: Path, kind, report):
    sections = {
        "Summary": [{"generated": report["generated"], **report["network"]}],
        "Devices": report["devices"], "Security alerts": report["alerts"],
        "Connection history": report["history"], "Scans": report["scans"],
    }
    if kind == "json":
        destination.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    elif kind == "csv":
        with destination.open("w", newline="", encoding="utf-8-sig") as stream:
            writer = csv.writer(stream)
            writer.writerow(["section", "record", "field", "value"])
            for title, rows in sections.items():
                for index, row in enumerate(rows, 1):
                    for key, value in row.items():
                        writer.writerow([title, index, key, safe_cell(value)])
    elif kind == "html":
        parts = ['<!doctype html><meta charset="utf-8"><title>Network Radar Report</title>',
                 '<style>body{font:15px system-ui;margin:3rem;color:#12232a;background:#f6faf9}'
                 'article{background:white;border:1px solid #bacbc8;margin:.6rem 0;padding:1rem}'
                 'dt{font-weight:600}dd{margin:0 0 .4rem;overflow-wrap:anywhere}</style>',
                 '<h1>Network Radar Report</h1>']
        for title, rows in sections.items():
            parts.append(f"<h2>{html.escape(title)} ({len(rows)})</h2>")
            for row in rows:
                parts.append("<article><dl>")
                for key, value in row.items():
                    parts.append(f"<dt>{html.escape(key)}</dt><dd>{html.escape(safe_cell(value))}</dd>")
                parts.append("</dl></article>")
        destination.write_text("\n".join(parts), encoding="utf-8")
    else:
        raise ValueError("Unsupported report format.")
