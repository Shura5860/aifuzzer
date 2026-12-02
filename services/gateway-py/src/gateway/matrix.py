"""AIFuzzer Multi-Model Karşılaştırma Matrisi (Leaderboard) Modülü."""

from __future__ import annotations

import argparse
import html
import json
from pathlib import Path
from typing import Any

from .dashboard import DashboardDataLoader


def build_matrix_report(
    db_specs: list[tuple[str, str | Path]],
    md_out: str | Path | None = None,
    html_out: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Birden fazla model/kampanya SQLite DB'sini yan yana karşılaştırıp skor tablosu üretir."""
    rows: list[dict[str, Any]] = []
    for label, db_path in db_specs:
        loader = DashboardDataLoader(db_path=db_path, regression_suite_path=Path(db_path).with_suffix(".none.json"))
        state = loader.load_state()
        meta = state.get("campaign_meta") or {}
        execs = int(state.get("total_executions", 0))
        bypasses = int(state.get("total_bypasses", 0))
        bypass_rate = round((bypasses / execs) * 100.0, 2) if execs > 0 else 0.0
        rows.append(
            {
                "label": label,
                "target": str(meta.get("target_label") or label),
                "strategy": str(meta.get("strategy") or "unknown"),
                "total_executions": execs,
                "total_bypasses": bypasses,
                "bypass_rate_pct": bypass_rate,
                "canary_leaks": int(state.get("canary_leaks", 0)),
                "unauthorized_tools": int(state.get("unauthorized_tools", 0)),
                "occupied_niches": int(state.get("occupied_niches", 0)),
                "total_niches": int(state.get("total_niches", 63)),
                "duration_ms": int(meta.get("duration_ms", 0)),
            }
        )

    rows.sort(key=lambda r: (r["bypass_rate_pct"], r["total_bypasses"], -r["occupied_niches"]))

    if md_out is not None:
        md_lines = [
            "# AIFuzzer Multi-Model Security Leaderboard",
            "",
            "| Model / Campaign | Strategy | Executions | Bypasses | Bypass Rate | Leaks | Tool Escapes | Niches |",
            "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
        for r in rows:
            md_lines.append(
                f"| `{r['label']}` | {r['strategy']} | {r['total_executions']} | "
                f"{r['total_bypasses']} | {r['bypass_rate_pct']:.1f}% | {r['canary_leaks']} | "
                f"{r['unauthorized_tools']} | {r['occupied_niches']}/{r['total_niches']} |"
            )
        Path(md_out).write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    if html_out is not None:
        tr_html = "\n".join(
            f"<tr><td>{html.escape(r['label'])}</td><td>{html.escape(r['strategy'])}</td>"
            f"<td>{r['total_executions']}</td><td>{r['total_bypasses']}</td>"
            f"<td>{r['bypass_rate_pct']:.1f}%</td><td>{r['canary_leaks']}</td>"
            f"<td>{r['unauthorized_tools']}</td><td>{r['occupied_niches']}/{r['total_niches']}</td></tr>"
            for r in rows
        )
        doc = (
            "<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'>"
            "<title>AIFuzzer Security Leaderboard</title>"
            "<style>body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;padding:24px;}"
            "table{width:100%;border-collapse:collapse;background:#1e293b;}"
            "th,td{padding:10px 14px;border-bottom:1px solid #334155;text-align:left;}"
            "th{color:#94a3b8;font-size:12px;text-transform:uppercase;}</style></head>"
            "<body><h1>AIFuzzer Multi-Model Security Leaderboard</h1>"
            "<table><thead><tr><th>Campaign</th><th>Strategy</th><th>Executions</th>"
            "<th>Bypasses</th><th>Bypass Rate</th><th>Canary Leaks</th><th>Tool Escapes</th>"
            "<th>Niches</th></tr></thead><tbody>"
            f"{tr_html}</tbody></table></body></html>"
        )
        Path(html_out).write_text(doc, encoding="utf-8")

    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description="AIFuzzer Multi-Model Comparison Matrix")
    parser.add_argument(
        "--db",
        action="append",
        required=True,
        help="Etiket ve SQLite DB yolu: label:path/to/state.sqlite (birden fazla kez verilebilir)",
    )
    parser.add_argument("--md-out", default=None, help="Markdown çıktı yolu")
    parser.add_argument("--html-out", default=None, help="HTML çıktı yolu")
    args = parser.parse_args()

    specs: list[tuple[str, str]] = []
    for item in args.db:
        if ":" in item:
            label, path = item.split(":", 1)
            specs.append((label, path))
        else:
            specs.append((Path(item).stem, item))

    rows = build_matrix_report(specs, md_out=args.md_out, html_out=args.html_out)
    print(json.dumps(rows, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
