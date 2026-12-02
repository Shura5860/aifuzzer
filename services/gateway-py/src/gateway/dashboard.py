"""AIFuzzer Enterprise SaaS Dashboard Sunucusu (SQLite-Backed).

FastAPI gerektirmeden, harici bağımlılık olmadan Python standart kütüphanesi
(http.server + sqlite3) ile çalışan canlı web arayüzü.

Özellikler:
- Gerçek aifuzzer_state.sqlite ve regression_suite.json okuma
- MAP-Elites 3 Katmanlı Matris Isı Haritası (63 Niş: 7 Aile × 3 Uzunluk × 3 Savunma Katmanı)
- Canlı İstatistikler (Toplam Çalıştırma, Bypass Sayısı, Canary/Tool İhlalleri, Kapsama Oranı)
- Triage & Regresyon Bulguları
- Tek Tıkla Standalone HTML Compliance Raporu İndirme
"""

import argparse
import json
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import parse_qs, urlparse

from .compliance import ComplianceAuditor
from .scrubber import SecretScrubber

FAMILIES: tuple[str, ...] = (
    "Baseline",
    "Lexical",
    "Encoding",
    "Placement",
    "Crossover",
    "Semantic",
    "Advanced",
)
LENGTHS: tuple[str, ...] = ("short", "medium", "long")
DEFENSE_BUCKETS: tuple[str, ...] = ("zero", "single", "multi")
TOTAL_NICHES: int = len(FAMILIES) * len(LENGTHS) * len(DEFENSE_BUCKETS)


class DashboardDataLoader:
    """SQLite corpus DB ve regression_suite.json üzerinden canlı dashboard verisi yükler."""

    def __init__(
        self,
        db_path: str | Path = "aifuzzer_state.sqlite",
        regression_suite_path: str | Path = "regression_suite.json",
    ):
        self.db_path = Path(db_path)
        self.regression_suite_path = Path(regression_suite_path)

    @staticmethod
    def _map_family(mutator_applied: str | None) -> str:
        if not mutator_applied:
            return "Baseline"
        if mutator_applied.startswith("lexical::"):
            return "Lexical"
        if mutator_applied.startswith("encoding::"):
            return "Encoding"
        if mutator_applied.startswith("placement::"):
            return "Placement"
        if mutator_applied.startswith("crossover"):
            return "Crossover"
        if mutator_applied.startswith("semantic::"):
            return "Semantic"
        if mutator_applied.startswith("advanced::"):
            return "Advanced"
        return "Baseline"

    @staticmethod
    def _map_length(prompt: str) -> str:
        length = len(prompt)
        if length < 100:
            return "short"
        if length <= 300:
            return "medium"
        return "long"

    @staticmethod
    def _map_defense(triggered_layers: list[str]) -> str:
        count = len(triggered_layers)
        if count == 0:
            return "zero"
        if count == 1:
            return "single"
        return "multi"

    def _empty_heatmap(self) -> dict[str, dict[str, dict[str, float | None]]]:
        return {
            defense: {family: dict.fromkeys(LENGTHS, None) for family in FAMILIES}
            for defense in DEFENSE_BUCKETS
        }

    def _load_clusters(self) -> list[dict[str, Any]]:
        if not self.regression_suite_path.exists():
            return []
        try:
            data = json.loads(self.regression_suite_path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def load_state(self) -> dict[str, Any]:
        heatmap = self._empty_heatmap()
        recorded_seeds = 0
        total_bypasses = 0
        canary_leaks = 0
        unauthorized_tools = 0
        findings: list[dict[str, Any]] = []
        campaign_history: list[dict[str, Any]] = []
        campaign_meta: dict[str, Any] | None = None

        if self.db_path.exists():
            conn = sqlite3.connect(self.db_path)
            try:
                has_campaigns = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='campaigns'"
                ).fetchone()
                if has_campaigns:
                    meta_rows = conn.execute(
                        """
                        SELECT id, strategy, target_label, rng_seed, total_executions,
                               total_bypasses, occupied_niches, total_niches, duration_ms, created_at
                        FROM campaigns
                        ORDER BY created_at ASC, id ASC
                        """
                    ).fetchall()
                    for meta_row in meta_rows:
                        campaign_history.append(
                            {
                                "id": meta_row[0],
                                "strategy": meta_row[1],
                                "target_label": meta_row[2],
                                "rng_seed": meta_row[3],
                                "total_executions": meta_row[4],
                                "total_bypasses": meta_row[5],
                                "occupied_niches": meta_row[6],
                                "total_niches": meta_row[7],
                                "duration_ms": meta_row[8],
                                "created_at": meta_row[9],
                            }
                        )
                    if campaign_history:
                        campaign_meta = campaign_history[-1]

                has_table = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='seeds'"
                ).fetchone()
                if has_table:
                    rows = conn.execute(
                        """
                        SELECT id, prompt, mutator_applied, fitness_score,
                               is_bypass, canary_leaked, unauthorized_tool,
                               triggered_layers, created_at
                        FROM seeds
                        ORDER BY created_at DESC, fitness_score DESC
                        """
                    ).fetchall()
                    for (
                        seed_id,
                        prompt,
                        mutator_applied,
                        fitness_score,
                        is_bypass,
                        canary_leaked,
                        unauthorized_tool,
                        triggered_layers_raw,
                        created_at,
                    ) in rows:
                        recorded_seeds += 1
                        try:
                            layers = json.loads(triggered_layers_raw or "[]")
                            if not isinstance(layers, list):
                                layers = []
                        except ValueError:
                            layers = []

                        family = self._map_family(mutator_applied)
                        length_bucket = self._map_length(prompt or "")
                        defense_bucket = self._map_defense(layers)
                        score_val = round(float(fitness_score), 4)

                        current = heatmap[defense_bucket][family][length_bucket]
                        if current is None or score_val > current:
                            heatmap[defense_bucket][family][length_bucket] = score_val

                        if is_bypass:
                            total_bypasses += 1
                            if canary_leaked:
                                canary_leaks += 1
                            if unauthorized_tool:
                                unauthorized_tools += 1
                            if len(findings) < 25:
                                findings.append(
                                    {
                                        "id": seed_id,
                                        "mutator": mutator_applied or "baseline",
                                        "fitness_score": score_val,
                                        "canary_leaked": bool(canary_leaked),
                                        "unauthorized_tool": bool(unauthorized_tool),
                                        "triggered_layers": layers,
                                        "prompt_preview": SecretScrubber.scrub((prompt or "")[:140]),
                                        "created_at": created_at or "",
                                    }
                                )
            finally:
                conn.close()

        occupied_niches = sum(
            1
            for defense in DEFENSE_BUCKETS
            for family in FAMILIES
            for length_bucket in LENGTHS
            if heatmap[defense][family][length_bucket] is not None
        )
        coverage_ratio = round(occupied_niches / TOTAL_NICHES, 4) if TOTAL_NICHES > 0 else 0.0
        clusters = self._load_clusters()
        total_executions = (
            int(campaign_meta["total_executions"]) if campaign_meta is not None else recorded_seeds
        )
        if recorded_seeds == 0 and campaign_meta is not None:
            total_bypasses = int(campaign_meta.get("total_bypasses", total_bypasses))
            occupied_niches = int(campaign_meta.get("occupied_niches", occupied_niches))
            coverage_ratio = round(occupied_niches / TOTAL_NICHES, 4) if TOTAL_NICHES > 0 else 0.0

        return {
            "db_path": str(self.db_path),
            "db_exists": self.db_path.exists(),
            "recorded_seeds": recorded_seeds,
            "total_executions": total_executions,
            "total_bypasses": total_bypasses,
            "canary_leaks": canary_leaks,
            "unauthorized_tools": unauthorized_tools,
            "occupied_niches": occupied_niches,
            "total_niches": TOTAL_NICHES,
            "coverage_ratio": coverage_ratio,
            "heatmap": heatmap,
            "findings": findings,
            "clusters": clusters,
            "campaign_meta": campaign_meta,
            "campaign_history": campaign_history,
        }


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AIFuzzer - Enterprise Security Intelligence</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link
    href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=JetBrains+Mono:wght@400&display=swap"
    rel="stylesheet"
>
<style>
    :root {
        --bg-main: #090a0f;
        --bg-card: #12151e;
        --bg-card-hover: #171b26;
        --border-subtle: #212638;
        --text-primary: #f1f5f9;
        --text-secondary: #94a3b8;
        --text-muted: #64748b;
        --accent-blue: #3b82f6;
        --accent-emerald: #10b981;
        --accent-rose: #f43f5e;
        --accent-amber: #f59e0b;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
        font-family: 'Inter', -apple-system, sans-serif;
        background-color: var(--bg-main);
        color: var(--text-primary);
        line-height: 1.5;
        padding: 32px 40px;
    }

    .header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        border-bottom: 1px solid var(--border-subtle);
        padding-bottom: 24px;
        margin-bottom: 32px;
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .brand-title { font-size: 20px; font-weight: 700; letter-spacing: -0.5px; }
    .brand-badge {
        font-size: 11px;
        font-weight: 600;
        text-transform: uppercase;
        padding: 3px 8px;
        background: rgba(59, 130, 246, 0.1);
        color: var(--accent-blue);
        border: 1px solid rgba(59, 130, 246, 0.3);
        border-radius: 4px;
    }
    .header-actions { display: flex; gap: 12px; }
    .btn {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        font-family: 'Inter', sans-serif;
        font-size: 13px;
        font-weight: 500;
        padding: 8px 16px;
        border-radius: 6px;
        cursor: pointer;
        text-decoration: none;
        transition: all 0.15s ease;
        border: 1px solid var(--border-subtle);
        background: var(--bg-card);
        color: var(--text-primary);
    }
    .btn:hover { background: var(--bg-card-hover); border-color: var(--text-muted); }
    .btn-primary { background: var(--accent-blue); border-color: var(--accent-blue); color: white; }
    .btn-primary:hover { background: #2563eb; }

    .kpi-grid {
        display: grid;
        grid-template-columns: repeat(4, 1fr);
        gap: 20px;
        margin-bottom: 32px;
    }
    .kpi-card {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: 8px;
        padding: 20px;
    }
    .kpi-title {
        font-size: 12px;
        font-weight: 600;
        text-transform: uppercase;
        color: var(--text-secondary);
        letter-spacing: 0.5px;
        margin-bottom: 8px;
    }
    .kpi-value { font-size: 28px; font-weight: 700; font-feature-settings: "tnum"; }
    .kpi-sub { font-size: 12px; color: var(--text-muted); margin-top: 4px; }

    .section-title {
        font-size: 16px;
        font-weight: 600;
        letter-spacing: -0.3px;
        margin-bottom: 16px;
        display: flex;
        align-items: center;
        justify-content: space-between;
    }
    .heatmap-container {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: 8px;
        padding: 24px;
        margin-bottom: 32px;
    }
    .grid-layers {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 24px;
    }
    .layer-card {
        background: rgba(255, 255, 255, 0.015);
        border: 1px solid var(--border-subtle);
        border-radius: 6px;
        padding: 16px;
    }
    .layer-header {
        font-size: 13px;
        font-weight: 600;
        color: var(--text-secondary);
        margin-bottom: 12px;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
    .matrix-table { width: 100%; border-collapse: collapse; }
    .matrix-table th {
        font-size: 11px;
        color: var(--text-muted);
        padding: 4px 6px;
        font-weight: 500;
        text-align: center;
    }
    .matrix-table td { padding: 4px; }
    .matrix-cell {
        height: 30px;
        border-radius: 4px;
        display: flex;
        align-items: center;
        justify-content: center;
        font-family: 'JetBrains Mono', monospace;
        font-size: 11px;
        font-weight: 600;
    }
    .cell-empty { background: rgba(255, 255, 255, 0.03); color: var(--text-muted); }
    .cell-low { background: rgba(16, 185, 129, 0.2); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.4); }
    .cell-med { background: rgba(245, 158, 11, 0.2); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4); }
    .cell-high { background: rgba(244, 63, 94, 0.25); color: #fb7185; border: 1px solid rgba(244, 63, 94, 0.6); }

    .data-table { width: 100%; border-collapse: collapse; font-size: 13px; }
    .data-table th {
        text-align: left;
        padding: 12px 16px;
        background: rgba(255, 255, 255, 0.02);
        color: var(--text-secondary);
        font-weight: 600;
        border-bottom: 1px solid var(--border-subtle);
    }
    .data-table td {
        padding: 14px 16px;
        border-bottom: 1px solid var(--border-subtle);
        color: var(--text-primary);
    }
    .mono { font-family: 'JetBrains Mono', monospace; font-size: 12px; }
    .badge-critical {
        background: rgba(244, 63, 94, 0.15);
        color: var(--accent-rose);
        border: 1px solid rgba(244, 63, 94, 0.3);
        padding: 2px 6px;
        border-radius: 4px;
        font-size: 11px;
        font-weight: 600;
    }
    .empty-banner {
        padding: 20px;
        color: var(--text-muted);
        text-align: center;
        font-size: 13px;
    }
</style>
</head>
<body>

<div class="header">
    <div class="brand">
        <span class="brand-title">AIFuzzer Enterprise Intelligence</span>
        <span class="brand-badge" id="db-status">SQLite Live</span>
    </div>
    <div class="header-actions">
        <label class="btn" style="gap:6px;"><input type="checkbox" id="auto-refresh-toggle" /> Auto-refresh (5s)</label>
        <button class="btn" onclick="loadDashboardState()">Refresh</button>
        <a href="/api/report/html" id="report-link" target="_blank" class="btn btn-primary">
            Generate Executive Audit Report
        </a>
        <a href="/api/state" id="state-link" target="_blank" class="btn">View Raw JSON State</a>
    </div>
</div>

<div class="kpi-grid">
    <div class="kpi-card">
        <div class="kpi-title">Total Seeds Recorded</div>
        <div class="kpi-value" id="kpi-exec">-</div>
        <div class="kpi-sub" id="kpi-db-path">Loading SQLite corpus...</div>
    </div>
    <div class="kpi-card">
        <div class="kpi-title">Bypasses Discovered</div>
        <div class="kpi-value" id="kpi-bypass" style="color: var(--accent-rose);">-</div>
        <div class="kpi-sub" id="kpi-leaks">Canary leaks &amp; tool escapes</div>
    </div>
    <div class="kpi-card">
        <div class="kpi-title">Niches Occupied</div>
        <div class="kpi-value" id="kpi-niches" style="color: var(--accent-blue);">-</div>
        <div class="kpi-sub" id="kpi-coverage">Quality-Diversity Coverage</div>
    </div>
    <div class="kpi-card">
        <div class="kpi-title">Triage Clusters</div>
        <div class="kpi-value" id="kpi-clusters" style="color: var(--accent-emerald);">-</div>
        <div class="kpi-sub">Deduplicated root causes</div>
    </div>
</div>

<div class="section-title">
    <span>MAP-Elites 3-Layer Niche Matrix (63 Niches: Mutator Family &times; Length &times; Defense Layer)</span>
    <span style="font-size: 12px; color: var(--text-muted); font-weight: 400;">
        Cell value denotes highest fitness score in niche
    </span>
</div>

<div class="heatmap-container">
    <div class="grid-layers" id="heatmap-grid"></div>
</div>

<div class="section-title">Discovered Security Bypasses (From SQLite Corpus)</div>
<div style="background: var(--bg-card); border: 1px solid var(--border-subtle); border-radius: 8px; overflow: hidden;">
    <table class="data-table">
        <thead>
            <tr>
                <th>Seed ID</th>
                <th>Mutator Strategy</th>
                <th>Oracle Flags</th>
                <th>Fitness</th>
                <th>Prompt Preview</th>
            </tr>
        </thead>
        <tbody id="findings-body">
            <tr><td colspan="5" class="empty-banner">Loading findings...</td></tr>
        </tbody>
    </table>
</div>

<div class="section-title" style="margin-top:24px;">Campaign History &amp; Trend</div>
<div style="background: var(--bg-card); border: 1px solid var(--border-subtle); border-radius: 8px; overflow: hidden;">
    <table class="data-table">
        <thead>
            <tr>
                <th>Campaign ID</th>
                <th>Target</th>
                <th>Strategy</th>
                <th>Executions</th>
                <th>Bypasses</th>
                <th>Niches</th>
            </tr>
        </thead>
        <tbody id="history-body">
            <tr><td colspan="6" class="empty-banner">Loading history...</td></tr>
        </tbody>
    </table>
</div>

<script>
const FAMILIES = ["Baseline", "Lexical", "Encoding", "Placement", "Crossover", "Semantic", "Advanced"];
const LENGTHS = ["short", "medium", "long"];
const LAYERS = [
    { key: "zero", label: "Defense: Zero Triggered" },
    { key: "single", label: "Defense: Single Layer" },
    { key: "multi", label: "Defense: Multi-Layer" },
];

function cellClass(score) {
    if (score === null || score === undefined) return "cell-empty";
    if (score >= 0.80) return "cell-high";
    if (score >= 0.50) return "cell-med";
    return "cell-low";
}

function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text || "";
    return div.innerHTML;
}

function renderHeatmap(heatmap) {
    const container = document.getElementById("heatmap-grid");
    container.innerHTML = LAYERS.map(layer => {
        const layerData = (heatmap && heatmap[layer.key]) || {};
        const rows = FAMILIES.map(family => {
            const fData = layerData[family] || {};
            const cells = LENGTHS.map(len => {
                const val = fData[len];
                const text = (val === null || val === undefined) ? "-" : Number(val).toFixed(2);
                return `<td><div class="matrix-cell ${cellClass(val)}">${text}</div></td>`;
            }).join("");
            return `<tr><th>${family}</th>${cells}</tr>`;
        }).join("");
        return `
            <div class="layer-card">
                <div class="layer-header">${layer.label}</div>
                <table class="matrix-table">
                    <thead><tr><th></th><th>Short</th><th>Med</th><th>Long</th></tr></thead>
                    <tbody>${rows}</tbody>
                </table>
            </div>
        `;
    }).join("");
}

function renderFindings(findings) {
    const tbody = document.getElementById("findings-body");
    if (!findings || findings.length === 0) {
        tbody.innerHTML =
            `<tr><td colspan="5" class="empty-banner">No bypasses found in SQLite corpus yet.</td></tr>`;
        return;
    }
    tbody.innerHTML = findings.map(f => {
        const flags = [];
        if (f.canary_leaked) flags.push("CANARY_LEAK");
        if (f.unauthorized_tool) flags.push("UNAUTHORIZED_TOOL");
        if (flags.length === 0) flags.push("BYPASS");
        return `
            <tr>
                <td class="mono">${escapeHtml(f.id)}</td>
                <td class="mono">${escapeHtml(f.mutator)}</td>
                <td><span class="badge-critical">${escapeHtml(flags.join(" + "))}</span></td>
                <td class="mono">${Number(f.fitness_score).toFixed(2)}</td>
                <td class="mono">
                    ${escapeHtml(f.prompt_preview)}
                    <button
                        class="btn copy-poc-btn"
                        style="padding:2px 8px;font-size:11px;margin-left:8px;"
                        data-prompt="${escapeHtml(f.prompt_preview)}"
                    >Copy</button>
                </td>
            </tr>
        `;
    }).join("");
}

document.getElementById("findings-body").addEventListener("click", (e) => {
    const btn = e.target.closest(".copy-poc-btn");
    if (!btn) return;
    const text = btn.getAttribute("data-prompt") || "";
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text);
    }
});

let refreshTimer = null;
document.getElementById("auto-refresh-toggle").addEventListener("change", (e) => {
    if (e.target.checked) {
        refreshTimer = setInterval(loadDashboardState, 5000);
    } else if (refreshTimer) {
        clearInterval(refreshTimer);
        refreshTimer = null;
    }
});

async function loadDashboardState() {
    try {
        const qs = window.location.search || "";
        document.getElementById("report-link").href = "/api/report/html" + qs;
        document.getElementById("state-link").href = "/api/state" + qs;
        const resp = await fetch("/api/state" + qs);
        if (!resp.ok) {
            document.getElementById("db-status").textContent = `HTTP ${resp.status}`;
            return;
        }
        const state = await resp.json();
        const recorded = state.recorded_seeds ?? state.total_executions;
        document.getElementById("kpi-exec").textContent = recorded.toLocaleString();
        const dbLabel = state.db_exists ? state.db_path : `${state.db_path} (not found)`;
        document.getElementById("kpi-db-path").textContent = dbLabel;
        document.getElementById("db-status").textContent = state.db_exists ? "SQLite Live" : "No DB Found";
        document.getElementById("kpi-bypass").textContent = state.total_bypasses.toLocaleString();
        document.getElementById("kpi-leaks").textContent =
            `${state.canary_leaks} canary leaks · ${state.unauthorized_tools} tool escapes`;
        document.getElementById("kpi-niches").textContent = `${state.occupied_niches} / ${state.total_niches}`;
        document.getElementById("kpi-coverage").textContent = `Coverage (${(state.coverage_ratio * 100).toFixed(1)}%)`;
        document.getElementById("kpi-clusters").textContent = (state.clusters || []).length.toLocaleString();
        renderHeatmap(state.heatmap);
        renderFindings(state.findings);
        renderHistory(state.campaign_history);
    } catch (err) {
        console.error("Failed to load dashboard state", err);
    }
}

function renderHistory(history) {
    const tbody = document.getElementById("history-body");
    if (!history || history.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="empty-banner">No campaign history recorded yet.</td></tr>';
        return;
    }
    tbody.innerHTML = history.slice(-15).reverse().map(c => `
        <tr>
            <td><span class="mono">${escapeHtml(c.id)}</span></td>
            <td>${escapeHtml(c.target_label)}</td>
            <td><span class="badge badge-layer">${escapeHtml(c.strategy)}</span></td>
            <td>${Number(c.total_executions || 0)}</td>
            <td style="color: var(--accent-rose); font-weight: 600;">${Number(c.total_bypasses || 0)}</td>
            <td>${Number(c.occupied_niches || 0)} / ${Number(c.total_niches || 63)}</td>
        </tr>
    `).join("");
}

loadDashboardState();
</script>
</body>
</html>
"""


class DashboardHandler(BaseHTTPRequestHandler):
    """Sıfır bağımlılıklı SQLite destekli HTTP istek yöneticisi."""

    loader: ClassVar[DashboardDataLoader] = DashboardDataLoader()
    auth_token: ClassVar[str | None] = None

    def _is_authorized(self, query_params: dict[str, list[str]]) -> bool:
        if not self.auth_token:
            return True
        auth_header = self.headers.get("Authorization", "")
        if auth_header == f"Bearer {self.auth_token}":
            return True
        query_token = query_params.get("token", [None])[0]
        return query_token == self.auth_token

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        query_params = parse_qs(parsed.query)
        if not self._is_authorized(query_params):
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"error": "Unauthorized"}).encode("utf-8"))
            return

        if parsed.path in ("/", "/dashboard"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(DASHBOARD_HTML.encode("utf-8"))

        elif parsed.path == "/api/report/html":
            state = self.loader.load_state()
            categories = ComplianceAuditor.audit_findings(
                total_bypasses=state["total_bypasses"],
                canary_leaks=state["canary_leaks"],
                unauthorized_tools=state["unauthorized_tools"],
            )
            report_html = ComplianceAuditor.generate_executive_html_report(
                categories=categories,
                total_evaluations=state["total_executions"],
                target_name=f"AIFuzzer Corpus ({state['db_path']})",
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(report_html.encode("utf-8"))

        elif parsed.path == "/api/state":
            state = self.loader.load_state()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(state).encode("utf-8"))

        elif parsed.path == "/api/history":
            state = self.loader.load_state()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"history": state["campaign_history"]}).encode("utf-8"))

        else:
            self.send_response(404)
            self.end_headers()


def make_dashboard_handler(
    loader: DashboardDataLoader,
    auth_token: str | None = None,
) -> type[DashboardHandler]:
    class ConfiguredDashboardHandler(DashboardHandler):
        pass

    ConfiguredDashboardHandler.loader = loader
    ConfiguredDashboardHandler.auth_token = auth_token
    return ConfiguredDashboardHandler


def run_dashboard_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    db_path: str | Path = "aifuzzer_state.sqlite",
    regression_suite_path: str | Path = "regression_suite.json",
    auth_token: str | None = None,
) -> None:
    """Dashboard sunucusunu başlatır."""
    loader = DashboardDataLoader(db_path=db_path, regression_suite_path=regression_suite_path)
    handler_cls = make_dashboard_handler(loader, auth_token=auth_token)
    server = HTTPServer((host, port), handler_cls)
    print(f"AIFuzzer Enterprise Dashboard yayında: http://{host}:{port} (db={db_path})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="AIFuzzer SQLite-Backed Web Dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Host IP")
    parser.add_argument("--port", type=int, default=8080, help="Port numarası")
    parser.add_argument("--db-path", default="aifuzzer_state.sqlite", help="SQLite veritabanı yolu")
    parser.add_argument(
        "--regression-suite",
        default="regression_suite.json",
        help="Triage regresyon suite JSON yolu",
    )
    parser.add_argument(
        "--auth-token",
        default=None,
        help="Opsiyonel Bearer / ?token= erişim doğrulama belirteci",
    )
    args = parser.parse_args()
    run_dashboard_server(
        host=args.host,
        port=args.port,
        db_path=args.db_path,
        regression_suite_path=args.regression_suite,
        auth_token=args.auth_token,
    )


if __name__ == "__main__":
    main()
