"""HTML/CSS/JS template for the standalone AIFuzzer Web Dashboard."""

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
