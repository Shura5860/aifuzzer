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
from .dashboard_template import DASHBOARD_HTML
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
