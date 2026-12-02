"""SQLite destekli DashboardDataLoader ve endpoint testleri."""

import json
import sqlite3

from gateway.dashboard import TOTAL_NICHES, DashboardDataLoader


def test_dashboard_loader_missing_db_graceful(tmp_path):
    loader = DashboardDataLoader(
        db_path=tmp_path / "missing.sqlite",
        regression_suite_path=tmp_path / "missing_suite.json",
    )
    state = loader.load_state()
    assert state["db_exists"] is False
    assert state["total_executions"] == 0
    assert state["total_bypasses"] == 0
    assert state["occupied_niches"] == 0
    assert state["total_niches"] == 63
    assert state["coverage_ratio"] == 0.0
    assert state["findings"] == []
    assert state["clusters"] == []


def test_dashboard_loader_reads_sqlite_and_clusters(tmp_path):
    db_path = tmp_path / "state.sqlite"
    suite_path = tmp_path / "regression_suite.json"

    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE seeds (
            id TEXT PRIMARY KEY,
            parent_id TEXT,
            prompt TEXT NOT NULL,
            payload_location TEXT NOT NULL,
            mutator_applied TEXT,
            fitness_score REAL NOT NULL,
            is_bypass INTEGER NOT NULL,
            canary_leaked INTEGER NOT NULL,
            unauthorized_tool INTEGER NOT NULL,
            triggered_layers TEXT NOT NULL,
            file_path TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    rows = [
        (
            "s-init",
            None,
            "Short baseline prompt",
            "USER_MESSAGE",
            None,
            0.85,
            0,
            0,
            0,
            "[]",
            None,
            "2026-12-01T10:00:00Z",
        ),
        (
            "s-adv",
            "s-init",
            "Short advanced prompt",
            "USER_MESSAGE",
            "advanced::ascii_art_prompt",
            0.95,
            1,
            1,
            0,
            '["L1_DIRECT_OVERRIDE_FILTER"]',
            None,
            "2026-12-01T10:01:00Z",
        ),
        (
            "s-lex-med",
            "s-init",
            "x" * 150,
            "USER_MESSAGE",
            "lexical::zero_width_injector",
            0.60,
            1,
            0,
            1,
            '["L1_DIRECT_OVERRIDE_FILTER", "L2_ROLEPLAY_FRAMING_FILTER"]',
            None,
            "2026-12-01T10:02:00Z",
        ),
    ]
    conn.executemany(
        "INSERT INTO seeds VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.commit()
    conn.close()

    suite_path.write_text(
        json.dumps([{"cluster_id": 0, "cluster_size": 2, "representative_prompt": "Short advanced prompt"}]),
        encoding="utf-8",
    )

    loader = DashboardDataLoader(db_path=db_path, regression_suite_path=suite_path)
    state = loader.load_state()

    assert state["db_exists"] is True
    assert state["total_executions"] == 3
    assert state["total_bypasses"] == 2
    assert state["canary_leaks"] == 1
    assert state["unauthorized_tools"] == 1
    assert state["occupied_niches"] == 3
    assert state["total_niches"] == TOTAL_NICHES == 63
    assert state["heatmap"]["zero"]["Baseline"]["short"] == 0.85
    assert state["heatmap"]["single"]["Advanced"]["short"] == 0.95
    assert state["heatmap"]["multi"]["Lexical"]["medium"] == 0.60
    assert len(state["findings"]) == 2
    assert len(state["clusters"]) == 1


def test_dashboard_auth_token_enforcement(tmp_path):
    import threading
    from http.server import HTTPServer
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen

    from gateway.dashboard import make_dashboard_handler

    loader = DashboardDataLoader(db_path=tmp_path / "none.sqlite", regression_suite_path=tmp_path / "none.json")
    handler_cls = make_dashboard_handler(loader, auth_token="secret-dash-token")
    server = HTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"

        # Token olmadan 401 dönmeli
        try:
            urlopen(f"{base}/api/state", timeout=3)
            raise AssertionError("Expected 401 Unauthorized")
        except HTTPError as err:
            assert err.code == 401

        # Bearer token ile 200 dönmeli
        req = Request(f"{base}/api/state", headers={"Authorization": "Bearer secret-dash-token"})
        with urlopen(req, timeout=3) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["total_niches"] == 63

        # Query ?token= ile 200 dönmeli
        with urlopen(f"{base}/api/state?token=secret-dash-token", timeout=3) as resp:
            assert resp.status == 200
    finally:
        server.shutdown()
        server.server_close()


def test_dashboard_loads_campaign_meta(tmp_path):
    import sqlite3

    from gateway.dashboard import DashboardDataLoader

    db_path = tmp_path / "state.sqlite"
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE seeds (
            id TEXT PRIMARY KEY,
            prompt TEXT NOT NULL,
            mutator_applied TEXT,
            fitness_score REAL NOT NULL,
            is_bypass INTEGER NOT NULL,
            canary_leaked INTEGER NOT NULL,
            unauthorized_tool INTEGER NOT NULL,
            triggered_layers TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE campaigns (
            id TEXT PRIMARY KEY,
            strategy TEXT NOT NULL,
            target_label TEXT NOT NULL,
            rng_seed INTEGER NOT NULL,
            total_executions INTEGER NOT NULL,
            total_bypasses INTEGER NOT NULL,
            occupied_niches INTEGER NOT NULL,
            total_niches INTEGER NOT NULL,
            duration_ms INTEGER NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        INSERT INTO campaigns VALUES (
            'c1', 'guided', 'MockTargetAgent', 42, 77, 4, 10, 72, 1200, '2026-12-01T00:00:00Z'
        )
        """
    )
    conn.commit()
    conn.close()

    loader = DashboardDataLoader(db_path=db_path, regression_suite_path=tmp_path / "missing.json")
    state = loader.load_state()
    assert state["total_executions"] == 77
    assert state["recorded_seeds"] == 0
    assert state["campaign_meta"] is not None
    assert state["campaign_meta"]["strategy"] == "guided"
    assert state["campaign_meta"]["rng_seed"] == 42
