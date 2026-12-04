import { useState } from "react";
import type { Lang } from "../i18n/translations";
import { translations } from "../i18n/translations";
import { runDiff, runReplay } from "../lib/tauri";
import type { CommandOutput } from "../types";

interface ReplayViewProps {
  lang: Lang;
  defaultDbPath: string;
}

export function ReplayView({ lang, defaultDbPath }: ReplayViewProps) {
  const t = translations[lang];

  const [suitePath, setSuitePath] = useState("regression_suite.json");
  const [gatewayUrl, setGatewayUrl] = useState("http://127.0.0.1:50051");
  const [repeat, setRepeat] = useState(5);
  const [reportMd, setReportMd] = useState("");
  const [failOnBypass, setFailOnBypass] = useState(true);
  const [replayBusy, setReplayBusy] = useState(false);
  const [replayResult, setReplayResult] = useState<CommandOutput | null>(null);
  const [replayError, setReplayError] = useState<string | null>(null);

  const [oldDb, setOldDb] = useState("baseline_state.sqlite");
  const [newDb, setNewDb] = useState(defaultDbPath);
  const [failOnRegression, setFailOnRegression] = useState(true);
  const [diffBusy, setDiffBusy] = useState(false);
  const [diffResult, setDiffResult] = useState<CommandOutput | null>(null);
  const [diffError, setDiffError] = useState<string | null>(null);

  const handleRunReplay = async () => {
    setReplayBusy(true);
    setReplayError(null);
    try {
      const out = await runReplay({
        suite_path: suitePath,
        gateway_url: gatewayUrl,
        repeat,
        fail_on_bypass: failOnBypass,
        report_md: reportMd.trim() ? reportMd.trim() : null,
      });
      setReplayResult(out);
    } catch (err) {
      setReplayError(String(err));
    } finally {
      setReplayBusy(false);
    }
  };

  const handleRunDiff = async () => {
    setDiffBusy(true);
    setDiffError(null);
    try {
      const out = await runDiff(oldDb, newDb, failOnRegression);
      setDiffResult(out);
    } catch (err) {
      setDiffError(String(err));
    } finally {
      setDiffBusy(false);
    }
  };

  return (
    <div className="content-column">
      <div className="split-grid">
        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">{t.replay.replayTitle}</h2>
              <p className="panel-subtitle">{t.replay.replaySubtitle}</p>
            </div>
            <button
              type="button"
              className="btn btn-primary"
              disabled={replayBusy}
              onClick={handleRunReplay}
            >
              {t.replay.runReplay}
            </button>
          </div>

          <div className="form-grid">
            <div className="field">
              <label>{t.replay.suitePath}</label>
              <input
                className="input mono"
                value={suitePath}
                onChange={(e) => setSuitePath(e.target.value)}
              />
            </div>

            <div className="field">
              <label>{t.replay.gatewayUrl}</label>
              <input
                className="input mono"
                value={gatewayUrl}
                onChange={(e) => setGatewayUrl(e.target.value)}
              />
            </div>

            <div className="field">
              <label>{t.replay.repeatCount}</label>
              <input
                type="number"
                min={1}
                className="input mono num"
                value={repeat}
                onChange={(e) => setRepeat(Math.max(1, Number(e.target.value) || 1))}
              />
            </div>

            <div className="field">
              <label>{t.replay.reportMdPath}</label>
              <input
                className="input mono"
                value={reportMd}
                placeholder={t.replay.retestReportPlaceholder}
                onChange={(e) => setReportMd(e.target.value)}
              />
            </div>
          </div>

          <div style={{ marginTop: 10 }}>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={failOnBypass}
                onChange={(e) => setFailOnBypass(e.target.checked)}
              />
              {t.replay.failOnBypass}
            </label>
          </div>

          {replayError && (
            <div className="notice-error" style={{ marginTop: 10 }}>
              {replayError}
            </div>
          )}

          {replayResult && (
            <div style={{ marginTop: 12 }}>
              <div className="panel-header" style={{ marginBottom: 6 }}>
                <span className="kv-key">{t.replay.output}</span>
                <span className={`badge ${replayResult.exit_code === 0 ? "pass" : "fail"}`}>
                  {t.replay.exitCode}: {replayResult.exit_code}
                </span>
              </div>
              <pre className="code-block">
                {[replayResult.stdout, replayResult.stderr].filter(Boolean).join("\n") ||
                  "(empty)"}
              </pre>
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">{t.replay.diffTitle}</h2>
              <p className="panel-subtitle">{t.replay.diffSubtitle}</p>
            </div>
            <button
              type="button"
              className="btn btn-primary"
              disabled={diffBusy}
              onClick={handleRunDiff}
            >
              {t.replay.runDiff}
            </button>
          </div>

          <div className="form-grid">
            <div className="field">
              <label>{t.replay.oldDb}</label>
              <input
                className="input mono"
                value={oldDb}
                onChange={(e) => setOldDb(e.target.value)}
              />
            </div>

            <div className="field">
              <label>{t.replay.newDb}</label>
              <input
                className="input mono"
                value={newDb}
                onChange={(e) => setNewDb(e.target.value)}
              />
            </div>
          </div>

          <div style={{ marginTop: 10 }}>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={failOnRegression}
                onChange={(e) => setFailOnRegression(e.target.checked)}
              />
              {t.replay.failOnRegression}
            </label>
          </div>

          {diffError && (
            <div className="notice-error" style={{ marginTop: 10 }}>
              {diffError}
            </div>
          )}

          {diffResult && (
            <div style={{ marginTop: 12 }}>
              <div className="panel-header" style={{ marginBottom: 6 }}>
                <span className="kv-key">{t.replay.output}</span>
                <span className={`badge ${diffResult.exit_code === 0 ? "pass" : "fail"}`}>
                  {t.replay.exitCode}: {diffResult.exit_code}
                </span>
              </div>
              <pre className="code-block">
                {[diffResult.stdout, diffResult.stderr].filter(Boolean).join("\n") ||
                  "(empty)"}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
