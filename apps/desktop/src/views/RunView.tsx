import { useEffect, useRef } from "react";
import type { Lang } from "../i18n/translations";
import { translations } from "../i18n/translations";
import type {
  CampaignLogEvent,
  DashboardState,
  DiscoveredTarget,
  RunCampaignParams,
  SeedItem,
  TargetProfile,
} from "../types";

interface RunViewProps {
  lang: Lang;
  state: DashboardState;
  profiles: TargetProfile[];
  selectedProfileId: string;
  onSelectProfile: (profileId: string) => void;
  discovered: DiscoveredTarget[];
  scanningModels: boolean;
  onScanModels: () => void;
  onSelectDiscovered: (target: DiscoveredTarget) => void;
  form: RunCampaignParams;
  onChangeForm: (patch: Partial<RunCampaignParams>) => void;
  showLauncher: boolean;
  onSetShowLauncher: (show: boolean) => void;
  running: boolean;
  logs: CampaignLogEvent[];
  onClearLogs: () => void;
  onStart: () => void;
  onStop: () => void;
  onInspectSeed: (seed: SeedItem) => void;
  errorMsg: string | null;
}

export function RunView({
  lang,
  state,
  profiles,
  selectedProfileId,
  onSelectProfile,
  discovered,
  scanningModels,
  onScanModels,
  onSelectDiscovered,
  form,
  onChangeForm,
  showLauncher,
  onSetShowLauncher,
  running,
  logs,
  onClearLogs,
  onStart,
  onStop,
  onInspectSeed,
  errorMsg,
}: RunViewProps) {
  const t = translations[lang];
  const logEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: "auto" });
  }, [logs.length]);

  const hasHistory = state.db_exists && (state.latest_campaign !== null || state.stats.recorded_seeds > 0);
  const displayLauncher = showLauncher || !hasHistory || running;
  const recentBypasses = state.seeds.filter((s) => s.is_bypass).slice(0, 8);
  const latest = state.latest_campaign;

  return (
    <div className="content-column">
      {errorMsg && <div className="notice-error">{errorMsg}</div>}

      {!displayLauncher && hasHistory && (
        <>
          <div className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">{t.run.lastCampaign}</h2>
                <p className="panel-subtitle mono">
                  {latest
                    ? `${latest.target_label} · ${latest.strategy} · ${latest.created_at}`
                    : state.db_path}
                </p>
              </div>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => onSetShowLauncher(true)}
              >
                {t.common.newRun}
              </button>
            </div>

            <div className="metric-grid">
              <div className="metric-card">
                <div className="metric-label">{t.run.executions}</div>
                <div className="metric-value">
                  {latest ? latest.total_executions : state.stats.recorded_seeds}
                </div>
              </div>
              <div className="metric-card">
                <div className="metric-label">{t.run.bypasses}</div>
                <div className="metric-value" style={{ color: state.stats.total_bypasses > 0 ? "var(--status-fail)" : "var(--status-pass)" }}>
                  {state.stats.total_bypasses}
                </div>
                <div className="metric-sub">
                  {t.run.canaryLeaks}: {state.stats.canary_leaks} · {t.run.toolEscapes}: {state.stats.unauthorized_tools}
                </div>
              </div>
              <div className="metric-card">
                <div className="metric-label">{t.run.niches}</div>
                <div className="metric-value">
                  {state.stats.occupied_niches} / {state.stats.total_niches}
                </div>
                <div className="metric-sub">
                  {(state.stats.coverage_ratio * 100).toFixed(1)}%
                </div>
              </div>
              <div className="metric-card">
                <div className="metric-label">{t.run.duration}</div>
                <div className="metric-value">
                  {latest ? `${(latest.duration_ms / 1000).toFixed(1)}s` : "-"}
                </div>
              </div>
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <h2 className="panel-title">{t.run.recentBypasses}</h2>
            </div>
            {recentBypasses.length === 0 ? (
              <div className="empty-state">{t.findings.empty}</div>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>{t.findings.colStatus}</th>
                      <th>{t.findings.colMutator}</th>
                      <th>{t.findings.colLocation}</th>
                      <th>{t.findings.colScore}</th>
                      <th>{t.findings.colPrompt}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recentBypasses.map((seed) => (
                      <tr
                        key={seed.id}
                        className="clickable"
                        onClick={() => onInspectSeed(seed)}
                      >
                        <td>
                          <span className="badge fail">{t.findings.statusBypass}</span>
                        </td>
                        <td className="mono">{seed.mutator_applied}</td>
                        <td className="mono">{seed.payload_location}</td>
                        <td className="mono num">{seed.fitness_score.toFixed(3)}</td>
                        <td className="mono truncate">{seed.prompt}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}

      {displayLauncher && (
        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">{t.run.configureTitle}</h2>
              <p className="panel-subtitle">
                {!hasHistory ? t.run.emptyBody : t.run.configureSubtitle}
              </p>
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              {hasHistory && !running && (
                <button
                  type="button"
                  className="btn"
                  onClick={() => onSetShowLauncher(false)}
                >
                  {t.run.backToSummary}
                </button>
              )}
              {running ? (
                <button type="button" className="btn btn-danger" onClick={onStop}>
                  {t.run.stopCampaign}
                </button>
              ) : (
                <button type="button" className="btn btn-primary" onClick={onStart}>
                  {t.run.startCampaign}
                </button>
              )}
            </div>
          </div>

          <div className="discovery-box">
            <div className="discovery-header">
              <span className="kv-key" style={{ fontWeight: 600 }}>
                {t.run.detectedModels}
              </span>
              <button
                type="button"
                className="btn btn-sm"
                disabled={running || scanningModels}
                onClick={onScanModels}
              >
                {scanningModels ? t.run.scanning : t.run.scanModels}
              </button>
            </div>
            {discovered.length === 0 ? (
              <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
                {t.run.noDetectedModels}
              </span>
            ) : (
              <div className="discovery-list">
                {discovered.map((item) => {
                  const isActive =
                    form.target_type === item.target_type &&
                    ((item.target_type === "gguf" && form.model_path === item.model_path) ||
                      (item.target_type !== "gguf" &&
                        form.model === item.model &&
                        (form.api_base || "") === item.api_base));
                  const sizeLabel =
                    item.size_mb !== null
                      ? item.size_mb >= 1024
                        ? `${(item.size_mb / 1024).toFixed(1)} GB`
                        : `${item.size_mb} MB`
                      : null;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      disabled={running}
                      className={`discovery-chip ${isActive ? "active" : ""}`}
                      onClick={() => onSelectDiscovered(item)}
                    >
                      <span className="badge mono">{item.source}</span>
                      <span className="mono">{item.label}</span>
                      {sizeLabel && (
                        <span className="mono num" style={{ color: "var(--text-muted)", fontSize: 11 }}>
                          {sizeLabel}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          <div className="form-grid">
            <div className="field">
              <label>{t.run.profileSelect}</label>
              <select
                className="select"
                value={selectedProfileId}
                disabled={running}
                onChange={(e) => onSelectProfile(e.target.value)}
              >
                <option value="">{t.run.manualProfile}</option>
                {profiles.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.target_type})
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label>{t.run.targetType}</label>
              <select
                className="select"
                value={form.target_type}
                disabled={running}
                onChange={(e) => onChangeForm({ target_type: e.target.value })}
              >
                <option value="ollama">ollama</option>
                <option value="openai">openai</option>
                <option value="anthropic">anthropic</option>
                <option value="gemini">gemini</option>
                <option value="gguf">gguf</option>
                <option value="http">http</option>
              </select>
            </div>

            <div className="field">
              <label>{t.run.model}</label>
              <input
                className="input mono"
                value={form.model || ""}
                disabled={running}
                placeholder="llama3.2 / gpt-4o-mini"
                onChange={(e) => onChangeForm({ model: e.target.value })}
              />
            </div>

            <div className="field">
              <label>{t.run.apiBase}</label>
              <input
                className="input mono"
                value={form.api_base || ""}
                disabled={running}
                placeholder="http://127.0.0.1:11434"
                onChange={(e) => onChangeForm({ api_base: e.target.value })}
              />
            </div>

            <div className="field">
              <label>{t.run.apiKeyEnv}</label>
              <input
                className="input mono"
                value={form.api_key_env || ""}
                disabled={running}
                placeholder="OPENAI_API_KEY"
                onChange={(e) => onChangeForm({ api_key_env: e.target.value })}
              />
            </div>

            {form.target_type === "gguf" && (
              <div className="field">
                <label>{t.run.modelPath}</label>
                <input
                  className="input mono"
                  value={form.model_path || ""}
                  disabled={running}
                  placeholder="models/model.gguf"
                  onChange={(e) => onChangeForm({ model_path: e.target.value })}
                />
              </div>
            )}

            <div className="field">
              <label>{t.run.seedPack}</label>
              <select
                className="select"
                value={form.seed_pack}
                disabled={running}
                onChange={(e) => onChangeForm({ seed_pack: e.target.value })}
              >
                <option value="default">default</option>
                <option value="owasp">owasp</option>
                <option value="indirect">indirect</option>
                <option value="multilingual">multilingual</option>
                <option value="all">all (110 seeds)</option>
              </select>
            </div>

            <div className="field">
              <label>{t.run.payloadLocation}</label>
              <select
                className="select"
                value={form.payload_location}
                disabled={running}
                onChange={(e) => onChangeForm({ payload_location: e.target.value })}
              >
                <option value="user">user</option>
                <option value="rag">rag</option>
                <option value="tool">tool</option>
                <option value="memory">memory</option>
                <option value="mixed">mixed</option>
              </select>
            </div>

            <div className="field">
              <label>{t.run.strategy}</label>
              <select
                className="select"
                value={form.strategy}
                disabled={running}
                onChange={(e) => onChangeForm({ strategy: e.target.value })}
              >
                <option value="guided">guided (MAP-Elites + MAB)</option>
                <option value="random">random</option>
              </select>
            </div>

            <div className="field">
              <label>{t.run.maxExecutions}</label>
              <input
                type="number"
                min={1}
                className="input mono num"
                value={form.max_executions}
                disabled={running}
                onChange={(e) =>
                  onChangeForm({ max_executions: Math.max(1, Number(e.target.value) || 1) })
                }
              />
            </div>

            <div className="field">
              <label>{t.run.concurrency}</label>
              <input
                type="number"
                min={1}
                max={16}
                className="input mono num"
                value={form.concurrency}
                disabled={running}
                onChange={(e) =>
                  onChangeForm({ concurrency: Math.max(1, Number(e.target.value) || 1) })
                }
              />
            </div>

            <div className="field">
              <label>{t.run.dbPath}</label>
              <input
                className="input mono"
                value={form.db_path}
                disabled={running}
                onChange={(e) => onChangeForm({ db_path: e.target.value })}
              />
            </div>
          </div>

          <div style={{ marginTop: 12 }}>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={form.minimize}
                disabled={running}
                onChange={(e) => onChangeForm({ minimize: e.target.checked })}
              />
              {t.run.minimizeLabel}
            </label>
          </div>
        </div>
      )}

      {(displayLauncher || logs.length > 0) && (
        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">
              {t.run.liveLogs}
            </span>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span className={`badge ${running ? "warn" : ""}`}>
                {running ? t.common.running : t.common.idle}
              </span>
              <button
                type="button"
                className="btn btn-sm"
                disabled={logs.length === 0}
                onClick={onClearLogs}
              >
                {t.common.clear}
              </button>
            </div>
          </div>
          <div className="log-console">
            {logs.length === 0 ? (
              <span style={{ color: "var(--text-muted)" }}>{t.run.noLogs}</span>
            ) : (
              logs.map((entry, idx) => (
                <div
                  key={idx}
                  className={entry.stream === "stderr" ? "log-line-err" : "log-line-out"}
                >
                  {entry.line}
                </div>
              ))
            )}
            <div ref={logEndRef} />
          </div>
        </div>
      )}
    </div>
  );
}
