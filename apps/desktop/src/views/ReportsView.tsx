import { useState } from "react";
import type { Lang } from "../i18n/translations";
import { translations } from "../i18n/translations";
import { readArtifactText, runTriage } from "../lib/tauri";
import type { ArtifactInfo, CampaignRecord, CommandOutput } from "../types";

interface ReportsViewProps {
  lang: Lang;
  dbPath: string;
  campaigns: CampaignRecord[];
  artifacts: ArtifactInfo[];
  onRefresh: () => Promise<void>;
  onPreviewArtifact: (name: string, content: string) => void;
}

export function ReportsView({
  lang,
  dbPath,
  campaigns,
  artifacts,
  onRefresh,
  onPreviewArtifact,
}: ReportsViewProps) {
  const t = translations[lang];
  const [busy, setBusy] = useState(false);
  const [triageOut, setTriageOut] = useState<CommandOutput | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleRunTriage = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      const out = await runTriage(dbPath);
      setTriageOut(out);
      await onRefresh();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handlePreview = async (item: ArtifactInfo) => {
    setErrorMsg(null);
    try {
      const text = await readArtifactText(item.path);
      onPreviewArtifact(item.name, text);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const formatBytes = (bytes: number) => {
    if (bytes < 1024) return `${bytes} B`;
    return `${(bytes / 1024).toFixed(1)} KB`;
  };

  return (
    <div className="content-column">
      {errorMsg && <div className="notice-error">{errorMsg}</div>}

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">{t.reports.artifactsTitle}</h2>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy}
            onClick={handleRunTriage}
          >
            {t.reports.runTriage}
          </button>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t.reports.colArtifact}</th>
                <th>{t.reports.colSize}</th>
                <th>{t.reports.colUpdated}</th>
                <th>{t.reports.colAction}</th>
              </tr>
            </thead>
            <tbody>
              {artifacts.map((art) => (
                <tr key={art.name}>
                  <td className="mono" style={{ color: "var(--text-primary)" }}>
                    {art.name}
                  </td>
                  <td className="mono num">
                    {art.exists ? formatBytes(art.size_bytes) : "-"}
                  </td>
                  <td className="mono num">
                    {art.exists ? art.modified_at : t.reports.missing}
                  </td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={!art.exists}
                      onClick={() => handlePreview(art)}
                    >
                      {t.reports.preview}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {triageOut && (
          <div style={{ marginTop: 12 }}>
            <div className="panel-header" style={{ marginBottom: 6 }}>
              <span className="kv-key">{t.replay.output}</span>
              <span className={`badge ${triageOut.exit_code === 0 ? "pass" : "fail"}`}>
                {t.replay.exitCode}: {triageOut.exit_code}
              </span>
            </div>
            <pre className="code-block">
              {[triageOut.stdout, triageOut.stderr].filter(Boolean).join("\n") ||
                t.reports.triageSuccess}
            </pre>
          </div>
        )}
      </div>

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">{t.reports.campaignsTitle}</h2>
        </div>
        {campaigns.length === 0 ? (
          <div className="empty-state">{t.reports.emptyHistory}</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t.reports.colTarget}</th>
                  <th>{t.reports.colStrategy}</th>
                  <th>{t.reports.colExecs}</th>
                  <th>{t.reports.colBypasses}</th>
                  <th>{t.reports.colCoverage}</th>
                  <th>{t.reports.colDuration}</th>
                  <th>{t.reports.colDate}</th>
                </tr>
              </thead>
              <tbody>
                {campaigns.map((c) => (
                  <tr key={c.id}>
                    <td className="mono" style={{ color: "var(--text-primary)" }}>
                      {c.target_label}
                    </td>
                    <td className="mono">{c.strategy}</td>
                    <td className="mono num">{c.total_executions}</td>
                    <td className="mono num">
                      <span className={`badge ${c.total_bypasses > 0 ? "fail" : "pass"}`}>
                        {c.total_bypasses}
                      </span>
                    </td>
                    <td className="mono num">
                      {c.occupied_niches} / {c.total_niches}
                    </td>
                    <td className="mono num">{(c.duration_ms / 1000).toFixed(1)}s</td>
                    <td className="mono num">
                      {c.created_at.replace("T", " ").slice(0, 19)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
