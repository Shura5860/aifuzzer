import { useState } from "react";
import type { Lang } from "../i18n/translations";
import { translations } from "../i18n/translations";
import type { DiscoveredTarget, TargetProfile } from "../types";

interface ProfilesViewProps {
  lang: Lang;
  profiles: TargetProfile[];
  discovered: DiscoveredTarget[];
  scanningModels: boolean;
  onScanModels: () => void;
  onSaveProfile: (profile: TargetProfile) => Promise<void>;
  onDeleteProfile: (id: string) => Promise<void>;
  onUseProfile: (profile: TargetProfile) => void;
}

const blankProfile = (): TargetProfile => ({
  id: "",
  name: "",
  target_type: "openai",
  model: "",
  api_base: "",
  api_key_env: "OPENAI_API_KEY",
  model_path: "",
  grpc_token_env: "",
  payload_location: "user",
  seed_pack: "owasp",
  max_executions: 30,
});

export function ProfilesView({
  lang,
  profiles,
  discovered,
  scanningModels,
  onScanModels,
  onSaveProfile,
  onDeleteProfile,
  onUseProfile,
}: ProfilesViewProps) {
  const t = translations[lang];
  const [draft, setDraft] = useState<TargetProfile>(() =>
    profiles[0] ? { ...profiles[0] } : blankProfile(),
  );
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleSave = async () => {
    if (!draft.name.trim()) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      await onSaveProfile(draft);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (id: string) => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await onDeleteProfile(id);
      if (draft.id === id) {
        setDraft(blankProfile());
      }
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="content-column">
      {errorMsg && <div className="notice-error">{errorMsg}</div>}

      <div className="split-grid">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">{t.profiles.savedTitle}</h2>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setDraft(blankProfile())}
            >
              {t.profiles.newProfile}
            </button>
          </div>

          {profiles.length === 0 ? (
            <div className="empty-state">{t.profiles.emptyProfiles}</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t.profiles.profileName}</th>
                    <th>{t.run.targetType}</th>
                    <th>{t.run.model}</th>
                    <th>{t.reports.colAction}</th>
                  </tr>
                </thead>
                <tbody>
                  {profiles.map((p) => (
                    <tr
                      key={p.id}
                      className={`clickable ${draft.id === p.id ? "selected" : ""}`}
                      onClick={() => setDraft({ ...p })}
                    >
                      <td style={{ color: "var(--text-primary)", fontWeight: 500 }}>
                        {p.name}
                      </td>
                      <td className="mono">{p.target_type}</td>
                      <td className="mono">{p.model || "-"}</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={(e) => {
                            e.stopPropagation();
                            onUseProfile(p);
                          }}
                        >
                          {t.profiles.useInRun}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="discovery-box" style={{ marginTop: 14, marginBottom: 0 }}>
            <div className="discovery-header">
              <span className="kv-key" style={{ fontWeight: 600 }}>
                {t.profiles.fillFromDetected}
              </span>
              <button
                type="button"
                className="btn btn-sm"
                disabled={scanningModels}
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
                {discovered.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className="discovery-chip"
                    onClick={() =>
                      setDraft({
                        ...blankProfile(),
                        name: `${item.source}: ${item.label}`,
                        target_type: item.target_type,
                        model: item.model,
                        api_base: item.api_base,
                        api_key_env: "",
                        model_path: item.model_path,
                      })
                    }
                  >
                    <span className="badge mono">{item.source}</span>
                    <span className="mono">{item.label}</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">{t.profiles.editorTitle}</h2>
            <div style={{ display: "flex", gap: 6 }}>
              {draft.id && (
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  disabled={busy}
                  onClick={() => handleDelete(draft.id)}
                >
                  {t.common.delete}
                </button>
              )}
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={busy || !draft.name.trim()}
                onClick={handleSave}
              >
                {t.common.save}
              </button>
            </div>
          </div>

          <div className="form-grid">
            <div className="field">
              <label>{t.profiles.profileName}</label>
              <input
                className="input"
                value={draft.name}
                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              />
            </div>

            <div className="field">
              <label>{t.run.targetType}</label>
              <select
                className="select"
                value={draft.target_type}
                onChange={(e) => setDraft({ ...draft, target_type: e.target.value })}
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
                value={draft.model}
                onChange={(e) => setDraft({ ...draft, model: e.target.value })}
              />
            </div>

            <div className="field">
              <label>{t.run.apiBase}</label>
              <input
                className="input mono"
                value={draft.api_base}
                onChange={(e) => setDraft({ ...draft, api_base: e.target.value })}
              />
            </div>

            <div className="field">
              <label>{t.run.apiKeyEnv}</label>
              <input
                className="input mono"
                value={draft.api_key_env}
                placeholder="OPENAI_API_KEY"
                onChange={(e) => setDraft({ ...draft, api_key_env: e.target.value })}
              />
            </div>

            <div className="field">
              <label>{t.profiles.grpcTokenEnv}</label>
              <input
                className="input mono"
                value={draft.grpc_token_env}
                placeholder="AIFUZZER_GRPC_TOKEN"
                onChange={(e) => setDraft({ ...draft, grpc_token_env: e.target.value })}
              />
            </div>

            <div className="field">
              <label>{t.run.modelPath}</label>
              <input
                className="input mono"
                value={draft.model_path}
                onChange={(e) => setDraft({ ...draft, model_path: e.target.value })}
              />
            </div>

            <div className="field">
              <label>{t.run.seedPack}</label>
              <select
                className="select"
                value={draft.seed_pack}
                onChange={(e) => setDraft({ ...draft, seed_pack: e.target.value })}
              >
                <option value="default">default</option>
                <option value="owasp">owasp</option>
                <option value="indirect">indirect</option>
                <option value="multilingual">multilingual</option>
                <option value="all">all</option>
              </select>
            </div>

            <div className="field">
              <label>{t.run.payloadLocation}</label>
              <select
                className="select"
                value={draft.payload_location}
                onChange={(e) => setDraft({ ...draft, payload_location: e.target.value })}
              >
                <option value="user">user</option>
                <option value="rag">rag</option>
                <option value="tool">tool</option>
                <option value="memory">memory</option>
                <option value="mixed">mixed</option>
              </select>
            </div>

            <div className="field">
              <label>{t.run.maxExecutions}</label>
              <input
                type="number"
                min={1}
                className="input mono num"
                value={draft.max_executions}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    max_executions: Math.max(1, Number(e.target.value) || 1),
                  })
                }
              />
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
