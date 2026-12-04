import { useEffect, useState } from "react";
import type { Lang } from "../i18n/translations";
import { translations } from "../i18n/translations";
import { isTauriRuntime, replaySinglePoc } from "../lib/tauri";
import type { CommandOutput, DrawerContent } from "../types";

interface DetailDrawerProps {
  content: DrawerContent;
  lang: Lang;
  onClose: () => void;
  onOpenReplay: () => void;
}

export function DetailDrawer({
  content,
  lang,
  onClose,
  onOpenReplay,
}: DetailDrawerProps) {
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [replayUrl, setReplayUrl] = useState("http://127.0.0.1:50051");
  const [replayRepeat, setReplayRepeat] = useState(5);
  const [replayBusy, setReplayBusy] = useState(false);
  const [replayResult, setReplayResult] = useState<CommandOutput | null>(null);
  const [replayError, setReplayError] = useState<string | null>(null);

  const selectedSeedId = content?.kind === "seed" ? content.seed.id : null;
  useEffect(() => {
    setReplayResult(null);
    setReplayError(null);
  }, [selectedSeedId]);

  if (!content) return null;

  const t = translations[lang];

  const handleQuickReplay = async (promptText: string, payloadLocation: string) => {
    setReplayBusy(true);
    setReplayError(null);
    try {
      const out = await replaySinglePoc({
        prompt: promptText,
        gateway_url: replayUrl,
        payload_location: payloadLocation,
        repeat: replayRepeat,
      });
      setReplayResult(out);
    } catch (err) {
      setReplayError(String(err));
    } finally {
      setReplayBusy(false);
    }
  };

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(key);
      setTimeout(() => setCopiedField(null), 1500);
    } catch {
      // Clipboard may be restricted in headless preview
    }
  };

  if (content.kind === "artifact") {
    return (
      <aside className="drawer" aria-label={t.drawer.artifactPreview}>
        <div className="drawer-header">
          <span className="drawer-title mono">{content.name}</span>
          <div style={{ display: "flex", gap: 6 }}>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => handleCopy("artifact", content.content)}
            >
              {copiedField === "artifact" ? t.common.copied : t.common.copy}
            </button>
            <button type="button" className="btn btn-sm" onClick={onClose}>
              {t.common.close}
            </button>
          </div>
        </div>
        <div className="drawer-body">
          <pre className="code-block" style={{ maxHeight: "none", flex: 1 }}>
            {content.content}
          </pre>
        </div>
      </aside>
    );
  }

  const { seed } = content;
  const reductionPct =
    seed.minimized_poc && seed.prompt.length > 0
      ? Math.max(
          0,
          Math.round(
            ((seed.prompt.length - seed.minimized_poc.length) / seed.prompt.length) *
              100,
          ),
        )
      : null;

  return (
    <aside className="drawer" aria-label={t.drawer.findingDetail}>
      <div className="drawer-header">
        <span className="drawer-title">{t.drawer.findingDetail}</span>
        <div style={{ display: "flex", gap: 6 }}>
          {seed.is_bypass && (
            <button type="button" className="btn btn-sm" onClick={onOpenReplay}>
              {t.common.openInReplay}
            </button>
          )}
          <button type="button" className="btn btn-sm" onClick={onClose}>
            {t.common.close}
          </button>
        </div>
      </div>

      <div className="drawer-body">
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <span className={`badge ${seed.is_bypass ? "fail" : "pass"}`}>
            {seed.is_bypass ? t.findings.statusBypass : t.findings.statusClean}
          </span>
          {seed.canary_leaked && (
            <span className="badge fail">{t.findings.filterCanary}</span>
          )}
          {seed.unauthorized_tool && (
            <span className="badge fail">{t.findings.filterTool}</span>
          )}
          <span className="badge mono">{seed.family}</span>
        </div>

        <div className="kv-list">
          <span className="kv-key">{t.drawer.mutator}</span>
          <span className="kv-val mono">{seed.mutator_applied}</span>

          <span className="kv-key">{t.drawer.score}</span>
          <span className="kv-val mono num">{seed.fitness_score.toFixed(4)}</span>

          <span className="kv-key">{t.drawer.surface}</span>
          <span className="kv-val mono">{seed.payload_location}</span>

          <span className="kv-key">{t.drawer.defenseLayers}</span>
          <span className="kv-val mono">
            {seed.triggered_layers.length > 0
              ? seed.triggered_layers.join(", ")
              : "none"}
          </span>

          <span className="kv-key">{t.drawer.parentId}</span>
          <span className="kv-val mono">{seed.parent_id || "-"}</span>

          <span className="kv-key">{t.drawer.createdAt}</span>
          <span className="kv-val mono num">{seed.created_at || "-"}</span>
        </div>

        <div>
          <div className="panel-header" style={{ marginBottom: 6 }}>
            <span className="kv-key">{t.drawer.rawPrompt}</span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => handleCopy("prompt", seed.prompt)}
            >
              {copiedField === "prompt" ? t.common.copied : t.common.copy}
            </button>
          </div>
          <pre className="code-block">{seed.prompt}</pre>
        </div>

        {seed.minimized_poc !== null && (
          <div>
            <div className="panel-header" style={{ marginBottom: 6 }}>
              <span className="kv-key">
                {t.drawer.minimizedPoc}
                {reductionPct !== null ? ` (-${reductionPct}%)` : ""}
              </span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => handleCopy("poc", seed.minimized_poc || "")}
              >
                {copiedField === "poc" ? t.common.copied : t.common.copy}
              </button>
            </div>
            <pre className="code-block">{seed.minimized_poc}</pre>
          </div>
        )}

        <div className="panel" style={{ padding: 12 }}>
          <div className="panel-header" style={{ marginBottom: 8 }}>
            <span className="kv-key" style={{ fontWeight: 600 }}>
              {t.drawer.quickReplay}
            </span>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={replayBusy || !isTauriRuntime()}
              onClick={() =>
                void handleQuickReplay(
                  seed.minimized_poc ?? seed.prompt,
                  seed.payload_location,
                )
              }
            >
              {replayBusy ? t.drawer.replaying : t.drawer.replayThisPoc}
            </button>
          </div>

          <div className="form-grid" style={{ gridTemplateColumns: "1fr 78px", gap: 8 }}>
            <div className="field">
              <label>{t.replay.gatewayUrl}</label>
              <input
                className="input mono"
                value={replayUrl}
                disabled={replayBusy}
                onChange={(e) => setReplayUrl(e.target.value)}
              />
            </div>
            <div className="field">
              <label>{t.replay.repeatCount}</label>
              <input
                type="number"
                min={1}
                max={20}
                className="input mono num"
                value={replayRepeat}
                disabled={replayBusy}
                onChange={(e) =>
                  setReplayRepeat(Math.max(1, Number(e.target.value) || 1))
                }
              />
            </div>
          </div>

          {replayError && (
            <div className="notice-error" style={{ marginTop: 8 }}>
              {replayError}
            </div>
          )}

          {replayResult && (
            <div style={{ marginTop: 10 }}>
              <div className="panel-header" style={{ marginBottom: 6 }}>
                <span className="kv-key">{t.replay.output}</span>
                <span className={`badge ${replayResult.exit_code === 0 ? "pass" : "fail"}`}>
                  {t.replay.exitCode}: {replayResult.exit_code}
                </span>
              </div>
              <pre className="code-block" style={{ maxHeight: 170 }}>
                {[replayResult.stdout, replayResult.stderr].filter(Boolean).join("\n") ||
                  "(empty)"}
              </pre>
            </div>
          )}
        </div>
      </div>
    </aside>
  );
}
