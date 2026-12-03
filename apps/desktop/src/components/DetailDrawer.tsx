import { useState } from "react";
import type { Lang } from "../i18n/translations";
import { translations } from "../i18n/translations";
import type { DrawerContent } from "../types";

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
  if (!content) return null;

  const t = translations[lang];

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
      </div>
    </aside>
  );
}
