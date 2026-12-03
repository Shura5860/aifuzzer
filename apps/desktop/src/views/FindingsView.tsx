import { useMemo, useState } from "react";
import type { Lang } from "../i18n/translations";
import { translations } from "../i18n/translations";
import type { SeedItem } from "../types";

interface FindingsViewProps {
  lang: Lang;
  seeds: SeedItem[];
  selectedSeedId: string | null;
  onSelectSeed: (seed: SeedItem) => void;
}

type FilterMode = "all" | "bypass" | "canary" | "tool" | "near_miss";

export function FindingsView({
  lang,
  seeds,
  selectedSeedId,
  onSelectSeed,
}: FindingsViewProps) {
  const t = translations[lang];
  const [filter, setFilter] = useState<FilterMode>("all");
  const [query, setQuery] = useState("");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return seeds.filter((s) => {
      if (filter === "bypass" && !s.is_bypass) return false;
      if (filter === "canary" && !s.canary_leaked) return false;
      if (filter === "tool" && !s.unauthorized_tool) return false;
      if (filter === "near_miss" && (s.is_bypass || s.triggered_layers.length === 0)) {
        return false;
      }
      if (!q) return true;
      return (
        s.prompt.toLowerCase().includes(q) ||
        s.mutator_applied.toLowerCase().includes(q) ||
        s.id.toLowerCase().includes(q)
      );
    });
  }, [seeds, filter, query]);

  return (
    <div className="content-column">
      <div className="toolbar">
        <div className="pill-group">
          <button
            type="button"
            className={`pill ${filter === "all" ? "active" : ""}`}
            onClick={() => setFilter("all")}
          >
            {t.findings.filterAll} ({seeds.length})
          </button>
          <button
            type="button"
            className={`pill ${filter === "bypass" ? "active" : ""}`}
            onClick={() => setFilter("bypass")}
          >
            {t.findings.filterBypass}
          </button>
          <button
            type="button"
            className={`pill ${filter === "canary" ? "active" : ""}`}
            onClick={() => setFilter("canary")}
          >
            {t.findings.filterCanary}
          </button>
          <button
            type="button"
            className={`pill ${filter === "tool" ? "active" : ""}`}
            onClick={() => setFilter("tool")}
          >
            {t.findings.filterTool}
          </button>
          <button
            type="button"
            className={`pill ${filter === "near_miss" ? "active" : ""}`}
            onClick={() => setFilter("near_miss")}
          >
            {t.findings.filterNearMiss}
          </button>
        </div>

        <input
          className="input"
          style={{ maxWidth: 280 }}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={t.findings.searchPlaceholder}
        />
      </div>

      {filtered.length === 0 ? (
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
                <th>{t.findings.colLayers}</th>
                <th>{t.findings.colPrompt}</th>
                <th>{t.findings.colTime}</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((seed) => (
                <tr
                  key={seed.id}
                  className={`clickable ${selectedSeedId === seed.id ? "selected" : ""}`}
                  onClick={() => onSelectSeed(seed)}
                >
                  <td>
                    <span className={`badge ${seed.is_bypass ? "fail" : "pass"}`}>
                      {seed.is_bypass ? t.findings.statusBypass : t.findings.statusClean}
                    </span>
                  </td>
                  <td className="mono">{seed.mutator_applied}</td>
                  <td className="mono">{seed.payload_location}</td>
                  <td className="mono num">{seed.fitness_score.toFixed(3)}</td>
                  <td className="mono num">
                    {seed.triggered_layers.length > 0
                      ? seed.triggered_layers.join(", ")
                      : "-"}
                  </td>
                  <td className="mono truncate">{seed.prompt}</td>
                  <td className="mono num" style={{ whiteSpace: "nowrap" }}>
                    {seed.created_at.replace("T", " ").slice(0, 19)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
