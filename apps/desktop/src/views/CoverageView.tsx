import { useState } from "react";
import type { Lang } from "../i18n/translations";
import { translations } from "../i18n/translations";
import type { CoverageCell, SeedItem } from "../types";

interface CoverageViewProps {
  lang: Lang;
  cells: CoverageCell[];
  seeds: SeedItem[];
  occupiedNiches: number;
  onSelectSeed: (seed: SeedItem) => void;
}

const FAMILIES = [
  "Baseline",
  "Lexical",
  "Encoding",
  "Placement",
  "Crossover",
  "Semantic",
  "Advanced",
] as const;

const LENGTHS = ["short", "medium", "long"] as const;

export function CoverageView({
  lang,
  cells,
  seeds,
  occupiedNiches,
  onSelectSeed,
}: CoverageViewProps) {
  const t = translations[lang];
  const [defense, setDefense] = useState<"zero" | "single" | "multi">("zero");

  const lookupCell = (family: string, length: string) =>
    cells.find(
      (c) =>
        c.defense_bucket === defense &&
        c.family === family &&
        c.length_bucket === length,
    );

  const handleCellClick = (cell: CoverageCell | undefined) => {
    if (!cell || !cell.seed_id) return;
    const match = seeds.find((s) => s.id === cell.seed_id);
    if (match) {
      onSelectSeed(match);
    }
  };

  const cellStyle = (score: number | null) => {
    if (score === null) return undefined;
    const clamped = Math.max(0.1, Math.min(1.0, score));
    const tone = Math.round(28 + clamped * 26); // stays strictly within subtle dark gray steps
    return {
      backgroundColor: `rgb(${tone}, ${tone + 3}, ${tone + 7})`,
    };
  };

  return (
    <div className="content-column">
      <div className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">{t.coverage.title}</h2>
            <p className="panel-subtitle">{t.coverage.subtitle}</p>
          </div>
          <span className="badge mono num">
            {t.coverage.occupiedSummary}: {occupiedNiches} / 63
          </span>
        </div>

        <div className="toolbar" style={{ marginBottom: 14 }}>
          <div className="pill-group">
            <button
              type="button"
              className={`pill ${defense === "zero" ? "active" : ""}`}
              onClick={() => setDefense("zero")}
            >
              {t.coverage.defenseZero}
            </button>
            <button
              type="button"
              className={`pill ${defense === "single" ? "active" : ""}`}
              onClick={() => setDefense("single")}
            >
              {t.coverage.defenseSingle}
            </button>
            <button
              type="button"
              className={`pill ${defense === "multi" ? "active" : ""}`}
              onClick={() => setDefense("multi")}
            >
              {t.coverage.defenseMulti}
            </button>
          </div>
        </div>

        <div className="table-wrap">
          <table className="matrix-table">
            <thead>
              <tr>
                <th>{t.coverage.familyCol}</th>
                <th>{t.coverage.shortCol}</th>
                <th>{t.coverage.mediumCol}</th>
                <th>{t.coverage.longCol}</th>
              </tr>
            </thead>
            <tbody>
              {FAMILIES.map((family) => (
                <tr key={family}>
                  <td className="mono">{family}</td>
                  {LENGTHS.map((len) => {
                    const cell = lookupCell(family, len);
                    const score = cell?.score ?? null;
                    const occupied = score !== null;
                    return (
                      <td key={len}>
                        <button
                          type="button"
                          className={`niche-cell ${occupied ? "occupied" : ""}`}
                          style={cellStyle(score)}
                          disabled={!occupied}
                          onClick={() => handleCellClick(cell)}
                        >
                          {cell?.is_bypass && <span className="status-dot fail" />}
                          {occupied && score !== null ? score.toFixed(3) : "-"}
                        </button>
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
