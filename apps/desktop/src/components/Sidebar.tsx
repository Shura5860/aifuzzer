import type { Lang } from "../i18n/translations";
import { translations } from "../i18n/translations";
import type { ScreenId } from "../types";

interface SidebarProps {
  activeScreen: ScreenId;
  onSelectScreen: (screen: ScreenId) => void;
  lang: Lang;
  onToggleLang: (lang: Lang) => void;
  running: boolean;
  dbPath: string;
  dbExists: boolean;
  bypassCount: number;
  occupiedNiches: number;
  profileCount: number;
}

export function Sidebar({
  activeScreen,
  onSelectScreen,
  lang,
  onToggleLang,
  running,
  dbPath,
  dbExists,
  bypassCount,
  occupiedNiches,
  profileCount,
}: SidebarProps) {
  const t = translations[lang];
  const dbName = dbPath.split(/[/\\]/).pop() || dbPath;

  const items: Array<{ id: ScreenId; label: string; badge?: string }> = [
    { id: "run", label: t.nav.run, badge: running ? "LIVE" : undefined },
    { id: "findings", label: t.nav.findings, badge: String(bypassCount) },
    { id: "coverage", label: t.nav.coverage, badge: `${occupiedNiches}/63` },
    { id: "replay", label: t.nav.replay },
    { id: "reports", label: t.nav.reports },
    { id: "profiles", label: t.nav.profiles, badge: String(profileCount) },
  ];

  return (
    <aside className="sidebar">
      <div className="sidebar-top">
        <div className="brand">
          <span className="brand-name">aifuzzer</span>
          <span className="brand-version">v0.2.1</span>
        </div>

        <nav className="nav-list" aria-label="Primary">
          {items.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-item ${activeScreen === item.id ? "active" : ""}`}
              onClick={() => onSelectScreen(item.id)}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                {item.id === "run" && running && <span className="status-dot warn" />}
                {item.label}
              </span>
              {item.badge !== undefined && <span className="nav-badge">{item.badge}</span>}
            </button>
          ))}
        </nav>
      </div>

      <div className="sidebar-bottom">
        <div className="db-indicator" title={dbPath}>
          <span className={`status-dot ${dbExists ? "pass" : ""}`} />
          <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
            {dbExists ? dbName : t.common.noDb}
          </span>
        </div>

        <div className="lang-switch" role="group" aria-label="Language">
          <button
            type="button"
            className={`lang-btn ${lang === "en" ? "active" : ""}`}
            onClick={() => onToggleLang("en")}
          >
            EN
          </button>
          <button
            type="button"
            className={`lang-btn ${lang === "tr" ? "active" : ""}`}
            onClick={() => onToggleLang("tr")}
          >
            TR
          </button>
        </div>
      </div>
    </aside>
  );
}
