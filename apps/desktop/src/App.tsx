import { useCallback, useEffect, useState } from "react";
import { DetailDrawer } from "./components/DetailDrawer";
import { Sidebar } from "./components/Sidebar";
import { translations, type Lang } from "./i18n/translations";
import {
  deleteProfile as apiDeleteProfile,
  discoverLocalTargets,
  getCampaignRunning,
  isTauriRuntime,
  listArtifacts,
  listProfiles,
  loadDashboardState,
  onCampaignLog,
  onCampaignStatus,
  saveProfile as apiSaveProfile,
  startCampaign,
  stopCampaign,
} from "./lib/tauri";
import type {
  ArtifactInfo,
  CampaignLogEvent,
  DashboardState,
  DiscoveredTarget,
  DrawerContent,
  RunCampaignParams,
  ScreenId,
  TargetProfile,
} from "./types";
import { CoverageView } from "./views/CoverageView";
import { FindingsView } from "./views/FindingsView";
import { ProfilesView } from "./views/ProfilesView";
import { ReplayView } from "./views/ReplayView";
import { ReportsView } from "./views/ReportsView";
import { RunView } from "./views/RunView";

const initialForm: RunCampaignParams = {
  target_type: "ollama",
  model: "",
  api_base: "",
  api_key_env: "",
  model_path: "",
  grpc_token_env: "",
  seed_pack: "owasp",
  payload_location: "user",
  strategy: "guided",
  max_executions: 30,
  concurrency: 1,
  minimize: true,
  db_path: "aifuzzer_state.sqlite",
};

export function App() {
  const [lang, setLang] = useState<Lang>("en");
  const [screen, setScreen] = useState<ScreenId>("run");
  const [state, setState] = useState<DashboardState>({
    db_path: "aifuzzer_state.sqlite",
    db_exists: false,
    stats: {
      recorded_seeds: 0,
      total_bypasses: 0,
      canary_leaks: 0,
      unauthorized_tools: 0,
      occupied_niches: 0,
      total_niches: 63,
      coverage_ratio: 0,
    },
    latest_campaign: null,
    campaigns: [],
    seeds: [],
    coverage: [],
  });
  const [profiles, setProfiles] = useState<TargetProfile[]>([]);
  const [selectedProfileId, setSelectedProfileId] = useState("");
  const [discovered, setDiscovered] = useState<DiscoveredTarget[]>([]);
  const [scanningModels, setScanningModels] = useState(false);
  const [form, setForm] = useState<RunCampaignParams>(initialForm);
  const [showLauncher, setShowLauncher] = useState(false);
  const [running, setRunning] = useState(false);
  const [logs, setLogs] = useState<CampaignLogEvent[]>([]);
  const [artifacts, setArtifacts] = useState<ArtifactInfo[]>([]);
  const [drawer, setDrawer] = useState<DrawerContent>(null);
  const [runError, setRunError] = useState<string | null>(null);

  const t = translations[lang];

  const scanModels = useCallback(async () => {
    setScanningModels(true);
    try {
      const found = await discoverLocalTargets();
      setDiscovered(found);
    } catch {
      // Keep UI quiet on scan failure
    } finally {
      setScanningModels(false);
    }
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const [dash, profs, arts, isRun] = await Promise.all([
        loadDashboardState(form.db_path),
        listProfiles(),
        listArtifacts(),
        getCampaignRunning(),
      ]);
      setState(dash);
      setProfiles(profs);
      setArtifacts(arts);
      setRunning(isRun);
    } catch (err) {
      setRunError(String(err));
    }
  }, [form.db_path]);

  useEffect(() => {
    void refreshAll();
    void scanModels();
  }, [refreshAll, scanModels]);

  useEffect(() => {
    let cancelled = false;
    let unlistenLog: (() => void) | null = null;
    let unlistenStatus: (() => void) | null = null;
    const stripAnsi = (text: string) => text.replace(/\u001b\[[0-9;]*[A-Za-z]/g, "");

    onCampaignLog((ev) => {
      setLogs((prev) => [
        ...prev.slice(-499),
        { ...ev, line: stripAnsi(ev.line) },
      ]);
    }).then((fn) => {
      if (cancelled) {
        fn();
      } else {
        unlistenLog = fn;
      }
    });

    onCampaignStatus((ev) => {
      setRunning(ev.running);
      if (!ev.running) {
        void refreshAll();
      }
    }).then((fn) => {
      if (cancelled) {
        fn();
      } else {
        unlistenStatus = fn;
      }
    });

    return () => {
      cancelled = true;
      unlistenLog?.();
      unlistenStatus?.();
    };
  }, [refreshAll]);

  const applyProfileToForm = (profile: TargetProfile) => {
    setSelectedProfileId(profile.id);
    setForm((prev) => ({
      ...prev,
      target_type: profile.target_type,
      model: profile.model,
      api_base: profile.api_base,
      api_key_env: profile.api_key_env,
      model_path: profile.model_path,
      grpc_token_env: profile.grpc_token_env,
      payload_location: profile.payload_location || "user",
      seed_pack: profile.seed_pack || "owasp",
      max_executions: profile.max_executions || 30,
    }));
  };

  const handleSelectProfile = (profileId: string) => {
    if (!profileId) {
      setSelectedProfileId("");
      return;
    }
    const found = profiles.find((p) => p.id === profileId);
    if (found) {
      applyProfileToForm(found);
    }
  };

  const handleSelectDiscovered = (target: DiscoveredTarget) => {
    setSelectedProfileId("");
    setForm((prev) => ({
      ...prev,
      target_type: target.target_type,
      model: target.model,
      api_base: target.api_base,
      model_path: target.model_path,
    }));
  };

  const handleStartCampaign = async () => {
    setRunError(null);
    setLogs([]);
    try {
      await startCampaign({
        ...form,
        model: form.model?.trim() ? form.model.trim() : null,
        api_base: form.api_base?.trim() ? form.api_base.trim() : null,
        api_key_env: form.api_key_env?.trim() ? form.api_key_env.trim() : null,
        model_path: form.model_path?.trim() ? form.model_path.trim() : null,
        grpc_token_env: form.grpc_token_env?.trim() ? form.grpc_token_env.trim() : null,
      });
      setRunning(true);
    } catch (err) {
      setRunError(String(err));
    }
  };

  const handleStopCampaign = async () => {
    try {
      await stopCampaign();
      setRunning(false);
    } catch (err) {
      setRunError(String(err));
    }
  };

  const handleSaveProfile = async (profile: TargetProfile) => {
    const updated = await apiSaveProfile(profile);
    setProfiles(updated);
  };

  const handleDeleteProfile = async (id: string) => {
    const updated = await apiDeleteProfile(id);
    setProfiles(updated);
  };

  const handleUseProfile = (profile: TargetProfile) => {
    applyProfileToForm(profile);
    setShowLauncher(true);
    setScreen("run");
  };

  const selectedSeedId = drawer?.kind === "seed" ? drawer.seed.id : null;

  return (
    <div className="app-shell">
      <Sidebar
        activeScreen={screen}
        onSelectScreen={setScreen}
        lang={lang}
        onToggleLang={setLang}
        running={running}
        dbPath={state.db_path}
        dbExists={state.db_exists}
        bypassCount={state.stats.total_bypasses}
        occupiedNiches={state.stats.occupied_niches}
        profileCount={profiles.length}
      />

      <div className="workspace-area">
        <header className="topbar">
          <div className="topbar-left">
            <h1 className="topbar-title">{t.nav[screen]}</h1>
          </div>

          <div className="topbar-actions">
            {!isTauriRuntime() && (
              <span className="badge warn">{t.common.browserPreviewNotice}</span>
            )}
            <button type="button" className="btn btn-sm" onClick={() => void refreshAll()}>
              {t.common.refresh}
            </button>
            {screen !== "run" && (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => {
                  setShowLauncher(true);
                  setScreen("run");
                }}
              >
                {t.common.newRun}
              </button>
            )}
          </div>
        </header>

        <main className="main-scroll">
          {screen === "run" && (
            <RunView
              lang={lang}
              state={state}
              profiles={profiles}
              selectedProfileId={selectedProfileId}
              onSelectProfile={handleSelectProfile}
              discovered={discovered}
              scanningModels={scanningModels}
              onScanModels={() => void scanModels()}
              onSelectDiscovered={handleSelectDiscovered}
              form={form}
              onChangeForm={(patch) => setForm((prev) => ({ ...prev, ...patch }))}
              showLauncher={showLauncher}
              onSetShowLauncher={setShowLauncher}
              running={running}
              logs={logs}
              onClearLogs={() => setLogs([])}
              onStart={() => void handleStartCampaign()}
              onStop={() => void handleStopCampaign()}
              onInspectSeed={(seed) => setDrawer({ kind: "seed", seed })}
              errorMsg={runError}
            />
          )}

          {screen === "findings" && (
            <FindingsView
              lang={lang}
              seeds={state.seeds}
              selectedSeedId={selectedSeedId}
              onSelectSeed={(seed) => setDrawer({ kind: "seed", seed })}
            />
          )}

          {screen === "coverage" && (
            <CoverageView
              lang={lang}
              cells={state.coverage}
              seeds={state.seeds}
              occupiedNiches={state.stats.occupied_niches}
              onSelectSeed={(seed) => setDrawer({ kind: "seed", seed })}
            />
          )}

          {screen === "replay" && (
            <ReplayView lang={lang} defaultDbPath={form.db_path} />
          )}

          {screen === "reports" && (
            <ReportsView
              lang={lang}
              dbPath={form.db_path}
              campaigns={state.campaigns}
              artifacts={artifacts}
              onRefresh={refreshAll}
              onPreviewArtifact={(name, content) =>
                setDrawer({ kind: "artifact", name, content })
              }
            />
          )}

          {screen === "profiles" && (
            <ProfilesView
              lang={lang}
              profiles={profiles}
              discovered={discovered}
              scanningModels={scanningModels}
              onScanModels={() => void scanModels()}
              onSaveProfile={handleSaveProfile}
              onDeleteProfile={handleDeleteProfile}
              onUseProfile={handleUseProfile}
            />
          )}
        </main>
      </div>

      <DetailDrawer
        content={drawer}
        lang={lang}
        onClose={() => setDrawer(null)}
        onOpenReplay={() => setScreen("replay")}
      />
    </div>
  );
}

export default App;
