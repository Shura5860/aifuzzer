import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  ArtifactInfo,
  CampaignLogEvent,
  CampaignStatusEvent,
  CommandOutput,
  DashboardState,
  DiscoveredTarget,
  ReplayParams,
  RunCampaignParams,
  SinglePocReplayParams,
  TargetProfile,
  WorkspaceInfo,
} from "../types";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

const emptyFallbackState: DashboardState = {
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
};

const fallbackProfiles: TargetProfile[] = [];

export async function discoverLocalTargets(): Promise<DiscoveredTarget[]> {
  if (!isTauriRuntime()) {
    return [];
  }
  return invoke<DiscoveredTarget[]>("discover_local_targets");
}

export async function getWorkspaceInfo(): Promise<WorkspaceInfo> {
  if (!isTauriRuntime()) {
    return { workspace_dir: "browser-preview", binary_mode: "unavailable" };
  }
  return invoke<WorkspaceInfo>("get_workspace_info");
}

export async function loadDashboardState(dbPath?: string): Promise<DashboardState> {
  if (!isTauriRuntime()) {
    return emptyFallbackState;
  }
  return invoke<DashboardState>("load_dashboard_state", { dbPath });
}

export async function listProfiles(): Promise<TargetProfile[]> {
  if (!isTauriRuntime()) {
    return fallbackProfiles;
  }
  return invoke<TargetProfile[]>("list_profiles");
}

export async function saveProfile(profile: TargetProfile): Promise<TargetProfile[]> {
  return invoke<TargetProfile[]>("save_profile", { profile });
}

export async function deleteProfile(id: string): Promise<TargetProfile[]> {
  return invoke<TargetProfile[]>("delete_profile", { id });
}

export async function startCampaign(params: RunCampaignParams): Promise<void> {
  return invoke<void>("start_campaign", { params });
}

export async function stopCampaign(): Promise<void> {
  return invoke<void>("stop_campaign");
}

export async function getCampaignRunning(): Promise<boolean> {
  if (!isTauriRuntime()) {
    return false;
  }
  return invoke<boolean>("get_campaign_running");
}

export async function runReplay(params: ReplayParams): Promise<CommandOutput> {
  return invoke<CommandOutput>("run_replay", { params });
}

export async function replaySinglePoc(
  params: SinglePocReplayParams,
): Promise<CommandOutput> {
  return invoke<CommandOutput>("replay_single_poc", { params });
}

export async function runDiff(
  oldDb: string,
  newDb: string,
  failOnRegression: boolean,
): Promise<CommandOutput> {
  return invoke<CommandOutput>("run_diff", { oldDb, newDb, failOnRegression });
}

export async function runTriage(dbPath?: string): Promise<CommandOutput> {
  return invoke<CommandOutput>("run_triage", { dbPath });
}

export async function listArtifacts(): Promise<ArtifactInfo[]> {
  if (!isTauriRuntime()) {
    return [];
  }
  return invoke<ArtifactInfo[]>("list_artifacts");
}

export async function readArtifactText(path: string): Promise<string> {
  return invoke<string>("read_artifact_text", { path });
}

export async function onCampaignLog(
  handler: (event: CampaignLogEvent) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<CampaignLogEvent>("campaign-log", (e) => handler(e.payload));
}

export async function onCampaignStatus(
  handler: (event: CampaignStatusEvent) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<CampaignStatusEvent>("campaign-status", (e) => handler(e.payload));
}
