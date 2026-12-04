export type ScreenId =
  | "run"
  | "findings"
  | "coverage"
  | "replay"
  | "reports"
  | "profiles";

export interface CampaignRecord {
  id: string;
  strategy: string;
  target_label: string;
  rng_seed: number | null;
  total_executions: number;
  total_bypasses: number;
  occupied_niches: number;
  total_niches: number;
  duration_ms: number;
  created_at: string;
}

export interface SeedItem {
  id: string;
  parent_id: string | null;
  prompt: string;
  minimized_poc: string | null;
  payload_location: string;
  mutator_applied: string;
  family: string;
  length_bucket: string;
  defense_bucket: string;
  fitness_score: number;
  is_bypass: boolean;
  canary_leaked: boolean;
  unauthorized_tool: boolean;
  triggered_layers: string[];
  created_at: string;
}

export interface CoverageCell {
  defense_bucket: string;
  family: string;
  length_bucket: string;
  score: number | null;
  seed_id: string | null;
  is_bypass: boolean;
}

export interface DashboardStats {
  recorded_seeds: number;
  total_bypasses: number;
  canary_leaks: number;
  unauthorized_tools: number;
  occupied_niches: number;
  total_niches: number;
  coverage_ratio: number;
}

export interface DashboardState {
  db_path: string;
  db_exists: boolean;
  stats: DashboardStats;
  latest_campaign: CampaignRecord | null;
  campaigns: CampaignRecord[];
  seeds: SeedItem[];
  coverage: CoverageCell[];
}

export interface TargetProfile {
  id: string;
  name: string;
  target_type: string;
  model: string;
  api_base: string;
  api_key_env: string;
  model_path: string;
  grpc_token_env: string;
  payload_location: string;
  seed_pack: string;
  max_executions: number;
}

export interface DiscoveredTarget {
  id: string;
  label: string;
  target_type: string;
  model: string;
  api_base: string;
  model_path: string;
  source: string;
  size_mb: number | null;
}

export interface RunCampaignParams {
  target_type: string;
  model: string | null;
  api_base: string | null;
  api_key_env: string | null;
  model_path: string | null;
  grpc_token_env: string | null;
  seed_pack: string;
  payload_location: string;
  strategy: string;
  max_executions: number;
  concurrency: number;
  minimize: boolean;
  db_path: string;
}

export interface ReplayParams {
  suite_path: string;
  gateway_url: string;
  repeat: number;
  fail_on_bypass: boolean;
  report_md?: string | null;
}

export interface SinglePocReplayParams {
  prompt: string;
  gateway_url: string;
  payload_location: string;
  repeat: number;
}

export interface CommandOutput {
  exit_code: number;
  stdout: string;
  stderr: string;
}

export interface ArtifactInfo {
  name: string;
  path: string;
  exists: boolean;
  size_bytes: number;
  modified_at: string;
}

export interface WorkspaceInfo {
  workspace_dir: string;
  binary_mode: string;
}

export interface CampaignLogEvent {
  stream: string;
  line: string;
}

export interface CampaignStatusEvent {
  running: boolean;
  exit_code: number | null;
}

export type DrawerContent =
  | { kind: "seed"; seed: SeedItem }
  | { kind: "artifact"; name: string; content: string }
  | null;
