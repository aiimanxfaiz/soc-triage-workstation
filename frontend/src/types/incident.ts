export type Priority = "Critical" | "High" | "Medium" | "Low";
export type AnalystTier = "T1" | "T2";
export type TriageStatus = "New" | "Under Review" | "Escalated" | "Closed";
export type EntityType = "src_ip" | "agent";
export type AuditAction =
  | "status_change"
  | "priority_override"
  | "priority_override_cleared"
  | "ai_triage";

export interface AuditEntry {
  timestamp: string;
  cluster_id: string;
  actor: string;
  action: AuditAction;
  from_value: string;
  to_value: string;
  reason: string;
}

export interface NormalizedAlert {
  alert_id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  src_user?: string;
  agent_id: string;
  agent_name: string;
  rule_id: string;
  rule_level: number;
  rule_description: string;
  decoder_name?: string;
  rule_groups?: string[];
  rule_firedtimes?: number;
  mitre_ids: string[];
  mitre_tactics: string[];
  full_log: string;
  raw_event: Record<string, unknown>;
  ingest_warnings?: string[];
}

export interface LLMTriageResponse {
  incident_title: string;
  severity: Priority;
  executive_summary: string;
  root_cause_analysis: string;
  mitre_tactics: string[];
  cited_alert_ids: string[];
  suggested_response_steps: string[];
  is_guardrail_altered: boolean;
  guardrail_notes: string[];
  provider: string;
  model: string;
  generated_at: string;
}

export interface IncidentSummary {
  cluster_id: string;
  entity_key: string;
  entity_type: EntityType;
  src_ip: string;
  agent_names: string[];
  first_seen: string;
  last_seen: string;
  updated_at: string;
  alert_count: number;
  max_rule_level: number;
  rule_variety: number;
  rba_risk_score: number;
  priority_level: Priority;
  priority_override: Priority | null;
  override_reason: string;
  effective_priority: Priority;
  status: TriageStatus;
  mitre_tactics: string[];
  mitre_ids: string[];
  triage_result: LLMTriageResponse | null;
  triage_stale: boolean;
}

export interface IncidentCluster extends IncidentSummary {
  alerts: NormalizedAlert[];
  audit_log?: AuditEntry[];
}

export interface Metrics {
  total_ingested_alerts: number;
  total_clusters: number;
  active_incidents: number;
  qrr_percent: number;
  critical_incidents: number;
  by_priority: Record<string, number>;
}

export interface SimulationState {
  running: boolean;
  speed: number;
  processed: number;
  total: number;
  rejected: number;
  started_at: string | null;
  completed: boolean;
}

export type SourceKind = "mock" | "file" | "indexer";
export type AIProvider = "mock" | "openai" | "gemini" | "ollama";

export interface RBAWeights {
  w_level: number;
  w_count: number;
  w_variety: number;
  w_tactic: number;
}

export interface RuntimeConfig {
  window_minutes: number;
  rba_weights: RBAWeights;
  pivot_dst_ip: boolean;
  llm_provider: AIProvider;
  llm_model: string;
  api_key_configured: boolean;
}

export interface ConfigUpdate {
  window_minutes?: number;
  rba_weights?: RBAWeights;
  pivot_dst_ip?: boolean;
  llm_provider?: AIProvider;
  llm_model?: string;
  llm_api_key?: string;
}

export interface ManagerInfo {
  version: string;
  name: string;
  auth_ok: boolean;
  error: string | null;
}

export interface SourceStatus {
  kind: SourceKind;
  endpoint: string;
  label: string;
  recorded: boolean;
  follow: boolean;
  last_loaded: number;
  last_rejected: number;
  manager: ManagerInfo | null;
  last_error: string | null;
}

export interface StatusResponse {
  provider: string;
  model: string;
  simulation: SimulationState;
  ws_clients: number;
  window_minutes: number;
  source?: SourceStatus;
}

export type WSFrame =
  | {
      type: "SNAPSHOT";
      payload: {
        incidents: IncidentSummary[];
        metrics: Metrics;
        simulation: SimulationState;
      };
    }
  | { type: "INCIDENT_NEW"; payload: IncidentSummary }
  | { type: "INCIDENT_UPDATED"; payload: IncidentSummary }
  | { type: "METRICS_UPDATED"; payload: Metrics }
  | { type: "SIMULATION_STATUS"; payload: SimulationState }
  | { type: "SOURCE_UPDATED"; payload: SourceStatus }
  | { type: "PONG"; payload: null };
