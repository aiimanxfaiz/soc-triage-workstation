import { PRIORITY_RANK } from "@/lib/utils";
import type {
  AuditEntry,
  ConfigUpdate,
  IncidentCluster,
  IncidentSummary,
  LLMTriageResponse,
  Metrics,
  NormalizedAlert,
  Priority,
  RBAWeights,
  RuntimeConfig,
  SimulationState,
  SourceKind,
  SourceStatus,
  StatusResponse,
  TriageStatus,
  WSFrame,
} from "@/types/incident";
import type { IncidentPromptResponse } from "@/hooks/useIncidents";

interface SnapshotClusterEntry {
  detail: IncidentCluster;
  prompt: IncidentPromptResponse;
  triage_result: LLMTriageResponse;
  triage_audit: AuditEntry;
}

interface DemoSnapshot {
  generated_at: string;
  dataset: string;
  config: RuntimeConfig;
  source: SourceStatus;
  status: StatusResponse;
  metrics: Metrics;
  simulation: SimulationState;
  incidents: IncidentSummary[];
  frames: WSFrame[];
  clusters: Record<string, SnapshotClusterEntry>;
}

const HIGH_IMPACT_TACTICS = new Set([
  "Credential Access",
  "Execution",
  "Privilege Escalation",
]);

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

function computeRba(
  maxLevel: number,
  count: number,
  variety: number,
  tactics: string[],
  weights: RBAWeights
): number {
  const hasHighImpact = tactics.some((t) => HIGH_IMPACT_TACTICS.has(t));
  const tacticBoost = hasHighImpact ? weights.w_tactic : 0;
  const score =
    weights.w_level * maxLevel +
    weights.w_count * Math.log(1 + count) +
    weights.w_variety * variety +
    tacticBoost;
  return Math.round(score * 100) / 100;
}

function priorityFromScore(score: number): Priority {
  if (score >= 25.0) return "Critical";
  if (score >= 16.0) return "High";
  if (score >= 9.0) return "Medium";
  return "Low";
}

function sortIncidents(list: IncidentSummary[]): IncidentSummary[] {
  return [...list].sort((a, b) => {
    const rankDiff =
      PRIORITY_RANK[b.effective_priority] -
      PRIORITY_RANK[a.effective_priority];
    if (rankDiff !== 0) return rankDiff;
    if (b.rba_risk_score !== a.rba_risk_score) {
      return b.rba_risk_score - a.rba_risk_score;
    }
    return new Date(b.last_seen).getTime() - new Date(a.last_seen).getTime();
  });
}

class DemoBackend {
  private snapshotPromise: Promise<DemoSnapshot> | null = null;
  private initialized = false;

  private snapshot: DemoSnapshot | null = null;
  private clustersById = new Map<string, IncidentSummary>();
  private alertsByCluster = new Map<string, NormalizedAlert[]>();
  private auditByCluster = new Map<string, AuditEntry[]>();
  private auditEntries: AuditEntry[] = [];
  private config: RuntimeConfig | null = null;
  private source: SourceStatus | null = null;
  private statusBase: StatusResponse | null = null;
  private simulation: SimulationState = {
    running: false,
    speed: 1,
    processed: 0,
    total: 0,
    rejected: 0,
    started_at: null,
    completed: false,
  };

  private listeners = new Set<(frame: WSFrame) => void>();
  private replayTimers: number[] = [];
  private replayRunId = 0;

  subscribe(fn: (frame: WSFrame) => void): () => void {
    this.listeners.add(fn);
    return () => {
      this.listeners.delete(fn);
    };
  }

  private emit(frame: WSFrame): void {
    const copy = clone(frame);
    for (const listener of Array.from(this.listeners)) {
      listener(copy);
    }
  }

  private clearReplayTimers(): void {
    this.replayRunId += 1;
    for (const timer of this.replayTimers) {
      window.clearTimeout(timer);
    }
    this.replayTimers = [];
  }

  private async ensureLoaded(): Promise<DemoSnapshot> {
    if (!this.snapshotPromise) {
      const base = import.meta.env.BASE_URL ?? "/";
      const url = `${base.endsWith("/") ? base : `${base}/`}demo/snapshot.json`;
      this.snapshotPromise = fetch(url).then(async (res) => {
        if (!res.ok) {
          throw new Error(`Failed to load demo snapshot (HTTP ${res.status})`);
        }
        return (await res.json()) as DemoSnapshot;
      });
    }
    const snap = await this.snapshotPromise;
    if (!this.initialized) {
      this.snapshot = snap;
      this.config = clone(snap.config);
      this.source = clone(snap.source);
      this.statusBase = clone(snap.status);
      this.simulation = {
        ...clone(snap.simulation),
        running: false,
        completed: true,
      };
      this.clustersById.clear();
      this.alertsByCluster.clear();
      this.auditByCluster.clear();
      this.auditEntries = [];

      for (const summary of snap.incidents) {
        const cleanSummary: IncidentSummary = {
          ...clone(summary),
          triage_result: null,
          triage_stale: false,
        };
        this.clustersById.set(summary.cluster_id, cleanSummary);
        const detail = snap.clusters[summary.cluster_id]?.detail;
        const sortedAlerts = clone(detail?.alerts ?? []).sort(
          (a, b) =>
            new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
        );
        this.alertsByCluster.set(summary.cluster_id, sortedAlerts);
      }
      this.initialized = true;
    }
    return snap;
  }

  private rescoreCluster(summary: IncidentSummary): void {
    if (!this.config) return;
    const score = computeRba(
      summary.max_rule_level,
      summary.alert_count,
      summary.rule_variety,
      summary.mitre_tactics,
      this.config.rba_weights
    );
    summary.rba_risk_score = score;
    summary.priority_level = priorityFromScore(score);
    summary.effective_priority =
      summary.priority_override ?? summary.priority_level;
  }

  private computeMetrics(): Metrics {
    const clusters = Array.from(this.clustersById.values());
    const total_clusters = clusters.length;
    const active_incidents = clusters.filter(
      (c) => c.status !== "Closed"
    ).length;
    const critical_incidents = clusters.filter(
      (c) => c.effective_priority === "Critical" && c.status !== "Closed"
    ).length;
    const ingested = clusters.reduce((acc, c) => acc + c.alert_count, 0);
    const qrr_percent =
      ingested > 0
        ? Math.max(
            Math.round((1.0 - total_clusters / ingested) * 100.0 * 10) / 10,
            0.0
          )
        : 0.0;
    const by_priority: Record<string, number> = {
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
    };
    for (const c of clusters) {
      by_priority[c.effective_priority] =
        (by_priority[c.effective_priority] ?? 0) + 1;
    }
    return {
      total_ingested_alerts: ingested,
      total_clusters,
      active_incidents,
      qrr_percent,
      critical_incidents,
      by_priority,
    };
  }

  private recordAudit(
    clusterId: string,
    actor: string,
    action: AuditEntry["action"],
    from_value: string,
    to_value: string,
    reason = ""
  ): void {
    const entry: AuditEntry = {
      timestamp: new Date().toISOString(),
      cluster_id: clusterId,
      actor,
      action,
      from_value,
      to_value,
      reason,
    };
    const list = this.auditByCluster.get(clusterId) ?? [];
    list.push(entry);
    this.auditByCluster.set(clusterId, list);
    this.auditEntries.push(entry);
    if (this.auditEntries.length > 500) {
      this.auditEntries = this.auditEntries.slice(-500);
    }
  }

  private buildDetail(clusterId: string): IncidentCluster {
    const snap = this.snapshot;
    const current = this.clustersById.get(clusterId);
    const entry = snap?.clusters[clusterId];
    if (!current || !entry) {
      throw new Error(`Incident cluster '${clusterId}' not found`);
    }
    const alerts = (this.alertsByCluster.get(clusterId) ?? []).slice(
      0,
      current.alert_count
    );
    return {
      ...clone(entry.detail),
      ...clone(current),
      alerts: clone(alerts),
      audit_log: clone(this.auditByCluster.get(clusterId) ?? []),
      triage_result: current.triage_result
        ? clone(current.triage_result)
        : null,
    };
  }

  private startReplay(speedRaw: unknown): SimulationState {
    if (!this.snapshot) {
      throw new Error("Demo snapshot not loaded");
    }
    this.clearReplayTimers();
    const runId = this.replayRunId;
    const speed =
      typeof speedRaw === "number" && Number.isFinite(speedRaw) && speedRaw > 0
        ? Math.min(100, speedRaw)
        : 1;

    this.clustersById.clear();
    this.auditByCluster.clear();
    this.auditEntries = [];

    const frames = this.snapshot.frames;
    const startedAt = new Date().toISOString();

    const snapFrame = clone(frames[0]);
    if (snapFrame.type === "SNAPSHOT") {
      snapFrame.payload.simulation = {
        ...snapFrame.payload.simulation,
        running: true,
        speed,
        started_at: startedAt,
        completed: false,
      };
      this.simulation = clone(snapFrame.payload.simulation);
      this.emit(snapFrame);
    }

    const middle = frames.slice(1, -1);
    const totalTriples = Math.floor(middle.length / 3);
    const intervalMs = Math.max(15, Math.round(1000 / speed));

    for (let step = 0; step < totalTriples; step++) {
      const incFrame = middle[step * 3];
      const simFrame = middle[step * 3 + 2];

      const timer = window.setTimeout(() => {
        if (this.replayRunId !== runId) return;

        if (
          incFrame &&
          (incFrame.type === "INCIDENT_NEW" ||
            incFrame.type === "INCIDENT_UPDATED")
        ) {
          const summary = clone(incFrame.payload);
          this.rescoreCluster(summary);
          this.clustersById.set(summary.cluster_id, summary);
          this.emit({ type: incFrame.type, payload: clone(summary) });
        }

        this.emit({ type: "METRICS_UPDATED", payload: this.computeMetrics() });

        if (simFrame && simFrame.type === "SIMULATION_STATUS") {
          this.simulation = {
            ...clone(simFrame.payload),
            running: true,
            speed,
            started_at: startedAt,
            completed: false,
          };
          this.emit({
            type: "SIMULATION_STATUS",
            payload: clone(this.simulation),
          });
        }

        if (step === totalTriples - 1) {
          this.simulation = {
            ...this.simulation,
            running: false,
            speed,
            started_at: startedAt,
            completed: true,
          };
          this.emit({
            type: "SIMULATION_STATUS",
            payload: clone(this.simulation),
          });
        }
      }, (step + 1) * intervalMs);

      this.replayTimers.push(timer);
    }

    return clone(this.simulation);
  }

  async handle(
    methodRaw: string,
    urlRaw: string,
    body?: Record<string, unknown>
  ): Promise<unknown> {
    const snap = await this.ensureLoaded();
    const method = methodRaw.toUpperCase();
    const parsedUrl = new URL(urlRaw, "https://demo.local");
    const path = parsedUrl.pathname;

    if (method === "GET" && path === "/api/incidents") {
      return sortIncidents(
        Array.from(this.clustersById.values()).map((c) => clone(c))
      );
    }

    const detailMatch = path.match(/^\/api\/incidents\/([^/]+)$/);
    if (method === "GET" && detailMatch) {
      const cid = decodeURIComponent(detailMatch[1]);
      return this.buildDetail(cid);
    }

    const promptMatch = path.match(/^\/api\/incidents\/([^/]+)\/prompt$/);
    if (method === "GET" && promptMatch) {
      const cid = decodeURIComponent(promptMatch[1]);
      const entry = snap.clusters[cid];
      if (!entry) {
        throw new Error(`Incident cluster '${cid}' not found`);
      }
      return clone(entry.prompt);
    }

    const summarizeMatch = path.match(
      /^\/api\/incidents\/([^/]+)\/summarize$/
    );
    if (method === "POST" && summarizeMatch) {
      const cid = decodeURIComponent(summarizeMatch[1]);
      const current = this.clustersById.get(cid);
      const entry = snap.clusters[cid];
      if (!current || !entry) {
        throw new Error(`Incident cluster '${cid}' not found`);
      }
      await delay(800);
      const nowIso = new Date().toISOString();
      current.triage_result = {
        ...clone(entry.triage_result),
        generated_at: nowIso,
      };
      current.triage_stale = false;
      current.updated_at = nowIso;

      const auditCopy = clone(entry.triage_audit);
      auditCopy.timestamp = nowIso;
      const clusterAudit = this.auditByCluster.get(cid) ?? [];
      clusterAudit.push(auditCopy);
      this.auditByCluster.set(cid, clusterAudit);
      this.auditEntries.push(auditCopy);

      this.emit({ type: "INCIDENT_UPDATED", payload: clone(current) });
      return this.buildDetail(cid);
    }

    const statusMatch = path.match(/^\/api\/incidents\/([^/]+)\/status$/);
    if (method === "PATCH" && statusMatch) {
      const cid = decodeURIComponent(statusMatch[1]);
      const current = this.clustersById.get(cid);
      if (!current) {
        throw new Error(`Incident cluster '${cid}' not found`);
      }
      const nextStatus = body?.status as TriageStatus | undefined;
      if (
        nextStatus !== "New" &&
        nextStatus !== "Under Review" &&
        nextStatus !== "Escalated" &&
        nextStatus !== "Closed"
      ) {
        throw new Error(`Invalid status '${String(nextStatus)}'`);
      }
      const actor =
        typeof body?.actor === "string" && body.actor.trim()
          ? body.actor.trim()
          : "Tier-2 SOC Analyst";
      const prevStatus = current.status;
      current.status = nextStatus;
      current.updated_at = new Date().toISOString();
      if (prevStatus !== nextStatus) {
        this.recordAudit(cid, actor, "status_change", prevStatus, nextStatus);
      }
      const summary = clone(current);
      this.emit({ type: "INCIDENT_UPDATED", payload: clone(summary) });
      this.emit({ type: "METRICS_UPDATED", payload: this.computeMetrics() });
      return summary;
    }

    const priorityMatch = path.match(/^\/api\/incidents\/([^/]+)\/priority$/);
    if (method === "PATCH" && priorityMatch) {
      const cid = decodeURIComponent(priorityMatch[1]);
      const current = this.clustersById.get(cid);
      if (!current) {
        throw new Error(`Incident cluster '${cid}' not found`);
      }
      const nextPriority = (body?.priority ?? null) as Priority | null;
      const reason =
        typeof body?.reason === "string" ? body.reason.trim() : "";
      const actor =
        typeof body?.actor === "string" && body.actor.trim()
          ? body.actor.trim()
          : "Tier-2 SOC Analyst";
      const prevEffective = current.effective_priority;

      if (nextPriority === null) {
        const hadOverride = current.priority_override !== null;
        current.priority_override = null;
        current.override_reason = "";
        current.effective_priority = current.priority_level;
        if (hadOverride) {
          this.recordAudit(
            cid,
            actor,
            "priority_override_cleared",
            prevEffective,
            current.effective_priority,
            reason
          );
        }
      } else {
        current.priority_override = nextPriority;
        current.override_reason = reason;
        current.effective_priority = nextPriority;
        this.recordAudit(
          cid,
          actor,
          "priority_override",
          prevEffective,
          nextPriority,
          reason
        );
      }
      current.updated_at = new Date().toISOString();
      const summary = clone(current);
      this.emit({ type: "INCIDENT_UPDATED", payload: clone(summary) });
      this.emit({ type: "METRICS_UPDATED", payload: this.computeMetrics() });
      return summary;
    }

    if (method === "GET" && path === "/api/audit") {
      const rawLimit = Number(parsedUrl.searchParams.get("limit") ?? "100");
      const limit = Number.isFinite(rawLimit)
        ? Math.max(1, Math.min(Math.round(rawLimit), 500))
        : 100;
      return clone(this.auditEntries.slice(-limit).reverse());
    }

    if (method === "GET" && path === "/api/metrics") {
      return this.computeMetrics();
    }

    if (method === "GET" && path === "/api/status") {
      const cfg = this.config ?? snap.config;
      const base = this.statusBase ?? snap.status;
      return {
        ...clone(base),
        provider: cfg.llm_provider,
        model: cfg.llm_model,
        simulation: clone(this.simulation),
        ws_clients: 1,
        window_minutes: cfg.window_minutes,
        source: clone(this.source ?? snap.source),
      };
    }

    if (method === "GET" && path === "/api/config") {
      return clone(this.config ?? snap.config);
    }

    if (method === "PUT" && path === "/api/config") {
      const update = (body ?? {}) as ConfigUpdate;
      if (
        update.llm_provider !== undefined &&
        update.llm_provider !== "mock"
      ) {
        throw new Error(
          "Live LLM providers need the FastAPI backend. This GitHub Pages demo runs the deterministic mock engine only."
        );
      }
      const cfg = this.config!;
      if (typeof update.window_minutes === "number") {
        cfg.window_minutes = Math.max(
          5,
          Math.min(30, Math.round(update.window_minutes))
        );
      }
      if (typeof update.pivot_dst_ip === "boolean") {
        cfg.pivot_dst_ip = update.pivot_dst_ip;
      }
      if (update.rba_weights) {
        cfg.rba_weights = clone(update.rba_weights);
        for (const summary of this.clustersById.values()) {
          this.rescoreCluster(summary);
          this.emit({ type: "INCIDENT_UPDATED", payload: clone(summary) });
        }
        this.emit({ type: "METRICS_UPDATED", payload: this.computeMetrics() });
      }
      if (typeof update.llm_model === "string" && update.llm_model.trim()) {
        cfg.llm_model = update.llm_model.trim();
      }
      return clone(cfg);
    }

    if (method === "GET" && path === "/api/source") {
      return clone(this.source ?? snap.source);
    }

    if (method === "PUT" && path === "/api/source") {
      const kind = body?.kind as SourceKind | undefined;
      if (kind !== "mock") {
        throw new Error(
          "Live Wazuh sources need the FastAPI backend. This GitHub Pages demo replays the bundled mock dataset only."
        );
      }
      this.source = {
        ...clone(snap.source),
        kind: "mock",
        endpoint:
          typeof body?.endpoint === "string" && body.endpoint.trim()
            ? body.endpoint.trim()
            : snap.source.endpoint,
      };
      this.startReplay(body?.speed ?? 5);
      this.emit({ type: "SOURCE_UPDATED", payload: clone(this.source) });
      return clone(this.source);
    }

    if (method === "GET" && path === "/api/simulation") {
      return clone(this.simulation);
    }

    if (method === "POST" && path === "/api/simulation/start") {
      return this.startReplay(body?.speed ?? 1);
    }

    if (method === "POST" && path === "/api/simulation/stop") {
      this.clearReplayTimers();
      this.simulation = { ...this.simulation, running: false };
      this.emit({
        type: "SIMULATION_STATUS",
        payload: clone(this.simulation),
      });
      return clone(this.simulation);
    }

    if (method === "POST" && path === "/api/simulation/reset") {
      this.clearReplayTimers();
      this.clustersById.clear();
      this.auditByCluster.clear();
      this.auditEntries = [];
      this.simulation = {
        running: false,
        speed: 1,
        processed: 0,
        total: 0,
        rejected: 0,
        started_at: null,
        completed: false,
      };
      this.emit({
        type: "SNAPSHOT",
        payload: {
          incidents: [],
          metrics: this.computeMetrics(),
          simulation: clone(this.simulation),
        },
      });
      return clone(this.simulation);
    }

    throw new Error(`Unsupported demo route: ${method} ${path}`);
  }
}

export const demoBackend = new DemoBackend();
