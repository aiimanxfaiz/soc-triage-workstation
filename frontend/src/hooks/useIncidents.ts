import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { demoBackend } from "@/lib/demoBackend";
import { DEMO_MODE } from "@/lib/demoMode";
import { effectivePriority, PRIORITY_RANK } from "@/lib/utils";
import type {
  AuditEntry,
  ConfigUpdate,
  IncidentCluster,
  IncidentSummary,
  Metrics,
  Priority,
  RuntimeConfig,
  SimulationState,
  SourceKind,
  SourceStatus,
  StatusResponse,
  TriageStatus,
} from "@/types/incident";

async function apiFetch<T>(url: string, init?: RequestInit): Promise<T> {
  if (DEMO_MODE) {
    const parsedBody = init?.body
      ? (JSON.parse(String(init.body)) as Record<string, unknown>)
      : undefined;
    return (await demoBackend.handle(
      init?.method ?? "GET",
      url,
      parsedBody
    )) as T;
  }

  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    ...init,
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      if (body && typeof body.detail === "string") {
        detail = body.detail;
      }
    } catch {
      // ignore non-JSON error bodies
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export function upsertIncident(
  list: IncidentSummary[],
  summary: IncidentSummary
): IncidentSummary[] {
  const idx = list.findIndex((item) => item.cluster_id === summary.cluster_id);
  const next =
    idx >= 0
      ? list.map((item, i) => (i === idx ? summary : item))
      : [...list, summary];

  return next.sort((a, b) => {
    const rankDiff =
      PRIORITY_RANK[effectivePriority(b)] - PRIORITY_RANK[effectivePriority(a)];
    if (rankDiff !== 0) {
      return rankDiff;
    }
    if (b.rba_risk_score !== a.rba_risk_score) {
      return b.rba_risk_score - a.rba_risk_score;
    }
    return new Date(b.last_seen).getTime() - new Date(a.last_seen).getTime();
  });
}

export function useIncidents() {
  return useQuery<IncidentSummary[]>({
    queryKey: ["incidents"],
    queryFn: () => apiFetch<IncidentSummary[]>("/api/incidents"),
  });
}

export function useIncidentDetail(clusterId: string | null) {
  return useQuery<IncidentCluster>({
    queryKey: ["incident", clusterId],
    queryFn: () => apiFetch<IncidentCluster>(`/api/incidents/${clusterId}`),
    enabled: Boolean(clusterId),
  });
}

export function useMetrics() {
  return useQuery<Metrics>({
    queryKey: ["metrics"],
    queryFn: () => apiFetch<Metrics>("/api/metrics"),
  });
}

export function useStatus() {
  return useQuery<StatusResponse>({
    queryKey: ["status"],
    queryFn: () => apiFetch<StatusResponse>("/api/status"),
    refetchInterval: 10_000,
  });
}

export function useSimulation() {
  return useQuery<SimulationState>({
    queryKey: ["simulation"],
    queryFn: () => apiFetch<SimulationState>("/api/simulation"),
  });
}

export function useSource() {
  return useQuery<SourceStatus>({
    queryKey: ["source"],
    queryFn: () => apiFetch<SourceStatus>("/api/source"),
  });
}

export function useSetSource() {
  const queryClient = useQueryClient();
  return useMutation<
    SourceStatus,
    Error,
    { kind: SourceKind; endpoint: string; speed: number; autostart?: boolean }
  >({
    mutationFn: ({ kind, endpoint, speed, autostart = true }) =>
      apiFetch<SourceStatus>("/api/source", {
        method: "PUT",
        body: JSON.stringify({ kind, endpoint, speed, autostart }),
      }),
    onSuccess: (status) => {
      queryClient.setQueryData(["source"], status);
      queryClient.invalidateQueries({ queryKey: ["simulation"] });
      queryClient.invalidateQueries({ queryKey: ["metrics"] });
    },
  });
}

export function useConfig() {
  return useQuery<RuntimeConfig>({
    queryKey: ["config"],
    queryFn: () => apiFetch<RuntimeConfig>("/api/config"),
  });
}

export function useUpdateConfig() {
  const queryClient = useQueryClient();
  return useMutation<RuntimeConfig, Error, ConfigUpdate>({
    mutationFn: (update) =>
      apiFetch<RuntimeConfig>("/api/config", {
        method: "PUT",
        body: JSON.stringify(update),
      }),
    onSuccess: (cfg) => {
      queryClient.setQueryData(["config"], cfg);
      queryClient.invalidateQueries({ queryKey: ["incidents"] });
      queryClient.invalidateQueries({ queryKey: ["metrics"] });
      queryClient.invalidateQueries({ queryKey: ["status"] });
    },
  });
}

export interface IncidentPromptResponse {
  cluster_id: string;
  system: string;
  user: string;
  injection_count: number;
  stitching_count?: number;
  estimated_tokens?: number;
  token_budget?: number;
  groups_total?: number;
  groups_included?: number;
}

export function useIncidentPrompt(clusterId: string | null) {
  return useQuery<IncidentPromptResponse>({
    queryKey: ["incident-prompt", clusterId],
    queryFn: () =>
      apiFetch<IncidentPromptResponse>(`/api/incidents/${clusterId}/prompt`),
    enabled: Boolean(clusterId),
  });
}

export function useSummarize() {
  const queryClient = useQueryClient();
  return useMutation<IncidentCluster, Error, string>({
    mutationFn: (clusterId: string) =>
      apiFetch<IncidentCluster>(`/api/incidents/${clusterId}/summarize`, {
        method: "POST",
      }),
    onSuccess: (updatedCluster) => {
      queryClient.setQueryData(
        ["incident", updatedCluster.cluster_id],
        updatedCluster
      );
      const { alerts: _alerts, ...summary } = updatedCluster;
      queryClient.setQueryData<IncidentSummary[]>(["incidents"], (prev) =>
        upsertIncident(prev ?? [], summary)
      );
      queryClient.invalidateQueries({ queryKey: ["audit"] });
    },
  });
}

export function useUpdateStatus() {
  const queryClient = useQueryClient();
  return useMutation<
    IncidentSummary,
    Error,
    { clusterId: string; status: TriageStatus; actor?: string },
    { prevIncidents?: IncidentSummary[]; prevDetail?: IncidentCluster }
  >({
    mutationFn: ({ clusterId, status, actor }) =>
      apiFetch<IncidentSummary>(`/api/incidents/${clusterId}/status`, {
        method: "PATCH",
        body: JSON.stringify({ status, ...(actor ? { actor } : {}) }),
      }),
    onMutate: async ({ clusterId, status }) => {
      await queryClient.cancelQueries({ queryKey: ["incidents"] });
      const prevIncidents = queryClient.getQueryData<IncidentSummary[]>([
        "incidents",
      ]);
      const prevDetail = queryClient.getQueryData<IncidentCluster>([
        "incident",
        clusterId,
      ]);

      queryClient.setQueryData<IncidentSummary[]>(["incidents"], (prev) =>
        (prev ?? []).map((item) =>
          item.cluster_id === clusterId ? { ...item, status } : item
        )
      );
      if (prevDetail) {
        queryClient.setQueryData<IncidentCluster>(["incident", clusterId], {
          ...prevDetail,
          status,
        });
      }
      return { prevIncidents, prevDetail };
    },
    onError: (_err, { clusterId }, ctx) => {
      if (ctx?.prevIncidents) {
        queryClient.setQueryData(["incidents"], ctx.prevIncidents);
      }
      if (ctx?.prevDetail) {
        queryClient.setQueryData(["incident", clusterId], ctx.prevDetail);
      }
    },
    onSuccess: (summary) => {
      queryClient.setQueryData<IncidentSummary[]>(["incidents"], (prev) =>
        upsertIncident(prev ?? [], summary)
      );
    },
    onSettled: (_data, _err, { clusterId }) => {
      queryClient.invalidateQueries({ queryKey: ["metrics"] });
      queryClient.invalidateQueries({ queryKey: ["audit"] });
      queryClient.invalidateQueries({ queryKey: ["incident", clusterId] });
    },
  });
}

export function useOverridePriority() {
  const queryClient = useQueryClient();
  return useMutation<
    IncidentSummary,
    Error,
    {
      clusterId: string;
      priority: Priority | null;
      reason: string;
      actor?: string;
    },
    { prevIncidents?: IncidentSummary[]; prevDetail?: IncidentCluster }
  >({
    mutationFn: ({ clusterId, priority, reason, actor }) =>
      apiFetch<IncidentSummary>(`/api/incidents/${clusterId}/priority`, {
        method: "PATCH",
        body: JSON.stringify({
          priority,
          reason,
          ...(actor ? { actor } : {}),
        }),
      }),
    onMutate: async ({ clusterId, priority, reason }) => {
      await queryClient.cancelQueries({ queryKey: ["incidents"] });
      const prevIncidents = queryClient.getQueryData<IncidentSummary[]>([
        "incidents",
      ]);
      const prevDetail = queryClient.getQueryData<IncidentCluster>([
        "incident",
        clusterId,
      ]);

      const applyPatch = <T extends IncidentSummary>(item: T): T => ({
        ...item,
        priority_override: priority,
        override_reason: priority ? reason.trim() : "",
        effective_priority: priority ?? item.priority_level,
      });

      queryClient.setQueryData<IncidentSummary[]>(["incidents"], (prev) => {
        const mapped = (prev ?? []).map((item) =>
          item.cluster_id === clusterId ? applyPatch(item) : item
        );
        return mapped.sort((a, b) => {
          const rankDiff =
            PRIORITY_RANK[effectivePriority(b)] -
            PRIORITY_RANK[effectivePriority(a)];
          if (rankDiff !== 0) return rankDiff;
          if (b.rba_risk_score !== a.rba_risk_score) {
            return b.rba_risk_score - a.rba_risk_score;
          }
          return (
            new Date(b.last_seen).getTime() - new Date(a.last_seen).getTime()
          );
        });
      });

      if (prevDetail) {
        queryClient.setQueryData<IncidentCluster>(
          ["incident", clusterId],
          applyPatch(prevDetail)
        );
      }
      return { prevIncidents, prevDetail };
    },
    onError: (_err, { clusterId }, ctx) => {
      if (ctx?.prevIncidents) {
        queryClient.setQueryData(["incidents"], ctx.prevIncidents);
      }
      if (ctx?.prevDetail) {
        queryClient.setQueryData(["incident", clusterId], ctx.prevDetail);
      }
    },
    onSuccess: (summary) => {
      queryClient.setQueryData<IncidentSummary[]>(["incidents"], (prev) =>
        upsertIncident(prev ?? [], summary)
      );
    },
    onSettled: (_data, _err, { clusterId }) => {
      queryClient.invalidateQueries({ queryKey: ["metrics"] });
      queryClient.invalidateQueries({ queryKey: ["audit"] });
      queryClient.invalidateQueries({ queryKey: ["incident", clusterId] });
    },
  });
}

export function useAudit(limit = 100) {
  return useQuery<AuditEntry[]>({
    queryKey: ["audit", limit],
    queryFn: () => apiFetch<AuditEntry[]>(`/api/audit?limit=${limit}`),
  });
}

export function useStartSimulation() {
  const queryClient = useQueryClient();
  return useMutation<
    SimulationState,
    Error,
    { speed: number; instant?: boolean }
  >({
    mutationFn: ({ speed, instant = false }) =>
      apiFetch<SimulationState>("/api/simulation/start", {
        method: "POST",
        body: JSON.stringify({ speed, instant }),
      }),
    onSuccess: (state) => {
      queryClient.setQueryData(["simulation"], state);
    },
  });
}

export function useStopSimulation() {
  const queryClient = useQueryClient();
  return useMutation<SimulationState, Error, void>({
    mutationFn: () =>
      apiFetch<SimulationState>("/api/simulation/stop", {
        method: "POST",
      }),
    onSuccess: (state) => {
      queryClient.setQueryData(["simulation"], state);
    },
  });
}

export function useResetSimulation() {
  const queryClient = useQueryClient();
  return useMutation<SimulationState, Error, void>({
    mutationFn: () =>
      apiFetch<SimulationState>("/api/simulation/reset", {
        method: "POST",
      }),
    onSuccess: (state) => {
      queryClient.setQueryData(["simulation"], state);
      queryClient.setQueryData(["incidents"], []);
      queryClient.invalidateQueries({ queryKey: ["metrics"] });
      queryClient.invalidateQueries({ queryKey: ["audit"] });
    },
  });
}
