import { motion } from "framer-motion";
import {
  Activity,
  ArrowUpRight,
  Bot,
  Crosshair,
  Play,
  Radar,
  Server,
  ShieldAlert,
  ShieldCheck,
  Timer,
} from "lucide-react";
import { AnimatedNumber } from "@/components/AnimatedNumber";
import { IconSpinnerSwap, PanelSpinner } from "@/components/ui/Spinner";
import { useAudit } from "@/hooks/useIncidents";
import {
  EASE_OUT_EXPO,
  STAGGER_CONTAINER,
  STAGGER_ITEM,
  triggerRipple,
} from "@/lib/motion";
import {
  cn,
  effectivePriority,
  formatRelative,
  PRIORITY_RANK,
  PRIORITY_TEXT,
} from "@/lib/utils";
import type {
  AuditEntry,
  IncidentSummary,
  Metrics,
  Priority,
  RuntimeConfig,
  SimulationState,
  SourceStatus,
  StatusResponse,
} from "@/types/incident";

interface OverviewViewProps {
  incidents: IncidentSummary[];
  metrics?: Metrics;
  status?: StatusResponse;
  sourceStatus?: SourceStatus;
  config?: RuntimeConfig;
  simulation?: SimulationState;
  connected: boolean;
  isLoading: boolean;
  isError: boolean;
  errorMessage?: string;
  isStarting: boolean;
  onRetry: () => void;
  onStartReplay: () => void;
  onSelectIncident: (clusterId: string) => void;
  nowMs: number;
}

const PRIORITIES: Priority[] = ["Critical", "High", "Medium", "Low"];

// Muted severity palette: low-glare marks that still separate cleanly on dark.
const PRIORITY_BAR: Record<Priority, string> = {
  Critical: "bg-red-500/80",
  High: "bg-orange-400/70",
  Medium: "bg-zinc-400/70",
  Low: "bg-zinc-600/60",
};

const PRIORITY_DOT: Record<Priority, string> = {
  Critical: "bg-red-500/80",
  High: "bg-orange-400/70",
  Medium: "bg-zinc-400/70",
  Low: "bg-zinc-600/60",
};

const KPI_TONE = {
  neutral: "text-zinc-100",
  critical: "text-red-400",
  guarded: "text-orange-300",
  tactics: "text-amber-300",
} as const;

const ACTION_LABEL: Record<AuditEntry["action"], string> = {
  ai_triage: "AI Triage",
  status_change: "Status",
  priority_override: "Priority",
  priority_override_cleared: "Priority Cleared",
};

const ACTION_STYLE: Record<AuditEntry["action"], string> = {
  ai_triage: "border-orange-500/30 bg-orange-500/15 text-orange-300",
  status_change: "border-zinc-700 bg-zinc-800 text-zinc-300",
  priority_override: "border-amber-500/30 bg-amber-500/15 text-amber-300",
  priority_override_cleared: "border-blue-500/30 bg-blue-500/15 text-blue-300",
};

function KpiCard({
  label,
  value,
  sub,
  icon: Icon,
  tone,
  formatLocale = false,
}: {
  label: string;
  value: number;
  sub: string;
  icon: typeof Activity;
  tone: keyof typeof KPI_TONE;
  formatLocale?: boolean;
}) {
  return (
    <motion.div
      variants={STAGGER_ITEM}
      className="glass-panel glass-panel-interactive min-w-0 rounded-xl p-5 hover:-translate-y-[1px]"
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-zinc-300">{label}</span>
        <Icon className="h-4 w-4 shrink-0 text-zinc-500" aria-hidden="true" />
      </div>
      <div
        className={cn(
          "mt-3 text-3xl font-semibold leading-none tracking-tight",
          KPI_TONE[tone]
        )}
      >
        <AnimatedNumber value={value} formatLocale={formatLocale} />
      </div>
      <p
        className="mt-2 truncate text-[11px] font-medium text-zinc-400"
        title={sub}
      >
        {sub}
      </p>
    </motion.div>
  );
}

function StatusCell({
  label,
  value,
  detail,
  icon: Icon,
  live,
}: {
  label: string;
  value: string;
  detail: string;
  icon: typeof Activity;
  live?: boolean;
}) {
  return (
    <motion.div variants={STAGGER_ITEM} className="min-w-0">
      <p className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-zinc-400">
        <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        {label}
      </p>
      <p className="mt-1.5 flex min-w-0 items-center gap-2 text-sm font-semibold text-zinc-100">
        {live !== undefined && (
          <span
            className={cn(
              "h-2 w-2 shrink-0 rounded-full",
              live ? "bg-emerald-400" : "bg-red-400"
            )}
            aria-hidden="true"
          />
        )}
        <span className="truncate" title={value}>
          {value}
        </span>
      </p>
      <p className="mt-0.5 truncate text-[11px] text-zinc-400" title={detail}>
        {detail}
      </p>
    </motion.div>
  );
}

/**
 * Default landing workspace: live source/window status, KPI posture, RBA breakdown,
 * top-priority clusters, and a compact guardrail/triage activity strip.
 */
export function OverviewView({
  incidents,
  metrics,
  status,
  sourceStatus,
  config,
  simulation,
  connected,
  isLoading,
  isError,
  errorMessage,
  isStarting,
  onRetry,
  onStartReplay,
  onSelectIncident,
  nowMs,
}: OverviewViewProps) {
  const auditQuery = useAudit(10);

  if (isError && incidents.length === 0) {
    return (
      <div className="glass-panel rounded-xl p-8 text-center">
        <h1 className="text-lg font-semibold tracking-tight text-zinc-100">
          Overview unavailable
        </h1>
        <p className="mx-auto mt-1 max-w-md text-sm text-zinc-400">
          {errorMessage ?? "Could not load SOC telemetry."}
        </p>
        <button
          type="button"
          onClick={(e) => {
            triggerRipple(e);
            onRetry();
          }}
          className="press-physics mt-4 inline-flex min-h-[38px] items-center justify-center rounded-md border border-zinc-700 bg-zinc-900 px-4 text-sm font-medium text-zinc-200 hover:bg-zinc-800"
        >
          Retry
        </button>
      </div>
    );
  }

  if (isLoading && incidents.length === 0) {
    return <PanelSpinner className="min-h-[60vh]" label="Loading overview" />;
  }

  const activeIncidents = incidents.filter((inc) => inc.status !== "Closed");
  const activeClusters = metrics?.active_incidents ?? activeIncidents.length;

  const critical = activeIncidents.filter(
    (inc) => effectivePriority(inc) === "Critical"
  ).length;
  const high = activeIncidents.filter(
    (inc) => effectivePriority(inc) === "High"
  ).length;

  const guardedBriefs = incidents.filter((inc) => inc.triage_result).length;
  const guardrailAltered = incidents.filter(
    (inc) =>
      inc.triage_result?.is_guardrail_altered ||
      (inc.triage_result?.guardrail_notes?.length ?? 0) > 0
  ).length;

  const tactics = new Set(
    incidents.flatMap((inc) => inc.mitre_tactics)
  ).size;
  const entities = new Set(incidents.map((inc) => inc.entity_key)).size;

  const byPriority = PRIORITIES.map((priority) => ({
    priority,
    count:
      metrics?.by_priority?.[priority] ??
      incidents.filter((inc) => effectivePriority(inc) === priority).length,
  }));
  const priorityTotal = byPriority.reduce((sum, row) => sum + row.count, 0);

  const topClusters = [...incidents]
    .sort((a, b) => {
      const rank =
        PRIORITY_RANK[effectivePriority(b)] -
        PRIORITY_RANK[effectivePriority(a)];
      if (rank !== 0) return rank;
      if (b.rba_risk_score !== a.rba_risk_score) {
        return b.rba_risk_score - a.rba_risk_score;
      }
      return new Date(b.last_seen).getTime() - new Date(a.last_seen).getTime();
    })
    .slice(0, 5);

  const source = sourceStatus ?? status?.source;
  const windowMinutes =
    config?.window_minutes ?? status?.window_minutes ?? 10;
  const provider = status?.provider ?? "mock";
  const model = status?.model ?? "deterministic-mock-v1";

  const simText = simulation?.running
    ? `Replaying ${simulation.processed}/${simulation.total}`
    : simulation?.completed
      ? `Replay complete (${simulation.processed}/${simulation.total})`
      : "Idle";

  const activity = (auditQuery.data ?? []).slice(0, 6);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold tracking-tight text-zinc-100">
            Overview
          </h1>
          <p className="mt-1 text-xs font-medium text-zinc-400">
            Live SOC posture, RBA queue health, and StateFence guardrail
            activity.
          </p>
        </div>
        <button
          type="button"
          onClick={(e) => {
            triggerRipple(e);
            onStartReplay();
          }}
          disabled={isStarting}
          aria-busy={isStarting ? "true" : undefined}
          className="press-physics inline-flex min-h-[38px] items-center gap-2 rounded-md border border-orange-400/20 bg-gradient-to-b from-orange-500 to-orange-600 px-3.5 py-1.5 text-sm font-medium text-white shadow-lg shadow-orange-900/20 hover:from-orange-400 hover:to-orange-500 disabled:opacity-70"
        >
          <IconSpinnerSwap
            loading={isStarting}
            spinnerClassName="text-white"
            icon={<Play className="h-3.5 w-3.5" aria-hidden="true" />}
          />
          <span>{isStarting ? "Starting replay..." : "Replay Telemetry"}</span>
        </button>
      </div>

      <motion.section
        aria-label="Engine and telemetry status"
        variants={STAGGER_CONTAINER(0.04)}
        initial="initial"
        animate="animate"
        className="glass-panel grid grid-cols-1 gap-4 rounded-xl p-5 sm:grid-cols-2 xl:grid-cols-4"
      >
        <StatusCell
          label="Stream"
          value={source?.label ?? "MOCK"}
          detail={source?.endpoint ?? "deterministic-mock-v1"}
          icon={Server}
          live={connected}
        />
        <StatusCell
          label="Correlation window"
          value={`Δt ${windowMinutes}m`}
          detail="Entity pivot: src_ip + agent"
          icon={Timer}
        />
        <StatusCell
          label="AI engine"
          value={provider.toUpperCase()}
          detail={model}
          icon={Bot}
        />
        <StatusCell
          label="Replay state"
          value={simText}
          detail={
            simulation?.running
              ? "Live telemetry ingest in progress"
              : "Telemetry source ready"
          }
          icon={Activity}
        />
      </motion.section>

      <motion.section
        aria-label="Key posture metrics"
        variants={STAGGER_CONTAINER(0.05)}
        initial="initial"
        animate="animate"
        className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4"
      >
        <KpiCard
          label="Active Clusters"
          value={activeClusters}
          sub={`${metrics?.total_ingested_alerts ?? 0} raw alerts ingested`}
          icon={Radar}
          tone="neutral"
          formatLocale
        />
        <KpiCard
          label="Critical / High"
          value={critical + high}
          sub={`Critical ${critical} · High ${high}`}
          icon={Crosshair}
          tone="critical"
        />
        <KpiCard
          label="StateFence Guarded Briefs"
          value={guardedBriefs}
          sub={`${guardrailAltered} guardrail-altered`}
          icon={ShieldCheck}
          tone="guarded"
        />
        <KpiCard
          label="Observed MITRE Tactics"
          value={tactics}
          sub={`Across ${entities} observed entities`}
          icon={ShieldAlert}
          tone="tactics"
        />
      </motion.section>

      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-12">
        <motion.section
          aria-labelledby="overview-rba-heading"
          variants={STAGGER_CONTAINER(0.05)}
          initial="initial"
          animate="animate"
          className="glass-panel min-w-0 rounded-xl p-5 xl:col-span-4"
        >
          <div className="flex items-baseline justify-between gap-2">
            <h2
              id="overview-rba-heading"
              className="text-base font-medium text-zinc-200"
            >
              RBA Severity Breakdown
            </h2>
            <span className="text-xs tabular-nums text-zinc-400">
              {priorityTotal} clusters
            </span>
          </div>
          <div className="mt-4 space-y-3">
            {byPriority.map((row) => {
              const share = priorityTotal > 0 ? row.count / priorityTotal : 0;
              return (
                <div key={row.priority}>
                  <div className="flex items-center justify-between text-xs">
                    <span
                      className={cn(
                        "flex items-center gap-2",
                        PRIORITY_TEXT[row.priority]
                      )}
                    >
                      <span
                        className={cn(
                          "h-2 w-2 rounded-full",
                          PRIORITY_DOT[row.priority]
                        )}
                        aria-hidden="true"
                      />
                      {row.priority}
                    </span>
                    <span className="tabular-nums text-zinc-400">
                      {row.count}
                    </span>
                  </div>
                  <div
                    className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-zinc-800"
                    role="progressbar"
                    aria-label={`${row.priority} clusters`}
                    aria-valuenow={row.count}
                    aria-valuemin={0}
                    aria-valuemax={Math.max(priorityTotal, 1)}
                  >
                    <motion.div
                      className={cn(
                        "h-full w-full origin-left",
                        PRIORITY_BAR[row.priority]
                      )}
                      initial={{ scaleX: 0 }}
                      animate={{ scaleX: share }}
                      transition={{ duration: 0.45, ease: EASE_OUT_EXPO }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
          <p className="mt-4 text-[11px] leading-relaxed text-zinc-400">
            Computed from effective priority, including analyst overrides.
            Low-scoring clusters stay queued rather than being dropped.
          </p>
        </motion.section>

        <section
          aria-labelledby="overview-top-heading"
          className="min-w-0 xl:col-span-8"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-zinc-800/60 px-5 pb-3">
            <h2
              id="overview-top-heading"
              className="text-base font-medium text-zinc-200"
            >
              Top Priority Clusters
            </h2>
            <span className="text-xs font-medium tabular-nums text-zinc-400">
              {topClusters.length} shown
            </span>
          </div>

          {topClusters.length === 0 ? (
            <div className="px-5 py-12 text-center">
              <p className="text-sm font-medium text-zinc-200">
                No active clusters yet.
              </p>
              <p className="mx-auto mt-1 max-w-sm text-xs leading-relaxed text-zinc-400">
                Replay the bundled Wazuh 4.x telemetry to populate the
                prioritized queue and RBA breakdown.
              </p>
              <button
                type="button"
                onClick={(e) => {
                  triggerRipple(e);
                  onStartReplay();
                }}
                disabled={isStarting}
                className="press-physics mt-4 inline-flex min-h-[36px] items-center gap-2 rounded-md border border-orange-500/30 bg-orange-500/10 px-3 text-xs font-medium text-orange-300 hover:bg-orange-500/20 disabled:opacity-60"
              >
                <IconSpinnerSwap
                  loading={isStarting}
                  size={14}
                  spinnerClassName="text-orange-300"
                  icon={<Play className="h-3.5 w-3.5" aria-hidden="true" />}
                />
                <span>Replay Telemetry</span>
              </button>
            </div>
          ) : (
            <motion.ul
              variants={STAGGER_CONTAINER(0.04)}
              initial="initial"
              animate="animate"
              className="divide-y divide-zinc-800/60"
            >
              {topClusters.map((inc) => {
                const priority = effectivePriority(inc);
                return (
                  <motion.li key={inc.cluster_id} variants={STAGGER_ITEM}>
                    <button
                      type="button"
                      onClick={(e) => {
                        triggerRipple(e);
                        onSelectIncident(inc.cluster_id);
                      }}
                      className="press-physics group flex w-full min-w-0 items-center gap-3 px-5 py-3 text-left hover:bg-zinc-900/60"
                    >
                      <span
                        className={cn(
                          "inline-flex w-[48px] shrink-0 items-center text-[11px]",
                          PRIORITY_TEXT[priority]
                        )}
                      >
                        {priority}
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                          <span className="font-mono text-xs font-semibold text-zinc-100">
                            {inc.cluster_id}
                          </span>
                          <span className="truncate text-xs font-medium text-zinc-300">
                            {inc.entity_key}
                          </span>
                        </span>
                        <span className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-zinc-400">
                          <span>{inc.alert_count} alerts</span>
                          <span aria-hidden="true" className="text-zinc-600">
                            ·
                          </span>
                          <span className="tabular-nums">
                            RBA {inc.rba_risk_score.toFixed(1)}
                          </span>
                          {inc.mitre_tactics.length > 0 && (
                            <>
                              <span
                                aria-hidden="true"
                                className="text-zinc-600"
                              >
                                ·
                              </span>
                              <span className="truncate">
                                {inc.mitre_tactics.slice(0, 2).join(" / ")}
                              </span>
                            </>
                          )}
                        </span>
                      </span>
                      <ArrowUpRight
                        className="h-4 w-4 shrink-0 text-zinc-500 transition-transform duration-200 ease-out group-hover:-translate-y-0.5 group-hover:text-orange-400"
                        aria-hidden="true"
                      />
                    </button>
                  </motion.li>
                );
              })}
            </motion.ul>
          )}
        </section>
      </div>

      <section
        aria-labelledby="overview-activity-heading"
        className="min-w-0"
      >
        <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-zinc-800/60 pb-3">
          <h2
            id="overview-activity-heading"
            className="text-base font-medium text-zinc-200"
          >
            Recent Guardrail &amp; Triage Activity
          </h2>
          <span className="text-xs font-medium text-zinc-400">Newest first</span>
        </div>

        {activity.length === 0 ? (
          <p className="py-3 text-xs leading-relaxed text-zinc-400">
            No triage or guardrail activity yet. Run AI Triage from an incident
            to populate this strip.
          </p>
        ) : (
          <ul className="divide-y divide-zinc-800/60">
            {activity.map((entry, idx) => {
              const inc = incidents.find(
                (item) => item.cluster_id === entry.cluster_id
              );
              const guarded = Boolean(
                inc?.triage_result?.is_guardrail_altered
              );
              return (
                <li
                  key={`${entry.timestamp}-${entry.cluster_id}-${entry.action}-${idx}`}
                  className="flex flex-wrap items-center gap-x-2 gap-y-1 py-2.5 text-xs"
                >
                  <span
                    className={cn(
                      "shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide",
                      ACTION_STYLE[entry.action]
                    )}
                  >
                    {ACTION_LABEL[entry.action]}
                  </span>
                  <span className="font-mono text-zinc-100">
                    {entry.cluster_id}
                  </span>
                  <span className="min-w-0 truncate text-zinc-400">
                    {entry.from_value} → {entry.to_value}
                  </span>
                  {guarded && (
                    <span className="inline-flex shrink-0 items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium text-amber-300">
                      <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                      Guarded
                    </span>
                  )}
                  <span className="ml-auto shrink-0 text-[11px] tabular-nums text-zinc-500">
                    {formatRelative(entry.timestamp, nowMs)}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
