import { Fragment, useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  ChevronDown,
  FileSearch,
  Monitor,
  Play,
  Server,
  ShieldAlert,
} from "lucide-react";
import { AlertDistributionChart } from "@/components/AlertDistributionChart";
import { AttackSurfaceRadar } from "@/components/AttackSurfaceRadar";
import { EvidenceViewer } from "@/components/EvidenceViewer";
import { MitreExecutionPath } from "@/components/MitreExecutionPath";
import { MitreMatrixView } from "@/components/MitreMatrixView";
import { PriorityOverrideControl } from "@/components/PriorityOverrideControl";
import { RuleTelemetryTable } from "@/components/RuleTelemetryTable";
import { AnimatedSelect } from "@/components/ui/AnimatedSelect";
import { Button } from "@/components/ui/button";
import {
  IconSpinnerSwap,
  InlineSpinnerSlot,
  PanelSpinner,
} from "@/components/ui/Spinner";
import {
  useIncidentDetail,
  useSummarize,
  useUpdateStatus,
} from "@/hooks/useIncidents";
import { useWeightedTransition } from "@/hooks/useWeightedTransition";
import {
  BANNER_VARIANTS,
  EASE_OUT_EXPO,
  PAGE_VARIANTS,
  SPRING_PILL,
  STAGGER_CONTAINER,
  STAGGER_ITEM,
  triggerRipple,
} from "@/lib/motion";
import {
  cn,
  effectivePriority,
  formatRelative,
  formatTime,
  PRIORITY_TEXT,
  STATUS_CLASS,
  STATUS_DOT_COLOR,
} from "@/lib/utils";
import type { AnalystTier, AuditAction, TriageStatus } from "@/types/incident";

interface ThreatAnalysisViewProps {
  clusterId: string | null;
  nowMs: number;
  tier?: AnalystTier;
  onBackToQueue: () => void;
  onStartReplay: () => void;
  onNotify?: (title: string, message: string) => void;
}

type AnalysisTab = "overview" | "brief" | "mitre" | "logs";

const CITATION_SPLIT_RE = /(\[[A-Za-z0-9._:-]+\])/g;
const STATUS_SELECT_OPTIONS = (
  ["New", "Under Review", "Escalated", "Closed"] as TriageStatus[]
).map((st) => ({
  value: st,
  label: st,
  dotClass: STATUS_DOT_COLOR[st],
}));

const ACTIVITY_LABELS: Record<AuditAction, string> = {
  status_change: "Status Change",
  priority_override: "Priority Override",
  priority_override_cleared: "Override Cleared",
  ai_triage: "AI Triage",
};

interface GroupedDetection {
  id: string;
  agentName: string;
  ruleId: string;
  description: string;
  count: number;
  maxLevel: number;
  targetIp: string;
  sampleAlertId: string;
}

export function ThreatAnalysisView({
  clusterId,
  nowMs,
  tier = "T2",
  onBackToQueue,
  onStartReplay,
  onNotify,
}: ThreatAnalysisViewProps) {
  const { data: cluster, isLoading, isError, error, refetch } =
    useIncidentDetail(clusterId);
  const summarize = useSummarize();
  const updateStatus = useUpdateStatus();

  const [activeTab, setActiveTab] = useState<AnalysisTab>(
    tier === "T1" ? "brief" : "overview"
  );
  const [highlightId, setHighlightId] = useState<string | null>(null);
  const [jumpedFromCitation, setJumpedFromCitation] = useState(false);
  const [pendingCitationId, setPendingCitationId] = useState<string | null>(
    null
  );
  const [checkedSteps, setCheckedSteps] = useState<Record<number, boolean>>({});
  const [sortBy, setSortBy] = useState<"level" | "count">("level");
  const [sortSpin, setSortSpin] = useState(false);

  const tabTransition = useWeightedTransition(380);

  useEffect(() => {
    setActiveTab(tier === "T1" ? "brief" : "overview");
    setHighlightId(null);
    setJumpedFromCitation(false);
    setPendingCitationId(null);
    setCheckedSteps({});
  }, [clusterId]);

  useEffect(() => {
    if (tier === "T1" && activeTab !== "brief" && activeTab !== "logs") {
      setActiveTab("brief");
    }
  }, [tier, activeTab]);

  useEffect(() => {
    setCheckedSteps({});
  }, [cluster?.triage_result?.generated_at]);

  const validAlertIds = useMemo(
    () => new Set((cluster?.alerts ?? []).map((a) => a.alert_id)),
    [cluster?.alerts]
  );

  const groupedDetections = useMemo<GroupedDetection[]>(() => {
    if (!cluster) return [];
    const map = new Map<string, GroupedDetection>();
    for (const alert of cluster.alerts) {
      const key = `${alert.agent_name}::${alert.rule_id}`;
      const existing = map.get(key);
      if (existing) {
        existing.count += 1;
        existing.maxLevel = Math.max(existing.maxLevel, alert.rule_level);
      } else {
        map.set(key, {
          id: alert.rule_id,
          agentName: alert.agent_name,
          ruleId: alert.rule_id,
          description: alert.rule_description,
          count: 1,
          maxLevel: alert.rule_level,
          targetIp: alert.dst_ip || alert.src_ip || alert.agent_name,
          sampleAlertId: alert.alert_id,
        });
      }
    }
    const items = Array.from(map.values());
    items.sort((a, b) =>
      sortBy === "level" ? b.maxLevel - a.maxLevel : b.count - a.count
    );
    return items;
  }, [cluster, sortBy]);

  if (!clusterId) {
    return (
      <div className="space-y-6">
        <h1 className="text-2xl font-semibold tracking-tight text-zinc-100">
          Threat Analysis
        </h1>
        <div className="glass-panel flex flex-col items-center justify-center gap-3 rounded-xl p-10 text-center">
          <p className="text-sm font-medium text-zinc-200">
            No incident cluster selected.
          </p>
          <p className="max-w-md text-xs text-zinc-400">
            Replay telemetry or pick a cluster from the Incident Queue to
            inspect its attack surface radar, StateFence brief, and raw Wazuh
            logs.
          </p>
          <div className="mt-2 flex flex-wrap justify-center gap-2.5">
            <Button size="sm" variant="secondary" onClick={onBackToQueue}>
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Go to Incident Queue</span>
            </Button>
            <Button size="sm" onClick={onStartReplay}>
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Replay Telemetry</span>
            </Button>
          </div>
        </div>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div className="glass-panel rounded-xl">
        <PanelSpinner
          className="min-h-[420px]"
          label="Loading incident telemetry"
        />
      </div>
    );
  }

  if (isError || !cluster) {
    return (
      <div
        role="alert"
        className="glass-panel flex flex-col items-center justify-center gap-3 rounded-xl p-10 text-center"
      >
        <AlertTriangle className="h-5 w-5 text-red-400" aria-hidden="true" />
        <p className="text-sm font-medium text-zinc-100">
          Could not load incident details
        </p>
        <p className="text-xs text-zinc-400">
          {error instanceof Error ? error.message : "Cluster unavailable."}
        </p>
        <div className="flex gap-2">
          <Button size="sm" variant="secondary" onClick={onBackToQueue}>
            Back to Queue
          </Button>
          <Button size="sm" onClick={() => refetch()}>
            Retry
          </Button>
        </div>
      </div>
    );
  }

  const triage = cluster.triage_result;
  const actorName = tier === "T1" ? "Tier-1 SOC Analyst" : "Tier-2 SOC Analyst";

  const visibleTabs: Array<{
    id: AnalysisTab;
    label: string;
    badge?: string;
  }> =
    tier === "T1"
      ? [
          {
            id: "brief",
            label: "Brief",
            badge: triage
              ? triage.is_guardrail_altered
                ? "Guarded"
                : "Ready"
              : undefined,
          },
          {
            id: "logs",
            label: "Logs",
            badge: String(cluster.alerts.length),
          },
        ]
      : [
          { id: "overview", label: "Overview" },
          {
            id: "brief",
            label: "AI Incident Brief",
            badge: triage
              ? triage.is_guardrail_altered
                ? "Guarded"
                : "Ready"
              : undefined,
          },
          {
            id: "mitre",
            label: "MITRE ATT&CK",
            badge: String(cluster.mitre_tactics.length),
          },
          {
            id: "logs",
            label: "Logs",
            badge: String(cluster.alerts.length),
          },
        ];
  const headerTitle =
    triage?.incident_title ?? `${cluster.cluster_id}: ${cluster.entity_key}`;

  const switchTab = (tab: AnalysisTab, onAfter?: () => void) => {
    if (tab === activeTab && !tabTransition.isTransitioning) {
      onAfter?.();
      return;
    }
    tabTransition.trigger(tab, () => {
      setActiveTab(tab);
      if (tab !== "logs" && !onAfter) {
        setJumpedFromCitation(false);
      }
      setPendingCitationId(null);
      onAfter?.();
    });
  };

  const handleCitationClick = (
    e: React.MouseEvent<HTMLButtonElement>,
    alertId: string
  ) => {
    triggerRipple(e);
    setPendingCitationId(alertId);
    switchTab("logs", () => {
      setHighlightId(alertId);
      setJumpedFromCitation(true);
    });
  };

  const handleJumpToLog = (alertId: string) => {
    switchTab("logs", () => {
      setHighlightId(alertId);
      setJumpedFromCitation(false);
    });
  };

  const renderSummaryWithCitations = (text: string) => {
    const parts = text.split(CITATION_SPLIT_RE);
    return parts.map((part, idx) => {
      if (part.startsWith("[") && part.endsWith("]")) {
        const inner = part.slice(1, -1);
        if (validAlertIds.has(inner)) {
          const isCitLoading = pendingCitationId === inner;
          return (
            <button
              key={`${inner}-${idx}`}
              type="button"
              aria-busy={isCitLoading ? "true" : undefined}
              onClick={(e) => handleCitationClick(e, inner)}
              title={`Inspect raw Wazuh log ${inner}`}
              className={cn(
                "press-physics mx-0.5 inline-flex items-center rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[11px] font-medium text-amber-300 hover:border-amber-400 hover:bg-amber-500/25",
                isCitLoading && "pointer-events-none"
              )}
            >
              <InlineSpinnerSlot
                loading={isCitLoading}
                size={14}
                className="text-amber-300"
              />
              <span
                className={cn(
                  "transition-opacity duration-150",
                  isCitLoading && "opacity-0"
                )}
              >
                [{inner}]
              </span>
            </button>
          );
        }
      }
      return <Fragment key={idx}>{part}</Fragment>;
    });
  };

  const handleRunTriage = (e: React.MouseEvent<HTMLButtonElement>) => {
    triggerRipple(e);
    setActiveTab("brief");
    summarize.mutate(cluster.cluster_id);
  };

  const handleToggleSort = (e: React.MouseEvent<HTMLButtonElement>) => {
    triggerRipple(e);
    setSortSpin(true);
    window.setTimeout(() => {
      setSortBy((prev) => (prev === "level" ? "count" : "level"));
      setSortSpin(false);
    }, 260);
  };

  const pendingTab = tabTransition.pendingKey as AnalysisTab | null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold tracking-tight text-zinc-100">
          Threat Analysis
        </h1>
        <button
          type="button"
          onClick={(e) => {
            triggerRipple(e);
            onBackToQueue();
          }}
          className="press-physics inline-flex min-h-[36px] items-center gap-2 rounded-md border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs font-medium text-zinc-300 hover:border-zinc-700 hover:bg-zinc-900 hover:text-zinc-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Back to Queue</span>
        </button>
      </div>

      {/* Top Detail Card */}
      <div className="glass-panel overflow-hidden rounded-xl">
        <div className="border-b border-zinc-800/60 p-5 md:p-6 md:pb-7">
          <div className="flex flex-col justify-between gap-6 lg:flex-row lg:items-start">
            <div className="min-w-0 flex-1">
              <div className="mb-4 flex flex-wrap items-center gap-2.5">
                <h2 className="text-xl font-semibold tracking-tight text-zinc-100">
                  {headerTitle}
                </h2>
                <span
                  className={cn(
                    "text-xs",
                    PRIORITY_TEXT[effectivePriority(cluster)]
                  )}
                >
                  {effectivePriority(cluster)}
                </span>
                {cluster.priority_override && (
                  <>
                    <span className="rounded border border-orange-500/30 bg-orange-500/10 px-2 py-0.5 text-[11px] font-medium text-orange-300">
                      Override
                    </span>
                    <span className="text-xs text-zinc-400">
                      RBA: {cluster.priority_level}
                    </span>
                  </>
                )}
              </div>

              <div className="grid grid-cols-2 gap-4 sm:flex sm:flex-wrap sm:items-center sm:gap-10">
                <div>
                  <p className="mb-1 text-xs font-medium text-zinc-400">
                    Source Entity
                  </p>
                  <span className="font-mono text-sm text-zinc-200">
                    {cluster.entity_key}
                  </span>
                </div>
                <div>
                  <p className="mb-1 text-xs font-medium text-zinc-400">
                    First Seen
                  </p>
                  <span className="font-mono text-sm text-zinc-200">
                    {formatTime(cluster.first_seen).replace(" UTC", "")}
                  </span>
                </div>
                <div>
                  <p className="mb-1 text-xs font-medium text-zinc-400">
                    RBA Risk Score
                  </p>
                  <span className="font-mono text-sm font-semibold text-orange-300">
                    {cluster.rba_risk_score.toFixed(1)}
                  </span>
                </div>
                <div>
                  <p className="mb-1 text-xs font-medium text-zinc-400">
                    Last Update
                  </p>
                  <span className="text-sm font-medium tabular-nums text-zinc-200">
                    {formatRelative(cluster.last_seen, nowMs)}
                  </span>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <PriorityOverrideControl
                clusterId={cluster.cluster_id}
                computedPriority={cluster.priority_level}
                currentOverride={cluster.priority_override}
                currentReason={cluster.override_reason}
                actor={actorName}
                onNotify={onNotify}
              />

              <AnimatedSelect
                id="analysis-status-select"
                ariaLabel="Incident status"
                value={cluster.status}
                options={STATUS_SELECT_OPTIONS}
                loading={updateStatus.isPending}
                onChange={(val) =>
                  updateStatus.mutate({
                    clusterId: cluster.cluster_id,
                    status: val as TriageStatus,
                    actor: actorName,
                  })
                }
                menuMinWidth={155}
                triggerClassName={cn(
                  "min-h-[38px] min-w-[140px] px-3 text-sm",
                  STATUS_CLASS[cluster.status]
                )}
              />

              <button
                type="button"
                onClick={handleRunTriage}
                disabled={summarize.isPending}
                aria-busy={summarize.isPending ? "true" : undefined}
                className={cn(
                  "press-physics flex min-h-[38px] items-center gap-2 rounded-md border px-3.5 py-1.5 text-sm font-medium disabled:opacity-70",
                  triage
                    ? "border-zinc-700 bg-zinc-900 text-zinc-200 hover:bg-zinc-800"
                    : "border-orange-400/20 bg-gradient-to-b from-orange-500 to-orange-600 text-white shadow-lg shadow-orange-900/20 hover:from-orange-400 hover:to-orange-500"
                )}
              >
                <IconSpinnerSwap
                  loading={summarize.isPending}
                  spinnerClassName={triage ? "text-orange-400" : "text-white"}
                  icon={<FileSearch className="h-4 w-4" aria-hidden="true" />}
                />
                <span>{triage ? "Re-run AI Triage" : "Run AI Triage"}</span>
              </button>
            </div>
          </div>
        </div>

        {/* Pill Tabs with shared spring background */}
        <div
          role="tablist"
          aria-label="Threat analysis sections"
          className="flex flex-wrap items-center gap-2 bg-zinc-900/40 px-4 py-2.5 sm:gap-3 sm:px-6"
        >
          {visibleTabs.map((tab) => {
            const active = activeTab === tab.id;
            const isTabLoading = pendingTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                aria-busy={isTabLoading ? "true" : undefined}
                onClick={(e) => {
                  triggerRipple(e);
                  switchTab(tab.id);
                }}
                className={cn(
                  "press-physics isolate relative inline-flex h-8 items-center rounded-full px-3.5 text-sm font-medium",
                  active
                    ? "text-zinc-100"
                    : "text-zinc-400 hover:bg-zinc-800/50 hover:text-zinc-100",
                  isTabLoading && "pointer-events-none"
                )}
              >
                {active && (
                  <motion.span
                    layoutId="analysis-tab-pill"
                    transition={SPRING_PILL}
                    aria-hidden="true"
                    className="pointer-events-none absolute inset-0 z-0 overflow-hidden rounded-full bg-[#3a3d42] shadow-sm ring-1 ring-white/10"
                  >
                    <motion.span
                      key={activeTab}
                      initial={{ opacity: 0.85 }}
                      animate={{ opacity: 0 }}
                      transition={{ duration: 0.38, ease: EASE_OUT_EXPO }}
                      className="pointer-events-none absolute inset-0 rounded-full bg-white"
                    />
                  </motion.span>
                )}
                <InlineSpinnerSlot
                  loading={isTabLoading}
                  size={14}
                  className="text-orange-400"
                />
                <span
                  className={cn(
                    "relative z-10 inline-flex items-center transition-opacity duration-150",
                    isTabLoading && "opacity-0"
                  )}
                >
                  <span>{tab.label}</span>
                  {tab.id !== "overview" &&
                    (tab.badge !== undefined ? (
                      <span
                        className={cn(
                          "ml-1.5 inline-flex items-center justify-center rounded py-0.5 text-[11px] font-medium tabular-nums",
                          tab.id === "brief" ? "w-14" : "w-7",
                          active
                            ? "bg-zinc-900/60 text-zinc-200"
                            : "bg-zinc-800 text-zinc-300"
                        )}
                      >
                        {tab.badge}
                      </span>
                    ) : (
                      <span
                        aria-hidden="true"
                        className="ml-1.5 inline-block w-14"
                      />
                    ))}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Tab Content with exit + centered PanelSpinner + enter transition */}
      <AnimatePresence mode="wait">
        {activeTab === "overview" ? (
          <motion.div
            key="tab-overview"
            variants={STAGGER_CONTAINER(0.05)}
            initial="initial"
            animate="animate"
            exit="exit"
            className="grid grid-cols-1 gap-6 lg:grid-cols-12"
          >
            <motion.div
              variants={STAGGER_ITEM}
              className="glass-panel glass-panel-interactive flex flex-col justify-between rounded-xl p-6 lg:col-span-4"
            >
              <div>
                <h3 className="mb-6 text-base font-medium text-zinc-200">
                  Threat Metadata
                </h3>
                <div className="space-y-4">
                  <div className="flex items-center justify-between border-b border-zinc-800/50 pb-3">
                    <span className="text-sm text-zinc-400">Primary Tactic</span>
                    <span className="text-sm font-medium text-zinc-100">
                      {cluster.mitre_tactics[0] ?? "Operational"}
                    </span>
                  </div>
                  <div className="flex items-center justify-between border-b border-zinc-800/50 pb-3">
                    <span className="text-sm text-zinc-400">Triage Status</span>
                    <span className="text-sm font-medium text-orange-400">
                      {cluster.status}
                    </span>
                  </div>
                  <div className="flex items-center justify-between border-b border-zinc-800/50 pb-3">
                    <span className="text-sm text-zinc-400">Affected Hosts</span>
                    <span className="truncate pl-4 text-sm font-medium tabular-nums text-zinc-200">
                      {cluster.agent_names.length} (
                      {cluster.agent_names.join(", ")})
                    </span>
                  </div>
                  <div className="flex items-center justify-between border-b border-zinc-800/50 pb-3">
                    <span className="text-sm text-zinc-400">Rule Variety</span>
                    <span className="text-sm font-medium tabular-nums text-zinc-200">
                      {cluster.rule_variety} distinct
                    </span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-sm text-zinc-400">StateFence</span>
                    <span
                      className={cn(
                        "text-sm font-medium",
                        triage
                          ? triage.is_guardrail_altered
                            ? "text-amber-300"
                            : "text-emerald-300"
                          : "text-zinc-300"
                      )}
                    >
                      {triage
                        ? triage.is_guardrail_altered
                          ? "Guardrail Enforced"
                          : "Verified"
                        : "Pending Triage"}
                    </span>
                  </div>
                </div>
              </div>
            </motion.div>

            <motion.div variants={STAGGER_ITEM} className="lg:col-span-8">
              <AttackSurfaceRadar alerts={cluster.alerts} />
            </motion.div>

            <motion.div variants={STAGGER_ITEM} className="lg:col-span-4">
              <AlertDistributionChart alerts={cluster.alerts} />
            </motion.div>

            <motion.div
              variants={STAGGER_ITEM}
              className="flex min-w-0 flex-col lg:col-span-8"
            >
              <div className="mb-4 flex items-center justify-between border-b border-zinc-800/60 pb-3">
                <h3 className="text-base font-medium text-zinc-200">
                  Affected Entities &amp; Detections
                </h3>
                <button
                  type="button"
                  aria-busy={sortSpin ? "true" : undefined}
                  onClick={handleToggleSort}
                  className={cn(
                    "press-physics inline-flex items-center rounded px-2 py-1 text-xs font-medium text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200",
                    sortSpin && "pointer-events-none"
                  )}
                >
                  <InlineSpinnerSlot
                    loading={sortSpin}
                    size={14}
                    className="text-orange-400"
                  />
                  <span
                    className={cn(
                      "inline-flex items-center transition-opacity duration-150",
                      sortSpin && "opacity-0"
                    )}
                  >
                    <span className="mr-1.5">
                      Sort by {sortBy === "level" ? "Max Level" : "Alert Count"}
                    </span>
                    <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                  </span>
                </button>
              </div>

              <div className="w-full overflow-x-auto">
                <table className="w-full table-fixed border-collapse text-left">
                  <colgroup>
                    <col className="w-[12%]" />
                    <col className="w-[52%]" />
                    <col className="w-[18%]" />
                    <col className="w-[18%]" />
                  </colgroup>
                  <thead>
                    <tr className="border-b border-zinc-800/60">
                      <th className="truncate py-3 pr-3 text-xs font-medium text-zinc-400">
                        Rule ID
                      </th>
                      <th className="truncate py-3 pr-3 text-xs font-medium text-zinc-400">
                        Host / Detection
                      </th>
                      <th className="truncate py-3 pr-3 text-xs font-medium text-zinc-400">
                        Max Level
                      </th>
                      <th className="truncate py-3 text-right text-xs font-medium text-zinc-400">
                        Target IP
                      </th>
                    </tr>
                  </thead>
                  <tbody className="text-sm">
                    {groupedDetections.slice(0, 6).map((item, idx) => {
                      const pct = Math.min(
                        100,
                        Math.round((item.maxLevel / 15) * 100)
                      );
                      const barColor =
                        item.maxLevel >= 12
                          ? "bg-red-500/80"
                          : item.maxLevel >= 8
                            ? "bg-orange-400/70"
                            : item.maxLevel >= 5
                              ? "bg-zinc-400/70"
                              : "bg-zinc-600/60";
                      const textColor =
                        item.maxLevel >= 12
                          ? "text-red-400"
                          : item.maxLevel >= 8
                            ? "text-orange-300/85"
                            : item.maxLevel >= 5
                              ? "text-zinc-200"
                              : "text-zinc-500";

                      return (
                        <motion.tr
                          key={`${item.agentName}-${item.ruleId}-${sortBy}`}
                          initial={{ opacity: 0, y: 6 }}
                          animate={{
                            opacity: 1,
                            y: 0,
                            transition: {
                              duration: 0.24,
                              delay: Math.min(idx * 0.035, 0.21),
                              ease: EASE_OUT_EXPO,
                            },
                          }}
                          tabIndex={0}
                          onClick={() => handleJumpToLog(item.sampleAlertId)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter" || e.key === " ") {
                              e.preventDefault();
                              handleJumpToLog(item.sampleAlertId);
                            }
                          }}
                          className="group cursor-pointer border-b border-zinc-800/40 transition-all duration-200 ease-out last:border-b-0 hover:bg-zinc-800/30 active:scale-[0.995]"
                        >
                          <td
                            className="truncate py-3.5 pr-3 font-mono text-xs text-zinc-300"
                            title={item.ruleId}
                          >
                            {item.ruleId}
                          </td>
                          <td className="py-3.5 pr-3 text-zinc-200">
                            <div className="flex min-w-0 items-center gap-2">
                              {item.agentName.includes("win") ? (
                                <Monitor
                                  className="h-4 w-4 shrink-0 text-zinc-400"
                                  aria-hidden="true"
                                />
                              ) : (
                                <Server
                                  className="h-4 w-4 shrink-0 text-zinc-400"
                                  aria-hidden="true"
                                />
                              )}
                              <span
                                className="min-w-0 flex-1 truncate"
                                title={`${item.agentName}: ${item.description}`}
                              >
                                {item.agentName}: {item.description}
                              </span>
                              <span className="shrink-0 rounded bg-zinc-800 px-1.5 py-0.5 text-[11px] font-medium tabular-nums text-zinc-300">
                                x{item.count}
                              </span>
                            </div>
                          </td>
                          <td className="py-3.5 pr-3">
                            <div className="flex items-center gap-2">
                              <span
                                className={`font-mono text-xs font-medium ${textColor}`}
                              >
                                L{item.maxLevel}
                              </span>
                              <div className="h-1 w-16 overflow-hidden rounded-full bg-zinc-800">
                                <motion.div
                                  className={`h-full ${barColor}`}
                                  initial={{ width: 0 }}
                                  animate={{ width: `${pct}%` }}
                                  transition={{
                                    duration: 0.45,
                                    ease: EASE_OUT_EXPO,
                                  }}
                                />
                              </div>
                            </div>
                          </td>
                          <td
                            className="truncate py-3.5 text-right font-mono text-xs text-zinc-400 transition-colors group-hover:text-zinc-200"
                            title={item.targetIp}
                          >
                            {item.targetIp}
                          </td>
                        </motion.tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </motion.div>

            <motion.div
              variants={STAGGER_ITEM}
              className="lg:col-span-12"
            >
              <RuleTelemetryTable
                alerts={cluster.alerts}
                onJumpToLog={handleJumpToLog}
              />
            </motion.div>

            <motion.div
              variants={STAGGER_ITEM}
              className="min-w-0 lg:col-span-12"
            >
              <div className="mb-4 flex items-center justify-between gap-2 border-b border-zinc-800/60 pb-3">
                <h3 className="text-base font-medium text-zinc-200">
                  Analyst Activity
                </h3>
                <span className="text-xs text-zinc-400">
                  {(cluster.audit_log ?? []).length} event(s)
                </span>
              </div>
              {(cluster.audit_log ?? []).length === 0 ? (
                <p className="text-xs text-zinc-400">
                  No analyst workflow decisions or overrides recorded on this
                  cluster yet.
                </p>
              ) : (
                <ul className="divide-y divide-zinc-800/60">
                  {[...(cluster.audit_log ?? [])]
                    .reverse()
                    .map((entry, idx) => (
                      <motion.li
                        key={`${entry.timestamp}-${idx}`}
                        initial={{ opacity: 0, y: 6 }}
                        animate={{
                          opacity: 1,
                          y: 0,
                          transition: {
                            duration: 0.22,
                            delay: Math.min(idx * 0.03, 0.24),
                            ease: EASE_OUT_EXPO,
                          },
                        }}
                        className="flex flex-col gap-1 py-2.5 text-xs sm:flex-row sm:items-center sm:justify-between"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-[11px] text-zinc-400">
                            {formatTime(entry.timestamp).replace(" UTC", "")}
                          </span>
                          <span className="rounded border border-zinc-700 bg-zinc-900 px-1.5 py-0.5 text-[11px] font-medium text-zinc-200">
                            {ACTIVITY_LABELS[entry.action]}
                          </span>
                          <span className="text-zinc-200">
                            {entry.from_value} &rarr; {entry.to_value}
                          </span>
                          {entry.reason && (
                            <span className="text-zinc-400">
                              ({entry.reason})
                            </span>
                          )}
                        </div>
                        <span className="text-[11px] font-medium text-zinc-400">
                          {entry.actor}
                        </span>
                      </motion.li>
                    ))}
                </ul>
              )}
            </motion.div>
          </motion.div>
        ) : activeTab === "brief" ? (
          <motion.div
            key="tab-brief"
            variants={PAGE_VARIANTS}
            initial="initial"
            animate="animate"
            exit="exit"
            className="space-y-4"
          >
            <AnimatePresence>
              {summarize.isError && (
                <motion.div
                  key="brief-err"
                  role="alert"
                  variants={BANNER_VARIANTS}
                  initial="initial"
                  animate="animate"
                  exit="exit"
                  className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-300"
                >
                  AI triage failed: {summarize.error.message}
                </motion.div>
              )}

              {summarize.isPending && (
                <motion.div
                  key="brief-loading"
                  variants={BANNER_VARIANTS}
                  initial="initial"
                  animate="animate"
                  exit="exit"
                  className="glass-panel rounded-xl"
                >
                  <PanelSpinner
                    className="min-h-[220px]"
                    label="Running StateFence spotlighting and citation-grounded triage..."
                  />
                </motion.div>
              )}

              {cluster.triage_stale && triage && !summarize.isPending && (
                <motion.div
                  key="brief-stale"
                  variants={BANNER_VARIANTS}
                  initial="initial"
                  animate="animate"
                  exit="exit"
                  className="flex items-center gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200"
                >
                  <AlertTriangle
                    className="h-4 w-4 shrink-0"
                    aria-hidden="true"
                  />
                  <span>
                    New alerts arrived after this brief was generated. Click{" "}
                    <strong>Re-run AI Triage</strong> to incorporate the latest
                    evidence.
                  </span>
                </motion.div>
              )}

              {triage && !summarize.isPending && tier === "T1" && (
                <motion.div
                  key="brief-t1-chip"
                  variants={BANNER_VARIANTS}
                  initial="initial"
                  animate="animate"
                  exit="exit"
                  className={cn(
                    "inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-medium",
                    triage.is_guardrail_altered
                      ? "border-amber-500/30 bg-amber-500/10 text-amber-200"
                      : "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
                  )}
                >
                  <ShieldAlert
                    className={cn(
                      "h-3.5 w-3.5",
                      triage.is_guardrail_altered
                        ? "text-amber-300"
                        : "text-emerald-300"
                    )}
                    aria-hidden="true"
                  />
                  <span>
                    {triage.is_guardrail_altered
                      ? "Guardrail enforced"
                      : "StateFence verified"}
                  </span>
                </motion.div>
              )}

              {triage?.is_guardrail_altered && !summarize.isPending && tier === "T2" && (
                <motion.div
                  key="brief-guardrail"
                  variants={BANNER_VARIANTS}
                  initial="initial"
                  animate="animate"
                  exit="exit"
                  className="space-y-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-100"
                >
                  <div className="flex items-center gap-2 font-semibold text-amber-300">
                    <ShieldAlert
                      className="h-4 w-4 shrink-0"
                      aria-hidden="true"
                    />
                    <span>
                      StateFence Guardrail Warning: AI output modified
                      deterministically
                    </span>
                  </div>
                  <ul className="list-disc space-y-1 pl-5 font-mono text-[11px] text-amber-200">
                    {triage.guardrail_notes.map((note, idx) => (
                      <li key={idx}>{note}</li>
                    ))}
                  </ul>
                </motion.div>
              )}
            </AnimatePresence>

            {!triage && !summarize.isPending ? (
              <div className="glass-panel flex flex-col items-center justify-center gap-3 rounded-xl p-10 text-center">
                <FileSearch
                  className="h-6 w-6 text-zinc-300"
                  aria-hidden="true"
                />
                <h3 className="text-base font-medium text-zinc-100">
                  No AI Triage Brief Generated Yet
                </h3>
                <p className="max-w-lg text-xs leading-relaxed text-zinc-400">
                  Execute StateFence spotlighting, prompt-injection
                  sanitization, and citation-grounded summarization across{" "}
                  {cluster.alert_count} correlated Wazuh alert(s).
                </p>
                <button
                  type="button"
                  onClick={handleRunTriage}
                  disabled={summarize.isPending}
                  aria-busy={summarize.isPending ? "true" : undefined}
                  className="press-physics mt-1 flex min-h-[38px] items-center gap-2 rounded-md border border-orange-400/20 bg-gradient-to-b from-orange-500 to-orange-600 px-4 py-2 text-sm font-medium text-white shadow-lg shadow-orange-900/20 hover:from-orange-400 hover:to-orange-500 disabled:opacity-70"
                >
                  <IconSpinnerSwap
                    loading={summarize.isPending}
                    spinnerClassName="text-white"
                    icon={<FileSearch className="h-4 w-4" aria-hidden="true" />}
                  />
                  <span>Run AI Triage</span>
                </button>
              </div>
            ) : triage && !summarize.isPending ? (
              <motion.div
                variants={STAGGER_CONTAINER(0.05)}
                initial="initial"
                animate="animate"
                className="grid grid-cols-1 gap-6 lg:grid-cols-12"
              >
                <motion.div
                  variants={STAGGER_ITEM}
                  className="glass-panel space-y-3 rounded-xl p-6 lg:col-span-7"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-base font-medium text-zinc-100">
                      {tier === "T1" ? "What happened" : "Executive Summary"}
                    </h3>
                    <span
                      className={cn(
                        "text-xs",
                        PRIORITY_TEXT[triage.severity]
                      )}
                    >
                      AI Severity: {triage.severity}
                    </span>
                  </div>
                  <p className="text-xs text-zinc-400">
                    Select any [Alert_ID] chip to jump directly to the raw Wazuh
                    JSON log.
                  </p>
                  <p className="text-sm leading-relaxed text-zinc-200">
                    {renderSummaryWithCitations(triage.executive_summary)}
                  </p>
                </motion.div>

                <motion.div
                  variants={STAGGER_ITEM}
                  className="glass-panel space-y-3 rounded-xl p-6 lg:col-span-5"
                >
                  <h3 className="text-base font-medium text-zinc-100">
                    {tier === "T1" ? "Why it matters" : "Probable Root Cause"}
                  </h3>
                  <p className="text-sm leading-relaxed text-zinc-300">
                    {triage.root_cause_analysis}
                  </p>
                  {tier === "T2" && (
                    <div className="border-t border-zinc-800/60 pt-3 text-xs text-zinc-400">
                      <p>
                        Provider:{" "}
                        <span className="font-medium text-zinc-300">
                          {triage.provider}
                        </span>{" "}
                        | Model:{" "}
                        <span className="font-mono text-zinc-300">
                          {triage.model}
                        </span>
                      </p>
                      <p className="mt-1">
                        Generated:{" "}
                        <span className="font-mono text-zinc-300">
                          {formatTime(triage.generated_at)}
                        </span>
                      </p>
                    </div>
                  )}
                </motion.div>

                <motion.div
                  variants={STAGGER_ITEM}
                  className="glass-panel space-y-3 rounded-xl p-6 lg:col-span-12"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-base font-medium text-zinc-100">
                      {tier === "T1"
                        ? "What to do"
                        : "Suggested Response Steps"}
                    </h3>
                    <span className="rounded border border-zinc-700 bg-zinc-900 px-2.5 py-0.5 text-xs text-zinc-300">
                      Advisory only: analyst approval required
                    </span>
                  </div>
                  <ul className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                    {triage.suggested_response_steps.map((step, idx) => {
                      const checked = Boolean(checkedSteps[idx]);
                      return (
                        <motion.li
                          key={idx}
                          initial={{ opacity: 0, y: 6 }}
                          animate={{
                            opacity: 1,
                            y: 0,
                            transition: {
                              duration: 0.24,
                              delay: Math.min(idx * 0.04, 0.28),
                              ease: EASE_OUT_EXPO,
                            },
                          }}
                        >
                          <label
                            className={cn(
                              "group flex min-h-[44px] cursor-pointer select-none items-center gap-3 rounded-lg border px-3.5 py-2.5 text-xs transition-colors duration-200 ease-out",
                              checked
                                ? "border-orange-500/20 bg-zinc-900/40 hover:border-orange-500/30"
                                : "border-zinc-800/70 bg-zinc-950/60 hover:border-zinc-700 hover:bg-zinc-900/60"
                            )}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() =>
                                setCheckedSteps((prev) => ({
                                  ...prev,
                                  [idx]: !prev[idx],
                                }))
                              }
                              className="peer sr-only"
                            />
                            <span
                              aria-hidden="true"
                              className={cn(
                                "flex h-[18px] w-[18px] shrink-0 items-center justify-center rounded-[5px] border transition-all duration-200 ease-out group-active:scale-[0.95] peer-focus-visible:ring-2 peer-focus-visible:ring-orange-500/60 peer-focus-visible:ring-offset-2 peer-focus-visible:ring-offset-zinc-950",
                                checked
                                  ? "border-orange-500 bg-orange-500 shadow-[0_0_10px_rgba(249,115,22,0.35)]"
                                  : "border-zinc-600 bg-zinc-900 group-hover:border-zinc-400 group-hover:bg-zinc-800"
                              )}
                            >
                              <Check
                                strokeWidth={3}
                                className={cn(
                                  "h-3 w-3 text-zinc-950 transition-all duration-150 ease-out",
                                  checked
                                    ? "scale-100 opacity-100"
                                    : "scale-50 opacity-0"
                                )}
                              />
                            </span>
                            <span
                              className={cn(
                                "leading-snug transition-colors duration-200 ease-out",
                                checked
                                  ? "text-zinc-400 line-through decoration-zinc-500"
                                  : "text-zinc-200"
                              )}
                            >
                              {step}
                            </span>
                          </label>
                        </motion.li>
                      );
                    })}
                  </ul>
                </motion.div>
              </motion.div>
            ) : null}
          </motion.div>
        ) : activeTab === "mitre" ? (
          <motion.div
            key="tab-mitre"
            variants={PAGE_VARIANTS}
            initial="initial"
            animate="animate"
            exit="exit"
            className="glass-panel space-y-6 rounded-xl p-6"
          >
            <MitreMatrixView
              tactics={
                triage && triage.mitre_tactics.length > 0
                  ? triage.mitre_tactics
                  : cluster.mitre_tactics
              }
              alerts={cluster.alerts}
            />
            <MitreExecutionPath
              alerts={cluster.alerts}
              pendingCitationId={pendingCitationId}
              onCitationClick={handleCitationClick}
            />
          </motion.div>
        ) : (
          <motion.div
            key="tab-logs"
            variants={PAGE_VARIANTS}
            initial="initial"
            animate="animate"
            exit="exit"
            className="min-w-0"
          >
            <EvidenceViewer
              alerts={cluster.alerts}
              highlightId={highlightId}
              jumpedFromCitation={jumpedFromCitation}
              onBackToBrief={() => switchTab("brief")}
              onHighlightConsumed={() => setHighlightId(null)}
            />
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
