import { useEffect, useState } from "react";
import { motion } from "framer-motion";
import { Search } from "lucide-react";
import { AnimatedNumber } from "@/components/AnimatedNumber";
import { IncidentTable } from "@/components/IncidentTable";
import { Input } from "@/components/ui/input";
import { IconSpinnerSwap, InlineSpinnerSlot } from "@/components/ui/Spinner";
import { useWeightedTransition } from "@/hooks/useWeightedTransition";
import {
  EASE_OUT_EXPO,
  SPRING_PILL,
  STAGGER_CONTAINER,
  STAGGER_ITEM,
  triggerRipple,
} from "@/lib/motion";
import { cn } from "@/lib/utils";
import type {
  AnalystTier,
  IncidentSummary,
  Metrics,
  Priority,
  StatusResponse,
} from "@/types/incident";

interface IncidentQueueViewProps {
  incidents: IncidentSummary[];
  totalCount: number;
  metrics?: Metrics;
  status?: StatusResponse;
  windowMinutes?: number;
  isLoading: boolean;
  isError: boolean;
  errorMessage?: string;
  onRetry: () => void;
  onStartReplay: () => void;
  priorityFilter: "All" | Priority;
  onPriorityFilterChange: (tier: "All" | Priority) => void;
  searchQuery: string;
  onSearchQueryChange: (q: string) => void;
  onClearFilters: () => void;
  selectedId: string | null;
  pendingRowId: string | null;
  onSelectIncident: (clusterId: string) => void;
  nowMs: number;
  tier?: AnalystTier;
}

const PRIORITY_FILTERS: Array<"All" | Priority> = [
  "All",
  "Critical",
  "High",
  "Medium",
  "Low",
];

export function IncidentQueueView({
  incidents,
  totalCount,
  metrics,
  status,
  windowMinutes,
  isLoading,
  isError,
  errorMessage,
  onRetry,
  onStartReplay,
  priorityFilter,
  onPriorityFilterChange,
  searchQuery,
  onSearchQueryChange,
  onClearFilters,
  selectedId,
  pendingRowId,
  onSelectIncident,
  nowMs,
  tier = "T2",
}: IncidentQueueViewProps) {
  const filterTransition = useWeightedTransition(180);
  const [searchBusy, setSearchBusy] = useState(false);

  const ingested = metrics?.total_ingested_alerts ?? 0;
  const active = metrics?.active_incidents ?? 0;
  const qrr = metrics?.qrr_percent ?? 0;
  const criticals = metrics?.critical_incidents ?? 0;
  const byPriority = metrics?.by_priority ?? {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
  };

  useEffect(() => {
    if (searchQuery === "") {
      setSearchBusy(false);
      return;
    }
    setSearchBusy(true);
    const t = window.setTimeout(() => setSearchBusy(false), 220);
    return () => window.clearTimeout(t);
  }, [searchQuery]);

  const handleFilterClick = (
    e: React.MouseEvent<HTMLButtonElement>,
    tier: "All" | Priority
  ) => {
    triggerRipple(e);
    if (tier === priorityFilter && !filterTransition.isTransitioning) return;
    filterTransition.trigger(tier, () => {
      onPriorityFilterChange(tier);
    });
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h1 className="text-2xl font-semibold tracking-tight text-zinc-100">
          Incident Queue
        </h1>
        <span className="text-xs font-medium text-zinc-400">
          Sliding window: {windowMinutes ?? status?.window_minutes ?? 10}m |
          Sorted by RBA Risk Score
        </span>
      </div>

      {/* Asymmetric Staggered Telemetry Strip */}
      <motion.section
        aria-label="Queue telemetry summary"
        variants={STAGGER_CONTAINER(0.05)}
        initial="initial"
        animate="animate"
        className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-12"
      >
        <motion.div
          variants={STAGGER_ITEM}
          className={cn(
            "glass-panel glass-panel-interactive flex flex-col justify-between rounded-xl p-5 hover:-translate-y-[1px] lg:col-span-5",
            criticals > 0 && "border-red-500/30 bg-red-950/15"
          )}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-zinc-300">
              Critical Incidents
            </span>
            <span className="text-xs font-medium text-zinc-400">
              {criticals > 0 ? "Escalation required" : "No critical alerts"}
            </span>
          </div>
          <div className="mt-3 flex flex-wrap items-end justify-between gap-3">
            <span
              className={cn(
                "text-3xl font-semibold leading-none tracking-tight",
                criticals > 0 ? "text-red-400" : "text-zinc-100"
              )}
            >
              <AnimatedNumber value={criticals} />
            </span>
            <div className="flex flex-wrap items-center gap-2 text-xs tabular-nums">
              <span className="font-semibold text-orange-300/85">
                High: {byPriority.High ?? 0}
              </span>
              <span className="text-zinc-600">/</span>
              <span className="font-medium text-zinc-200">
                Med: {byPriority.Medium ?? 0}
              </span>
              <span className="text-zinc-600">/</span>
              <span className="font-medium text-zinc-500">
                Low: {byPriority.Low ?? 0}
              </span>
            </div>
          </div>
        </motion.div>

        <motion.div
          variants={STAGGER_ITEM}
          className="glass-panel glass-panel-interactive flex flex-col justify-between rounded-xl p-5 hover:-translate-y-[1px] lg:col-span-4"
        >
          <div className="flex items-baseline justify-between gap-2">
            <span className="text-xs font-medium text-zinc-300">
              Queue Reduction Rate (QRR)
            </span>
            <span className="text-xl font-semibold tracking-tight text-zinc-100">
              <AnimatedNumber value={qrr} decimals={1} suffix="%" />
            </span>
          </div>
          <div className="mt-3 space-y-2">
            <div
              className="h-1.5 w-full overflow-hidden rounded-full bg-zinc-800"
              role="progressbar"
              aria-label="Queue reduction percentage"
              aria-valuenow={Math.round(qrr)}
              aria-valuemin={0}
              aria-valuemax={100}
            >
              <motion.div
                className="h-full w-full origin-left bg-orange-500"
                initial={{ scaleX: 0 }}
                animate={{
                  scaleX: Math.min(1, Math.max(0, qrr / 100)),
                }}
                transition={{ duration: 0.45, ease: EASE_OUT_EXPO }}
              />
            </div>
            <p className="text-xs tabular-nums text-zinc-400">
              {ingested.toLocaleString()} raw alerts condensed into{" "}
              {active.toLocaleString()} active incident(s)
            </p>
          </div>
        </motion.div>

        <motion.dl
          variants={STAGGER_ITEM}
          className="glass-panel glass-panel-interactive grid grid-cols-2 gap-4 rounded-xl p-5 hover:-translate-y-[1px] sm:col-span-2 lg:col-span-3"
        >
          <div>
            <dt className="text-xs font-medium text-zinc-400">
              Ingested Alerts
            </dt>
            <dd className="mt-1 text-lg font-semibold text-zinc-100">
              <AnimatedNumber value={ingested} formatLocale />
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-zinc-400">
              Active Clusters
            </dt>
            <dd className="mt-1 text-lg font-semibold text-zinc-100">
              <AnimatedNumber value={active} formatLocale />
            </dd>
          </div>
        </motion.dl>
      </motion.section>

      {/* Main Queue Panel */}
      <section
        aria-labelledby="queue-table-heading"
        className="min-w-0"
      >
        <div className="flex flex-col gap-3 border-b border-zinc-800/60 px-5 py-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap items-baseline gap-2.5">
            <h2
              id="queue-table-heading"
              className="text-base font-medium text-zinc-200"
            >
              Prioritized Clusters
            </h2>
            <span className="text-xs font-medium tabular-nums text-zinc-400">
              {incidents.length} of {totalCount} shown
            </span>
          </div>

          <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center">
            <div
              role="group"
              aria-label="Filter by priority"
              className="flex flex-wrap items-center gap-1"
            >
              {PRIORITY_FILTERS.map((tier) => {
                const activeFilter = priorityFilter === tier;
                const isPendingPill = filterTransition.pendingKey === tier;
                return (
                  <button
                    key={tier}
                    type="button"
                    aria-pressed={activeFilter}
                    aria-busy={isPendingPill ? "true" : undefined}
                    onClick={(e) => handleFilterClick(e, tier)}
                    className={cn(
                      "press-physics isolate relative inline-flex h-8 items-center rounded-full px-3 text-xs font-medium",
                      activeFilter
                        ? "text-zinc-100"
                        : "text-zinc-400 hover:bg-zinc-800/60 hover:text-zinc-100",
                      isPendingPill && "pointer-events-none"
                    )}
                  >
                    {activeFilter && (
                      <motion.span
                        layoutId="queue-filter-pill"
                        transition={SPRING_PILL}
                        aria-hidden="true"
                        className="pointer-events-none absolute inset-0 z-0 overflow-hidden rounded-full bg-[#3a3d42] shadow-sm ring-1 ring-white/10"
                      >
                        <motion.span
                          key={priorityFilter}
                          initial={{ opacity: 0.85 }}
                          animate={{ opacity: 0 }}
                          transition={{ duration: 0.38, ease: EASE_OUT_EXPO }}
                          className="pointer-events-none absolute inset-0 rounded-full bg-white"
                        />
                      </motion.span>
                    )}
                    <InlineSpinnerSlot
                      loading={isPendingPill}
                      size={14}
                      className="text-orange-400"
                    />
                    <span
                      className={cn(
                        "relative z-10 inline-flex items-center transition-opacity duration-150",
                        isPendingPill && "opacity-0"
                      )}
                    >
                      <span>{tier}</span>
                    </span>
                  </button>
                );
              })}
            </div>

            <div className="relative sm:w-56">
              <label htmlFor="queue-search-input" className="sr-only">
                Search incidents
              </label>
              <IconSpinnerSwap
                loading={searchBusy}
                size={14}
                spinnerClassName="text-orange-400"
                className="pointer-events-none absolute left-3 top-3 sm:top-2.5"
                icon={
                  <Search
                    className="h-3.5 w-3.5 text-zinc-400"
                    aria-hidden="true"
                  />
                }
              />
              <Input
                id="queue-search-input"
                value={searchQuery}
                onChange={(e) => onSearchQueryChange(e.target.value)}
                placeholder="Filter IP, host, tactic..."
                className="border-zinc-800 bg-zinc-950/80 pl-8 text-xs transition-colors focus:border-zinc-600"
              />
            </div>
          </div>
        </div>

        <IncidentTable
          incidents={incidents}
          totalCount={totalCount}
          isLoading={isLoading}
          isFiltering={filterTransition.isTransitioning}
          isError={isError}
          errorMessage={errorMessage}
          onRetry={onRetry}
          onStartReplay={onStartReplay}
          onClearFilters={onClearFilters}
          selectedId={selectedId}
          pendingRowId={pendingRowId}
          onSelect={onSelectIncident}
          nowMs={nowMs}
          tier={tier}
        />
      </section>
    </div>
  );
}
