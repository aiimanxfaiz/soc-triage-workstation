import { memo, useCallback, useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  AlertTriangle,
  ChevronRight,
  Play,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { AnimatedSelect } from "@/components/ui/AnimatedSelect";
import { Button } from "@/components/ui/button";
import {
  IconSpinnerSwap,
  InlineSpinnerSlot,
  PanelSpinner,
  Spinner,
} from "@/components/ui/Spinner";
import { useUpdateStatus } from "@/hooks/useIncidents";
import { EASE_OUT_EXPO, PAGE_VARIANTS, triggerRipple } from "@/lib/motion";
import {
  cn,
  effectivePriority,
  formatRelative,
  formatTime,
  PRIORITY_TEXT,
  rbaBarColor,
  rbaPercent,
  STATUS_CLASS,
  STATUS_DOT_COLOR,
} from "@/lib/utils";
import type {
  AnalystTier,
  IncidentSummary,
  TriageStatus,
} from "@/types/incident";

interface IncidentTableProps {
  incidents: IncidentSummary[];
  totalCount: number;
  isLoading: boolean;
  isFiltering: boolean;
  isError: boolean;
  errorMessage?: string;
  onRetry: () => void;
  onStartReplay: () => void;
  onClearFilters: () => void;
  selectedId: string | null;
  pendingRowId: string | null;
  onSelect: (clusterId: string) => void;
  nowMs: number;
  tier?: AnalystTier;
}

const STATUS_SELECT_OPTIONS = (
  ["New", "Under Review", "Escalated", "Closed"] as TriageStatus[]
).map((st) => ({
  value: st,
  label: st,
  dotClass: STATUS_DOT_COLOR[st],
}));

const TABLE_STATE_VARIANTS = {
  initial: { opacity: 0, y: 6 },
  animate: {
    opacity: 1,
    y: 0,
    transition: { duration: 0.22, ease: EASE_OUT_EXPO },
  },
  exit: {
    opacity: 0,
    y: -4,
    transition: { duration: 0.11, ease: EASE_OUT_EXPO },
  },
};

function useIsDesktopLg(): boolean {
  const [isDesktop, setIsDesktop] = useState(() =>
    typeof window !== "undefined"
      ? window.matchMedia("(min-width: 1024px)").matches
      : true
  );

  useEffect(() => {
    if (typeof window === "undefined") return;
    const mq = window.matchMedia("(min-width: 1024px)");
    const onChange = (e: MediaQueryListEvent) => setIsDesktop(e.matches);
    setIsDesktop(mq.matches);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  return isDesktop;
}

interface RowItemProps {
  inc: IncidentSummary;
  index: number;
  tier: AnalystTier;
  isSelected: boolean;
  isPendingRow: boolean;
  isStatusPending: boolean;
  isFlashing: boolean;
  nowMs: number;
  onSelect: (clusterId: string) => void;
  onStatusChange: (clusterId: string, status: string) => void;
}

const DesktopIncidentRow = memo(function DesktopIncidentRow({
  inc,
  index,
  tier,
  isSelected,
  isPendingRow,
  isStatusPending,
  isFlashing,
  nowMs,
  onSelect,
  onStatusChange,
}: RowItemProps) {
  const isClosed = inc.status === "Closed";
  const maxTacticChips = tier === "T1" ? 1 : 2;
  const shownTactics = inc.mitre_tactics.slice(0, maxTacticChips);
  const extraTactics = inc.mitre_tactics.length - shownTactics.length;

  const handleRowStatus = useCallback(
    (val: string) => onStatusChange(inc.cluster_id, val),
    [onStatusChange, inc.cluster_id]
  );

  return (
    <motion.tr
      initial={{ opacity: 0, y: 5 }}
      animate={{
        opacity: isPendingRow ? 0.7 : isClosed ? 0.55 : 1,
        y: 0,
        transition: {
          duration: 0.2,
          delay: Math.min(index * 0.018, 0.16),
          ease: EASE_OUT_EXPO,
        },
      }}
      tabIndex={0}
      aria-busy={isPendingRow ? "true" : undefined}
      onClick={() => onSelect(inc.cluster_id)}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onSelect(inc.cluster_id);
        }
      }}
      className={cn(
        "group cursor-pointer border-b border-zinc-800/40 transition-colors duration-150 ease-out last:border-b-0 hover:bg-zinc-800/35 active:scale-[0.995]",
        isSelected && "bg-zinc-800/50",
        isPendingRow && "pointer-events-none",
        isFlashing && "animate-row-flash"
      )}
    >
      <td className="px-4 py-3.5">
        <div className="flex flex-col items-start gap-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span
              className={cn(
                "inline-flex items-center text-xs",
                PRIORITY_TEXT[effectivePriority(inc)]
              )}
            >
              {effectivePriority(inc)}
            </span>
            {inc.priority_override && (
              <span
                title={
                  inc.override_reason || "Manual analyst priority override"
                }
                className="rounded border border-orange-500/30 bg-orange-500/10 px-1.5 py-0.5 text-[10px] font-medium text-orange-300"
              >
                Override
              </span>
            )}
          </div>
          {inc.priority_override && (
            <span className="text-[11px] text-zinc-400">
              RBA: {inc.priority_level}
            </span>
          )}
        </div>
      </td>

      <td
        className="truncate px-2 py-3.5 font-mono text-xs text-zinc-300"
        title={inc.cluster_id}
      >
        {inc.cluster_id}
      </td>

      <td className="px-3 py-3.5">
        <div className="flex items-center gap-2.5">
          <span className="w-10 font-mono text-xs font-medium tabular-nums text-zinc-200">
            {inc.rba_risk_score.toFixed(1)}
          </span>
          <div className="h-1 w-12 overflow-hidden rounded-full bg-zinc-800">
            <motion.div
              className={cn(
                "h-full w-full origin-left",
                rbaBarColor(inc.rba_risk_score)
              )}
              initial={{ scaleX: 0 }}
              animate={{
                scaleX: rbaPercent(inc.rba_risk_score) / 100,
              }}
              transition={{
                duration: 0.32,
                ease: EASE_OUT_EXPO,
              }}
            />
          </div>
        </div>
      </td>

      <td className="px-3 py-3.5">
        <div className="flex min-w-0 flex-col">
          <span
            className="truncate font-mono text-xs font-medium text-zinc-100 group-hover:text-white"
            title={inc.entity_key}
          >
            {inc.entity_key}
          </span>
          <span
            className="truncate text-xs text-zinc-400"
            title={inc.agent_names.join(", ")}
          >
            {inc.agent_names.join(", ")}
          </span>
        </div>
      </td>

      <td className="px-3 py-3.5 text-right text-xs font-medium tabular-nums text-zinc-200">
        {inc.alert_count}
      </td>

      {tier === "T2" && (
        <td className="px-3 py-3.5 text-right text-xs tabular-nums text-zinc-400">
          {inc.rule_variety}
        </td>
      )}

      <td className="min-w-0 px-3 py-3.5">
        {inc.mitre_tactics.length === 0 ? (
          <span className="text-xs text-zinc-400">None</span>
        ) : (
          <div className="flex min-w-0 flex-wrap items-center gap-1">
            {shownTactics.map((tactic) => (
              <span
                key={tactic}
                className="max-w-full truncate rounded border border-zinc-800 bg-zinc-900/90 px-2 py-0.5 text-[11px] font-medium text-zinc-300"
                title={tactic}
              >
                {tactic}
              </span>
            ))}
            {extraTactics > 0 && (
              <span className="text-[11px] font-medium tabular-nums text-zinc-400">
                +{extraTactics}
              </span>
            )}
          </div>
        )}
      </td>

      <td
        className="whitespace-nowrap px-3 py-3.5 text-xs tabular-nums text-zinc-400"
        title={formatTime(inc.last_seen)}
      >
        {formatRelative(inc.last_seen, nowMs)}
      </td>

      <td className="px-3 py-3.5" onClick={(e) => e.stopPropagation()}>
        <AnimatedSelect
          ariaLabel={`Triage status for ${inc.cluster_id}`}
          value={inc.status}
          options={STATUS_SELECT_OPTIONS}
          loading={isStatusPending}
          onChange={handleRowStatus}
          menuMinWidth={145}
          triggerClassName={cn(
            "h-7 min-w-[120px] px-2 text-xs",
            STATUS_CLASS[inc.status]
          )}
        />
      </td>

      <td className="px-3 py-3.5 text-center">
        {inc.triage_result ? (
          <span
            title={
              inc.triage_stale
                ? "AI brief stale: new alerts arrived"
                : "StateFence AI brief ready"
            }
            className="inline-flex items-center justify-center"
          >
            <ShieldCheck
              className={cn(
                "h-4 w-4",
                inc.triage_stale ? "text-amber-300" : "text-emerald-400"
              )}
              aria-label={inc.triage_stale ? "Brief stale" : "Brief ready"}
            />
          </span>
        ) : (
          <span className="text-xs text-zinc-500">-</span>
        )}
      </td>

      <td className="pr-3 text-right">
        <IconSpinnerSwap
          loading={isPendingRow}
          size={16}
          spinnerClassName="text-orange-400"
          className="ml-auto"
          icon={
            <ChevronRight
              className="h-4 w-4 text-zinc-500 opacity-0 transition-[transform,opacity,color] duration-150 ease-out group-hover:translate-x-0.5 group-hover:text-zinc-200 group-hover:opacity-100"
              aria-hidden="true"
            />
          }
        />
      </td>
    </motion.tr>
  );
});

const MobileIncidentCard = memo(function MobileIncidentCard({
  inc,
  index,
  tier,
  isPendingRow,
  isStatusPending,
  nowMs,
  onSelect,
  onStatusChange,
}: Omit<RowItemProps, "isSelected" | "isFlashing">) {
  const isClosed = inc.status === "Closed";

  const handleCardStatus = useCallback(
    (val: string) => onStatusChange(inc.cluster_id, val),
    [onStatusChange, inc.cluster_id]
  );

  return (
    <motion.article
      initial={{ opacity: 0, y: 5 }}
      animate={{
        opacity: isClosed ? 0.6 : 1,
        y: 0,
        transition: {
          duration: 0.2,
          delay: Math.min(index * 0.018, 0.16),
          ease: EASE_OUT_EXPO,
        },
      }}
      className="space-y-3 p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={cn(
              "inline-flex items-center text-xs",
              PRIORITY_TEXT[effectivePriority(inc)]
            )}
          >
            {effectivePriority(inc)}
          </span>
          {inc.priority_override && (
            <span className="rounded border border-orange-500/30 bg-orange-500/10 px-1.5 py-0.5 text-[10px] font-medium text-orange-300">
              Override (RBA: {inc.priority_level})
            </span>
          )}
          <span className="font-mono text-xs font-medium text-zinc-200">
            {inc.cluster_id}
          </span>
        </div>
        <div className="flex items-center gap-2">
          <span className="font-mono text-xs text-zinc-200">
            {inc.rba_risk_score.toFixed(1)}
          </span>
          <div className="h-1 w-14 overflow-hidden rounded-full bg-zinc-800">
            <motion.div
              className={cn(
                "h-full w-full origin-left",
                rbaBarColor(inc.rba_risk_score)
              )}
              initial={{ scaleX: 0 }}
              animate={{
                scaleX: rbaPercent(inc.rba_risk_score) / 100,
              }}
              transition={{ duration: 0.32, ease: EASE_OUT_EXPO }}
            />
          </div>
        </div>
      </div>

      <div>
        <p className="font-mono text-sm font-medium text-zinc-100">
          {inc.entity_key}
        </p>
        <p className="mt-0.5 text-xs tabular-nums text-zinc-400">
          {inc.agent_names.join(", ")} | {inc.alert_count} alerts
          {tier === "T2" ? `, ${inc.rule_variety} rules` : ""} |{" "}
          {formatRelative(inc.last_seen, nowMs)}
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-2 pt-1">
        <Button
          size="sm"
          variant="secondary"
          aria-busy={isPendingRow ? "true" : undefined}
          onClick={() => onSelect(inc.cluster_id)}
          className={cn(
            "flex-1 gap-0",
            isPendingRow && "pointer-events-none opacity-70"
          )}
        >
          <InlineSpinnerSlot
            loading={isPendingRow}
            size={14}
            className="text-orange-400"
          />
          <span
            className={cn(
              "transition-opacity duration-150",
              isPendingRow && "opacity-0"
            )}
          >
            Analyze Threat
          </span>
        </Button>
        <AnimatedSelect
          ariaLabel={`Triage status for ${inc.cluster_id}`}
          value={inc.status}
          options={STATUS_SELECT_OPTIONS}
          loading={isStatusPending}
          onChange={handleCardStatus}
          menuMinWidth={150}
          triggerClassName={cn(
            "min-h-[44px] min-w-[130px] px-2.5 text-xs",
            STATUS_CLASS[inc.status]
          )}
        />
      </div>
    </motion.article>
  );
});

export function IncidentTable({
  incidents,
  totalCount,
  isLoading,
  isFiltering,
  isError,
  errorMessage,
  onRetry,
  onStartReplay,
  onClearFilters,
  selectedId,
  pendingRowId,
  onSelect,
  nowMs,
  tier = "T2",
}: IncidentTableProps) {
  const updateStatus = useUpdateStatus();
  const mutateStatus = updateStatus.mutate;
  const actorName = tier === "T1" ? "Tier-1 SOC Analyst" : "Tier-2 SOC Analyst";
  const handleStatusChange = useCallback(
    (clusterId: string, status: string) => {
      mutateStatus({
        clusterId,
        status: status as TriageStatus,
        actor: actorName,
      });
    },
    [mutateStatus, actorName]
  );
  const isDesktop = useIsDesktopLg();
  const prevSnapshotsRef = useRef<Map<string, string>>(new Map());
  const [flashingIds, setFlashingIds] = useState<Record<string, boolean>>({});

  useEffect(() => {
    const changed: string[] = [];
    const nextMap = new Map<string, string>();
    for (const inc of incidents) {
      const sig = `${inc.alert_count}:${inc.updated_at}`;
      nextMap.set(inc.cluster_id, sig);
      const prevSig = prevSnapshotsRef.current.get(inc.cluster_id);
      if (prevSig !== undefined && prevSig !== sig) {
        changed.push(inc.cluster_id);
      }
    }
    prevSnapshotsRef.current = nextMap;

    if (changed.length > 0) {
      setFlashingIds((prev) => {
        const copy = { ...prev };
        for (const id of changed) copy[id] = true;
        return copy;
      });
      const timer = window.setTimeout(() => {
        setFlashingIds((prev) => {
          const copy = { ...prev };
          for (const id of changed) delete copy[id];
          return copy;
        });
      }, 1200);
      return () => window.clearTimeout(timer);
    }
    return undefined;
  }, [incidents]);

  const stateKey = isLoading
    ? "loading"
    : isError
      ? "error"
      : totalCount === 0
        ? "empty"
        : incidents.length === 0
          ? "filtered-empty"
          : "populated";

  return (
    <AnimatePresence mode="wait">
      {stateKey === "loading" ? (
        <PanelSpinner
          key={stateKey}
          className="min-h-[280px]"
          label="Loading incident queue"
        />
      ) : stateKey === "error" ? (
        <motion.div
          key="error"
          role="alert"
          variants={PAGE_VARIANTS}
          initial="initial"
          animate="animate"
          exit="exit"
          className="flex min-h-[260px] flex-col items-center justify-center gap-3 p-8 text-center"
        >
          <AlertTriangle className="h-5 w-5 text-red-400" aria-hidden="true" />
          <div className="space-y-1">
            <p className="text-sm font-medium text-zinc-100">
              Could not load incident queue from backend API
            </p>
            <p className="max-w-md text-xs text-zinc-400">
              {errorMessage ??
                "Verify that the FastAPI server is running on port 8000."}
            </p>
          </div>
          <Button size="sm" variant="secondary" onClick={onRetry}>
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Retry Connection</span>
          </Button>
        </motion.div>
      ) : stateKey === "empty" ? (
        <motion.div
          key="empty"
          variants={PAGE_VARIANTS}
          initial="initial"
          animate="animate"
          exit="exit"
          className="flex min-h-[280px] flex-col items-center justify-center gap-3 p-8 text-center"
        >
          <p className="text-sm font-medium text-zinc-100">
            Incident queue is empty.
          </p>
          <p className="max-w-md text-xs leading-relaxed text-zinc-400">
            Replay the synthetic Wazuh 4.x telemetry stream to correlate incoming
            alerts into prioritized incidents and inspect them in Threat
            Analysis.
          </p>
          <button
            type="button"
            onClick={(e) => {
              triggerRipple(e);
              onStartReplay();
            }}
            className="press-physics mt-1 inline-flex min-h-[38px] items-center gap-2 rounded-md border border-orange-400/20 bg-gradient-to-b from-orange-500 to-orange-600 px-4 py-2 text-sm font-medium text-white shadow-lg shadow-orange-900/20 hover:from-orange-400 hover:to-orange-500"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Replay Telemetry</span>
          </button>
        </motion.div>
      ) : stateKey === "filtered-empty" ? (
        <motion.div
          key="filtered-empty"
          variants={PAGE_VARIANTS}
          initial="initial"
          animate="animate"
          exit="exit"
          className="flex min-h-[240px] flex-col items-center justify-center gap-3 p-8 text-center"
        >
          <p className="text-sm font-medium text-zinc-100">
            No incidents match the active filters.
          </p>
          <Button size="sm" variant="outline" onClick={onClearFilters}>
            Clear Filters
          </Button>
        </motion.div>
      ) : (
        <motion.div
          key="populated"
          variants={TABLE_STATE_VARIANTS}
          initial="initial"
          animate="animate"
          exit="exit"
          aria-busy={isFiltering ? "true" : undefined}
          className="relative"
        >
          <AnimatePresence>
            {isFiltering && (
              <motion.div
                key="filter-overlay"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                transition={{ duration: 0.12 }}
                role="status"
                aria-live="polite"
                className="absolute inset-0 z-20 flex items-center justify-center bg-[#050505]/55 backdrop-blur-[1px]"
              >
                <span className="inline-flex items-center gap-2 rounded-full border border-zinc-800 bg-zinc-900/90 px-3 py-1.5 text-xs font-medium text-zinc-300">
                  <Spinner size={14} className="text-orange-400" />
                  Applying filter
                </span>
              </motion.div>
            )}
          </AnimatePresence>
          {/* Desktop Table (>= 1024px) */}
          {isDesktop ? (
          // A scroll container here was the source of the filter-switch jump:
          // overflow-x-auto also makes overflow-y auto, so while rows mount the
          // wrapper briefly showed a vertical scrollbar, shaving 6px off the
          // w-full table. The table is table-fixed and never overflows, so clip
          // instead of scroll to keep the width byte-for-byte stable.
          <div className="min-w-0 overflow-hidden [contain:layout_style]">
            <table className="w-full table-fixed border-collapse text-left">
              <colgroup>
                <col className="w-[10.5%]" />
                <col className="w-[8.2%]" />
                <col className="w-[13%]" />
                <col className={tier === "T1" ? "w-[19.2%]" : "w-[13.8%]"} />
                <col className="w-[5.8%]" />
                {tier === "T2" && <col className="w-[5.4%]" />}
                <col className="w-[12.5%]" />
                <col className="w-[8%]" />
                <col className="w-[15.3%]" />
                <col className="w-[4.5%]" />
                <col className="w-[3%]" />
              </colgroup>
              <thead>
                <tr className="border-b border-zinc-800/60">
                  <th className="px-4 py-3 text-xs font-medium text-zinc-400">
                    Priority
                  </th>
                  <th className="px-2 py-3 text-xs font-medium text-zinc-400">
                    ID
                  </th>
                  <th className="px-3 py-3 text-xs font-medium text-zinc-400">
                    RBA Score
                  </th>
                  <th className="px-3 py-3 text-xs font-medium text-zinc-400">
                    Target Entity
                  </th>
                  <th className="px-3 py-3 text-right text-xs font-medium text-zinc-400">
                    Alerts
                  </th>
                  {tier === "T2" && (
                    <th className="px-3 py-3 text-right text-xs font-medium text-zinc-400">
                      Variety
                    </th>
                  )}
                  <th className="px-3 py-3 text-xs font-medium text-zinc-400">
                    MITRE ATT&amp;CK
                  </th>
                  <th className="px-3 py-3 text-xs font-medium text-zinc-400">
                    Last Seen
                  </th>
                  <th className="px-3 py-3 text-xs font-medium text-zinc-400">
                    Status
                  </th>
                  <th className="px-3 py-3 text-center text-xs font-medium text-zinc-400">
                    Brief
                  </th>
                  <th className="pr-3" aria-hidden="true" />
                </tr>
              </thead>
              <tbody className="text-sm">
                {incidents.map((inc, index) => (
                  <DesktopIncidentRow
                    key={inc.cluster_id}
                    inc={inc}
                    index={index}
                    tier={tier}
                    isSelected={inc.cluster_id === selectedId}
                    isPendingRow={inc.cluster_id === pendingRowId}
                    isStatusPending={
                      updateStatus.isPending &&
                      updateStatus.variables?.clusterId === inc.cluster_id
                    }
                    isFlashing={Boolean(flashingIds[inc.cluster_id])}
                    nowMs={nowMs}
                    onSelect={onSelect}
                    onStatusChange={handleStatusChange}
                  />
                ))}
              </tbody>
            </table>
          </div>
          ) : (
          /* Mobile & Tablet Cards (< 1024px) */
          <div className="divide-y divide-zinc-800/60">
            {incidents.map((inc, index) => (
              <MobileIncidentCard
                key={inc.cluster_id}
                inc={inc}
                index={index}
                tier={tier}
                isPendingRow={inc.cluster_id === pendingRowId}
                isStatusPending={
                  updateStatus.isPending &&
                  updateStatus.variables?.clusterId === inc.cluster_id
                }
                nowMs={nowMs}
                onSelect={onSelect}
                onStatusChange={handleStatusChange}
              />
            ))}
          </div>
          )}
        </motion.div>
      )}
    </AnimatePresence>
  );
}
