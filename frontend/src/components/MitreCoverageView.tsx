import { useMemo } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Play } from "lucide-react";
import { InlineSpinnerSlot } from "@/components/ui/Spinner";
import {
  PAGE_VARIANTS,
  STAGGER_CONTAINER,
  STAGGER_ITEM,
  triggerRipple,
} from "@/lib/motion";
import {
  cn,
  effectivePriority,
  PRIORITY_TEXT,
  TACTIC_ORDER,
} from "@/lib/utils";
import type { IncidentSummary } from "@/types/incident";

interface MitreCoverageViewProps {
  incidents: IncidentSummary[];
  pendingRowId: string | null;
  onSelectIncident: (clusterId: string) => void;
  onStartReplay: () => void;
}

export function MitreCoverageView({
  incidents,
  pendingRowId,
  onSelectIncident,
  onStartReplay,
}: MitreCoverageViewProps) {
  const { byTactic, allTechniques } = useMemo(() => {
    const map = new Map<string, IncidentSummary[]>();
    const techSet = new Set<string>();
    for (const inc of incidents) {
      for (const mid of inc.mitre_ids) techSet.add(mid);
      for (const tactic of inc.mitre_tactics) {
        const list = map.get(tactic) ?? [];
        list.push(inc);
        map.set(tactic, list);
      }
    }
    return { byTactic: map, allTechniques: Array.from(techSet) };
  }, [incidents]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h1 className="text-2xl font-semibold tracking-tight text-zinc-100">
          MITRE ATT&amp;CK Coverage
        </h1>
        <span className="text-xs font-medium tabular-nums text-zinc-400">
          {byTactic.size} active tactic(s) | {allTechniques.length} technique(s)
        </span>
      </div>

      <AnimatePresence mode="wait">
        {incidents.length === 0 ? (
          <motion.div
            key="mitre-empty"
            variants={PAGE_VARIANTS}
            initial="initial"
            animate="animate"
            exit="exit"
            className="flex flex-col items-center justify-center gap-3 border-y border-zinc-800/60 py-10 text-center"
          >
            <p className="text-sm font-medium text-zinc-200">
              No telemetry correlated yet.
            </p>
            <p className="max-w-md text-xs text-zinc-400">
              Replay telemetry to map incoming Wazuh rule detections across the
              14 Enterprise ATT&amp;CK tactics.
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
        ) : (
          <motion.div
            key="mitre-grid"
            variants={STAGGER_CONTAINER(0.03)}
            initial="initial"
            animate="animate"
            exit="exit"
            className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4"
          >
            {TACTIC_ORDER.map((tactic) => {
              const matched = byTactic.get(tactic) ?? [];
              const active = matched.length > 0;
              return (
                <motion.div
                  key={tactic}
                  variants={STAGGER_ITEM}
                  className={cn(
                    "flex min-w-0 flex-col justify-between gap-3 border-b border-zinc-800/60 pb-4",
                    active && "border-orange-500/25"
                  )}
                >
                  <div className="flex items-center justify-between gap-2">
                    <h2 className="text-sm font-medium text-zinc-100">
                      {tactic}
                    </h2>
                    <span
                      className={cn(
                        "rounded px-1.5 py-0.5 text-[11px] font-medium tabular-nums",
                        active
                          ? "bg-orange-500/20 text-orange-300"
                          : "bg-zinc-900 text-zinc-400"
                      )}
                    >
                      {matched.length}
                    </span>
                  </div>

                  <div className="mt-2 divide-y divide-zinc-800/40">
                    {matched.length === 0 ? (
                      <p className="text-xs text-zinc-500">No detections</p>
                    ) : (
                      matched.map((inc) => {
                        const isOpening = pendingRowId === inc.cluster_id;
                        return (
                          <button
                            key={inc.cluster_id}
                            type="button"
                            aria-busy={isOpening ? "true" : undefined}
                            onClick={(e) => {
                              triggerRipple(e);
                              onSelectIncident(inc.cluster_id);
                            }}
                            className={cn(
                              "press-physics flex w-full items-center justify-between gap-2 rounded px-1 py-1.5 text-left text-xs hover:bg-zinc-900/60",
                              isOpening && "pointer-events-none"
                            )}
                          >
                            <InlineSpinnerSlot
                              loading={isOpening}
                              size={14}
                              className="text-orange-400"
                            />
                            <span
                              className={cn(
                                "flex min-w-0 flex-1 items-center justify-between gap-2 transition-opacity duration-150",
                                isOpening && "opacity-0"
                              )}
                            >
                              <span className="truncate font-mono text-zinc-200">
                                {inc.cluster_id} ({inc.entity_key})
                              </span>
                              <span
                                className={cn(
                                  "shrink-0 text-[11px]",
                                  PRIORITY_TEXT[effectivePriority(inc)]
                                )}
                              >
                                {effectivePriority(inc)}
                              </span>
                            </span>
                          </button>
                        );
                      })
                    )}
                  </div>
                </motion.div>
              );
            })}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
