import { useMemo } from "react";
import { motion } from "framer-motion";
import { InlineSpinnerSlot } from "@/components/ui/Spinner";
import { EASE_OUT_EXPO } from "@/lib/motion";
import { cn, formatTime } from "@/lib/utils";
import type { NormalizedAlert } from "@/types/incident";

interface MitreExecutionPathProps {
  alerts: NormalizedAlert[];
  pendingCitationId: string | null;
  onCitationClick: (
    e: React.MouseEvent<HTMLButtonElement>,
    alertId: string
  ) => void;
}

interface ExecutionStep {
  timestamp: string;
  tactic: string;
  techniqueId: string;
  alertId: string;
  ruleId: string;
  description: string;
}

/**
 * Chronological Tier-2 timeline showing each ATT&CK technique's first appearance and clickable log link.
 */
export function MitreExecutionPath({
  alerts,
  pendingCitationId,
  onCitationClick,
}: MitreExecutionPathProps) {
  const steps = useMemo<ExecutionStep[]>(() => {
    const ordered = [...alerts].sort(
      (a, b) =>
        new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
    );
    const seenTechs = new Set<string>();
    const list: ExecutionStep[] = [];

    for (const alert of ordered) {
      alert.mitre_ids.forEach((techId, idx) => {
        if (seenTechs.has(techId)) return;
        seenTechs.add(techId);
        const tactic =
          alert.mitre_tactics[idx] ?? alert.mitre_tactics[0] ?? "Operational";
        list.push({
          timestamp: alert.timestamp,
          tactic,
          techniqueId: techId,
          alertId: alert.alert_id,
          ruleId: alert.rule_id,
          description: alert.rule_description,
        });
      });
    }
    return list;
  }, [alerts]);

  return (
    <div className="border-t border-zinc-800/70 pt-5">
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-medium text-zinc-100">
          MITRE Execution Path
        </h3>
        <span className="text-xs tabular-nums text-zinc-400">
          {steps.length} unique technique stage(s)
        </span>
      </div>

      {steps.length === 0 ? (
        <p className="text-xs text-zinc-400">
          No ATT&amp;CK technique IDs recorded in this cluster.
        </p>
      ) : (
        <ol className="space-y-2">
          {steps.map((step, idx) => {
            const isLoading = pendingCitationId === step.alertId;
            return (
              <motion.li
                key={`${step.techniqueId}-${step.alertId}`}
                initial={{ opacity: 0, x: -6 }}
                animate={{
                  opacity: 1,
                  x: 0,
                  transition: {
                    duration: 0.22,
                    delay: Math.min(idx * 0.035, 0.24),
                    ease: EASE_OUT_EXPO,
                  },
                }}
                className="flex flex-col gap-2 rounded-lg border border-zinc-800/70 bg-zinc-950/60 px-3.5 py-2.5 text-xs sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className="font-mono text-[11px] text-zinc-400">
                    {formatTime(step.timestamp).replace(" UTC", "")}
                  </span>
                  <span className="rounded border border-orange-500/30 bg-orange-500/15 px-2 py-0.5 text-[11px] font-medium text-orange-300">
                    {step.tactic}
                  </span>
                  <span className="rounded border border-zinc-700 bg-zinc-900 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-zinc-100">
                    {step.techniqueId}
                  </span>
                  <span className="text-zinc-300">
                    Rule {step.ruleId}: {step.description}
                  </span>
                </div>

                <button
                  type="button"
                  aria-busy={isLoading ? "true" : undefined}
                  onClick={(e) => onCitationClick(e, step.alertId)}
                  className={cn(
                    "press-physics inline-flex shrink-0 items-center self-start rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[11px] font-medium text-amber-300 hover:border-amber-400 hover:bg-amber-500/25 sm:self-auto",
                    isLoading && "pointer-events-none"
                  )}
                >
                  <InlineSpinnerSlot
                    loading={isLoading}
                    size={12}
                    className="text-amber-300"
                  />
                  <span
                    className={cn(
                      "transition-opacity duration-150",
                      isLoading && "opacity-0"
                    )}
                  >
                    [{step.alertId}]
                  </span>
                </button>
              </motion.li>
            );
          })}
        </ol>
      )}
    </div>
  );
}
