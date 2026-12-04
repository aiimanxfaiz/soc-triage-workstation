import { ChevronRight } from "lucide-react";
import { cn, TACTIC_ORDER } from "@/lib/utils";
import type { NormalizedAlert } from "@/types/incident";

interface MitreMatrixViewProps {
  tactics: string[];
  alerts: NormalizedAlert[];
}

export function MitreMatrixView({ tactics, alerts }: MitreMatrixViewProps) {
  const observed = new Set(tactics);

  const techniquesByTactic = new Map<string, string[]>();
  const allTechniques: string[] = [];
  const seenAll = new Set<string>();

  for (const alert of alerts) {
    for (const id of alert.mitre_ids) {
      if (!seenAll.has(id)) {
        seenAll.add(id);
        allTechniques.push(id);
      }
      for (const tactic of alert.mitre_tactics) {
        const list = techniquesByTactic.get(tactic) ?? [];
        if (!list.includes(id)) {
          list.push(id);
          techniquesByTactic.set(tactic, list);
        }
      }
    }
  }

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-base font-medium text-zinc-200">
          MITRE ATT&amp;CK Coverage Matrix
        </h3>
        <span className="font-mono text-xs text-zinc-400">
          {observed.size} tactic(s), {allTechniques.length} technique(s)
        </span>
      </div>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
        {TACTIC_ORDER.map((tactic) => {
          const active = observed.has(tactic);
          const techs = techniquesByTactic.get(tactic) ?? [];
          return (
            <div
              key={tactic}
              className={cn(
                "rounded-lg border px-2.5 py-2 text-xs leading-snug",
                active
                  ? "border-orange-500/35 bg-orange-500/10 text-orange-200"
                  : "border-zinc-800/80 bg-zinc-950/60 text-zinc-400"
              )}
            >
              <div className="truncate font-medium" title={tactic}>
                {tactic}
              </div>
              {techs.length > 0 && (
                <div className="mt-1.5 flex flex-wrap gap-1">
                  {techs.map((id) => (
                    <span
                      key={id}
                      className="rounded bg-orange-950/80 px-1.5 py-0.5 font-mono text-[10px] text-orange-200"
                    >
                      {id}
                    </span>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {tactics.length > 0 && (
        <div className="border-t border-zinc-800/60 pt-3">
          <p className="mb-2 text-xs font-medium text-zinc-400">
            Observed Kill-Chain Progression
          </p>
          <div className="flex flex-wrap items-center gap-1.5">
            {tactics.map((tactic, idx) => (
              <div key={tactic} className="flex items-center gap-1.5">
                <span className="rounded border border-red-500/30 bg-red-500/15 px-2.5 py-0.5 text-xs font-medium text-red-300">
                  {tactic}
                </span>
                {idx < tactics.length - 1 && (
                  <ChevronRight
                    className="h-3.5 w-3.5 text-zinc-500"
                    aria-hidden="true"
                  />
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
