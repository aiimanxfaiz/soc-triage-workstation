import { useMemo } from "react";
import { motion } from "framer-motion";
import { EASE_OUT_EXPO } from "@/lib/motion";
import { cn, formatTime, levelClass } from "@/lib/utils";
import type { NormalizedAlert } from "@/types/incident";

interface RuleTelemetryTableProps {
  alerts: NormalizedAlert[];
  onJumpToLog: (alertId: string) => void;
}

interface RuleRow {
  ruleId: string;
  description: string;
  maxLevel: number;
  maxFiredtimes: number;
  count: number;
  decoder: string;
  groups: string[];
  firstSeen: string;
  lastSeen: string;
  mitreIds: string[];
  sampleAlertId: string;
}

/**
 * Tier-2 forensic summary table exposing rule IDs, firing counters, decoders, and MITRE mappings.
 */
export function RuleTelemetryTable({
  alerts,
  onJumpToLog,
}: RuleTelemetryTableProps) {
  const rows = useMemo<RuleRow[]>(() => {
    const ordered = [...alerts].sort(
      (a, b) =>
        new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
    );
    const map = new Map<string, RuleRow>();

    for (const alert of ordered) {
      const existing = map.get(alert.rule_id);
      const fired = alert.rule_firedtimes ?? 0;
      if (existing) {
        existing.count += 1;
        existing.maxLevel = Math.max(existing.maxLevel, alert.rule_level);
        existing.maxFiredtimes = Math.max(existing.maxFiredtimes, fired);
        existing.lastSeen = alert.timestamp;
        for (const g of alert.rule_groups ?? []) {
          if (!existing.groups.includes(g)) existing.groups.push(g);
        }
        for (const mid of alert.mitre_ids) {
          if (!existing.mitreIds.includes(mid)) existing.mitreIds.push(mid);
        }
      } else {
        map.set(alert.rule_id, {
          ruleId: alert.rule_id,
          description: alert.rule_description,
          maxLevel: alert.rule_level,
          maxFiredtimes: fired,
          count: 1,
          decoder: alert.decoder_name || "Unknown",
          groups: [...(alert.rule_groups ?? [])],
          firstSeen: alert.timestamp,
          lastSeen: alert.timestamp,
          mitreIds: [...alert.mitre_ids],
          sampleAlertId: alert.alert_id,
        });
      }
    }

    return Array.from(map.values()).sort((a, b) => {
      if (b.maxLevel !== a.maxLevel) return b.maxLevel - a.maxLevel;
      return b.count - a.count;
    });
  }, [alerts]);

  return (
    <div className="min-w-0">
      <div className="mb-4 flex flex-wrap items-baseline justify-between gap-2 border-b border-zinc-800/60 pb-3">
        <div>
          <h3 className="text-base font-medium text-zinc-200">
            Rule Telemetry
          </h3>
          <p className="text-xs text-zinc-400">
            Aggregated Wazuh XML rules, cumulative firing counters, decoders,
            and MITRE tags. Click a row to inspect logs.
          </p>
        </div>
        <span className="text-xs tabular-nums text-zinc-400">
          {rows.length} distinct rule(s)
        </span>
      </div>

      <div className="max-h-80 overflow-auto">
        <table className="w-full table-fixed border-collapse text-left">
          <colgroup>
            <col className="w-[8%]" />
            <col className="w-[22%]" />
            <col className="w-[7%]" />
            <col className="w-[9%]" />
            <col className="w-[6%]" />
            <col className="w-[11%]" />
            <col className="w-[13%]" />
            <col className="w-[14%]" />
            <col className="w-[10%]" />
          </colgroup>
          <thead className="sticky top-0 z-10 border-b border-zinc-800 bg-zinc-950/95">
            <tr>
              <th className="px-3 py-2.5 text-xs font-medium text-zinc-400">
                Rule
              </th>
              <th className="px-3 py-2.5 text-xs font-medium text-zinc-400">
                Description
              </th>
              <th className="px-3 py-2.5 text-xs font-medium text-zinc-400">
                Level
              </th>
              <th className="px-3 py-2.5 text-right text-xs font-medium text-zinc-400">
                Firedtimes
              </th>
              <th className="px-3 py-2.5 text-right text-xs font-medium text-zinc-400">
                Hits
              </th>
              <th className="px-3 py-2.5 text-xs font-medium text-zinc-400">
                Decoder
              </th>
              <th className="px-3 py-2.5 text-xs font-medium text-zinc-400">
                Groups
              </th>
              <th className="px-3 py-2.5 text-xs font-medium text-zinc-400">
                Window (UTC)
              </th>
              <th className="px-3 py-2.5 text-xs font-medium text-zinc-400">
                MITRE
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/50 text-xs">
            {rows.map((row, idx) => (
              <motion.tr
                key={row.ruleId}
                initial={{ opacity: 0, y: 4 }}
                animate={{
                  opacity: 1,
                  y: 0,
                  transition: {
                    duration: 0.2,
                    delay: Math.min(idx * 0.025, 0.2),
                    ease: EASE_OUT_EXPO,
                  },
                }}
                tabIndex={0}
                onClick={() => onJumpToLog(row.sampleAlertId)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onJumpToLog(row.sampleAlertId);
                  }
                }}
                className="cursor-pointer transition-colors duration-150 hover:bg-zinc-900/80"
              >
                <td
                  className="truncate px-3 py-2.5 font-mono font-medium text-zinc-200"
                  title={row.ruleId}
                >
                  {row.ruleId}
                </td>
                <td
                  className="truncate px-3 py-2.5 text-zinc-200"
                  title={row.description}
                >
                  {row.description}
                </td>
                <td className="px-3 py-2.5">
                  <span
                    className={cn(
                      "rounded px-1.5 py-0.5 font-mono text-[11px] font-medium",
                      levelClass(row.maxLevel)
                    )}
                  >
                    L{row.maxLevel}
                  </span>
                </td>
                <td className="px-3 py-2.5 text-right font-mono tabular-nums text-zinc-300">
                  {row.maxFiredtimes}
                </td>
                <td className="px-3 py-2.5 text-right font-mono tabular-nums text-zinc-300">
                  {row.count}
                </td>
                <td
                  className="truncate px-3 py-2.5 font-mono text-zinc-300"
                  title={row.decoder}
                >
                  {row.decoder}
                </td>
                <td className="px-3 py-2.5">
                  {row.groups.length === 0 ? (
                    <span className="text-zinc-400">none</span>
                  ) : (
                    <div className="flex flex-wrap gap-1">
                      {row.groups.slice(0, 2).map((grp) => (
                        <span
                          key={grp}
                          className="rounded border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300"
                        >
                          {grp}
                        </span>
                      ))}
                      {row.groups.length > 2 && (
                        <span className="text-[10px] text-zinc-400">
                          +{row.groups.length - 2}
                        </span>
                      )}
                    </div>
                  )}
                </td>
                <td
                  className="truncate px-3 py-2.5 font-mono text-[11px] text-zinc-400"
                  title={`${formatTime(row.firstSeen).slice(11, 19)} → ${formatTime(row.lastSeen).slice(11, 19)}`}
                >
                  {formatTime(row.firstSeen).slice(11, 19)} &rarr;{" "}
                  {formatTime(row.lastSeen).slice(11, 19)}
                </td>
                <td className="px-3 py-2.5">
                  {row.mitreIds.length === 0 ? (
                    <span className="text-zinc-400">-</span>
                  ) : (
                    <div className="flex flex-wrap gap-1">
                      {row.mitreIds.map((mid) => (
                        <span
                          key={mid}
                          className="rounded border border-orange-500/30 bg-orange-500/10 px-1.5 py-0.5 font-mono text-[10px] text-orange-300"
                        >
                          {mid}
                        </span>
                      ))}
                    </div>
                  )}
                </td>
              </motion.tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
