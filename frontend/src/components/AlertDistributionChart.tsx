import { useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { EASE_OUT_EXPO, triggerRipple } from "@/lib/motion";
import { cn } from "@/lib/utils";
import type { NormalizedAlert } from "@/types/incident";

interface AlertDistributionChartProps {
  alerts: NormalizedAlert[];
}

interface BucketSlice {
  label: string;
  count: number;
  pct: number;
  color: string;
  fill: string;
  hoverFill: string;
  stroke: string;
  startDeg: number;
  endDeg: number;
  radius: number;
}

function sectorPath(
  cx: number,
  cy: number,
  r: number,
  startDeg: number,
  endDeg: number
): string {
  const span = endDeg - startDeg;
  if (span <= 0 || r <= 0) return "";
  const safeEnd = span >= 359.9 ? startDeg + 359.5 : endDeg;
  const sRad = (startDeg * Math.PI) / 180;
  const eRad = (safeEnd * Math.PI) / 180;
  const x1 = cx + r * Math.cos(sRad);
  const y1 = cy + r * Math.sin(sRad);
  const x2 = cx + r * Math.cos(eRad);
  const y2 = cy + r * Math.sin(eRad);
  const largeArc = safeEnd - startDeg > 180 ? 1 : 0;
  return `M ${cx} ${cy} L ${x1.toFixed(2)} ${y1.toFixed(2)} A ${r} ${r} 0 ${largeArc} 1 ${x2.toFixed(2)} ${y2.toFixed(2)} Z`;
}

export function AlertDistributionChart({ alerts }: AlertDistributionChartProps) {
  const [hoveredLabel, setHoveredLabel] = useState<string | null>(null);

  const { slices, total } = useMemo(() => {
    let crit = 0;
    let high = 0;
    let med = 0;
    let low = 0;
    for (const a of alerts) {
      if (a.rule_level >= 12) crit += 1;
      else if (a.rule_level >= 8) high += 1;
      else if (a.rule_level >= 5) med += 1;
      else low += 1;
    }

    const rawBuckets = [
      {
        label: "L12+ Crit",
        count: crit,
        color: "bg-red-500/80",
        fill: "rgba(239, 68, 68, 0.30)",
        hoverFill: "rgba(239, 68, 68, 0.52)",
        stroke: "#ef4444",
      },
      {
        label: "L8-11 High",
        count: high,
        color: "bg-orange-400/70",
        fill: "rgba(251, 146, 60, 0.28)",
        hoverFill: "rgba(251, 146, 60, 0.50)",
        stroke: "#fb923c",
      },
      {
        label: "L5-7 Med",
        count: med,
        color: "bg-zinc-400/70",
        fill: "rgba(161, 161, 170, 0.26)",
        hoverFill: "rgba(161, 161, 170, 0.46)",
        stroke: "#a1a1aa",
      },
      {
        label: "L0-4 Low",
        count: low,
        color: "bg-zinc-600/60",
        fill: "rgba(82, 82, 91, 0.24)",
        hoverFill: "rgba(82, 82, 91, 0.44)",
        stroke: "#52525b",
      },
    ];

    const sum = Math.max(1, alerts.length);
    const maxCount = Math.max(1, crit, high, med, low);
    let cursor = 0;

    const computed: BucketSlice[] = rawBuckets.map((b) => {
      const deg = (b.count / sum) * 360;
      const startDeg = cursor;
      const endDeg = cursor + deg;
      cursor = endDeg;
      const radius = b.count === 0 ? 0 : 18 + (b.count / maxCount) * 26;
      const pct = Math.round((b.count / sum) * 100);
      return { ...b, pct, startDeg, endDeg, radius };
    });

    return { slices: computed, total: alerts.length };
  }, [alerts]);

  const hoveredSlice = slices.find((s) => s.label === hoveredLabel) ?? null;
  const readoutText = hoveredSlice
    ? `${hoveredSlice.label}: ${hoveredSlice.count} (${hoveredSlice.pct}%)`
    : `${total} event(s)`;

  return (
    <div className="glass-panel glass-panel-interactive rounded-xl p-6">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-base font-medium text-zinc-200">
          Alert Severity Mix
        </h3>
        <AnimatePresence mode="wait">
          <motion.span
            key={readoutText}
            initial={{ opacity: 0, y: 3 }}
            animate={{
              opacity: 1,
              y: 0,
              transition: { duration: 0.16, ease: EASE_OUT_EXPO },
            }}
            exit={{
              opacity: 0,
              y: -3,
              transition: { duration: 0.12, ease: EASE_OUT_EXPO },
            }}
            className="text-xs font-medium tabular-nums text-zinc-400"
          >
            {readoutText}
          </motion.span>
        </AnimatePresence>
      </div>

      <div className="mb-3 flex flex-wrap gap-1.5 text-[11px] font-medium tabular-nums text-zinc-300">
        {slices.map((s) => (
          <button
            key={s.label}
            type="button"
            onClick={(e) => {
              triggerRipple(e);
              setHoveredLabel((cur) => (cur === s.label ? null : s.label));
            }}
            onMouseEnter={() => setHoveredLabel(s.label)}
            onMouseLeave={() => setHoveredLabel(null)}
            onFocus={() => setHoveredLabel(s.label)}
            onBlur={() => setHoveredLabel(null)}
            className={cn(
              "press-physics flex items-center gap-1.5 rounded px-2 py-1",
              hoveredLabel === s.label
                ? "bg-zinc-800 text-zinc-100"
                : "hover:bg-zinc-900"
            )}
          >
            <span
              className={`h-2 w-2 rounded-full ${s.color}`}
              aria-hidden="true"
            />
            <span>
              {s.label}: {s.count}
            </span>
          </button>
        ))}
      </div>

      <div className="relative flex h-48 items-center justify-center">
        <motion.svg
          viewBox="0 0 100 100"
          initial={{ opacity: 0, scale: 0.88 }}
          animate={{
            opacity: 1,
            scale: 1,
            transition: { duration: 0.45, ease: EASE_OUT_EXPO },
          }}
          className="h-44 w-44 origin-center -rotate-90"
          role="img"
          aria-label="Polar distribution of alert rule severity levels"
        >
          <circle
            cx="50"
            cy="50"
            r="44"
            fill="none"
            stroke="#27272a"
            strokeWidth="0.6"
          />
          <circle
            cx="50"
            cy="50"
            r="30"
            fill="none"
            stroke="#27272a"
            strokeWidth="0.6"
          />
          <circle
            cx="50"
            cy="50"
            r="16"
            fill="none"
            stroke="#27272a"
            strokeWidth="0.6"
          />

          {[0, 45, 90, 135, 180, 225, 270, 315].map((deg) => {
            const rad = (deg * Math.PI) / 180;
            const x2 = 50 + 44 * Math.cos(rad);
            const y2 = 50 + 44 * Math.sin(rad);
            return (
              <line
                key={deg}
                x1="50"
                y1="50"
                x2={x2.toFixed(1)}
                y2={y2.toFixed(1)}
                stroke="#27272a"
                strokeWidth="0.6"
              />
            );
          })}

          {slices.map((s) => {
            if (s.count === 0) return null;
            const isHovered = hoveredLabel === s.label;
            const isDimmed = hoveredLabel !== null && !isHovered;
            return (
              <path
                key={s.label}
                d={sectorPath(
                  50,
                  50,
                  isHovered ? s.radius + 2.5 : s.radius,
                  s.startDeg,
                  s.endDeg
                )}
                fill={isHovered ? s.hoverFill : s.fill}
                stroke={s.stroke}
                strokeWidth={isHovered ? "1.3" : "0.8"}
                opacity={isDimmed ? 0.45 : 1}
                onMouseEnter={() => setHoveredLabel(s.label)}
                onMouseLeave={() => setHoveredLabel(null)}
                className="cursor-pointer transition-all duration-200 ease-out"
              />
            );
          })}
        </motion.svg>
      </div>
    </div>
  );
}
