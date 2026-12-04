import { useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { EASE_OUT_EXPO } from "@/lib/motion";
import type { NormalizedAlert } from "@/types/incident";

interface AttackSurfaceRadarProps {
  alerts: NormalizedAlert[];
}

interface AxisDef {
  label: string;
  shortLines: [string, string?];
  tactic: string;
  angleDeg: number;
  labelClass: string;
}

const AXES: readonly AxisDef[] = [
  {
    label: "Discovery",
    shortLines: ["Discovery"],
    tactic: "Discovery",
    angleDeg: -90,
    labelClass: "top-1 left-1/2 -translate-x-1/2 text-center",
  },
  {
    label: "Initial Access",
    shortLines: ["Initial", "Access"],
    tactic: "Initial Access",
    angleDeg: -30,
    labelClass: "right-2 sm:right-6 top-[22%] text-left w-20",
  },
  {
    label: "Privilege Escalation",
    shortLines: ["Privilege", "Escalation"],
    tactic: "Privilege Escalation",
    angleDeg: 30,
    labelClass: "right-2 sm:right-6 bottom-[22%] text-left w-20",
  },
  {
    label: "Execution",
    shortLines: ["Execution"],
    tactic: "Execution",
    angleDeg: 90,
    labelClass: "bottom-1 left-1/2 -translate-x-1/2 text-center",
  },
  {
    label: "Persistence",
    shortLines: ["Persistence"],
    tactic: "Persistence",
    angleDeg: 150,
    labelClass: "left-2 sm:left-6 bottom-[22%] text-right w-20",
  },
  {
    label: "Credential Access",
    shortLines: ["Credential", "Access"],
    tactic: "Credential Access",
    angleDeg: 210,
    labelClass: "left-2 sm:left-6 top-[22%] text-right w-20",
  },
];

function polarCoords(
  cx: number,
  cy: number,
  radius: number,
  angleDeg: number
): { x: number; y: number } {
  const rad = (angleDeg * Math.PI) / 180;
  return {
    x: Number((cx + radius * Math.cos(rad)).toFixed(1)),
    y: Number((cy + radius * Math.sin(rad)).toFixed(1)),
  };
}

function hexRingPoints(radius: number): string {
  return AXES.map((a) => {
    const p = polarCoords(100, 100, radius, a.angleDeg);
    return `${p.x},${p.y}`;
  }).join(" ");
}

export function AttackSurfaceRadar({ alerts }: AttackSurfaceRadarProps) {
  const [hoveredTactic, setHoveredTactic] = useState<string | null>(null);

  const { intensityPoints, ceilingPoints, nodes, hasTactics } = useMemo(() => {
    let foundTactic = false;
    const stats = new Map<string, { count: number; maxLevel: number }>();

    for (const alert of alerts) {
      for (const tactic of alert.mitre_tactics) {
        foundTactic = true;
        const cur = stats.get(tactic) ?? { count: 0, maxLevel: 0 };
        stats.set(tactic, {
          count: cur.count + 1,
          maxLevel: Math.max(cur.maxLevel, alert.rule_level),
        });
      }
    }

    const maxR = 78;
    const minR = 12;

    const computedNodes = AXES.map((axis) => {
      const s = stats.get(axis.tactic);
      if (!s) {
        const pt = polarCoords(100, 100, minR, axis.angleDeg);
        return {
          tactic: axis.tactic,
          count: 0,
          maxLevel: 0,
          x: pt.x,
          y: pt.y,
        };
      }
      const volumeFactor = Math.min(1, s.count / 8);
      const levelFactor = Math.min(1, s.maxLevel / 15);
      const weight = 0.25 + 0.75 * (levelFactor * 0.6 + volumeFactor * 0.4);
      const pt = polarCoords(
        100,
        100,
        Math.max(minR, weight * maxR),
        axis.angleDeg
      );
      return {
        tactic: axis.tactic,
        count: s.count,
        maxLevel: s.maxLevel,
        x: pt.x,
        y: pt.y,
      };
    });

    const iPts = computedNodes.map((n) => `${n.x},${n.y}`).join(" ");

    const cPts = AXES.map((axis) => {
      const s = stats.get(axis.tactic);
      if (!s) {
        const pt = polarCoords(100, 100, minR + 4, axis.angleDeg);
        return `${pt.x},${pt.y}`;
      }
      const sevWeight = Math.min(1, Math.max(0.28, s.maxLevel / 15));
      const pt = polarCoords(100, 100, sevWeight * maxR, axis.angleDeg);
      return `${pt.x},${pt.y}`;
    }).join(" ");

    return {
      intensityPoints: iPts,
      ceilingPoints: cPts,
      nodes: computedNodes,
      hasTactics: foundTactic,
    };
  }, [alerts]);

  const activeNode = nodes.find((n) => n.tactic === hoveredTactic) ?? null;
  const readoutText = activeNode
    ? `${activeNode.tactic}: ${activeNode.count} alert(s), max L${activeNode.maxLevel}`
    : !hasTactics
      ? "No MITRE ATT&CK tactics detected in this cluster."
      : "Hover any vertex to inspect tactic alert volume.";

  return (
    <div className="glass-panel glass-panel-interactive relative overflow-hidden rounded-xl p-6">
      <div className="relative z-10 mb-3 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-base font-medium text-zinc-200">
            Attack Surface Map
          </h3>
          <div className="mt-0.5 min-h-[18px]">
            <AnimatePresence mode="wait">
              <motion.p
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
              </motion.p>
            </AnimatePresence>
          </div>
        </div>
        <div className="flex flex-wrap gap-4 text-xs text-zinc-300">
          <span className="flex items-center gap-2">
            <span
              className="h-2 w-2 rounded-full bg-orange-500"
              aria-hidden="true"
            />
            Observed Intensity
          </span>
          <span className="flex items-center gap-2">
            <span
              className="h-2 w-2 rounded-full bg-red-500"
              aria-hidden="true"
            />
            Max Rule Severity
          </span>
        </div>
      </div>

      <div className="relative flex h-64 w-full items-center justify-center">
        {AXES.map((axis) => {
          const isHovered = hoveredTactic === axis.tactic;
          return (
            <span
              key={axis.tactic}
              className={`pointer-events-none absolute text-xs font-medium leading-tight transition-colors duration-200 ease-out ${
                axis.labelClass
              } ${isHovered ? "text-orange-300" : "text-zinc-400"}`}
            >
              {axis.shortLines[0]}
              {axis.shortLines[1] && (
                <>
                  <br />
                  {axis.shortLines[1]}
                </>
              )}
            </span>
          );
        })}

        <motion.svg
          viewBox="0 0 200 200"
          initial={{ opacity: 0, scale: 0.88 }}
          animate={{
            opacity: 1,
            scale: 1,
            transition: { duration: 0.45, ease: EASE_OUT_EXPO },
          }}
          className="h-56 w-56 origin-center overflow-visible sm:h-64 sm:w-64"
          role="img"
          aria-label="Six-axis MITRE ATT&CK intensity radar"
        >
          <defs>
            <linearGradient
              id="radarOrangeGrad"
              x1="0%"
              y1="0%"
              x2="100%"
              y2="100%"
            >
              <stop
                offset="0%"
                stopColor="rgb(249, 115, 22)"
                stopOpacity={0.44}
              />
              <stop
                offset="100%"
                stopColor="rgb(234, 88, 12)"
                stopOpacity={0.12}
              />
            </linearGradient>
          </defs>

          {[78, 56, 34].map((r) => (
            <polygon
              key={r}
              points={hexRingPoints(r)}
              fill="none"
              stroke="#27272a"
              strokeWidth="1"
            />
          ))}

          {AXES.map((axis) => {
            const end = polarCoords(100, 100, 78, axis.angleDeg);
            return (
              <line
                key={axis.tactic}
                x1="100"
                y1="100"
                x2={end.x}
                y2={end.y}
                stroke={hoveredTactic === axis.tactic ? "#52525b" : "#27272a"}
                strokeWidth="1"
                className="transition-colors duration-200"
              />
            );
          })}

          <polygon
            points={intensityPoints}
            fill="url(#radarOrangeGrad)"
            stroke="#f97316"
            strokeWidth="1.5"
            className="transition-all duration-500 ease-out"
          />

          <polygon
            points={ceilingPoints}
            fill="none"
            stroke="#ef4444"
            strokeWidth="1.2"
            strokeDasharray="3,3"
            opacity="0.8"
            className="transition-all duration-500 ease-out"
          />

          {nodes.map((node) => {
            const isActive = hoveredTactic === node.tactic;
            return (
              <g
                key={node.tactic}
                tabIndex={0}
                role="button"
                aria-label={`${node.tactic}: ${node.count} alerts, max level ${node.maxLevel}`}
                onMouseEnter={() => setHoveredTactic(node.tactic)}
                onMouseLeave={() => setHoveredTactic(null)}
                onFocus={() => setHoveredTactic(node.tactic)}
                onBlur={() => setHoveredTactic(null)}
                className="cursor-pointer focus:outline-none"
              >
                <circle cx={node.x} cy={node.y} r="10" fill="transparent" />
                <circle
                  cx={node.x}
                  cy={node.y}
                  r={isActive ? 5.2 : node.count > 0 ? 3.2 : 2}
                  fill={node.count > 0 ? "#f97316" : "#52525b"}
                  stroke="#09090b"
                  strokeWidth="1.5"
                  className="transition-all duration-200 ease-out"
                />
              </g>
            );
          })}
        </motion.svg>
      </div>
    </div>
  );
}
