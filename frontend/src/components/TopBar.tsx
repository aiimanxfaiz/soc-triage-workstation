import { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Check, Download, Home, Menu } from "lucide-react";
import type { ActiveView } from "@/components/Sidebar";
import { AnimatedSelect } from "@/components/ui/AnimatedSelect";
import { Spinner } from "@/components/ui/Spinner";
import { EASE_OUT_EXPO, triggerRipple } from "@/lib/motion";
import { cn } from "@/lib/utils";
import type { SimulationState } from "@/types/incident";

interface TopBarProps {
  activeView: ActiveView;
  selectedId: string | null;
  onGoQueue: () => void;
  onNavigate: (view: ActiveView) => void;
  onOpenMobileMenu: () => void;
  speed: number;
  onSpeedChange: (speed: number) => void;
  simulation?: SimulationState;
  onExportReport: () => void;
  canExport: boolean;
}

const VIEW_LABELS: Record<ActiveView, string> = {
  overview: "Overview",
  queue: "Incident Queue",
  analysis: "Threat Analysis",
  mitre: "MITRE Coverage",
  statefence: "AI & StateFence",
  settings: "Settings",
};

const SPEED_OPTIONS = [
  { value: "1", label: "1x" },
  { value: "5", label: "5x" },
  { value: "10", label: "10x" },
];

export function TopBar({
  activeView,
  selectedId,
  onGoQueue,
  onNavigate,
  onOpenMobileMenu,
  speed,
  onSpeedChange,
  simulation,
  onExportReport,
  canExport,
}: TopBarProps) {
  const [exportPhase, setExportPhase] = useState<"idle" | "loading" | "done">(
    "idle"
  );

  useEffect(() => {
    if (exportPhase !== "done") return;
    const t = window.setTimeout(() => setExportPhase("idle"), 1200);
    return () => window.clearTimeout(t);
  }, [exportPhase]);

  const isRunning = Boolean(simulation?.running);
  const processed = simulation?.processed ?? 0;
  const total = simulation?.total ?? 0;

  let simText = "Idle";
  if (isRunning) {
    simText = `Replaying ${processed}/${total} at ${simulation?.speed ?? speed}x`;
  } else if (simulation?.completed) {
    simText = `Replay complete (${processed}/${total})`;
  }

  const handleExportClick = (e: React.MouseEvent<HTMLButtonElement>) => {
    triggerRipple(e);
    if (exportPhase !== "idle") return;
    setExportPhase("loading");
    window.setTimeout(() => {
      onExportReport();
      setExportPhase("done");
    }, 280);
  };

  return (
    <header className="relative z-10 flex h-16 shrink-0 items-center justify-between gap-3 border-b border-zinc-800/60 px-4 md:px-8">
      <div className="flex min-w-0 items-center gap-2 text-sm">
        <button
          type="button"
          onClick={(e) => {
            triggerRipple(e);
            onOpenMobileMenu();
          }}
          aria-label="Open navigation menu"
          className="press-physics flex min-h-[44px] min-w-[44px] items-center justify-center rounded-md border border-zinc-800 bg-zinc-950 text-zinc-300 hover:bg-zinc-900 hover:text-zinc-100 md:hidden"
        >
          <Menu className="h-4 w-4" aria-hidden="true" />
        </button>

        <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-2">
          <button
            type="button"
            onClick={(e) => {
              triggerRipple(e);
              onNavigate("overview");
            }}
            aria-label="Home: Overview"
            className="press-physics flex min-h-[36px] items-center rounded px-1.5 text-zinc-400 hover:bg-zinc-900 hover:text-zinc-100"
          >
            <Home className="h-4 w-4" aria-hidden="true" />
          </button>
          <span className="text-zinc-600" aria-hidden="true">
            /
          </span>

          <AnimatePresence mode="wait">
            {activeView === "analysis" ? (
              <motion.div
                key={`crumb-analysis-${selectedId ?? "none"}`}
                initial={{ opacity: 0, x: -6 }}
                animate={{
                  opacity: 1,
                  x: 0,
                  transition: { duration: 0.2, ease: EASE_OUT_EXPO },
                }}
                exit={{
                  opacity: 0,
                  x: 6,
                  transition: { duration: 0.14, ease: EASE_OUT_EXPO },
                }}
                className="flex min-w-0 items-center gap-2"
              >
                <button
                  type="button"
                  onClick={(e) => {
                    triggerRipple(e);
                    onGoQueue();
                  }}
                  className="press-physics truncate rounded px-1.5 py-1 text-zinc-400 hover:bg-zinc-900 hover:text-zinc-100"
                >
                  Incident Queue
                </button>
                <span className="text-zinc-600" aria-hidden="true">
                  /
                </span>
                <span className="truncate font-mono font-medium text-zinc-100">
                  {selectedId ?? "No Incident Selected"}
                </span>
              </motion.div>
            ) : (
              <motion.button
                key={`crumb-${activeView}`}
                type="button"
                initial={{ opacity: 0, x: -6 }}
                animate={{
                  opacity: 1,
                  x: 0,
                  transition: { duration: 0.2, ease: EASE_OUT_EXPO },
                }}
                exit={{
                  opacity: 0,
                  x: 6,
                  transition: { duration: 0.14, ease: EASE_OUT_EXPO },
                }}
                onClick={(e) => {
                  triggerRipple(e);
                  onNavigate(activeView);
                }}
                className="press-physics truncate rounded px-1.5 py-1 font-medium text-zinc-100 hover:bg-zinc-900"
              >
                {VIEW_LABELS[activeView]}
              </motion.button>
            )}
          </AnimatePresence>
        </nav>
      </div>

      <div className="flex shrink-0 items-center gap-2.5">
        <AnimatePresence mode="wait">
          <motion.span
            key={simText}
            initial={{ opacity: 0, y: -3 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 3 }}
            transition={{ duration: 0.16, ease: EASE_OUT_EXPO }}
            className="hidden w-[152px] shrink-0 truncate text-right text-xs font-medium tabular-nums text-zinc-400 lg:inline-block"
          >
            {simText}
          </motion.span>
        </AnimatePresence>

        <AnimatedSelect
          id="topbar-replay-speed"
          ariaLabel="Replay speed"
          value={String(speed)}
          options={SPEED_OPTIONS}
          onChange={(val) => onSpeedChange(Number(val))}
          disabled={isRunning}
          menuMinWidth={90}
          triggerClassName="min-h-[36px] border-zinc-800 bg-zinc-950 text-zinc-200 hover:border-zinc-700 hover:bg-zinc-900 tabular-nums"
        />

        <button
          type="button"
          onClick={handleExportClick}
          disabled={!canExport || exportPhase === "loading"}
          aria-busy={exportPhase === "loading" ? "true" : undefined}
          className={cn(
            "press-physics flex min-h-[36px] min-w-[126px] items-center justify-center gap-2 rounded-md border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs font-medium text-zinc-300 hover:border-zinc-700 hover:bg-zinc-900 hover:text-zinc-100 disabled:opacity-40 sm:text-sm",
            exportPhase === "loading" && "pointer-events-none opacity-70"
          )}
        >
          <AnimatePresence mode="wait">
            {exportPhase === "loading" ? (
              <motion.span
                key="exp-load"
                initial={{ opacity: 0, scale: 0.9 }}
                animate={{ opacity: 1, scale: 1 }}
                exit={{ opacity: 0, scale: 0.9 }}
                transition={{ duration: 0.14 }}
                className="flex items-center gap-2"
              >
                <Spinner size={16} className="text-orange-400" />
                <span>Exporting...</span>
              </motion.span>
            ) : exportPhase === "done" ? (
              <motion.span
                key="exp-done"
                initial={{ opacity: 0, scale: 0.9 }}
                animate={{ opacity: 1, scale: 1 }}
                exit={{ opacity: 0, scale: 0.9 }}
                transition={{ duration: 0.14 }}
                className="flex items-center gap-2 text-emerald-300"
              >
                <Check className="h-4 w-4" aria-hidden="true" />
                <span>Exported</span>
              </motion.span>
            ) : (
              <motion.span
                key="exp-idle"
                initial={{ opacity: 0, scale: 0.9 }}
                animate={{ opacity: 1, scale: 1 }}
                exit={{ opacity: 0, scale: 0.9 }}
                transition={{ duration: 0.14 }}
                className="flex items-center gap-2"
              >
                <Download className="h-4 w-4" aria-hidden="true" />
                <span className="hidden sm:inline">Export Report</span>
              </motion.span>
            )}
          </AnimatePresence>
        </button>
      </div>
    </header>
  );
}
