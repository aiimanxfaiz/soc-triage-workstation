import { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Gauge,
  LayoutGrid,
  Play,
  RotateCcw,
  ScanLine,
  ShieldCheck,
  Siren,
  SlidersHorizontal,
  Square,
  X,
} from "lucide-react";
import { ProfileMenu } from "@/components/ProfileMenu";
import { StreamSourceMenu } from "@/components/StreamSourceMenu";
import { IconSpinnerSwap } from "@/components/ui/Spinner";
import {
  useResetSimulation,
  useStartSimulation,
  useStopSimulation,
} from "@/hooks/useIncidents";
import {
  EASE_OUT_EXPO,
  MODAL_BACKDROP,
  SPRING_PILL,
  triggerRipple,
} from "@/lib/motion";
import type {
  AnalystTier,
  SimulationState,
  SourceKind,
  SourceStatus,
  StatusResponse,
} from "@/types/incident";

import { cn } from "@/lib/utils";

export type ActiveView =
  | "overview"
  | "queue"
  | "analysis"
  | "mitre"
  | "statefence"
  | "settings";

interface SidebarProps {
  activeView: ActiveView;
  pendingNav: ActiveView | null;
  onNavigate: (view: ActiveView) => void;
  selectedId: string | null;
  incidentCount: number;
  connected: boolean;
  status?: StatusResponse;
  simulation?: SimulationState;
  speed: number;
  onResetComplete: () => void;
  mobileOpen: boolean;
  onMobileClose: () => void;
  tier: AnalystTier;
  onTierChange: (tier: AnalystTier) => void;
  onDemoLogout: () => void;
  sourceStatus?: SourceStatus;
  sourcePulseId: number;
  onTelemetrySourceChange: (next: {
    kind: SourceKind;
    endpoint: string;
  }) => Promise<void>;
}

export function Sidebar({
  activeView,
  pendingNav,
  onNavigate,
  selectedId,
  incidentCount,
  connected,
  status,
  simulation,
  speed,
  onResetComplete,
  mobileOpen,
  onMobileClose,
  tier,
  onTierChange,
  onDemoLogout,
  sourceStatus,
  sourcePulseId,
  onTelemetrySourceChange,
}: SidebarProps) {
  const startSim = useStartSimulation();
  const stopSim = useStopSimulation();
  const resetSim = useResetSimulation();
  const [openMenu, setOpenMenu] = useState<"stream" | "profile" | null>(null);

  const isRunning = Boolean(simulation?.running);
  const processed = simulation?.processed ?? 0;
  const total = simulation?.total ?? 0;

  useEffect(() => {
    if (!mobileOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onMobileClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [mobileOpen, onMobileClose]);

  // Drop any open popover when the mobile drawer closes so it can't re-mount expanded.
  useEffect(() => {
    if (!mobileOpen) setOpenMenu(null);
  }, [mobileOpen]);

  const handlePrimaryAction = (e: React.MouseEvent<HTMLButtonElement>) => {
    triggerRipple(e);
    if (isRunning) {
      stopSim.mutate();
    } else {
      startSim.mutate({ speed });
    }
  };

  const handleReset = (e: React.MouseEvent<HTMLButtonElement>) => {
    triggerRipple(e);
    resetSim.mutate(undefined, {
      onSuccess: () => {
        onResetComplete();
        onMobileClose();
      },
    });
  };

  const allNavItems: Array<{
    id: ActiveView;
    label: string;
    icon: typeof Siren;
    badge?: string;
    isMonoBadge?: boolean;
  }> = [
    {
      id: "overview",
      label: "Overview",
      icon: Gauge,
    },
    {
      id: "queue",
      label: "Incident Queue",
      icon: Siren,
      badge: incidentCount > 0 ? String(incidentCount) : undefined,
      isMonoBadge: false,
    },
    {
      id: "analysis",
      label: "Threat Analysis",
      icon: LayoutGrid,
      badge: selectedId ?? undefined,
      isMonoBadge: true,
    },
    {
      id: "mitre",
      label: "MITRE Coverage",
      icon: ScanLine,
    },
    {
      id: "statefence",
      label: "AI & StateFence",
      icon: ShieldCheck,
    },
    {
      id: "settings",
      label: "Settings",
      icon: SlidersHorizontal,
    },
  ];

  const navItems =
    tier === "T1"
      ? allNavItems.filter(
          (item) =>
            item.id === "overview" ||
            item.id === "queue" ||
            item.id === "analysis"
        )
      : allNavItems;

  const providerLabel = status
    ? `${status.provider.toUpperCase()} / ${status.model}`
    : "MOCK / deterministic-mock-v1";

  const renderNav = (layoutPrefix: string) => (
    <div className="flex h-full w-64 flex-col border-r border-zinc-800/60 bg-zinc-950/90 pt-6 pb-4">
      <div className="mb-7 flex items-center justify-between px-5">
        <div className="flex items-center gap-2.5">
          <div
            className="h-2 w-2 rounded-full bg-orange-500"
            aria-hidden="true"
          />
          <span className="text-base font-semibold tracking-tight text-zinc-100">
            SOC • TRIAGE
          </span>
        </div>
        <button
          type="button"
          onClick={(e) => {
            triggerRipple(e);
            onMobileClose();
          }}
          aria-label="Close navigation menu"
          className="press-physics flex h-9 w-9 items-center justify-center rounded-md text-zinc-400 hover:bg-zinc-900 hover:text-zinc-100 md:hidden"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      {/* Primary Action Row */}
      <div className="mb-6 flex gap-2 px-4">
        <button
          type="button"
          onClick={handlePrimaryAction}
          disabled={startSim.isPending || stopSim.isPending}
          className={cn(
            "press-physics flex min-h-[40px] flex-1 items-center justify-center gap-2 rounded-md border px-3 py-2 text-sm font-medium text-white shadow-lg disabled:opacity-70",
            isRunning
              ? "border-zinc-600 bg-zinc-800 shadow-black/40 hover:bg-zinc-700"
              : "border-orange-400/20 bg-gradient-to-b from-orange-500 to-orange-600 shadow-orange-900/20 hover:from-orange-400 hover:to-orange-500"
          )}
        >
          <IconSpinnerSwap
            loading={startSim.isPending || stopSim.isPending}
            spinnerClassName="text-white"
            icon={
              isRunning ? (
                <Square className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
              )
            }
          />
          <span className="tabular-nums">
            {isRunning ? `Stop (${processed}/${total})` : "Replay Telemetry"}
          </span>
        </button>

        <button
          type="button"
          onClick={handleReset}
          disabled={
            isRunning ||
            resetSim.isPending ||
            (incidentCount === 0 && !simulation?.completed)
          }
          aria-label="Reset Queue"
          title="Reset Queue"
          className="press-physics flex min-h-[40px] w-10 items-center justify-center rounded-md border border-zinc-700/60 bg-zinc-800/50 text-zinc-300 hover:bg-zinc-800 hover:text-zinc-100 disabled:opacity-40"
        >
          <IconSpinnerSwap
            loading={resetSim.isPending}
            spinnerClassName="text-orange-400"
            icon={<RotateCcw className="h-4 w-4" aria-hidden="true" />}
          />
        </button>
      </div>

      {/* Navigation */}
      <nav
        aria-label="Workstation views"
        className="flex-1 space-y-1 overflow-y-auto px-3"
      >
        <AnimatePresence initial={false}>
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;
            const isLoadingNav = pendingNav === item.id;
            return (
              <motion.button
                key={item.id}
                type="button"
                initial={{ opacity: 0, x: -6 }}
                animate={{
                  opacity: 1,
                  x: 0,
                  transition: { duration: 0.2, ease: EASE_OUT_EXPO },
                }}
                exit={{
                  opacity: 0,
                  x: -6,
                  transition: { duration: 0.14, ease: EASE_OUT_EXPO },
                }}
                onClick={(e) => {
                  triggerRipple(e);
                  setOpenMenu(null);
                  onNavigate(item.id);
                  onMobileClose();
                }}
                aria-current={active ? "page" : undefined}
                aria-busy={isLoadingNav ? "true" : undefined}
                className={cn(
                  "press-physics isolate group relative flex min-h-[40px] w-full items-center justify-between rounded-md px-3 py-2 text-left text-sm font-medium",
                  active
                    ? "text-zinc-100"
                    : "text-zinc-400 hover:bg-zinc-900/50 hover:text-zinc-100",
                  isLoadingNav && "pointer-events-none opacity-70"
                )}
              >
                {active && (
                  <motion.span
                    layoutId={`${layoutPrefix}-active-bg`}
                    transition={SPRING_PILL}
                    aria-hidden="true"
                    className="pointer-events-none absolute inset-0 z-0 rounded-md border border-zinc-800/80 bg-zinc-900/90 shadow-sm shadow-black/40"
                  />
                )}
                {active && (
                  <motion.span
                    layoutId={`${layoutPrefix}-active-bar`}
                    transition={SPRING_PILL}
                    aria-hidden="true"
                    className="pointer-events-none absolute inset-y-0 left-0 z-10 my-auto h-5 w-[3px] rounded-full bg-orange-500"
                  />
                )}

                <span className="relative z-10 flex items-center gap-3">
                  <IconSpinnerSwap
                    loading={isLoadingNav}
                    spinnerClassName="text-orange-400"
                    icon={
                      <Icon
                        className={cn(
                          "h-4 w-4 shrink-0 transition-transform duration-200 ease-out group-hover:translate-x-0.5",
                          active ? "text-orange-500" : "text-zinc-400"
                        )}
                        aria-hidden="true"
                      />
                    }
                  />
                  <span>{item.label}</span>
                </span>

                <AnimatePresence mode="popLayout">
                  {item.badge && (
                    <motion.span
                      key={item.badge}
                      initial={{ opacity: 0, scale: 0.85 }}
                      animate={{ opacity: 1, scale: 1 }}
                      exit={{ opacity: 0, scale: 0.85 }}
                      transition={{ duration: 0.18, ease: EASE_OUT_EXPO }}
                      className={cn(
                        "relative z-10 rounded bg-zinc-800/90 px-1.5 py-0.5 text-[11px] font-medium tabular-nums text-zinc-300",
                        item.isMonoBadge && "font-mono"
                      )}
                    >
                      {item.badge}
                    </motion.span>
                  )}
                </AnimatePresence>
              </motion.button>
            );
          })}
        </AnimatePresence>
      </nav>

      {/* Bottom Engine & Operator Status */}
      <div className="mt-auto space-y-3 px-4 pt-4">
        <StreamSourceMenu
          status={sourceStatus ?? status?.source}
          connected={connected}
          aiLabel={providerLabel}
          pulseId={sourcePulseId}
          open={openMenu === "stream"}
          onOpenChange={(next) => setOpenMenu(next ? "stream" : null)}
          onSelect={async (next) => {
            onMobileClose();
            await onTelemetrySourceChange(next);
          }}
        />

        <div className="border-t border-zinc-800/60 pt-3">
          <ProfileMenu
            tier={tier}
            open={openMenu === "profile"}
            onOpenChange={(next) => setOpenMenu(next ? "profile" : null)}
            onTierChange={(next) => {
              onMobileClose();
              onTierChange(next);
            }}
            onDemoLogout={() => {
              onMobileClose();
              onDemoLogout();
            }}
          />
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="relative z-20 hidden h-full shrink-0 md:flex">
        {renderNav("desktop-sidebar")}
      </aside>

      <AnimatePresence>
        {mobileOpen && (
          <div className="fixed inset-0 z-50 flex md:hidden">
            <motion.div
              aria-hidden="true"
              variants={MODAL_BACKDROP}
              initial="initial"
              animate="animate"
              exit="exit"
              onClick={onMobileClose}
              className="fixed inset-0 bg-black/75"
            />
            <motion.aside
              role="dialog"
              aria-modal="true"
              aria-label="Navigation menu"
              initial={{ x: -272, scale: 0.96, opacity: 0 }}
              animate={{
                x: 0,
                scale: 1,
                opacity: 1,
                transition: { duration: 0.26, ease: EASE_OUT_EXPO },
              }}
              exit={{
                x: -272,
                scale: 0.96,
                opacity: 0,
                transition: { duration: 0.2, ease: EASE_OUT_EXPO },
              }}
              className="relative z-10 h-full"
            >
              {renderNav("mobile-sidebar")}
            </motion.aside>
          </div>
        )}
      </AnimatePresence>
    </>
  );
}
