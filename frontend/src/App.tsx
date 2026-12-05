import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, MotionConfig, motion } from "framer-motion";
import { X } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { DemoToast, type DemoToastData } from "@/components/DemoToast";
import { IncidentQueueView } from "@/components/IncidentQueueView";
import { MitreCoverageView } from "@/components/MitreCoverageView";
import { OverviewView } from "@/components/OverviewView";
import { SettingsView } from "@/components/SettingsView";
import { Sidebar, type ActiveView } from "@/components/Sidebar";
import { StateFenceView } from "@/components/StateFenceView";
import { ThreatAnalysisView } from "@/components/ThreatAnalysisView";
import { TopBar } from "@/components/TopBar";
import { PanelSpinner } from "@/components/ui/Spinner";
import {
  useConfig,
  useIncidents,
  useMetrics,
  useSetSource,
  useSimulation,
  useSource,
  useStartSimulation,
  useStatus,
} from "@/hooks/useIncidents";
import { useTriageWebSocket } from "@/hooks/useTriageWebSocket";
import { useWeightedTransition } from "@/hooks/useWeightedTransition";
import { DEMO_MODE } from "@/lib/demoMode";
import { BANNER_VARIANTS, PAGE_VARIANTS } from "@/lib/motion";
import { KIND_TO_MODE } from "@/lib/telemetrySource";
import type {
  AnalystTier,
  IncidentCluster,
  Priority,
  SourceKind,
} from "@/types/incident";

const TIER_STORAGE_KEY = "soc.analystTier";

function loadStoredTier(): AnalystTier {
  try {
    return window.localStorage.getItem(TIER_STORAGE_KEY) === "T1" ? "T1" : "T2";
  } catch {
    return "T2";
  }
}

function useNow(intervalMs = 15_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(id);
  }, [intervalMs]);
  return now;
}

export default function App() {
  const queryClient = useQueryClient();
  const { connected } = useTriageWebSocket();
  const {
    data: incidents = [],
    isLoading,
    isError,
    error,
    refetch,
  } = useIncidents();
  const { data: metrics } = useMetrics();
  const { data: status } = useStatus();
  const { data: config } = useConfig();
  const { data: sourceStatus } = useSource();
  const setSource = useSetSource();
  const { data: simulation } = useSimulation();
  const startSim = useStartSimulation();

  const [activeView, setActiveView] = useState<ActiveView>("overview");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [speed, setSpeed] = useState<number>(5);
  const [priorityFilter, setPriorityFilter] = useState<"All" | Priority>("All");
  const [searchQuery, setSearchQuery] = useState("");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [analystTier, setAnalystTier] = useState<AnalystTier>(loadStoredTier);
  const [demoNoticeDismissed, setDemoNoticeDismissed] = useState(false);
  const [pendingTierLabel, setPendingTierLabel] = useState<
    "Tier-1" | "Tier-2"
  >("Tier-2");
  const [pendingSourceLabel, setPendingSourceLabel] = useState("MOCK");
  const [sourcePulseId, setSourcePulseId] = useState(0);
  const nowMs = useNow(15_000);

  const viewTransition = useWeightedTransition(400);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  // Navigation is committed immediately so the page never collapses into a
  // spinner (which used to reset scroll and flash a blank frame).
  const handleNavigate = useCallback(
    (view: ActiveView) => {
      if (view === activeView) return;
      if (view === "analysis" && !selectedId && incidents.length > 0) {
        setSelectedId(incidents[0].cluster_id);
      }
      setActiveView(view);
    },
    [activeView, incidents, selectedId]
  );

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: 0, behavior: "auto" });
  }, [activeView]);

  const handleSelectIncident = useCallback(
    (clusterId: string) => {
      if (activeView === "analysis" && selectedId === clusterId) return;
      viewTransition.trigger(`row:${clusterId}`, () => {
        setSelectedId(clusterId);
        setActiveView("analysis");
      });
    },
    [activeView, selectedId, viewTransition]
  );

  const handleGoQueue = useCallback(() => {
    if (activeView === "queue") return;
    setActiveView("queue");
  }, [activeView]);

  const [demoToast, setDemoToast] = useState<DemoToastData | null>(null);

  const showToast = useCallback((title: string, message: string) => {
    setDemoToast({
      id: Date.now(),
      title,
      message,
    });
  }, []);

  const handleDemoLogout = useCallback(() => {
    showToast(
      "Session locked in demo mode",
      "Logout is disabled in the SOC demo environment. You remain signed in (Wazuh 4.x Telemetry)."
    );
  }, [showToast]);

  const handleTierChange = useCallback(
    (nextTier: AnalystTier) => {
      if (nextTier === analystTier && !viewTransition.isTransitioning) return;
      setPendingTierLabel(nextTier === "T1" ? "Tier-1" : "Tier-2");
      try {
        window.localStorage.setItem(TIER_STORAGE_KEY, nextTier);
      } catch {
        /* storage unavailable */
      }
      viewTransition.trigger(
        "tier",
        () => {
          setAnalystTier(nextTier);
          if (
            nextTier === "T1" &&
            activeView !== "overview" &&
            activeView !== "queue" &&
            activeView !== "analysis"
          ) {
            setActiveView("overview");
          }
          showToast(
            nextTier === "T1"
              ? "Tier-1 workspace active"
              : "Tier-2 workspace active",
            nextTier === "T1"
              ? "Focused screening view: Incident Queue and plain-language Threat Brief."
              : "Forensic Tier-2 view: full rule telemetry, MITRE paths, and Settings."
          );
        },
        450
      );
    },
    [activeView, analystTier, showToast, viewTransition]
  );

  useEffect(() => {
    if (!demoToast) return;
    const timer = window.setTimeout(() => {
      setDemoToast(null);
    }, 4000);
    return () => window.clearTimeout(timer);
  }, [demoToast?.id]);

  const handleTelemetrySourceChange = useCallback(
    async (next: { kind: SourceKind; endpoint: string }) => {
      const nextLabel = KIND_TO_MODE[next.kind];
      setPendingSourceLabel(nextLabel);
      try {
        const updated = await setSource.mutateAsync({
          kind: next.kind,
          endpoint: next.endpoint,
          speed,
          autostart: true,
        });
        setSourcePulseId((n) => n + 1);
        setSelectedId(null);
        viewTransition.trigger("source", () => setActiveView("queue"), 450);
        setDemoToast({
          id: Date.now(),
          title: `Source switched to ${updated.label}`,
          message: updated.recorded
            ? "Recorded Wazuh responses (offline). Queue rebuilt from captured telemetry."
            : updated.endpoint,
        });
      } catch (err) {
        setDemoToast({
          id: Date.now(),
          title: "Source switch failed",
          message:
            err instanceof Error
              ? err.message
              : "Could not switch telemetry source.",
        });
      }
    },
    [setSource, speed, viewTransition]
  );

  const handleResetComplete = useCallback(() => {
    setSelectedId(null);
    setActiveView("queue");
    setPriorityFilter("All");
    setSearchQuery("");
  }, []);

  const filteredIncidents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return incidents.filter((inc) => {
      if (priorityFilter !== "All" && inc.priority_level !== priorityFilter) {
        return false;
      }
      if (!q) return true;
      return (
        inc.cluster_id.toLowerCase().includes(q) ||
        inc.entity_key.toLowerCase().includes(q) ||
        inc.agent_names.some((a) => a.toLowerCase().includes(q)) ||
        inc.mitre_tactics.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [incidents, priorityFilter, searchQuery]);

  const handleExportReport = useCallback(() => {
    let payload: unknown;
    let filename = "soc-queue-report.json";
    if (activeView === "analysis" && selectedId) {
      const detail = queryClient.getQueryData<IncidentCluster>([
        "incident",
        selectedId,
      ]);
      payload =
        detail ??
        incidents.find((i) => i.cluster_id === selectedId) ?? {
          cluster_id: selectedId,
        };
      filename = `soc-incident-${selectedId}.json`;
    } else {
      payload = {
        exported_at: new Date().toISOString(),
        metrics: metrics ?? null,
        incidents,
      };
    }
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }, [activeView, incidents, metrics, queryClient, selectedId]);

  const pendingNav: ActiveView | null =
    viewTransition.pendingKey === "overview" ||
    viewTransition.pendingKey === "queue" ||
    viewTransition.pendingKey === "analysis" ||
    viewTransition.pendingKey === "mitre" ||
    viewTransition.pendingKey === "statefence" ||
    viewTransition.pendingKey === "settings"
      ? viewTransition.pendingKey
      : viewTransition.pendingKey?.startsWith("row:")
        ? "analysis"
        : null;

  const pendingRowId = viewTransition.pendingKey?.startsWith("row:")
    ? viewTransition.pendingKey.slice(4)
    : null;

  const renderView = () => {
    const isWorkspaceReload =
      viewTransition.pendingKey === "tier" ||
      viewTransition.pendingKey === "source";
    if (viewTransition.isTransitioning && isWorkspaceReload) {
      return (
        <PanelSpinner
          key="view-loading"
          className="min-h-[60vh]"
          label={
            viewTransition.pendingKey === "source"
              ? `Loading ${pendingSourceLabel} telemetry`
              : `Loading ${pendingTierLabel} workspace`
          }
        />
      );
    }

    if (activeView === "overview") {
      return (
        <motion.div
          key="view-overview"
          variants={PAGE_VARIANTS}
          initial="initial"
          animate="animate"
          exit="exit"
        >
          <OverviewView
            incidents={incidents}
            metrics={metrics}
            status={status}
            sourceStatus={sourceStatus ?? status?.source}
            config={config}
            simulation={simulation}
            connected={connected}
            isLoading={isLoading}
            isError={isError}
            errorMessage={error instanceof Error ? error.message : undefined}
            isStarting={startSim.isPending}
            onRetry={() => refetch()}
            onStartReplay={() => startSim.mutate({ speed })}
            onSelectIncident={handleSelectIncident}
            nowMs={nowMs}
          />
        </motion.div>
      );
    }

    if (activeView === "queue") {
      return (
        <motion.div
          key="view-queue"
          variants={PAGE_VARIANTS}
          initial="initial"
          animate="animate"
          exit="exit"
        >
          <IncidentQueueView
            incidents={filteredIncidents}
            totalCount={incidents.length}
            metrics={metrics}
            status={status}
            windowMinutes={config?.window_minutes}
            isLoading={isLoading}
            isError={isError}
            errorMessage={error instanceof Error ? error.message : undefined}
            onRetry={() => refetch()}
            onStartReplay={() => startSim.mutate({ speed })}
            priorityFilter={priorityFilter}
            onPriorityFilterChange={setPriorityFilter}
            searchQuery={searchQuery}
            onSearchQueryChange={setSearchQuery}
            onClearFilters={() => {
              setPriorityFilter("All");
              setSearchQuery("");
            }}
            selectedId={selectedId}
            pendingRowId={pendingRowId}
            onSelectIncident={handleSelectIncident}
            nowMs={nowMs}
            tier={analystTier}
          />
        </motion.div>
      );
    }

    if (activeView === "analysis") {
      return (
        <motion.div
          key={`view-analysis-${selectedId ?? "empty"}`}
          variants={PAGE_VARIANTS}
          initial="initial"
          animate="animate"
          exit="exit"
        >
          <ThreatAnalysisView
            clusterId={selectedId}
            nowMs={nowMs}
            tier={analystTier}
            onBackToQueue={handleGoQueue}
            onStartReplay={() => startSim.mutate({ speed })}
            onNotify={showToast}
          />
        </motion.div>
      );
    }

    if (activeView === "mitre") {
      return (
        <motion.div
          key="view-mitre"
          variants={PAGE_VARIANTS}
          initial="initial"
          animate="animate"
          exit="exit"
        >
          <MitreCoverageView
            incidents={incidents}
            pendingRowId={pendingRowId}
            onSelectIncident={handleSelectIncident}
            onStartReplay={() => startSim.mutate({ speed })}
          />
        </motion.div>
      );
    }

    if (activeView === "settings") {
      return (
        <motion.div
          key="view-settings"
          variants={PAGE_VARIANTS}
          initial="initial"
          animate="animate"
          exit="exit"
        >
          <SettingsView onNotify={showToast} />
        </motion.div>
      );
    }

    return (
      <motion.div
        key="view-statefence"
        variants={PAGE_VARIANTS}
        initial="initial"
        animate="animate"
        exit="exit"
      >
        <StateFenceView
          incidents={incidents}
          status={status}
          pendingRowId={pendingRowId}
          onSelectIncident={handleSelectIncident}
        />
      </motion.div>
    );
  };

  return (
    <MotionConfig reducedMotion="user">
      <div className="flex h-screen overflow-hidden bg-[#050505] text-zinc-300">
        <Sidebar
          activeView={activeView}
          pendingNav={pendingNav}
          onNavigate={handleNavigate}
          selectedId={selectedId}
          incidentCount={incidents.length}
          connected={connected}
          status={status}
          simulation={simulation}
          speed={speed}
          onResetComplete={handleResetComplete}
          mobileOpen={mobileMenuOpen}
          onMobileClose={() => setMobileMenuOpen(false)}
          tier={analystTier}
          onTierChange={handleTierChange}
          onDemoLogout={handleDemoLogout}
          sourceStatus={sourceStatus ?? status?.source}
          sourcePulseId={sourcePulseId}
          onTelemetrySourceChange={handleTelemetrySourceChange}
        />

        <main className="relative flex h-full min-w-0 flex-1 flex-col overflow-hidden bg-zinc-950">
          {/* Subtle warm top gradient glow (dose-capped to 1 ambient layer, zero blur filter) */}
          <div
            aria-hidden="true"
            className="pointer-events-none absolute top-0 left-0 z-0 h-96 w-full bg-[radial-gradient(ellipse_75%_65%_at_50%_0%,rgba(124,45,18,0.14),transparent_72%)]"
          />

          <TopBar
            activeView={activeView}
            selectedId={selectedId}
            onGoQueue={handleGoQueue}
            onNavigate={handleNavigate}
            onOpenMobileMenu={() => setMobileMenuOpen(true)}
            speed={speed}
            onSpeedChange={setSpeed}
            simulation={simulation}
            onExportReport={handleExportReport}
            canExport={incidents.length > 0 || Boolean(selectedId)}
          />

          <AnimatePresence>
            {DEMO_MODE && !demoNoticeDismissed && (
              <motion.div
                key="demo-mode-banner"
                role="status"
                variants={BANNER_VARIANTS}
                initial="initial"
                animate="animate"
                exit="exit"
                className="relative z-10 flex items-center justify-between gap-3 border-b border-orange-500/20 bg-zinc-900/90 px-4 py-2 text-xs text-zinc-200 md:px-8"
              >
                <p className="leading-relaxed">
                  Static demo: runs entirely in your browser with the bundled
                  44-alert Wazuh dataset and the deterministic mock AI engine.
                  Clone the repo to run the FastAPI backend, live Wazuh sources,
                  and LLM providers.
                </p>
                <button
                  type="button"
                  aria-label="Dismiss demo notice"
                  onClick={() => setDemoNoticeDismissed(true)}
                  className="press-physics inline-flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-md border border-zinc-700/80 bg-zinc-900 text-zinc-300 transition-colors duration-200 hover:bg-zinc-800 hover:text-zinc-100"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </motion.div>
            )}
          </AnimatePresence>

          <div
            ref={scrollRef}
            className="stable-scroll-gutter relative z-10 flex-1 overflow-y-auto overscroll-contain p-4 md:p-8"
          >
            <AnimatePresence mode="wait">{renderView()}</AnimatePresence>
          </div>
        </main>
        <DemoToast toast={demoToast} onDismiss={() => setDemoToast(null)} />
      </div>
    </MotionConfig>
  );
}
