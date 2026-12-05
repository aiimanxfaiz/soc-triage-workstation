import {
  Fragment,
  memo,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { AnimatePresence, motion } from "framer-motion";
import { ArrowLeft, ChevronRight, Search } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { IconSpinnerSwap } from "@/components/ui/Spinner";
import {
  ACCORDION_CONTENT,
  BANNER_VARIANTS,
  EASE_OUT_EXPO,
  PAGE_VARIANTS,
} from "@/lib/motion";
import { cn, formatTime, levelClass } from "@/lib/utils";
import type { NormalizedAlert } from "@/types/incident";

interface EvidenceViewerProps {
  alerts: NormalizedAlert[];
  highlightId: string | null;
  jumpedFromCitation: boolean;
  onBackToBrief?: () => void;
  onHighlightConsumed?: () => void;
}

interface EvidenceRowProps {
  alert: NormalizedAlert;
  index: number;
  isExpanded: boolean;
  isHighlighted: boolean;
  onToggle: (alertId: string) => void;
  registerRef: (alertId: string, node: HTMLTableRowElement | null) => void;
}

const EvidenceRow = memo(function EvidenceRow({
  alert,
  index,
  isExpanded,
  isHighlighted,
  onToggle,
  registerRef,
}: EvidenceRowProps) {
  const formattedJson = useMemo(
    () => (isExpanded ? JSON.stringify(alert.raw_event, null, 2) : ""),
    [isExpanded, alert.raw_event]
  );

  return (
    <Fragment>
      <motion.tr
        ref={(node) => registerRef(alert.alert_id, node)}
        initial={{ opacity: 0, y: 4 }}
        animate={{
          opacity: 1,
          y: 0,
          transition: {
            duration: 0.22,
            delay: Math.min(index * 0.025, 0.3),
            ease: EASE_OUT_EXPO,
          },
        }}
        tabIndex={0}
        role="button"
        aria-expanded={isExpanded}
        onClick={() => onToggle(alert.alert_id)}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            onToggle(alert.alert_id);
          }
        }}
        className={cn(
          "cursor-pointer border-b border-zinc-800/40 text-xs transition-colors duration-200 ease-out hover:bg-zinc-800/30 active:scale-[0.995]",
          isHighlighted && "bg-amber-500/15 ring-1 ring-inset ring-amber-400"
        )}
      >
        <td className="px-3 py-3 text-zinc-400">
          <motion.span
            animate={{ rotate: isExpanded ? 90 : 0 }}
            transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
            className="inline-flex"
          >
            <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
          </motion.span>
        </td>
        <td
          className="truncate px-3 py-3 font-mono text-zinc-400"
          title={formatTime(alert.timestamp).replace(" UTC", "")}
        >
          {formatTime(alert.timestamp).replace(" UTC", "")}
        </td>
        <td
          className="truncate px-3 py-3 font-mono font-medium text-amber-300"
          title={alert.alert_id}
        >
          {alert.alert_id}
        </td>
        <td className="truncate px-3 py-3 font-mono text-zinc-300" title={alert.rule_id}>
          {alert.rule_id}
        </td>
        <td className="px-3 py-3">
          <span
            className={cn(
              "inline-flex rounded px-1.5 py-0.5 font-mono text-[11px] font-medium",
              levelClass(alert.rule_level)
            )}
          >
            L{alert.rule_level}
          </span>
        </td>
        <td
          className="truncate px-3 py-3 font-mono text-zinc-300"
          title={`${alert.src_ip || "local"} -> ${alert.dst_ip || "-"}`}
        >
          {alert.src_ip || "local"} -&gt; {alert.dst_ip || "-"}
        </td>
        <td className="truncate px-3 py-3 text-zinc-400" title={alert.agent_name}>
          {alert.agent_name}
        </td>
        <td
          className="truncate px-3 py-3 text-xs text-zinc-200"
          title={alert.rule_description}
        >
          {alert.rule_description}
        </td>
      </motion.tr>
      <AnimatePresence initial={false}>
        {isExpanded && (
          <motion.tr
            key={`json-${alert.alert_id}`}
            initial={{ opacity: 0 }}
            animate={{ opacity: 1, transition: { duration: 0.16 } }}
            exit={{ opacity: 0, transition: { duration: 0.18 } }}
            className="border-b border-zinc-800/40 bg-zinc-950/80"
          >
            <td colSpan={8} className="p-0">
              <motion.div
                variants={ACCORDION_CONTENT}
                initial="initial"
                animate="animate"
                exit="exit"
                className="overflow-hidden"
              >
                <div className="px-5 py-3.5">
                  <div className="mb-2 flex items-center justify-between text-xs text-zinc-300">
                    <span className="font-medium">
                      Raw Wazuh 4.x JSON Record
                    </span>
                    <span className="font-mono text-zinc-400">
                      {alert.alert_id}
                    </span>
                  </div>
                  <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-zinc-800 bg-[#050505] p-3.5 font-mono text-[11px] leading-relaxed text-zinc-200">
                    {formattedJson}
                  </pre>
                </div>
              </motion.div>
            </td>
          </motion.tr>
        )}
      </AnimatePresence>
    </Fragment>
  );
});

export const EvidenceViewer = memo(function EvidenceViewer({
  alerts,
  highlightId,
  jumpedFromCitation,
  onBackToBrief,
  onHighlightConsumed,
}: EvidenceViewerProps) {
  const [query, setQuery] = useState("");
  const [searchBusy, setSearchBusy] = useState(false);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [activeFlashId, setActiveFlashId] = useState<string | null>(null);
  const rowRefs = useRef<Map<string, HTMLTableRowElement>>(new Map());

  const registerRef = useCallback(
    (alertId: string, node: HTMLTableRowElement | null) => {
      if (node) rowRefs.current.set(alertId, node);
      else rowRefs.current.delete(alertId);
    },
    []
  );

  useEffect(() => {
    if (query === "") {
      setSearchBusy(false);
      return;
    }
    setSearchBusy(true);
    const t = window.setTimeout(() => setSearchBusy(false), 200);
    return () => window.clearTimeout(t);
  }, [query]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return alerts;
    return alerts.filter(
      (a) =>
        a.alert_id.toLowerCase().includes(q) ||
        a.rule_id.toLowerCase().includes(q) ||
        a.rule_description.toLowerCase().includes(q) ||
        a.full_log.toLowerCase().includes(q) ||
        a.src_ip.toLowerCase().includes(q) ||
        a.dst_ip.toLowerCase().includes(q) ||
        a.agent_name.toLowerCase().includes(q)
    );
  }, [alerts, query]);

  useEffect(() => {
    if (!highlightId) return;
    if (query.trim() !== "") {
      const visible = filtered.some((a) => a.alert_id === highlightId);
      if (!visible) {
        setQuery("");
      }
    }
    setExpandedIds((prev) => ({ ...prev, [highlightId]: true }));
    setActiveFlashId(highlightId);

    const scrollTimer = window.setTimeout(() => {
      const el = rowRefs.current.get(highlightId);
      if (el) {
        el.scrollIntoView({ block: "center", behavior: "smooth" });
      }
    }, 80);

    const clearTimer = window.setTimeout(() => {
      setActiveFlashId((cur) => (cur === highlightId ? null : cur));
      onHighlightConsumed?.();
    }, 2500);

    return () => {
      window.clearTimeout(scrollTimer);
      window.clearTimeout(clearTimer);
    };
  }, [highlightId]); // eslint-disable-line react-hooks/exhaustive-deps

  const toggleExpand = useCallback((alertId: string) => {
    setExpandedIds((prev) => ({ ...prev, [alertId]: !prev[alertId] }));
  }, []);

  return (
    <div className="flex flex-col gap-3.5">
      <AnimatePresence>
        {jumpedFromCitation && onBackToBrief && (
          <motion.div
            key="back-to-brief-banner"
            variants={BANNER_VARIANTS}
            initial="initial"
            animate="animate"
            exit="exit"
            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200"
          >
            <span>Viewing cited raw Wazuh alert record.</span>
            <Button size="sm" variant="secondary" onClick={onBackToBrief}>
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Back to AI Brief</span>
            </Button>
          </motion.div>
        )}
      </AnimatePresence>

      <div className="flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
        <div className="flex-1">
          <label
            htmlFor="evidence-search"
            className="mb-1 block text-xs font-medium text-zinc-300"
          >
            Filter raw alerts
          </label>
          <div className="relative">
            <IconSpinnerSwap
              loading={searchBusy}
              size={14}
              spinnerClassName="text-orange-400"
              className="pointer-events-none absolute left-3 top-3 sm:top-2.5"
              icon={
                <Search
                  className="h-3.5 w-3.5 text-zinc-400"
                  aria-hidden="true"
                />
              }
            />
            <Input
              id="evidence-search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Alert ID, rule ID, IP, agent, or log text"
              className="border-zinc-800 bg-zinc-950/80 pl-8 text-xs"
            />
          </div>
        </div>
        <span className="shrink-0 pb-1.5 text-xs font-medium tabular-nums text-zinc-400">
          {filtered.length} of {alerts.length} events
        </span>
      </div>

      <AnimatePresence mode="wait">
        {filtered.length === 0 ? (
          <motion.div
            key="evidence-empty"
            variants={PAGE_VARIANTS}
            initial="initial"
            animate="animate"
            exit="exit"
            className="rounded-lg border border-zinc-800/70 bg-zinc-950/60 p-6 text-center text-xs text-zinc-300"
          >
            <p>No raw alerts match "{query}".</p>
            <Button
              size="sm"
              variant="outline"
              onClick={() => setQuery("")}
              className="mt-3"
            >
              Clear filter
            </Button>
          </motion.div>
        ) : (
          <motion.div
            key="evidence-table"
            variants={PAGE_VARIANTS}
            initial="initial"
            animate="animate"
            exit="exit"
            className="overflow-x-auto"
          >
            <table className="w-full table-fixed border-collapse text-left">
              <colgroup>
                <col className="w-[4%]" />
                <col className="w-[14%]" />
                <col className="w-[12%]" />
                <col className="w-[8%]" />
                <col className="w-[7%]" />
                <col className="w-[18%]" />
                <col className="w-[12%]" />
                <col className="w-[25%]" />
              </colgroup>
              <thead>
                <tr className="border-b border-zinc-800/60">
                  <th className="px-3 py-3 text-xs font-medium text-zinc-400">
                    <span className="sr-only">Expand</span>
                  </th>
                  <th className="px-3 py-3 text-xs font-medium text-zinc-400">
                    Timestamp
                  </th>
                  <th className="px-3 py-3 text-xs font-medium text-zinc-400">
                    Alert ID
                  </th>
                  <th className="px-3 py-3 text-xs font-medium text-zinc-400">
                    Rule
                  </th>
                  <th className="px-3 py-3 text-xs font-medium text-zinc-400">
                    Level
                  </th>
                  <th className="px-3 py-3 text-xs font-medium text-zinc-400">
                    Source / Dest
                  </th>
                  <th className="px-3 py-3 text-xs font-medium text-zinc-400">
                    Agent
                  </th>
                  <th className="px-3 py-3 text-xs font-medium text-zinc-400">
                    Description
                  </th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((alert, idx) => (
                  <EvidenceRow
                    key={alert.alert_id}
                    index={idx}
                    alert={alert}
                    isExpanded={Boolean(expandedIds[alert.alert_id])}
                    isHighlighted={activeFlashId === alert.alert_id}
                    onToggle={toggleExpand}
                    registerRef={registerRef}
                  />
                ))}
              </tbody>
            </table>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
});
