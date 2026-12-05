import { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import { AnimatedSelect } from "@/components/ui/AnimatedSelect";
import { InlineSpinnerSlot, PanelSpinner } from "@/components/ui/Spinner";
import { useAudit, useIncidentPrompt } from "@/hooks/useIncidents";
import {
  PAGE_VARIANTS,
  STAGGER_CONTAINER,
  STAGGER_ITEM,
  triggerRipple,
} from "@/lib/motion";
import { cn, formatTime, PRIORITY_TEXT } from "@/lib/utils";
import type { AuditAction, IncidentSummary, StatusResponse } from "@/types/incident";

const AUDIT_ACTION_LABEL: Record<AuditAction, string> = {
  status_change: "Status",
  priority_override: "Override",
  priority_override_cleared: "Cleared",
  ai_triage: "AI Triage",
};

interface StateFenceViewProps {
  incidents: IncidentSummary[];
  status?: StatusResponse;
  pendingRowId: string | null;
  onSelectIncident: (clusterId: string) => void;
}

export function StateFenceView({
  incidents,
  status,
  pendingRowId,
  onSelectIncident,
}: StateFenceViewProps) {
  const [inspectId, setInspectId] = useState<string>("");

  useEffect(() => {
    if (incidents.length === 0) {
      setInspectId("");
    } else if (
      !inspectId ||
      !incidents.some((i) => i.cluster_id === inspectId)
    ) {
      setInspectId(incidents[0].cluster_id);
    }
  }, [incidents, inspectId]);

  const { data: promptData, isLoading: promptLoading } = useIncidentPrompt(
    inspectId || null
  );
  const { data: auditEntries = [], isLoading: auditLoading } = useAudit(100);

  const triaged = incidents.filter((i) => i.triage_result !== null);

  const clusterOptions = incidents.map((inc) => ({
    value: inc.cluster_id,
    label: `${inc.cluster_id} (${inc.entity_key})`,
  }));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h1 className="text-2xl font-semibold tracking-tight text-zinc-100">
          AI &amp; StateFence Guardrails
        </h1>
        <span className="text-xs font-medium text-zinc-400">
          Provider:{" "}
          <span className="text-zinc-200">{status?.provider ?? "mock"}</span> |
          Model:{" "}
          <span className="font-mono text-zinc-200">
            {status?.model ?? "deterministic-mock-v1"}
          </span>
        </span>
      </div>

      {/* Staggered Policy Cards */}
      <motion.div
        variants={STAGGER_CONTAINER(0.05)}
        initial="initial"
        animate="animate"
        className="grid grid-cols-1 gap-4 md:grid-cols-3"
      >
        <motion.div
          variants={STAGGER_ITEM}
          className="glass-panel glass-panel-interactive rounded-xl p-5 hover:-translate-y-[1px]"
        >
          <h2 className="text-sm font-medium text-zinc-100">
            Spotlighting &amp; Sanitizer
          </h2>
          <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
            Encloses raw telemetry in &lt;UNTRUSTED_LOG_DATA&gt; boundaries and
            redacts instruction-injection patterns before LLM inference.
          </p>
        </motion.div>
        <motion.div
          variants={STAGGER_ITEM}
          className="glass-panel glass-panel-interactive rounded-xl p-5 hover:-translate-y-[1px]"
        >
          <h2 className="text-sm font-medium text-zinc-100">
            Deterministic Severity Guard
          </h2>
          <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
            Overrides modal volume-anchoring errors whenever rule_level &gt;= 12
            or execution/credential-dumping signatures are present.
          </p>
        </motion.div>
        <motion.div
          variants={STAGGER_ITEM}
          className="glass-panel glass-panel-interactive rounded-xl p-5 hover:-translate-y-[1px]"
        >
          <h2 className="text-sm font-medium text-zinc-100">
            Citation &amp; Action Guard
          </h2>
          <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
            Prunes ungrounded [Alert_ID] references and strips high-impact
            containment actions unless at least 2 distinct alerts corroborate.
          </p>
        </motion.div>
      </motion.div>

      {/* Guarded Triage Audit Trail */}
      <section className="min-w-0">
        <h2 className="mb-4 border-b border-zinc-800/60 pb-3 text-base font-medium text-zinc-200">
          Guardrail Audit Trail ({triaged.length} triaged cluster(s))
        </h2>
        <AnimatePresence mode="wait">
          {triaged.length === 0 ? (
            <motion.p
              key="audit-empty"
              variants={PAGE_VARIANTS}
              initial="initial"
              animate="animate"
              exit="exit"
              className="text-xs text-zinc-400"
            >
              No clusters have been triaged yet. Open any incident in Threat
              Analysis and run AI Triage to view guardrail enforcement logs.
            </motion.p>
          ) : (
            <motion.div
              key="audit-list"
              variants={STAGGER_CONTAINER(0.04)}
              initial="initial"
              animate="animate"
              exit="exit"
              className="divide-y divide-zinc-800/60"
            >
              {triaged.map((inc) => {
                const res = inc.triage_result!;
                const isOpening = pendingRowId === inc.cluster_id;
                return (
                  <motion.div
                    key={inc.cluster_id}
                    variants={STAGGER_ITEM}
                    className="py-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {res.is_guardrail_altered ? (
                          <ShieldAlert
                            className="h-4 w-4 text-amber-300"
                            aria-hidden="true"
                          />
                        ) : (
                          <ShieldCheck
                            className="h-4 w-4 text-emerald-400"
                            aria-hidden="true"
                          />
                        )}
                        <button
                          type="button"
                          aria-busy={isOpening ? "true" : undefined}
                          onClick={(e) => {
                            triggerRipple(e);
                            onSelectIncident(inc.cluster_id);
                          }}
                          className={cn(
                            "press-physics inline-flex items-center rounded px-1.5 py-0.5 font-mono text-sm font-medium text-zinc-100 hover:bg-zinc-900 hover:text-orange-300",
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
                              "transition-opacity duration-150",
                              isOpening && "opacity-0"
                            )}
                          >
                            {inc.cluster_id}: {inc.entity_key}
                          </span>
                        </button>
                      </div>
                      <span
                        className={cn(
                          "text-xs",
                          PRIORITY_TEXT[res.severity]
                        )}
                      >
                        Final Severity: {res.severity}
                      </span>
                    </div>
                    {res.guardrail_notes.length > 0 && (
                      <ul className="mt-2 list-disc space-y-1 pl-5 font-mono text-[11px] text-amber-200">
                        {res.guardrail_notes.map((n, idx) => (
                          <li key={idx}>{n}</li>
                        ))}
                      </ul>
                    )}
                  </motion.div>
                );
              })}
            </motion.div>
          )}
        </AnimatePresence>
      </section>

      {/* Live Spotlighted Prompt Inspector */}
      <section className="min-w-0 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/60 pb-3">
          <div>
            <h2 className="text-base font-medium text-zinc-200">
              Live Prompt &amp; Sanitizer Inspector
            </h2>
            <p className="text-xs text-zinc-400">
              Inspect the exact sanitized &lt;UNTRUSTED_LOG_DATA&gt; payload
              sent to the AI provider.
            </p>
          </div>

          {incidents.length > 0 && (
            <div className="flex items-center gap-2">
              <label
                htmlFor="prompt-cluster-select"
                className="text-xs font-medium text-zinc-400"
              >
                Cluster:
              </label>
              <AnimatedSelect
                id="prompt-cluster-select"
                ariaLabel="Select cluster for prompt inspection"
                value={inspectId}
                options={clusterOptions}
                loading={promptLoading}
                onChange={setInspectId}
                menuMinWidth={240}
                triggerClassName="min-h-[36px] min-w-[210px] border-zinc-700 bg-zinc-950 font-mono text-xs text-zinc-100"
              />
            </div>
          )}
        </div>

        <AnimatePresence mode="wait">
          {incidents.length === 0 ? (
            <motion.p
              key="prompt-no-incidents"
              variants={PAGE_VARIANTS}
              initial="initial"
              animate="animate"
              exit="exit"
              className="text-xs text-zinc-400"
            >
              Replay telemetry first to inspect live spotlighted cluster prompts.
            </motion.p>
          ) : promptLoading ? (
            <PanelSpinner
              key="prompt-loading"
              className="min-h-[200px]"
              label="Building StateFence prompt"
            />
          ) : promptData ? (
            <motion.div
              key={`prompt-${promptData.cluster_id}`}
              variants={PAGE_VARIANTS}
              initial="initial"
              animate="animate"
              exit="exit"
              className="space-y-3"
            >
              <div className="flex flex-wrap items-center gap-3 text-xs">
                <span className="rounded border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 font-medium tabular-nums text-amber-300">
                  Injection patterns neutralized: {promptData.injection_count}
                </span>
                {typeof promptData.estimated_tokens === "number" && (
                  <span className="rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 font-mono font-medium tabular-nums text-zinc-200">
                    ~{promptData.estimated_tokens} /{" "}
                    {promptData.token_budget ?? 4000} tokens
                  </span>
                )}
                {typeof promptData.groups_included === "number" &&
                  typeof promptData.groups_total === "number" &&
                  promptData.groups_included < promptData.groups_total && (
                    <span className="rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 font-medium tabular-nums text-zinc-300">
                      {promptData.groups_included}/{promptData.groups_total}{" "}
                      signature groups
                    </span>
                  )}
              </div>
              <div>
                <p className="mb-1.5 text-xs font-medium text-zinc-300">
                  Spotlighted User Telemetry Payload
                </p>
                <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-zinc-800 bg-zinc-950 p-3.5 font-mono text-[11px] leading-relaxed text-zinc-300">
                  {promptData.user}
                </pre>
              </div>
            </motion.div>
          ) : null}
        </AnimatePresence>
      </section>

      {/* Analyst Decisions Cross-Cluster Audit Log */}
      <section className="min-w-0 space-y-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-zinc-800/60 pb-3">
          <div>
            <h2 className="text-base font-medium text-zinc-200">
              Analyst Decisions ({auditEntries.length})
            </h2>
            <p className="text-xs text-zinc-400">
              Audit trail of priority overrides, status updates, and guarded AI
              assessments across clusters.
            </p>
          </div>
        </div>

        <AnimatePresence mode="wait">
          {auditLoading ? (
            <PanelSpinner
              key="decisions-loading"
              className="min-h-[120px]"
              label="Loading analyst decisions"
            />
          ) : auditEntries.length === 0 ? (
            <motion.p
              key="decisions-empty"
              variants={PAGE_VARIANTS}
              initial="initial"
              animate="animate"
              exit="exit"
              className="text-xs text-zinc-400"
            >
              No analyst decisions or triage actions recorded yet.
            </motion.p>
          ) : (
            <motion.ul
              key="decisions-list"
              variants={STAGGER_CONTAINER(0.03)}
              initial="initial"
              animate="animate"
              exit="exit"
              className="divide-y divide-zinc-800/60"
            >
              {auditEntries.map((entry, idx) => {
                const isOpening = pendingRowId === entry.cluster_id;
                return (
                  <motion.li
                    key={`${entry.timestamp}-${entry.cluster_id}-${idx}`}
                    variants={STAGGER_ITEM}
                    className="flex flex-col gap-1.5 py-2.5 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-mono text-[11px] text-zinc-400">
                        {formatTime(entry.timestamp).replace(" UTC", "")}
                      </span>
                      <button
                        type="button"
                        aria-busy={isOpening ? "true" : undefined}
                        onClick={(e) => {
                          triggerRipple(e);
                          onSelectIncident(entry.cluster_id);
                        }}
                        className={cn(
                          "press-physics inline-flex items-center rounded px-1.5 py-0.5 font-mono text-xs font-medium text-orange-300 hover:bg-zinc-900",
                          isOpening && "pointer-events-none"
                        )}
                      >
                        <InlineSpinnerSlot
                          loading={isOpening}
                          size={12}
                          className="text-orange-400"
                        />
                        <span
                          className={cn(
                            "transition-opacity duration-150",
                            isOpening && "opacity-0"
                          )}
                        >
                          {entry.cluster_id}
                        </span>
                      </button>
                      <span className="rounded border border-zinc-700 bg-zinc-900 px-1.5 py-0.5 text-[11px] font-medium text-zinc-200">
                        {AUDIT_ACTION_LABEL[entry.action]}
                      </span>
                      <span className="text-zinc-300">
                        {entry.from_value} &rarr; {entry.to_value}
                      </span>
                      {entry.reason && (
                        <span className="text-zinc-400">
                          ({entry.reason})
                        </span>
                      )}
                    </div>
                    <span className="shrink-0 text-[11px] font-medium text-zinc-400">
                      {entry.actor}
                    </span>
                  </motion.li>
                );
              })}
            </motion.ul>
          )}
        </AnimatePresence>
      </section>
    </div>
  );
}
