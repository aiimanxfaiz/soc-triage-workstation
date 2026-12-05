import { useEffect, useId, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Check, ChevronsUpDown, Database, FileJson, Globe } from "lucide-react";
import { IconSpinnerSwap } from "@/components/ui/Spinner";
import { EASE_OUT_EXPO, triggerRipple } from "@/lib/motion";
import {
  formatSourceLabel,
  parseCustomSource,
  TELEMETRY_PRESETS,
} from "@/lib/telemetrySource";
import { cn } from "@/lib/utils";
import type { SourceKind, SourceStatus } from "@/types/incident";

interface StreamSourceMenuProps {
  status?: SourceStatus;
  connected: boolean;
  aiLabel: string;
  pulseId: number;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSelect: (next: { kind: SourceKind; endpoint: string }) => Promise<void>;
}

function ModeIcon({
  kind,
  selected,
}: {
  kind: SourceKind;
  selected: boolean;
}) {
  const Icon =
    kind === "mock" ? Database : kind === "indexer" ? Globe : FileJson;
  return (
    <Icon
      aria-hidden="true"
      className={cn(
        "mt-0.5 h-3.5 w-3.5 shrink-0",
        selected ? "text-orange-400" : "text-zinc-400"
      )}
    />
  );
}

/**
 * Interactive sidebar Stream card backed by `/api/source` for Mock, Wazuh File, and Wazuh Indexer modes.
 */
export function StreamSourceMenu({
  status,
  connected,
  aiLabel,
  pulseId,
  open,
  onOpenChange,
  onSelect,
}: StreamSourceMenuProps) {
  const [switching, setSwitching] = useState(false);
  const [customValue, setCustomValue] = useState("");
  const [customError, setCustomError] = useState<string | null>(null);

  const wrapperRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const firstOptionRef = useRef<HTMLButtonElement>(null);
  const timerRef = useRef<number | null>(null);

  const baseId = useId();
  const menuId = `${baseId}-menu`;
  const inputId = `${baseId}-input`;
  const errId = `${baseId}-err`;

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!open) return;

    const frame = window.requestAnimationFrame(() => {
      firstOptionRef.current?.focus();
    });

    const handleMouseDown = (event: MouseEvent) => {
      if (
        wrapperRef.current &&
        !wrapperRef.current.contains(event.target as Node)
      ) {
        onOpenChange(false);
      }
    };

    // Capture phase stops Escape from also closing the mobile sidebar drawer.
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        onOpenChange(false);
        triggerRef.current?.focus();
      }
    };

    document.addEventListener("mousedown", handleMouseDown);
    document.addEventListener("keydown", handleKeyDown, true);

    return () => {
      window.cancelAnimationFrame(frame);
      document.removeEventListener("mousedown", handleMouseDown);
      document.removeEventListener("keydown", handleKeyDown, true);
    };
  }, [open, onOpenChange]);

  const currentKind: SourceKind = status?.kind ?? "mock";
  const currentEndpoint = status?.endpoint ?? "deterministic-mock-v1";
  const displayLabel = formatSourceLabel(status);

  const handleSelect = async (next: { kind: SourceKind; endpoint: string }) => {
    if (switching) return;
    onOpenChange(false);
    triggerRef.current?.focus();
    if (
      next.kind === currentKind &&
      next.endpoint === currentEndpoint &&
      status?.last_loaded
    ) {
      return;
    }

    setSwitching(true);
    try {
      await Promise.all([
        onSelect(next),
        new Promise<void>((resolve) => {
          timerRef.current = window.setTimeout(() => {
            timerRef.current = null;
            resolve();
          }, 350);
        }),
      ]);
    } finally {
      setSwitching(false);
    }
  };

  const handleCustomSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const parsed = parseCustomSource(customValue);
    if (!parsed) {
      setCustomError("Enter an http(s):// URL or a .json file path");
      return;
    }
    setCustomError(null);
    setCustomValue("");
    void handleSelect(parsed);
  };

  return (
    <div ref={wrapperRef} className="relative">
      <AnimatePresence>
        {open && (
          <motion.div
            id={menuId}
            role="dialog"
            aria-label="Telemetry source"
            initial={{ opacity: 0, y: 6, scale: 0.95 }}
            animate={{
              opacity: 1,
              y: 0,
              scale: 1,
              transition: { duration: 0.2, ease: EASE_OUT_EXPO },
            }}
            exit={{
              opacity: 0,
              y: 6,
              scale: 0.95,
              transition: { duration: 0.15, ease: EASE_OUT_EXPO },
            }}
            style={{ transformOrigin: "bottom center" }}
            className="absolute bottom-full left-0 right-0 z-30 mb-2 rounded-xl border border-zinc-700/80 bg-zinc-900 p-2 shadow-2xl shadow-black/70"
          >
            <p className="px-2 pb-1.5 pt-1 text-[11px] font-medium uppercase tracking-wider text-zinc-400">
              Telemetry source
            </p>
            <ul className="space-y-1">
              {TELEMETRY_PRESETS.map((preset, index) => {
                const selected =
                  preset.kind === currentKind &&
                  preset.endpoint === currentEndpoint;
                return (
                  <li key={preset.id}>
                    <button
                      ref={index === 0 ? firstOptionRef : undefined}
                      type="button"
                      aria-pressed={selected}
                      onClick={(event) => {
                        triggerRipple(event);
                        void handleSelect({
                          kind: preset.kind,
                          endpoint: preset.endpoint,
                        });
                      }}
                      className={cn(
                        "relative flex w-full cursor-pointer items-start gap-2.5 overflow-hidden rounded-lg px-2.5 py-2 text-left transition-all duration-200 ease-out active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-orange-500/60",
                        selected ? "bg-orange-500/10" : "hover:bg-zinc-800/70"
                      )}
                    >
                      <ModeIcon kind={preset.kind} selected={selected} />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-mono text-[11px] font-semibold text-zinc-100">
                          {preset.mode} / {preset.endpoint}
                        </span>
                        <span className="block text-[11px] leading-snug text-zinc-400">
                          {preset.title}
                        </span>
                      </span>
                      {selected && (
                        <Check
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-orange-400"
                          aria-hidden="true"
                        />
                      )}
                    </button>
                  </li>
                );
              })}
            </ul>

            <form
              onSubmit={handleCustomSubmit}
              className="mt-2 border-t border-zinc-800 pt-2"
            >
              <label
                htmlFor={inputId}
                className="px-1 text-[11px] font-medium text-zinc-400"
              >
                Custom endpoint or path
              </label>
              <div className="mt-1.5 flex gap-1.5">
                <input
                  id={inputId}
                  type="text"
                  value={customValue}
                  onChange={(event) => {
                    setCustomValue(event.target.value);
                    if (customError) setCustomError(null);
                  }}
                  placeholder="https://host:9200 or alerts.json"
                  spellCheck={false}
                  autoComplete="off"
                  aria-invalid={customError ? true : undefined}
                  aria-describedby={customError ? errId : undefined}
                  className="h-8 min-w-0 flex-1 rounded-md border border-zinc-700 bg-zinc-950 px-2 font-mono text-[11px] text-zinc-100 placeholder:text-zinc-500 transition-colors duration-200 hover:border-zinc-600 focus:border-orange-500/60 focus:outline-none focus:ring-1 focus:ring-orange-500/40"
                />
                <button
                  type="submit"
                  disabled={!customValue.trim()}
                  className="press-physics h-8 shrink-0 cursor-pointer rounded-md border border-orange-500/30 bg-orange-500/10 px-2.5 text-[11px] font-medium text-orange-300 hover:bg-orange-500/20 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  Apply
                </button>
              </div>
              <AnimatePresence>
                {customError && (
                  <motion.p
                    id={errId}
                    role="alert"
                    initial={{ opacity: 0, height: 0 }}
                    animate={{ opacity: 1, height: "auto" }}
                    exit={{ opacity: 0, height: 0 }}
                    className="mt-1 px-1 text-[11px] text-red-300"
                  >
                    {customError}
                  </motion.p>
                )}
              </AnimatePresence>
            </form>

            <p className="mt-2 border-t border-zinc-800 px-1 pt-2 text-[10px] leading-relaxed text-zinc-400">
              AI engine: {aiLabel}.
              {status?.kind === "indexer" && (
                <>
                  {" "}
                  Manager {status.manager?.version ?? "Unknown"} (
                  {status.manager?.auth_ok ? "JWT ok" : "auth failed"})
                  {status.recorded ? "; recorded offline responses" : ""}.
                </>
              )}
              {status && status.last_rejected > 0 && (
                <> Rejected records: {status.last_rejected}.</>
              )}
            </p>
          </motion.div>
        )}
      </AnimatePresence>

      <button
        ref={triggerRef}
        type="button"
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={menuId}
        aria-busy={switching ? "true" : undefined}
        aria-label={`Telemetry source: ${displayLabel}. Change source`}
        onClick={(event) => {
          if (switching) return;
          triggerRipple(event);
          onOpenChange(!open);
        }}
        className={cn(
          "group relative block w-full cursor-pointer space-y-1.5 overflow-hidden rounded-lg border border-zinc-800/70 bg-zinc-900/50 p-2.5 text-left transition-all duration-200 ease-out hover:border-zinc-700 hover:bg-zinc-900/80 active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-orange-500/60",
          switching && "cursor-wait",
          open && "border-zinc-700 bg-zinc-900/80"
        )}
      >
        <span className="flex items-center justify-between text-xs">
          <span className="font-medium text-zinc-400">Stream</span>
          <span className="flex items-center gap-2">
            <span
              className={cn(
                "inline-flex items-center gap-1.5 text-[11px] font-semibold tracking-wide transition-colors duration-200",
                connected ? "text-emerald-300" : "text-red-300"
              )}
            >
              <span className="relative flex h-2 w-2" aria-hidden="true">
                {pulseId > 0 && (
                  <motion.span
                    key={pulseId}
                    className={cn(
                      "absolute inset-0 rounded-full",
                      connected ? "bg-emerald-400" : "bg-red-400"
                    )}
                    initial={{ scale: 1, opacity: 0.75 }}
                    animate={{ scale: 2.6, opacity: 0 }}
                    transition={{ duration: 0.9, ease: "easeOut" }}
                  />
                )}
                <span
                  className={cn(
                    "relative h-2 w-2 rounded-full transition-colors duration-300",
                    connected ? "bg-emerald-400" : "bg-red-400"
                  )}
                />
              </span>
              {connected ? "LIVE" : "OFFLINE"}
            </span>
            <IconSpinnerSwap
              loading={switching}
              size={14}
              spinnerClassName="text-orange-400"
              icon={
                <ChevronsUpDown
                  className="h-3.5 w-3.5 text-zinc-400 transition-colors duration-200 group-hover:text-zinc-200"
                  aria-hidden="true"
                />
              }
            />
          </span>
        </span>
        <span
          className={cn(
            "block text-[11px] font-medium text-zinc-300 transition-opacity duration-200",
            switching && "opacity-50"
          )}
          title={displayLabel}
        >
          <AnimatePresence mode="wait" initial={false}>
            <motion.span
              key={displayLabel}
              className="block truncate"
              initial={{ opacity: 0, y: 4 }}
              animate={{
                opacity: 1,
                y: 0,
                transition: { duration: 0.2, ease: EASE_OUT_EXPO },
              }}
              exit={{
                opacity: 0,
                y: -4,
                transition: { duration: 0.12, ease: EASE_OUT_EXPO },
              }}
            >
              {displayLabel}
            </motion.span>
          </AnimatePresence>
        </span>
      </button>
    </div>
  );
}
