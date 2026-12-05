import { useEffect, useId, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Check, Sliders } from "lucide-react";
import { AnimatedSelect } from "@/components/ui/AnimatedSelect";
import { IconSpinnerSwap } from "@/components/ui/Spinner";
import { useOverridePriority } from "@/hooks/useIncidents";
import { EASE_OUT_EXPO, triggerRipple } from "@/lib/motion";
import { cn, PRIORITY_TEXT } from "@/lib/utils";
import type { Priority } from "@/types/incident";

interface PriorityOverrideControlProps {
  clusterId: string;
  computedPriority: Priority;
  currentOverride: Priority | null;
  currentReason: string;
  actor?: string;
  onNotify?: (title: string, message: string) => void;
}

const PRIORITY_DOTS: Record<Priority, string> = {
  Critical: "bg-red-500/80",
  High: "bg-orange-400/70",
  Medium: "bg-zinc-400/70",
  Low: "bg-zinc-600/60",
};

/**
 * Analyst priority override selector with optional justification popover (UR-2).
 */
export function PriorityOverrideControl({
  clusterId,
  computedPriority,
  currentOverride,
  currentReason,
  actor = "Tier-2 SOC Analyst",
  onNotify,
}: PriorityOverrideControlProps) {
  const overrideMutation = useOverridePriority();
  const [popoverOpen, setPopoverOpen] = useState(false);
  const [draftPriority, setDraftPriority] = useState<Priority>("High");
  const [reason, setReason] = useState("");

  const wrapperRef = useRef<HTMLDivElement>(null);
  const reasonRef = useRef<HTMLTextAreaElement>(null);
  const baseId = useId();
  const dialogId = `${baseId}-override-dialog`;
  const reasonId = `${baseId}-override-reason`;

  useEffect(() => {
    setPopoverOpen(false);
  }, [clusterId]);

  useEffect(() => {
    if (!popoverOpen) return;

    const frame = window.requestAnimationFrame(() => {
      reasonRef.current?.focus();
    });

    const handleMouseDown = (event: MouseEvent) => {
      if (
        wrapperRef.current &&
        !wrapperRef.current.contains(event.target as Node)
      ) {
        if (!overrideMutation.isPending) {
          setPopoverOpen(false);
        }
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        if (!overrideMutation.isPending) {
          setPopoverOpen(false);
        }
      }
    };

    document.addEventListener("mousedown", handleMouseDown);
    document.addEventListener("keydown", handleKeyDown, true);

    return () => {
      window.cancelAnimationFrame(frame);
      document.removeEventListener("mousedown", handleMouseDown);
      document.removeEventListener("keydown", handleKeyDown, true);
    };
  }, [popoverOpen, overrideMutation.isPending]);

  const options = [
    { value: "Auto", label: `Auto (RBA: ${computedPriority})` },
    ...(["Critical", "High", "Medium", "Low"] as Priority[]).map((tier) => ({
      value: tier,
      label: tier,
      dotClass: PRIORITY_DOTS[tier],
    })),
  ];

  const handleSelectChange = (val: string) => {
    if (val === "Auto") {
      setPopoverOpen(false);
      if (currentOverride !== null) {
        overrideMutation.mutate(
          { clusterId, priority: null, reason: "", actor },
          {
            onSuccess: () => {
              onNotify?.(
                "Priority override cleared",
                `${clusterId} restored to computed RBA priority (${computedPriority}).`
              );
            },
          }
        );
      }
      return;
    }

    setDraftPriority(val as Priority);
    setReason(currentOverride === val ? currentReason : "");
    setPopoverOpen(true);
  };

  const handleApply = async (event: React.MouseEvent<HTMLButtonElement>) => {
    triggerRipple(event);
    try {
      await overrideMutation.mutateAsync({
        clusterId,
        priority: draftPriority,
        reason: reason.trim(),
        actor,
      });
      setPopoverOpen(false);
      onNotify?.(
        "Priority overridden",
        `${clusterId} set to ${draftPriority} (computed RBA remains ${computedPriority}).`
      );
    } catch {
      /* error banner/mutation state handled by React Query */
    }
  };

  const activeValue = currentOverride ?? "Auto";
  const badgePriority = currentOverride ?? computedPriority;

  return (
    <div ref={wrapperRef} className="relative">
      <AnimatedSelect
        id={`${baseId}-priority-select`}
        ariaLabel="Priority override"
        value={activeValue}
        options={options}
        loading={overrideMutation.isPending}
        onChange={handleSelectChange}
        menuMinWidth={195}
        triggerClassName={cn(
          "min-h-[38px] min-w-[165px] border-zinc-700 bg-zinc-900/90 px-3 text-xs hover:bg-zinc-800",
          currentOverride
            ? PRIORITY_TEXT[badgePriority]
            : "text-zinc-200"
        )}
      />

      <AnimatePresence>
        {popoverOpen && (
          <motion.div
            id={dialogId}
            role="dialog"
            aria-label="Priority override justification"
            initial={{ opacity: 0, y: -6, scale: 0.96 }}
            animate={{
              opacity: 1,
              y: 0,
              scale: 1,
              transition: { duration: 0.2, ease: EASE_OUT_EXPO },
            }}
            exit={{
              opacity: 0,
              y: -6,
              scale: 0.96,
              transition: { duration: 0.15, ease: EASE_OUT_EXPO },
            }}
            style={{ transformOrigin: "top right" }}
            className="absolute right-0 top-full z-40 mt-2 w-72 rounded-xl border border-zinc-700/80 bg-zinc-900 p-3.5 shadow-2xl shadow-black/75"
          >
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="flex items-center gap-1.5 text-xs font-medium text-zinc-100">
                  <Sliders className="h-3.5 w-3.5 text-orange-400" aria-hidden="true" />
                  <span>Override priority to {draftPriority}</span>
                </p>
                <p className="mt-0.5 text-[11px] text-zinc-400">
                  Computed RBA: {computedPriority} (preserved)
                </p>
              </div>
            </div>

            <div className="mt-3 space-y-1">
              <div className="flex items-center justify-between">
                <label
                  htmlFor={reasonId}
                  className="text-[11px] font-medium text-zinc-300"
                >
                  Analyst reason (optional)
                </label>
                <span className="font-mono text-[10px] tabular-nums text-zinc-400">
                  {reason.length}/280
                </span>
              </div>
              <textarea
                ref={reasonRef}
                id={reasonId}
                rows={3}
                maxLength={280}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Document investigation context for audit log..."
                className="w-full resize-none rounded-md border border-zinc-700 bg-zinc-950 p-2 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-orange-500/60 focus:outline-none focus:ring-1 focus:ring-orange-500/40"
              />
            </div>

            <div className="mt-3 flex gap-2">
              <button
                type="button"
                disabled={overrideMutation.isPending}
                onClick={(e) => {
                  triggerRipple(e);
                  setPopoverOpen(false);
                }}
                className="press-physics flex-1 min-h-[34px] cursor-pointer rounded-md border border-zinc-700 bg-zinc-800/60 px-2.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={overrideMutation.isPending}
                aria-busy={overrideMutation.isPending ? "true" : undefined}
                onClick={(e) => void handleApply(e)}
                className="press-physics flex flex-1 min-h-[34px] cursor-pointer items-center justify-center gap-1.5 rounded-md border border-orange-400/20 bg-gradient-to-b from-orange-500 to-orange-600 px-2.5 text-xs font-medium text-white hover:from-orange-400 hover:to-orange-500 disabled:opacity-60"
              >
                <IconSpinnerSwap
                  loading={overrideMutation.isPending}
                  size={14}
                  spinnerClassName="text-white"
                  icon={<Check className="h-3.5 w-3.5" aria-hidden="true" />}
                />
                <span>
                  {overrideMutation.isPending ? "Applying..." : "Apply override"}
                </span>
              </button>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
