import { useEffect, useId, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { ChevronUp, LogOut } from "lucide-react";
import { IconSpinnerSwap, InlineSpinnerSlot } from "@/components/ui/Spinner";
import { EASE_OUT_EXPO, SPRING_PILL, triggerRipple } from "@/lib/motion";
import { cn } from "@/lib/utils";
import type { AnalystTier } from "@/types/incident";

interface ProfileMenuProps {
  tier: AnalystTier;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onTierChange: (tier: AnalystTier) => void;
  onDemoLogout: () => void;
}

/**
 * Interactive analyst profile trigger, Tier-1 / Tier-2 workspace switch, and cosmetic logout prompt.
 */
export function ProfileMenu({
  tier,
  open,
  onOpenChange,
  onTierChange,
  onDemoLogout,
}: ProfileMenuProps) {
  const [pending, setPending] = useState(false);
  const [switchingTier, setSwitchingTier] = useState<AnalystTier | null>(null);

  const wrapperRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  const timerRef = useRef<number | null>(null);
  const tierTimerRef = useRef<number | null>(null);

  const baseId = useId();
  const menuId = `${baseId}-session-menu`;
  const pillId = `${baseId}-tier-pill`;

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
      if (tierTimerRef.current !== null) {
        window.clearTimeout(tierTimerRef.current);
      }
    };
  }, []);

  const busy = pending || switchingTier !== null;

  useEffect(() => {
    if (!open) return;

    const frame = window.requestAnimationFrame(() => {
      cancelRef.current?.focus();
    });

    const handleMouseDown = (event: MouseEvent) => {
      if (
        wrapperRef.current &&
        !wrapperRef.current.contains(event.target as Node)
      ) {
        if (!busy) {
          onOpenChange(false);
        }
      }
    };

    // Capture phase prevents Escape from propagating to the mobile sidebar drawer listener.
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        if (!busy) {
          onOpenChange(false);
          triggerRef.current?.focus();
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
  }, [open, busy, onOpenChange]);

  const handleLogoutClick = (event: React.MouseEvent<HTMLButtonElement>) => {
    if (busy) return;
    triggerRipple(event);
    setPending(true);
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      setPending(false);
      onOpenChange(false);
      onDemoLogout();
      triggerRef.current?.focus();
    }, 600);
  };

  const handleTierSwitch = (
    event: React.MouseEvent<HTMLButtonElement>,
    nextTier: AnalystTier
  ) => {
    if (busy || nextTier === tier) return;
    triggerRipple(event);
    setSwitchingTier(nextTier);
    tierTimerRef.current = window.setTimeout(() => {
      tierTimerRef.current = null;
      setSwitchingTier(null);
      onOpenChange(false);
      onTierChange(nextTier);
      triggerRef.current?.focus();
    }, 300);
  };

  const analystLabel =
    tier === "T1" ? "Tier-1 SOC Analyst" : "Tier-2 SOC Analyst";

  return (
    <div ref={wrapperRef} className="relative">
      <AnimatePresence>
        {open && (
          <motion.div
            id={menuId}
            role="dialog"
            aria-label="Analyst session"
            initial={{ opacity: 0, y: 6, scale: 0.96 }}
            animate={{
              opacity: 1,
              y: 0,
              scale: 1,
              transition: { duration: 0.2, ease: EASE_OUT_EXPO },
            }}
            exit={{
              opacity: 0,
              y: 6,
              scale: 0.96,
              transition: { duration: 0.15, ease: EASE_OUT_EXPO },
            }}
            style={{ transformOrigin: "bottom center" }}
            className="absolute bottom-full left-0 right-0 z-30 mb-2 rounded-xl border border-zinc-700/80 bg-zinc-900 p-3 shadow-2xl shadow-black/70"
          >
            <div className="mb-3 border-b border-zinc-800 pb-3">
              <p className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                Workspace
              </p>
              <div
                role="group"
                aria-label="Analyst workspace tier"
                className="grid grid-cols-2 gap-1 rounded-lg border border-zinc-800 bg-zinc-950 p-1"
              >
                {(
                  [
                    { id: "T1", label: "Tier-1" },
                    { id: "T2", label: "Tier-2" },
                  ] as Array<{ id: AnalystTier; label: string }>
                ).map((opt) => {
                  const active = tier === opt.id;
                  const isSpinning = switchingTier === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      aria-pressed={active}
                      aria-busy={isSpinning ? "true" : undefined}
                      disabled={busy}
                      onClick={(e) => handleTierSwitch(e, opt.id)}
                      className={cn(
                        "isolate relative flex h-8 cursor-pointer items-center justify-center rounded-md text-xs font-medium transition-colors duration-200 active:scale-[0.97] disabled:cursor-not-allowed",
                        active
                          ? "text-zinc-100"
                          : "text-zinc-400 hover:text-zinc-200"
                      )}
                    >
                      {active && (
                        <motion.span
                          layoutId={pillId}
                          transition={SPRING_PILL}
                          aria-hidden="true"
                          className="pointer-events-none absolute inset-0 z-0 overflow-hidden rounded-md bg-[#3a3d42] shadow-sm ring-1 ring-white/10"
                        >
                          <motion.span
                            key={tier}
                            initial={{ opacity: 0.75 }}
                            animate={{ opacity: 0 }}
                            transition={{ duration: 0.38, ease: EASE_OUT_EXPO }}
                            className="pointer-events-none absolute inset-0 rounded-md bg-white"
                          />
                        </motion.span>
                      )}
                      <InlineSpinnerSlot
                        loading={isSpinning}
                        size={14}
                        className="text-orange-400"
                      />
                      <span
                        className={cn(
                          "relative z-10 inline-flex items-center transition-opacity duration-150",
                          isSpinning && "opacity-0"
                        )}
                      >
                        <span>{opt.label}</span>
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            <p className="text-xs font-medium text-zinc-200">
              Log out of this workstation?
            </p>
            <p className="mt-1 text-[11px] leading-relaxed text-zinc-400">
              Demo session: Wazuh 4.x Telemetry
            </p>
            <div className="mt-3 flex gap-2">
              <button
                ref={cancelRef}
                type="button"
                disabled={busy}
                onClick={(event) => {
                  triggerRipple(event);
                  onOpenChange(false);
                  triggerRef.current?.focus();
                }}
                className="press-physics flex-1 min-h-[36px] cursor-pointer rounded-md border border-zinc-700 bg-zinc-800/60 px-3 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={busy}
                aria-busy={pending ? "true" : undefined}
                onClick={handleLogoutClick}
                className="press-physics flex flex-1 min-h-[36px] cursor-pointer items-center justify-center gap-2 rounded-md border border-red-500/30 bg-red-500/10 px-3 text-xs font-medium text-red-300 hover:bg-red-500/20 disabled:cursor-not-allowed disabled:opacity-70"
              >
                <IconSpinnerSwap
                  loading={pending}
                  size={16}
                  spinnerClassName="text-red-300"
                  icon={<LogOut className="h-4 w-4" aria-hidden="true" />}
                />
                <span>{pending ? "Logging out..." : "Log out"}</span>
              </button>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      <button
        ref={triggerRef}
        type="button"
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={menuId}
        onClick={(event) => {
          triggerRipple(event);
          if (!busy) {
            onOpenChange(!open);
          }
        }}
        className="relative flex w-full cursor-pointer items-center gap-3 overflow-hidden rounded-lg px-2 py-2 text-left transition-all duration-200 ease-out hover:bg-zinc-900/70 active:scale-[0.98]"
      >
        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-zinc-700 bg-gradient-to-tr from-orange-700 to-amber-600 text-xs font-medium text-white">
          {tier}
        </div>
        <div className="min-w-0 flex-1">
          <p className="truncate text-sm font-medium text-zinc-200">
            {analystLabel}
          </p>
          <p className="truncate text-xs text-zinc-400">
            Wazuh 4.x Telemetry
          </p>
        </div>
        <motion.span
          animate={{ rotate: open ? 180 : 0 }}
          transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
          className="shrink-0 text-zinc-400"
        >
          <ChevronUp className="h-4 w-4 text-zinc-400" aria-hidden="true" />
        </motion.span>
      </button>
    </div>
  );
}
