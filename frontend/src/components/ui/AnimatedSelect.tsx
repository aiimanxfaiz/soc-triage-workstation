import { memo, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { AnimatePresence, motion } from "framer-motion";
import { Check, ChevronDown } from "lucide-react";
import { IconSpinnerSwap, InlineSpinnerSlot } from "@/components/ui/Spinner";
import { DROPDOWN_PANEL, triggerRipple } from "@/lib/motion";
import { cn } from "@/lib/utils";

export interface SelectOption {
  value: string;
  label: string;
  dotClass?: string;
}

interface AnimatedSelectProps {
  id?: string;
  ariaLabel: string;
  value: string;
  options: SelectOption[];
  onChange: (value: string) => void;
  disabled?: boolean;
  loading?: boolean;
  triggerClassName?: string;
  menuMinWidth?: number;
}

export const AnimatedSelect = memo(function AnimatedSelect({
  id,
  ariaLabel,
  value,
  options,
  onChange,
  disabled = false,
  loading = false,
  triggerClassName,
  menuMinWidth = 140,
}: AnimatedSelectProps) {
  const [open, setOpen] = useState(false);
  const [coords, setCoords] = useState<{
    top: number;
    left: number;
    width: number;
  } | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);

  const selected = options.find((o) => o.value === value) ?? options[0];

  const updatePosition = () => {
    const el = triggerRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const width = Math.max(rect.width, menuMinWidth);
    const maxLeft = Math.max(8, window.innerWidth - width - 8);
    const left = Math.min(rect.left, maxLeft);
    const estimatedHeight = options.length * 36 + 12;
    const spaceBelow = window.innerHeight - rect.bottom;
    const top =
      spaceBelow >= estimatedHeight || spaceBelow >= 140
        ? rect.bottom + 6
        : Math.max(8, rect.top - estimatedHeight - 6);
    setCoords({ top, left, width });
  };

  useLayoutEffect(() => {
    if (!open) return;
    updatePosition();
  }, [open, options.length]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!open) return;
    const handleOutside = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        triggerRef.current?.contains(target) ||
        menuRef.current?.contains(target)
      ) {
        return;
      }
      setOpen(false);
    };
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    let rafId: number | null = null;
    const handleReposition = () => {
      if (rafId !== null) return;
      rafId = window.requestAnimationFrame(() => {
        rafId = null;
        updatePosition();
      });
    };

    document.addEventListener("mousedown", handleOutside);
    window.addEventListener("keydown", handleKey);
    window.addEventListener("resize", handleReposition);
    window.addEventListener("scroll", handleReposition, {
      capture: true,
      passive: true,
    });
    return () => {
      if (rafId !== null) {
        window.cancelAnimationFrame(rafId);
      }
      document.removeEventListener("mousedown", handleOutside);
      window.removeEventListener("keydown", handleKey);
      window.removeEventListener("resize", handleReposition);
      window.removeEventListener("scroll", handleReposition, {
        capture: true,
      });
    };
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <>
      <button
        ref={triggerRef}
        id={id}
        type="button"
        disabled={disabled}
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-busy={loading ? "true" : undefined}
        onClick={(e) => {
          e.stopPropagation();
          triggerRipple(e);
          setOpen((prev) => !prev);
        }}
        className={cn(
          "press-physics inline-flex items-center justify-between gap-2 rounded-md border px-2.5 text-xs font-medium",
          loading && "opacity-75",
          triggerClassName
        )}
      >
        {!selected?.dotClass && (
          <InlineSpinnerSlot
            loading={loading}
            size={14}
            className="text-orange-400"
          />
        )}
        <span
          className={cn(
            "flex items-center truncate transition-opacity duration-150",
            !selected?.dotClass && loading && "opacity-0"
          )}
        >
          {selected?.dotClass && (
            <IconSpinnerSwap
              loading={loading}
              size={14}
              spinnerClassName="text-orange-400"
              className="mr-2"
              icon={
                <span
                  className={cn(
                    "h-2 w-2 shrink-0 rounded-full",
                    selected.dotClass
                  )}
                  aria-hidden="true"
                />
              }
            />
          )}
          <span className="truncate">{selected?.label ?? value}</span>
        </span>
        <motion.span
          animate={{ rotate: open ? 180 : 0 }}
          transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
          className="inline-flex shrink-0"
        >
          <ChevronDown className="h-3.5 w-3.5 opacity-70" aria-hidden="true" />
        </motion.span>
      </button>

      {typeof document !== "undefined" &&
        createPortal(
          <AnimatePresence>
            {open && coords && (
              <motion.div
                ref={menuRef}
                role="listbox"
                aria-label={ariaLabel}
                variants={DROPDOWN_PANEL}
                initial="initial"
                animate="animate"
                exit="exit"
                style={{
                  position: "fixed",
                  top: coords.top,
                  left: coords.left,
                  width: coords.width,
                  zIndex: 100,
                }}
                className="overflow-hidden rounded-lg border border-zinc-700/80 bg-zinc-900 p-1 shadow-2xl shadow-black/70"
                onClick={(e) => e.stopPropagation()}
              >
                {options.map((opt) => {
                  const isSelected = opt.value === value;
                  return (
                    <button
                      key={opt.value}
                      type="button"
                      role="option"
                      aria-selected={isSelected}
                      onClick={(e) => {
                        e.stopPropagation();
                        triggerRipple(e);
                        if (opt.value !== value) {
                          onChange(opt.value);
                        }
                        setOpen(false);
                      }}
                      className={cn(
                        "press-physics flex min-h-[34px] w-full items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-left text-xs font-medium transition-colors duration-150",
                        isSelected
                          ? "bg-zinc-800 text-zinc-50"
                          : "text-zinc-300 hover:bg-zinc-800/60 hover:text-white"
                      )}
                    >
                      <span className="flex items-center gap-2 truncate">
                        {opt.dotClass && (
                          <span
                            className={cn(
                              "h-2 w-2 shrink-0 rounded-full",
                              opt.dotClass
                            )}
                            aria-hidden="true"
                          />
                        )}
                        <span className="truncate">{opt.label}</span>
                      </span>
                      {isSelected && (
                        <Check
                          className="h-3.5 w-3.5 shrink-0 text-orange-400"
                          aria-hidden="true"
                        />
                      )}
                    </button>
                  );
                })}
              </motion.div>
            )}
          </AnimatePresence>,
          document.body
        )}
    </>
  );
});
