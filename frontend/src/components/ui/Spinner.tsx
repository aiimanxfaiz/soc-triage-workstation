import type React from "react";
import { AnimatePresence, motion } from "framer-motion";
import { EASE_OUT_EXPO } from "@/lib/motion";
import { cn } from "@/lib/utils";

interface SpinnerProps {
  size?: number;
  className?: string;
  label?: string;
}

export function Spinner({ size = 16, className, label }: SpinnerProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      className={cn(
        "shrink-0 animate-[spin_0.8s_linear_infinite]",
        className
      )}
      {...(label
        ? { role: "status", "aria-label": label }
        : { "aria-hidden": true })}
    >
      <circle
        cx="12"
        cy="12"
        r="9.5"
        stroke="currentColor"
        strokeOpacity="0.2"
        strokeWidth="2.5"
      />
      <path
        d="M21.5 12a9.5 9.5 0 0 0-9.5-9.5"
        stroke="currentColor"
        strokeWidth="2.5"
        strokeLinecap="round"
      />
    </svg>
  );
}

interface IconSpinnerSwapProps {
  loading: boolean;
  icon: React.ReactNode;
  size?: number;
  spinnerClassName?: string;
  className?: string;
}

export function IconSpinnerSwap({
  loading,
  icon,
  size = 16,
  spinnerClassName,
  className,
}: IconSpinnerSwapProps) {
  return (
    <span
      style={{ width: size, height: size }}
      className={cn(
        "relative inline-flex shrink-0 items-center justify-center",
        className
      )}
    >
      <AnimatePresence mode="wait" initial={false}>
        {loading ? (
          <motion.span
            key="spin"
            initial={{ opacity: 0, scale: 0.6 }}
            animate={{ opacity: 1, scale: 1 }}
            exit={{ opacity: 0, scale: 0.6 }}
            transition={{ duration: 0.15, ease: EASE_OUT_EXPO }}
            className="inline-flex items-center justify-center"
          >
            <Spinner
              size={size}
              className={spinnerClassName ?? "text-orange-400"}
            />
          </motion.span>
        ) : (
          <motion.span
            key="icon"
            initial={{ opacity: 0, scale: 0.6 }}
            animate={{ opacity: 1, scale: 1 }}
            exit={{ opacity: 0, scale: 0.6 }}
            transition={{ duration: 0.15, ease: EASE_OUT_EXPO }}
            className="inline-flex items-center justify-center"
          >
            {icon}
          </motion.span>
        )}
      </AnimatePresence>
    </span>
  );
}

interface InlineSpinnerSlotProps {
  loading: boolean;
  size?: number;
  className?: string;
}

export function InlineSpinnerSlot({
  loading,
  size = 16,
  className,
}: InlineSpinnerSlotProps) {
  // Zero-footprint overlay: the spinner is absolutely centred inside the
  // nearest positioned interactive parent, so it never changes that control's
  // width or nudges siblings during load. Callers dim their own label while
  // `loading` so the spinner is not drawn on top of text.
  return (
    <AnimatePresence initial={false}>
      {loading && (
        <motion.span
          key="slot"
          initial={{ opacity: 0, scale: 0.6 }}
          animate={{ opacity: 1, scale: 1 }}
          exit={{ opacity: 0, scale: 0.6 }}
          transition={{ duration: 0.15, ease: EASE_OUT_EXPO }}
          className="pointer-events-none absolute inset-0 z-20 inline-flex items-center justify-center"
        >
          <Spinner size={size} className={className ?? "text-orange-500"} />
        </motion.span>
      )}
    </AnimatePresence>
  );
}

interface PanelSpinnerProps {
  label?: string;
  size?: number;
  className?: string;
}

export function PanelSpinner({
  label,
  size = 32,
  className,
}: PanelSpinnerProps) {
  return (
    <motion.div
      role="status"
      aria-live="polite"
      initial={{ opacity: 0, scale: 0.96 }}
      animate={{
        opacity: 1,
        scale: 1,
        transition: { duration: 0.18, ease: EASE_OUT_EXPO },
      }}
      exit={{
        opacity: 0,
        scale: 0.96,
        transition: { duration: 0.14, ease: EASE_OUT_EXPO },
      }}
      className={cn(
        "flex w-full flex-col items-center justify-center gap-3",
        className
      )}
    >
      <Spinner size={size} className="text-orange-400" />
      {label && (
        <span className="text-xs font-medium text-zinc-400">{label}</span>
      )}
    </motion.div>
  );
}
