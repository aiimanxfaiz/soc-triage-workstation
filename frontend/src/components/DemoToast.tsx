import { AnimatePresence, motion } from "framer-motion";
import { ShieldCheck, X } from "lucide-react";
import { EASE_OUT_EXPO, triggerRipple } from "@/lib/motion";

export interface DemoToastData {
  id: number;
  title: string;
  message: string;
}

interface DemoToastProps {
  toast: DemoToastData | null;
  onDismiss: () => void;
}

/**
 * Non-blocking status toast for demo-mode interactions such as cosmetic logout.
 */
export function DemoToast({ toast, onDismiss }: DemoToastProps) {
  return (
    <AnimatePresence>
      {toast && (
        <motion.div
          key={toast.id}
          role="status"
          aria-live="polite"
          initial={{ opacity: 0, y: 12, scale: 0.96 }}
          animate={{
            opacity: 1,
            y: 0,
            scale: 1,
            transition: { duration: 0.22, ease: EASE_OUT_EXPO },
          }}
          exit={{
            opacity: 0,
            y: 8,
            scale: 0.96,
            transition: { duration: 0.16, ease: EASE_OUT_EXPO },
          }}
          className="fixed bottom-4 left-4 right-4 z-[60] flex items-start gap-3 rounded-xl border border-amber-500/30 bg-zinc-900/95 px-4 py-3 shadow-2xl shadow-black/60 sm:left-auto sm:max-w-sm"
        >
          <ShieldCheck
            className="mt-0.5 h-4 w-4 shrink-0 text-amber-300"
            aria-hidden="true"
          />
          <div className="min-w-0 flex-1">
            <p className="text-sm font-medium text-zinc-100">{toast.title}</p>
            <p className="mt-0.5 text-xs leading-relaxed text-zinc-400">
              {toast.message}
            </p>
          </div>
          <button
            type="button"
            aria-label="Dismiss notification"
            onClick={(event) => {
              triggerRipple(event);
              onDismiss();
            }}
            className="press-physics ml-auto flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-md text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
