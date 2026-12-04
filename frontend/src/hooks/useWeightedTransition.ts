import { useCallback, useEffect, useRef, useState } from "react";

interface WeightedTransitionResult {
  pendingKey: string | null;
  isTransitioning: boolean;
  trigger: (key: string, commit: () => void, customMs?: number) => void;
  cancel: () => void;
}

export function useWeightedTransition(
  defaultMs = 270
): WeightedTransitionResult {
  const [pendingKey, setPendingKey] = useState<string | null>(null);
  const timerRef = useRef<number | null>(null);

  const cancel = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    setPendingKey(null);
  }, []);

  useEffect(() => cancel, [cancel]);

  const trigger = useCallback(
    (key: string, commit: () => void, customMs?: number) => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
      const reduced =
        typeof window !== "undefined" &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      const duration = reduced ? 0 : (customMs ?? defaultMs);

      if (duration <= 0) {
        setPendingKey(null);
        commit();
        return;
      }

      setPendingKey(key);
      timerRef.current = window.setTimeout(() => {
        timerRef.current = null;
        setPendingKey(null);
        commit();
      }, duration);
    },
    [defaultMs]
  );

  return {
    pendingKey,
    isTransitioning: pendingKey !== null,
    trigger,
    cancel,
  };
}
