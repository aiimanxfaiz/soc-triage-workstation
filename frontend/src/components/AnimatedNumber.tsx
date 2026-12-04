import { useEffect, useRef, useState } from "react";

interface AnimatedNumberProps {
  value: number;
  decimals?: number;
  suffix?: string;
  durationMs?: number;
  formatLocale?: boolean;
}

export function AnimatedNumber({
  value,
  decimals = 0,
  suffix = "",
  durationMs = 320,
  formatLocale = false,
}: AnimatedNumberProps) {
  const [display, setDisplay] = useState(value);
  const prevRef = useRef(value);

  useEffect(() => {
    const startVal = prevRef.current;
    const endVal = value;
    if (startVal === endVal) return;

    const reducedMotion =
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    if (reducedMotion || durationMs <= 0) {
      prevRef.current = endVal;
      setDisplay(endVal);
      return;
    }

    let rafId = 0;
    let startTime = 0;

    const step = (ts: number) => {
      if (startTime === 0) startTime = ts;
      const elapsed = ts - startTime;
      const progress = Math.min(1, elapsed / durationMs);
      const eased = 1 - Math.pow(1 - progress, 3);
      const current = startVal + (endVal - startVal) * eased;
      setDisplay(current);

      if (progress < 1) {
        rafId = window.requestAnimationFrame(step);
      } else {
        prevRef.current = endVal;
        setDisplay(endVal);
      }
    };

    rafId = window.requestAnimationFrame(step);
    return () => {
      window.cancelAnimationFrame(rafId);
      prevRef.current = endVal;
    };
  }, [value, durationMs]);

  const formatted =
    decimals > 0
      ? display.toFixed(decimals)
      : formatLocale
        ? Math.round(display).toLocaleString()
        : String(Math.round(display));

  return (
    <span className="tabular-nums">
      {formatted}
      {suffix}
    </span>
  );
}
