import * as React from "react";
import { cn } from "@/lib/utils";

export const Input = React.forwardRef<
  HTMLInputElement,
  React.InputHTMLAttributes<HTMLInputElement>
>(({ className, type = "text", ...props }, ref) => (
  <input
    type={type}
    ref={ref}
    className={cn(
      "flex min-h-[44px] sm:min-h-[34px] w-full rounded-md border border-zinc-500 bg-[#09090b] px-2.5 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-400 disabled:opacity-50",
      className
    )}
    {...props}
  />
));
Input.displayName = "Input";
