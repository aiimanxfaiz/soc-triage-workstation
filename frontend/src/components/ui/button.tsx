import * as React from "react";
import { Slot } from "@radix-ui/react-slot";
import { cva, type VariantProps } from "class-variance-authority";
import { triggerRipple } from "@/lib/motion";
import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "press-physics inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md text-xs font-medium disabled:opacity-50",
  {
    variants: {
      variant: {
        default: "bg-zinc-100 text-zinc-950 hover:bg-white active:bg-zinc-200",
        secondary:
          "bg-zinc-800 text-zinc-100 hover:bg-zinc-700 active:bg-zinc-600 border border-zinc-500",
        outline:
          "border border-zinc-500 bg-transparent text-zinc-100 hover:bg-zinc-800 active:bg-zinc-700",
        ghost:
          "text-zinc-200 hover:bg-zinc-800 active:bg-zinc-700 hover:text-white",
        destructive:
          "bg-red-700 text-white hover:bg-red-600 active:bg-red-800 border border-red-500",
      },
      size: {
        default: "min-h-[44px] sm:min-h-[34px] px-3 py-1.5",
        sm: "min-h-[44px] sm:min-h-[32px] px-2.5 text-xs",
        icon: "min-h-[44px] min-w-[44px] sm:min-h-[34px] sm:min-w-[34px]",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  }
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean;
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, onClick, ...props }, ref) => {
    const Comp = asChild ? Slot : "button";
    return (
      <Comp
        ref={ref}
        onClick={(e: React.MouseEvent<HTMLButtonElement>) => {
          triggerRipple(e);
          onClick?.(e);
        }}
        className={cn(buttonVariants({ variant, size, className }))}
        {...props}
      />
    );
  }
);
Button.displayName = "Button";
