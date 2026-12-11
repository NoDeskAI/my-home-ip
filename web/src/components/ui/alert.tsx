import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const alertVariants = cva(
  "relative w-full min-w-0 max-w-full overflow-hidden rounded-lg border px-3 py-2 text-xs flex items-center justify-between gap-2 break-words [overflow-wrap:anywhere] [&>span]:min-w-0",
  {
    variants: {
      variant: {
        default: "bg-background text-foreground",
        success: "border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300",
        warning: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300",
        destructive: "border-destructive/30 bg-destructive/10 text-destructive",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
);

const Alert = React.forwardRef<
  HTMLDivElement,
  React.HTMLAttributes<HTMLDivElement> & VariantProps<typeof alertVariants>
>(({ className, variant, ...props }, ref) => (
  <div ref={ref} role="alert" className={cn(alertVariants({ variant }), className)} {...props} />
));
Alert.displayName = "Alert";

export { Alert };
