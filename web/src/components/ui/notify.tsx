import { useEffect, useRef, useState } from "react";
import { AlertCircle, AlertTriangle, CheckCircle2, X } from "lucide-react";

export type NotifyVariant = "success" | "warning" | "destructive";

export interface NotifyItem {
  id: number;
  text: string;
  variant: NotifyVariant;
  durationMs?: number;
}

interface NotifyCardProps {
  item: NotifyItem;
  onDismiss: (id: number) => void;
}

function NotifyCard({ item, onDismiss }: NotifyCardProps) {
  const [leaving, setLeaving] = useState(false);
  const pausedRef = useRef(false);
  const remainingRef = useRef(
    item.durationMs ?? (item.variant === "success" ? 2800 : 4500)
  );
  const lastTickRef = useRef(Date.now());

  useEffect(() => {
    lastTickRef.current = Date.now();
    const timer = window.setInterval(() => {
      const now = Date.now();
      if (!pausedRef.current) {
        remainingRef.current -= now - lastTickRef.current;
        if (remainingRef.current <= 0) {
          window.clearInterval(timer);
          setLeaving(true);
          window.setTimeout(() => onDismiss(item.id), 180);
        }
      }
      lastTickRef.current = now;
    }, 80);
    return () => window.clearInterval(timer);
  }, [item.id, onDismiss]);

  const handleManualClose = () => {
    setLeaving(true);
    window.setTimeout(() => onDismiss(item.id), 160);
  };

  const icon =
    item.variant === "destructive" ? (
      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-500" />
    ) : item.variant === "warning" ? (
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
    ) : (
      <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
    );

  const accentBorder =
    item.variant === "destructive"
      ? "border-red-500/30"
      : item.variant === "warning"
        ? "border-amber-500/30"
        : "border-emerald-500/25";

  return (
    <div
      role="status"
      data-no-drag="true"
      onMouseEnter={() => {
        pausedRef.current = true;
      }}
      onMouseLeave={() => {
        pausedRef.current = false;
        lastTickRef.current = Date.now();
      }}
      className={`pointer-events-auto flex w-fit max-w-[360px] min-w-[220px] items-start gap-2.5 rounded-xl border bg-popover/95 px-3.5 py-2.5 text-xs text-popover-foreground shadow-lg backdrop-blur-md transition-all duration-200 ${accentBorder} ${
        leaving
          ? "-translate-y-1.5 scale-[0.98] opacity-0"
          : "animate-in fade-in slide-in-from-top-2"
      }`}
    >
      {icon}
      <span className="min-w-0 flex-1 select-text leading-relaxed font-medium break-words [overflow-wrap:anywhere]">
        {item.text}
      </span>
      <button
        type="button"
        onClick={handleManualClose}
        aria-label="关闭通知"
        className="-mr-1 -mt-0.5 rounded-md p-1 text-muted-foreground/70 transition-colors hover:bg-muted hover:text-foreground cursor-pointer"
      >
        <X className="h-3.5 w-3.5" />
      </button>
    </div>
  );
}

export function NotifyViewport({
  items,
  onDismiss,
}: {
  items: NotifyItem[];
  onDismiss: (id: number) => void;
}) {
  if (items.length === 0) return null;
  return (
    <div
      aria-live="polite"
      className="pointer-events-none fixed top-16 right-6 z-[100] flex flex-col items-end gap-2"
    >
      {items.map((item) => (
        <NotifyCard key={item.id} item={item} onDismiss={onDismiss} />
      ))}
    </div>
  );
}
