import * as React from "react";
import { createPortal } from "react-dom";

type TooltipSide = "top" | "bottom";

interface ActiveTipState {
  el: HTMLElement;
  title: string;
  desc?: string;
  preferredSide?: TooltipSide;
}

interface ComputedCoords {
  left: number;
  top: number;
  arrowLeft: number;
  side: TooltipSide;
  ready: boolean;
}

const OPEN_DELAY_MS = 200;
const WARM_DELAY_MS = 35;
const WARM_WINDOW_MS = 420;
const VIEWPORT_PAD = 8;
const GAP_PX = 7;

function findTipTarget(node: EventTarget | null): HTMLElement | null {
  if (!(node instanceof Element)) return null;
  if (node.closest("[data-no-tip]")) return null;
  let cur: Element | null = node;
  while (cur && cur !== document.body) {
    if (cur instanceof HTMLElement) {
      const rawTitle = cur.getAttribute("title");
      if (rawTitle !== null) {
        const trimmed = rawTitle.trim();
        cur.removeAttribute("title");
        if (trimmed && trimmed !== "-" && !cur.hasAttribute("data-tip")) {
          cur.setAttribute("data-tip", trimmed);
          if (cur.classList.contains("truncate")) {
            cur.setAttribute("data-tip-overflow", "true");
          }
        }
      }
    }
    cur = cur.parentElement;
  }

  const tipEl = node.closest("[data-tip]");
  if (!(tipEl instanceof HTMLElement)) return null;
  const text = (tipEl.getAttribute("data-tip") || "").trim();
  if (!text || text === "-") return null;

  if (tipEl.getAttribute("data-tip-overflow") === "true") {
    const desc = (tipEl.getAttribute("data-tip-desc") || "").trim();
    const isOverflowing = tipEl.scrollWidth > tipEl.clientWidth + 1;
    if (!isOverflowing && !desc) {
      return null;
    }
  }
  return tipEl;
}

function readTipState(el: HTMLElement): ActiveTipState | null {
  const title = (el.getAttribute("data-tip") || "").trim();
  if (!title || title === "-") return null;
  const desc = (el.getAttribute("data-tip-desc") || "").trim() || undefined;
  const rawSide = el.getAttribute("data-tip-side");
  const preferredSide: TooltipSide | undefined =
    rawSide === "bottom" ? "bottom" : rawSide === "top" ? "top" : undefined;
  return { el, title, desc, preferredSide };
}

/**
 * GlobalTooltipLayer renders a 100% opaque, non-transformed, non-blurred popover surface
 * at integer pixel coordinates so macOS WKWebView CoreText renders CJK strokes with native Retina sharpness.
 */
export function GlobalTooltipLayer() {
  const [active, setActive] = React.useState<ActiveTipState | null>(null);
  const [coords, setCoords] = React.useState<ComputedCoords>({
    left: 0,
    top: 0,
    arrowLeft: 16,
    side: "top",
    ready: false,
  });

  const bubbleRef = React.useRef<HTMLDivElement | null>(null);
  const openTimerRef = React.useRef<number | null>(null);
  const hoveredElRef = React.useRef<HTMLElement | null>(null);
  const lastClosedAtRef = React.useRef<number>(0);
  const isOpenRef = React.useRef<boolean>(false);

  const clearOpenTimer = React.useCallback(() => {
    if (openTimerRef.current !== null) {
      window.clearTimeout(openTimerRef.current);
      openTimerRef.current = null;
    }
  }, []);

  const closeNow = React.useCallback(() => {
    clearOpenTimer();
    hoveredElRef.current = null;
    if (isOpenRef.current) {
      lastClosedAtRef.current = performance.now();
      isOpenRef.current = false;
    }
    setActive(null);
    setCoords((prev) => (prev.ready ? { ...prev, ready: false } : prev));
  }, [clearOpenTimer]);

  React.useEffect(() => {
    const onPointerOver = (e: PointerEvent) => {
      if (e.pointerType === "touch") return;
      const target = findTipTarget(e.target);
      if (target === hoveredElRef.current) return;

      clearOpenTimer();
      hoveredElRef.current = target;

      if (!target) {
        if (isOpenRef.current) {
          lastClosedAtRef.current = performance.now();
          isOpenRef.current = false;
        }
        setActive(null);
        return;
      }

      const nextState = readTipState(target);
      if (!nextState) {
        setActive(null);
        return;
      }

      const isWarm =
        isOpenRef.current || performance.now() - lastClosedAtRef.current < WARM_WINDOW_MS;
      const delay = isWarm ? WARM_DELAY_MS : OPEN_DELAY_MS;

      openTimerRef.current = window.setTimeout(() => {
        openTimerRef.current = null;
        if (!target.isConnected || hoveredElRef.current !== target) return;
        const fresh = readTipState(target);
        if (!fresh) return;
        isOpenRef.current = true;
        setActive(fresh);
      }, delay);
    };

    const onPointerLeaveDoc = (e: PointerEvent) => {
      if (e.relatedTarget === null) {
        closeNow();
      }
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") closeNow();
    };

    document.addEventListener("pointerover", onPointerOver, true);
    document.addEventListener("pointerout", onPointerLeaveDoc, true);
    document.addEventListener("pointerdown", closeNow, true);
    document.addEventListener("wheel", closeNow, { capture: true, passive: true });
    document.addEventListener("scroll", closeNow, { capture: true, passive: true });
    window.addEventListener("keydown", onKeyDown, true);
    window.addEventListener("blur", closeNow);
    window.addEventListener("resize", closeNow);

    return () => {
      clearOpenTimer();
      document.removeEventListener("pointerover", onPointerOver, true);
      document.removeEventListener("pointerout", onPointerLeaveDoc, true);
      document.removeEventListener("pointerdown", closeNow, true);
      document.removeEventListener("wheel", closeNow, true);
      document.removeEventListener("scroll", closeNow, true);
      window.removeEventListener("keydown", onKeyDown, true);
      window.removeEventListener("blur", closeNow);
      window.removeEventListener("resize", closeNow);
    };
  }, [clearOpenTimer, closeNow]);

  const computePosition = React.useCallback(
    (st: ActiveTipState | null) => {
      const bubble = bubbleRef.current;
      if (!st || !bubble || !st.el.isConnected) {
        if (st && !st.el.isConnected) {
          closeNow();
        }
        return;
      }

      const anchor = st.el.getBoundingClientRect();
      if (anchor.width === 0 && anchor.height === 0) {
        closeNow();
        return;
      }

      const tipRect = bubble.getBoundingClientRect();
      const vw = window.innerWidth;
      const vh = window.innerHeight;

      let side: TooltipSide = st.preferredSide ?? (anchor.top < 58 ? "bottom" : "top");
      if (side === "top" && anchor.top - tipRect.height - GAP_PX < VIEWPORT_PAD) {
        side = "bottom";
      } else if (side === "bottom" && anchor.bottom + tipRect.height + GAP_PX > vh - VIEWPORT_PAD) {
        side = "top";
      }

      const anchorCenterX = anchor.left + anchor.width / 2;
      const rawLeft = anchorCenterX - tipRect.width / 2;
      const left = Math.round(
        Math.max(VIEWPORT_PAD, Math.min(rawLeft, vw - tipRect.width - VIEWPORT_PAD))
      );
      const top = Math.round(
        side === "bottom" ? anchor.bottom + GAP_PX : anchor.top - tipRect.height - GAP_PX
      );
      const arrowLeft = Math.round(
        Math.max(12, Math.min(anchorCenterX - left, tipRect.width - 12))
      );

      setCoords({ left, top, arrowLeft, side, ready: true });
    },
    [closeNow]
  );

  React.useLayoutEffect(() => {
    if (!active) return;
    computePosition(active);
  }, [active, computePosition]);

  React.useEffect(() => {
    if (!active) return;
    const id = window.setInterval(() => {
      if (!active.el.isConnected) {
        closeNow();
        return;
      }
      const latest = readTipState(active.el);
      if (!latest) {
        closeNow();
        return;
      }
      if (latest.title !== active.title || latest.desc !== active.desc) {
        setActive(latest);
      }
    }, 250);
    return () => window.clearInterval(id);
  }, [active, closeNow]);

  if (!active || typeof document === "undefined") return null;

  return createPortal(
    <div
      ref={bubbleRef}
      role="tooltip"
      style={{
        left: `${coords.left}px`,
        top: `${coords.top}px`,
        visibility: coords.ready ? "visible" : "hidden",
      }}
      className="pointer-events-none fixed z-[95] max-w-[320px] select-none rounded-lg border border-border bg-popover px-3 py-2 text-popover-foreground shadow-[0_6px_20px_-4px_rgba(0,0,0,0.14)] dark:border-zinc-700/80 dark:shadow-[0_8px_24px_-4px_rgba(0,0,0,0.55)]"
    >
      {active.desc ? (
        <div className="space-y-1">
          <div className="text-xs font-semibold leading-snug text-foreground">
            {active.title}
          </div>
          <div className="break-words whitespace-pre-line text-[11px] font-normal leading-[1.5] text-muted-foreground">
            {active.desc}
          </div>
        </div>
      ) : (
        <div className="break-words text-xs font-medium leading-snug text-foreground">
          {active.title}
        </div>
      )}

      {coords.side === "bottom" ? (
        <svg
          aria-hidden="true"
          width="12"
          height="6"
          viewBox="0 0 12 6"
          style={{ left: `${coords.arrowLeft - 6}px` }}
          className="pointer-events-none absolute -top-[6px] overflow-visible"
        >
          <path
            d="M0.5 6L6 0.5L11.5 6"
            className="fill-popover stroke-border dark:stroke-zinc-700/80"
            strokeWidth="1"
            strokeLinejoin="round"
          />
        </svg>
      ) : (
        <svg
          aria-hidden="true"
          width="12"
          height="6"
          viewBox="0 0 12 6"
          style={{ left: `${coords.arrowLeft - 6}px` }}
          className="pointer-events-none absolute -bottom-[6px] overflow-visible"
        >
          <path
            d="M0.5 0L6 5.5L11.5 0"
            className="fill-popover stroke-border dark:stroke-zinc-700/80"
            strokeWidth="1"
            strokeLinejoin="round"
          />
        </svg>
      )}
    </div>,
    document.body
  );
}
