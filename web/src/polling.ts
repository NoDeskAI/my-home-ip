import type { UpdatePhase, UpdateStatus } from "./types.ts";

export interface PollRunOptions {
  /**
   * When false (default for timer ticks), reuses any currently in-flight request instead of
   * stacking overlapping HTTP polls. When true (explicit user refresh), launches immediately
   * and invalidates any older in-flight response so out-of-order replies cannot overwrite newer data.
   */
  force?: boolean;
}

export interface PollCoordinator<T> {
  run(
    fetcher: () => Promise<T>,
    onFresh: (data: T) => void,
    onError?: (err: unknown) => void,
    opts?: PollRunOptions
  ): Promise<T | undefined>;
  invalidateInFlight(): number;
}

/**
 * Creates a general-purpose single-flight & monotonic sequence guard for an HTTP polling resource.
 * Eliminates overlapping timer request pile-ups and drops stale out-of-order responses.
 */
export function createPollCoordinator<T>(): PollCoordinator<T> {
  let latestIssuedSeq = 0;
  let latestSettledBarrier = 0;
  let inFlightPromise: Promise<T | undefined> | null = null;

  return {
    invalidateInFlight(): number {
      latestIssuedSeq += 1;
      latestSettledBarrier = latestIssuedSeq;
      inFlightPromise = null;
      return latestSettledBarrier;
    },

    run(
      fetcher: () => Promise<T>,
      onFresh: (data: T) => void,
      onError?: (err: unknown) => void,
      opts?: PollRunOptions
    ): Promise<T | undefined> {
      const force = Boolean(opts?.force);
      if (!force && inFlightPromise !== null) {
        return inFlightPromise;
      }

      latestIssuedSeq += 1;
      const reqSeq = latestIssuedSeq;
      if (force) {
        latestSettledBarrier = reqSeq;
      }

      let currentPromise: Promise<T | undefined> | null = null;
      currentPromise = (async () => {
        try {
          const data = await fetcher();
          if (reqSeq >= latestSettledBarrier) {
            latestSettledBarrier = reqSeq;
            onFresh(data);
          }
          return data;
        } catch (err) {
          if (reqSeq >= latestSettledBarrier && onError) {
            onError(err);
          }
          return undefined;
        } finally {
          if (inFlightPromise === currentPromise) {
            inFlightPromise = null;
          }
        }
      })();

      inFlightPromise = currentPromise;
      return currentPromise;
    },
  };
}

export interface SerialPollOptions {
  /** Whether to execute one tick immediately upon starting the loop. Defaults to false. */
  immediate?: boolean;
}

/**
 * Runs an async poll callback serially using chained `setTimeout` scheduling (waiting `intervalMs`
 * AFTER each tick finishes before firing the next), preventing request storms when latency spikes.
 */
export function startSerialPollLoop(
  tick: () => Promise<unknown>,
  intervalMs: number,
  opts?: SerialPollOptions
): () => void {
  let cancelled = false;
  let timerId: ReturnType<typeof setTimeout> | null = null;
  const safeDelay = Math.max(50, intervalMs);

  const scheduleNext = (delay: number) => {
    if (cancelled) return;
    timerId = setTimeout(async () => {
      timerId = null;
      if (cancelled) return;
      try {
        await tick();
      } catch {
        // individual poller handles its own errors
      }
      scheduleNext(safeDelay);
    }, delay);
  };

  if (opts?.immediate) {
    scheduleNext(0);
  } else {
    scheduleNext(safeDelay);
  }

  return () => {
    cancelled = true;
    if (timerId !== null) {
      clearTimeout(timerId);
      timerId = null;
    }
  };
}

function pipelinePhaseRank(phase: UpdatePhase | undefined): number {
  switch (phase) {
    case "downloading":
      return 1;
    case "verifying":
      return 2;
    case "installing":
      return 3;
    case "restarting":
      return 4;
    case "done":
      return 5;
    default:
      return 0;
  }
}

export function isActiveUpdatePipelinePhase(phase: UpdatePhase | undefined): boolean {
  const r = pipelinePhaseRank(phase);
  return r >= 1 && r <= 4;
}

/**
 * Enforces monotonic state transitions and non-regressing download byte/percentage progress
 * across `UpdateStatus` snapshots (both with `state_seq`/`pipeline_run_id` and when upgrading
 * from older daemon versions without sequence numbers).
 */
export function mergeMonotonicUpdateStatus(
  prev: UpdateStatus | null,
  incoming: UpdateStatus
): UpdateStatus {
  if (!prev) {
    return incoming;
  }

  // 1. Server-stamped state_seq barrier: drop any snapshot older than what we already rendered.
  if (
    typeof prev.state_seq === "number" &&
    prev.state_seq > 0 &&
    typeof incoming.state_seq === "number" &&
    incoming.state_seq > 0 &&
    incoming.state_seq < prev.state_seq
  ) {
    return prev;
  }

  // 2. If a brand-new pipeline run explicitly started (higher pipeline_run_id), accept it cleanly.
  if (
    typeof prev.pipeline_run_id === "number" &&
    prev.pipeline_run_id > 0 &&
    typeof incoming.pipeline_run_id === "number" &&
    incoming.pipeline_run_id > prev.pipeline_run_id
  ) {
    return incoming;
  }

  const prevRank = pipelinePhaseRank(prev.phase);
  const nextRank = pipelinePhaseRank(incoming.phase);

  const samePipelineRun =
    prev.pipeline_run_id && incoming.pipeline_run_id
      ? prev.pipeline_run_id === incoming.pipeline_run_id
      : !prev.target_version ||
        !incoming.target_version ||
        prev.target_version === incoming.target_version;

  // 3. While an update installation pipeline (downloading -> verifying -> installing -> restarting)
  //    is active, only forward pipeline phases, "done", or "error" are valid transitions.
  if (prevRank >= 1 && prevRank <= 4 && samePipelineRun) {
    if (incoming.phase === "error" || incoming.phase === "done") {
      return incoming;
    }

    // Stale pre-apply "idle"/"checking" poll or unguarded background CheckForUpdates writeback:
    // preserve active pipeline progress while adopting any newly fetched release metadata.
    if (nextRank === 0) {
      return {
        ...incoming,
        phase: prev.phase,
        target_version: prev.target_version || incoming.target_version,
        pipeline_run_id: prev.pipeline_run_id ?? incoming.pipeline_run_id,
        state_seq: Math.max(prev.state_seq ?? 0, incoming.state_seq ?? 0) || undefined,
        progress_pct: prev.progress_pct,
        downloaded_bytes: prev.downloaded_bytes,
        total_bytes: prev.total_bytes || incoming.total_bytes,
        message: prev.message,
        error: prev.error,
      };
    }

    // Active pipeline phase arrived out of order (e.g. "downloading" after "verifying",
    // or an older chunk percentage arriving after a newer chunk percentage).
    if (nextRank < prevRank) {
      return {
        ...incoming,
        phase: prev.phase,
        state_seq: Math.max(prev.state_seq ?? 0, incoming.state_seq ?? 0) || undefined,
        progress_pct: prev.progress_pct,
        downloaded_bytes: prev.downloaded_bytes,
        total_bytes: prev.total_bytes || incoming.total_bytes,
        message: prev.message,
      };
    }

    if (nextRank === prevRank) {
      const regressed =
        incoming.progress_pct < prev.progress_pct ||
        incoming.downloaded_bytes < prev.downloaded_bytes;
      if (regressed) {
        return {
          ...incoming,
          state_seq: Math.max(prev.state_seq ?? 0, incoming.state_seq ?? 0) || undefined,
          progress_pct: Math.max(prev.progress_pct, incoming.progress_pct),
          downloaded_bytes: Math.max(prev.downloaded_bytes, incoming.downloaded_bytes),
          total_bytes: Math.max(prev.total_bytes, incoming.total_bytes),
          message:
            incoming.downloaded_bytes >= prev.downloaded_bytes && incoming.message
              ? incoming.message
              : prev.message,
        };
      }
    }
  }

  return incoming;
}
