import assert from "node:assert/strict";
import test from "node:test";
import {
  createPollCoordinator,
  mergeMonotonicUpdateStatus,
  startSerialPollLoop,
} from "./polling.ts";
import type { UpdateStatus } from "./types.ts";

function baseStatus(overrides: Partial<UpdateStatus> = {}): UpdateStatus {
  return {
    current_version: "2.3.0",
    latest_version: "3.0.10",
    target_version: "3.0.10",
    has_update: true,
    repo: "NoDeskAI/my-home-ip",
    auth_source: "none",
    has_custom_token: false,
    phase: "idle",
    progress_pct: 0,
    downloaded_bytes: 0,
    total_bytes: 30_000_000,
    ...overrides,
  };
}

test("createPollCoordinator deduplicates overlapping timer polls and drops stale forced responses", async () => {
  const coord = createPollCoordinator<number>();
  const applied: number[] = [];
  const resolvers: Array<(v: number) => void> = [];

  const makeDelayedFetch = () =>
    new Promise<number>((resolve) => {
      resolvers.push(resolve);
    });

  // Two overlapping background timer calls must share a single in-flight fetch
  const p1 = coord.run(makeDelayedFetch, (v) => applied.push(v));
  const p2 = coord.run(makeDelayedFetch, (v) => applied.push(v));
  assert.equal(resolvers.length, 1);

  // Forced refresh launches immediately and supersedes the earlier in-flight request
  const p3 = coord.run(makeDelayedFetch, (v) => applied.push(v), undefined, { force: true });
  assert.equal(resolvers.length, 2);

  // Resolve newer forced request FIRST (value 25), then older slow request SECOND (value 12)
  resolvers[1](25);
  await p3;
  resolvers[0](12);
  await Promise.all([p1, p2]);

  assert.deepEqual(applied, [25]);
});

test("startSerialPollLoop never overlaps slow ticks and stops cleanly on cancel", async () => {
  let active = 0;
  let maxConcurrent = 0;
  let count = 0;

  const stop = startSerialPollLoop(
    async () => {
      active += 1;
      maxConcurrent = Math.max(maxConcurrent, active);
      count += 1;
      await new Promise((r) => setTimeout(r, 70));
      active -= 1;
    },
    50,
    { immediate: true }
  );

  await new Promise((r) => setTimeout(r, 240));
  stop();
  const countAtStop = count;
  await new Promise((r) => setTimeout(r, 120));

  assert.equal(maxConcurrent, 1);
  assert.ok(countAtStop >= 2);
  assert.equal(count, countAtStop);
});

test("mergeMonotonicUpdateStatus prevents out-of-order percentage oscillation and idle clobbering", () => {
  // 1. Out-of-order chunk percentage without state_seq (e.g. upgrading from legacy v2.3.0 daemon)
  const dl21 = baseStatus({
    phase: "downloading",
    progress_pct: 21,
    downloaded_bytes: 6_400_000,
    message: "正在下载 v3.0.10 安装包 (6 MB / 29 MB)...",
  });
  const staleDl17 = baseStatus({
    phase: "downloading",
    progress_pct: 17,
    downloaded_bytes: 5_000_000,
    message: "正在下载 v3.0.10 安装包 (5 MB / 29 MB)...",
  });
  const mergedJitter = mergeMonotonicUpdateStatus(dl21, staleDl17);
  assert.equal(mergedJitter.progress_pct, 21);
  assert.equal(mergedJitter.downloaded_bytes, 6_400_000);
  assert.equal(mergedJitter.message, "正在下载 v3.0.10 安装包 (6 MB / 29 MB)...");

  // 2. Late background CheckForUpdates returning "idle" must NOT reset active "downloading" bar
  const lateCheckIdle = baseStatus({
    phase: "idle",
    progress_pct: 0,
    downloaded_bytes: 0,
    behind_count: 15,
    message: "",
  });
  const mergedCheck = mergeMonotonicUpdateStatus(dl21, lateCheckIdle);
  assert.equal(mergedCheck.phase, "downloading");
  assert.equal(mergedCheck.progress_pct, 21);
  assert.equal(mergedCheck.behind_count, 15);

  // 3. Server state_seq strictly rejects older snapshots even across non-downloading states
  const seq10 = baseStatus({ state_seq: 10, phase: "verifying", progress_pct: 86 });
  const seq8 = baseStatus({ state_seq: 8, phase: "downloading", progress_pct: 80 });
  assert.equal(mergeMonotonicUpdateStatus(seq10, seq8).phase, "verifying");
  assert.equal(mergeMonotonicUpdateStatus(seq10, seq8).progress_pct, 86);

  // 4. Genuine error during active download MUST still transition immediately to "error"
  const errState = baseStatus({
    state_seq: 11,
    phase: "error",
    progress_pct: 21,
    error: "下载流中断: unexpected EOF",
  });
  const mergedErr = mergeMonotonicUpdateStatus(dl21, errState);
  assert.equal(mergedErr.phase, "error");
  assert.equal(mergedErr.error, "下载流中断: unexpected EOF");

  // 5. Retry starting a new pipeline_run_id resets progress cleanly to 2%
  const retryRun = baseStatus({
    state_seq: 12,
    pipeline_run_id: 2,
    phase: "downloading",
    progress_pct: 2,
    downloaded_bytes: 0,
  });
  const prevRun = baseStatus({
    state_seq: 10,
    pipeline_run_id: 1,
    phase: "downloading",
    progress_pct: 55,
    downloaded_bytes: 16_000_000,
  });
  const mergedRetry = mergeMonotonicUpdateStatus(prevRun, retryRun);
  assert.equal(mergedRetry.progress_pct, 2);
  assert.equal(mergedRetry.downloaded_bytes, 0);
  assert.equal(mergedRetry.pipeline_run_id, 2);
});
