# Local remediation checkpoints

Parent `feature/contextual-security-assessment` at `56e0fff636b21318c428aaf997ca76347b8059cd`.
GitHub tree matched local baseline c5aad8eb51f1aa06921e21fc8fabef6d18b40fd6.
Linux, Python 3.12, baseline 202 pytest passes. One existing Starlette warning.

- P3. Opt-in private snapshot capture, versioned local state, ownership and
  occurrence projection. 214 tests passed. Ruff clean, original benchmark
  unchanged. Workspace operations require POSIX no-follow and safe rmtree.
  No application or export endpoint enabled at this checkpoint.
- P4. After P3 ea7254c, two parser-backed rules with local digest-pinned
  operator metadata. File-level atomic groups, no target execution. 220
  tests passed including negative and repeat planning cases, Ruff clean.
  No candidate is considered verified by planning alone.
- P5. After P4 9adacc6, same-session review, selection, replan, deletion,
  stale write protection and per-file diff. 222 tests passed, Ruff clean.
  Playwright Chromium smoke (1300 and 390 px) exercised both diff modes,
  context, approval, tab navigation and keyboard with no page errors.
  Output routes remain closed pending validation.
- P6. After P5 765de24, paired verification, explicit local publication,
  cancellation, expiry, recovery and acceptance tests. 240 tests passed
  (one existing Starlette TestClient deprecation warning), Ruff clean,
  previous contextual benchmark JSON byte-identical. Chromium on Linux
  exercised validation and both output actions at 1300 and 390 px.
  Real zizmor 1.34.0 ran on inert files. Git replay matched expected bytes.
  OSV-Scanner and Syft used fixture responses. No OSV or Syft binary,
  live PyPI DB, external target, native macOS/Windows, kernel network
  isolation or live GitHub clone was exercised.

Median of three incremental planner trials with Python tracemalloc on Linux.
Off controls retained zero bytes. Small input took 8.4 ms, 14,368 bytes peak
Python allocation and 2,129 snapshot bytes. The duplicate-heavy input took
594 ms, 2,367,237 bytes peak and 2,000,129 snapshot bytes. Of 3,000 target
occurrences, 2,000 mapped to two proposed edits and 1,000 required rotation.
No unexpected edit, out-of-scope path or repeated edit occurred. No approvals
were simulated in this microbenchmark. The separate four-finding integration
case verified one of four targets and one of one approved findings.

See [acceptance mapping and limitations](AUTOMATED_SECURITY_REMEDIATION.md).
Resume from the actual remote child tip. Do not replay commits or publish
over a changed head. Keep this feature opt-in during wider integration testing.
