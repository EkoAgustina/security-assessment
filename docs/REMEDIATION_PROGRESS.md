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
