# Automated Security Remediation

This opt-in local review works on one retained assessment. Proposed changes do not affect the original assessment, policy, score, Git remote, or the source checkout. A successful check describes a specific candidate under a limited static scope. It does not grant adoption approval.

## First run

Use the application's locked environment on Linux or macOS with Python 3.11+ and a private data directory outside any Git working tree. Run one application process with the default loopback binding. Keep the browser session open. Protect the local account and environment as you would a source checkout.

```bash
export OSS_ASSESS_DATA_DIR="$HOME/.local/share/oss-review"
export OSS_ASSESS_REMEDIATION=1
export PYTHONPATH="$PWD/src"
python -m oss_assess.main
```

1. Configure the offline catalog below before planning. Without it, affected items are skipped. Do not obtain trust decisions from the project being assessed.
2. On the new assessment form, choose a public GitHub URL, ref and intended use. Select **Keep a private snapshot** and start the assessment. Git fetch requires the network. This mode skips remote metadata enrichment and FETCH scanners. Keep an independent full-security assessment for adoption decisions.
3. Open **Automated Remediation** on the completed report in the same session. Select **Plan local fixes**. After capture you can disconnect from the network. For an old report with insufficient revision evidence, start a separate assessment and check the new full SHA. No automatic refetch, fallback to latest HEAD or historical score rewrite occurs.
4. Read **Remaining** and **Skipped**. In **Files Changed**, select a file, compare unified or side-by-side lines, review the linked occurrences, impact and exact revision. Approve, reject or undo the whole file patch. Replanning discards previous decisions.
5. **Validate selection** builds the exact approved set from the original. Only findings verified on the final candidate enter **Fixed**. **Validation** lists tool versions, coverage gaps and candidate digests. Inspect remaining risks even when some findings are verified.
6. Confirm residual risk separately for **Export reviewed patch** or **Create patched local copy**. The UI shows a path relative to the data directory. The patch file is `reviewed.patch` in the indicated export directory. Retrieve it before deleting the workspace or expiry. Copies are private, read-only source files, without Git metadata or executable permissions. Use the patch on a separately reviewed exact checkout when mode bits matter. Never execute the assessment target from the review area.
7. **Delete workspace** removes the private snapshot, local outputs and job records. The initial assessment remains. Deleting only the assessment does not immediately erase retained workspace data. Delete the workspace first or allow cleanup to run.

## Offline trust catalog

Create `remediation-trust.json` directly inside the private data directory with a trusted editor. Set the environment variable `OSS_ASSESS_TRUST_SHA256` to an independently approved SHA-256 of its exact bytes before launching. A digest binds a file to a review decision. It cannot authenticate an unverified source. Keep the catalog and digest outside all target trees. Changing the catalog requires replan and approval.

The following template is intentionally expired and contains invalid placeholders. Never enable a fixture catalog for real projects.

```json
{
  "schema": 1,
  "source": "<operator audit record or trusted offline release inventory>",
  "expires": 0,
  "actions": {
    "owner/repository/subpath@v1": "<verified full 40-character lowercase commit SHA>"
  },
  "pypi": {
    "example-package": {
      "manifest_sha256": "<sha256 of exact requirements.txt bytes>",
      "from": "1.2.3",
      "direct": true,
      "complete": true,
      "compatible": ["1.2.5", "1.2.6"],
      "advisories": {"<advisory ID>": ["1.0.0", "1.2.5"]}
    }
  }
}
```

`expires` is an integer Unix timestamp in the future. Record the evidence for each exact action ref, including subpath. For PyPI use normalized lowercase package names and independently review every advisory affecting the dependency set. Each range is inclusive at the start and exclusive at the end. Only a single interval per advisory is supported. Omit complex records. `complete` attests that intervals are complete, and `compatible` lists releases already checked against all project constraints. The tool cannot infer dependency compatibility from the scanner's suggested version. Never set these flags to bypass manual checks.

## Coverage and limitations

| Evidence | Planning and validation |
|---|---|
| zizmor 1.34.0 | Literal `unpinned-uses` only. Accept a small unambiguous mapping subset and exact structured feature. Replace only the ref. Rerun in strict offline mode on explicit workflow files, ignoring project configuration and inline ignores. YAML templates, duplicate keys, anchors, dynamic refs and unsupported layouts are skipped. |
| OSV-Scanner 2.8.1 | One root `requirements.txt` of direct exact numeric three-part PyPI pins. Require advisory ID and trusted compatibility metadata, choose the smallest compatible patch increase. Reject conflicting lockfiles and ambiguous constraints. Require a recent local PyPI database with a zoned build time in `metadata.json` and matching inventory in both all-package reports. Missing, unknown or stale evidence blocks validation. |
| Syft 1.58.0 | When applicable and selected, regenerate CycloneDX on both trees. Reject stale versions and unrelated component drift. No automatic SBOM edits. |
| Gitleaks | Manual revocation, rotation and history review. Historical secrets remain unresolved. Suppress copy output if a Gitleaks finding exists. |
| Scorecard, provenance, Malcontent Diff | Upstream, release and history evidence cannot be remediated by editing a local tree. Report separate gaps. |
| Trivy, actionlint, Grype, Opengrep, GuardDog, Malcontent | No generic semantic rewrite. A successful source scanner outside the supported paired scope blocks candidate publication to prevent silently losing coverage. Preserve the original findings and arrange manual review. |

For a reproducible narrow verification, use a dedicated workflow-only assessment with zizmor or a dedicated simple PyPI input with OSV. Do not use this to waive a blocking result from a broader assessment. Findings without an applicable rule remain visible. No package resolution, installation, target build, execution, AI service or online lookup is part of validation.

Each Critical or High occurrence, whether raw, original or effective, is counted once. One indivisible patch may cover several occurrences. Status is independent of risk suppression and publication.

- `PROPOSED` means a deterministic edit is available. Unapproved edits are absent from the candidate.
- `SKIPPED` includes missing trusted metadata, unsupported context, vendor/test content, manual fixes, user rejection, cancellation and unavailable validation. Each entry includes a reason and next step.
- `FAILED` denotes a technical or verification failure. Restore comparable evidence and review again. `COVERAGE_LOSS` means a required analysis could not be preserved.
- `VERIFIED` requires explicit approval, a matching baseline finding, successful paired static checks, no conflicting evidence and the expected postcondition. A change of ID, severity or line alone does not qualify. A later change to inputs blocks publication. Replan after any change.
- `NOT_EXPORTED`, `PATCH_EXPORTED` and `COPY_CREATED` describe local output only. Changing selection invalidates validation. No candidate risk score is shown when full assessment scope cannot be reproduced.

## Storage, isolation and rollback

`OSS_ASSESS_DATA_DIR/remediation/<database-stem>/<assessment-id>/` contains the original, temporary paired trees during validation and confirmed outputs. The separate private `jobs.db` stores the versioned manifest, SHA-256 inventory, patch metadata, finding links and audit events. Preview and normal databases use separate roots. Diffs are regenerated from sealed inputs on demand. Raw diff contents are not stored in job rows. No target-supplied paths are accepted from HTTP. Mutations require a matching browser cookie, CSRF token, Origin, job version and, for review, diff receipt.

Default limits are 16 MiB per source tree (`OSS_ASSESS_SNAPSHOT_MIB`, 1–64), 5 jobs per mode (`OSS_ASSESS_MAX_SNAPSHOTS`, 1–20), and 24 hours (`OSS_ASSESS_RETAIN_HOURS`, 1–168). Allow space for the original, two temporary trees, up to four outputs per job and local database/cache overhead. The in-memory planner keeps at most 64 changed files and 256 distinct successful edit inputs. A snapshot permits 5,000 entries, 2 MiB per file and 24 path segments. Editable inputs and diffs are limited to about 64 KiB each. Each scanner invocation is bounded to 45 seconds plus version checks. Validation is asynchronous. Cancellation invalidates the running revision and prevents late results being accepted. An already running scanner may finish before cleanup.

The application sweeps expired inactive jobs on startup, workspace accesses and during worker idle time. It cannot clean while stopped. Interrupted work is invalidated on single-process startup. Start a new review or delete the local workspace to roll back. Copies moved elsewhere cannot be withdrawn. To disable, unset `OSS_ASSESS_REMEDIATION` and restart after cleanup. Back up the original assessment DB independently. No remediation-specific change to that schema is required.

Assume trusted local binaries, interpreter, offline databases, operating system and private parent directories. This is static analysis, not an OS sandbox. No protection against a compromised same-user process is claimed. Enforce outbound denial externally when required. Directory traversal, links, ambiguous filenames, special files, submodules and LFS pointers are rejected. Secret detection is conservative and heuristic. Inspect output privately. Do not publish it blindly. Native Windows remediation is disabled when no-follow and safe removal primitives are unavailable. Ordinary assessment remains available.

## Verification matrix

Run the commands from the root of a trusted checkout with the locked environment active.

```bash
export PYTHONPATH="$PWD/src"
python -m ruff check .
python -m pytest -q
python -m oss_assess.benchmark tests/fixtures/context_benchmark.json --json
python tests/remediation_benchmark.py
node --check src/oss_assess/frontend/static/remediation.js
git diff --check
```

| Acceptance | Reproduction |
|---|---|
| A01–A02 | `test_rem_workspace.py`, `test_rem_lifecycle.py` and legacy worker, export and policy suites. Check private preview isolation, full SHA, workspace cleanup and unavailable legacy evidence. |
| A03–A04 | Existing security invariants plus `test_disallowed_inputs`, `test_paths`, `test_isolation` and `test_worker_snapshot`. Inert local sources only. |
| A05–A08 | `test_rem_planner.py`, `test_skips`, `test_offline_real_workflow` and `test_offline_osv_contract`. Verify original bytes, BOM/CRLF, minimal edits, duplicate handling, skip reasons and second pass. |
| A09–A10 | `test_rem_web.py`, `test_no_leak`, `test_partial_selection_and_stale_input`. Check ownership, stale tabs, rejection and exact selection. |
| A11–A13 | `test_rem_validation.py` and `test_sbom_requires_actual_version`. Verify stale results, failure modes, replay with Git on inert fixtures and output isolation. |
| A14 | `test_recover_and_quota`, `test_cancelled_job_cannot_commit`, `test_capture`. Check expiry, rollback, cancellation, simulated disk failure and stale writers. |
| A15 | Browser smoke at 1300 and 390 px. Exercise tabs, keyboard focus, context, both diff modes, approval, validation, patch and copy. Check errors and no-proposal states via API tests. |
| A16 | Mixed workflow test exercises one static fix and three skips, including a Critical secret, rejection and denied publication. |

The benchmark measures incremental snapshot and planning work with fixed synthetic expectations. It excludes interpreter startup, existing scan work, database storage, native process memory and browser use. The disabled path is a no-op control. Approval and verification rates are reported separately. No real-world precision claim follows from these fixtures.
