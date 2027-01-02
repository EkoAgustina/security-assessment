# Contextual assessment · implementation and validation

## Release decision

Keep the existing policy active. The experimental adoption review uses static evidence for a specified revision and intended use. No index measures a probability of compromise. A candidate that produces fewer high scores can still miss real threats.

## Reproduce locally

Use the locked dependencies and Python 3.11 or newer. With the virtual environment active, run from the repository root.

```bash
export PYTHONPATH="$PWD/src"
python -m ruff check .
python -m pytest -q
python -m oss_assess.benchmark tests/fixtures/context_benchmark.json
python -m oss_assess.benchmark tests/fixtures/context_benchmark.json --json
```

To replay a private JSON export, replace the fixture path with its local filename. Keep private exports outside source control. Replay reads stored evidence offline, simulates the standard policy and ignores operator reviews. Missing historic scope produces an evidence gap. The CLI accepts --test-weight, --comment-weight and --vendor-weight in [0,1] for offline sensitivity runs. Defaults are 0.35, 0.10 and 0.25. Weights are hashed into the configuration identifier. Experiments leave server defaults intact.

Use a dedicated OSS_ASSESS_DATA_DIR for full isolation. OSS_ASSESS_PREVIEW=1 separates only the history database as assessments-preview.db. Existing scanners, caches and working directories are shared in that mode. Backup the database with the application stopped before upgrading. Schema changes are additive and idempotent. Old records default to schema 1 with their original scores. New completed records use schema 2. Set OSS_ASSESS_CONTEXTUAL=0 before starting to disable the experimental evaluation for future scans. To revert the application itself, stop it and use the previous checkout with its original database backup.

## Evidence, coverage and decisions

The worker records the selected ref, resolved Git revision, available commit count, shallow status, scanner versions, rule inventory, target counts and age of offline databases. Snapshot requests one commit, recent requests depth 100 and full follows the selected branch. None includes every ref. Provide a base ref to request an upgrade comparison. Without a base, the scan describes a snapshot. Comparison flags changes to scope, rules, profiles, model, database age threshold and review history. Review these before attributing drift to code.

| Scanner | Required for experimental review | Main evidence and limits |
| --- | --- | --- |
| Gitleaks | All uses | Redacted provider and generic candidates across the available history. No live credential checks. |
| Opengrep | All uses | Nine bundled rules across Python, JavaScript, TypeScript and Bash. Rule declarations and reported target counts cannot prove file-level coverage. Missing target counts limit confidence. |
| Malcontent | All uses | Behavior signals. The binary remains optional for installation. Its absence limits the recommendation. |
| OSV, Grype, Syft | Recognized package ecosystems | Advisory matches and CycloneDX inventory. Runtime applicability is unknown. |
| GuardDog | npm, PyPI or Go for integration, build and CI | Manifest roots, up to 64 jobs. Nested paths already covered by a parent are skipped. |
| zizmor | Detected GitHub Actions workflows | Workflow checks. |
| actionlint | CI execution with workflows | Syntax diagnostics. CI execution without a known workflow is unresolved. |
| Trivy | Detected infrastructure files | Misconfiguration results only. |
| Malcontent diff | Explicit base ref | Requires evidence of the base revision. |
| Provenance | Release binary | Exact filename, ref, verified evidence and matching source binding required. |
| Scorecard | Optional | Governance posture. |

An unspecified use leaves an evidence gap. source_review lowers workflow relevance. build_from_source and ci_execution retain test behavior weight. library_integration keeps dependency checks. release_binary needs a matching artifact. Platform, architecture and format filters match explicit filename tokens. They cannot attest binary internals. Tag, digest and source identity are separate. Cosign verification alone does not establish the source commit. Oversized, ambiguous and missing artifacts are unresolved. The 25 MiB bound remains in place.

An execution status records what the adapter did. A separate scope status distinguishes missing evidence, partial output, failure and non-applicability. COMPLETE describes a completed report, without implying exhaustive detection. Known gaps take precedence. A local database manifest with a zoned build timestamp takes priority over modification time. The oldest relevant local file supplies a labelled estimate when metadata is unavailable. The age limit defaults to seven days and is configurable via OSS_ASSESS_DB_MAX_DAYS. No automatic database refresh occurs during offline analysis.

| First matching condition | Adoption | Shadow standard | Shadow strict | Shadow advisory |
| --- | --- | --- | --- | --- |
| Confirmed HIGH or CRITICAL | BLOCK | FAIL | FAIL | WARN |
| Required evidence gap | INSUFFICIENT_EVIDENCE | WARN | FAIL | WARN |
| Unresolved effective HIGH or CRITICAL | REVIEW_REQUIRED | WARN | FAIL | WARN |
| Other review candidate | REVIEW_REQUIRED | WARN | WARN | WARN |
| No remaining trigger | ELIGIBLE_FOR_NEXT_STEP | PASS | PASS | PASS |

This table covers the experimental security comparison. Existing compliance rules, including license checks, continue in policy_evaluation. Eligibility only supports taking the next review step. Treat unresolved evidence, active policy failures and blockers as reasons to pause.

## Context, trust and review

Paths use complete segments. Positive references in workflow and build inputs increase scrutiny. Lack of a reference never proves isolation. A Python token check distinguishes whole-line comments, standalone strings, names and potential calls. A bounded C comment pass uses exact, unique Malcontent literals with a matching file digest. Repeated literals, missing source and unsupported syntax may stay unknown. These heuristics do not parse all language constructs or prove data flow. Limits include 128 entry files of at most 256 KiB each, 16 MiB per annotated file and 64 MiB total for files with findings. Large-file comment mapping is distinct from SAST support.

A local operator may place vendor-catalog.json in the data directory, outside the clone. Supply a JSON array. Every entry needs repository (exact display URL), path (relative with forward slashes), component, version, source, catalog_version and sha256 (64 lowercase hexadecimal characters). Use a trusted upstream reference obtained independently. Ambiguous entries confer no trust. Exact hashes affect selected text heuristics only. Version advisories, credential candidates and reachable behavior remain visible. No vendor hashes are shipped. A mismatch alone cannot establish malicious modification.

New adapter runs preserve package version, ecosystem and source scope before correlation. Historical parser defaults keep the earlier grouped representation. A finding fingerprint includes rule identity, location, available file or commit identity, scanner and rule versions, severity and model configuration. A group uses the maximum contribution of its members. Dependency aliases join only in a known matching scope. Different scanners and missing location data can still produce separate groups.

Local review events are scoped to the assessment ID and fingerprint with a reason code, self-declared alias, UTC timestamps and 1–365 day expiry. Confirming restores original impact. False positive removes the contextual contribution. Accepting risk annotates evidence. Suppression mutes reminders only. Neither acceptance nor muting cancels a confirmed blocker. Reopen or revoke clears the exception. New snapshots require new review. Events append within the assessment and are deleted with it. Local records are neither authenticated identities nor tamper-proof logs.

## Output compatibility

JSON and API keep legacy fields. repo_profile.observations holds original facts and the initial assessment. contextual projects the current review state. review_events records decisions. Each finding retains severity and metadata.context with its effective severity, reason codes, weights, grouping and points. The selected active policy appears in policy_evaluation. Scanner executable paths are omitted from shared reports. HTML, Markdown, detail and comparison pages summarize decisions. SARIF adds properties on results and invocations. The CycloneDX structure is unchanged. Review exported material before sharing as generic redaction cannot identify every sensitive string.

Example with simulated inputs

| Observation | Legacy index | Experimental index | Decision |
| --- | ---: | ---: | --- |
| One weak critical behavior in a test, synthetic complete scope | 71 | 8.31 | REVIEW_REQUIRED |
| No flags and missing language scope | 0 | 0 | INSUFFICIENT_EVIDENCE |

Read [scoring methodology](RISK_SCORING_METHODOLOGY.md) for the formulas.

## Verification record

Base 8fa575ee01bd. With Python 3.12 on Linux the baseline passed 143 tests, P0 passed 166, P1 passed 182, P2 passed 190 and the follow-up checks passed 202. Ruff and whitespace checks passed. A Starlette TestClient deprecation warning remains. Regression coverage includes SC-001 through SC-028 in test_contextual.py and supplemental integrity checks in test_assessment_integrity.py. An earlier HTML failure on missing metadata and a Markdown transition compatibility failure were corrected. An offline browser smoke test covered selecting a profile, confirming a finding and displaying BLOCK. Local Git history checks exercised full and shallow clones of a synthetic repository. The installed zizmor 1.34.0 processed an inert workflow offline. No repository under assessment was executed.

| Phase | Implemented | Remaining validation |
| --- | --- | --- |
| P0.1 | Schema, migration, typed evidence | Additional historical data variants |
| P0.2 | Shared evidence gate, score trace, adoption and shadow policies | Empirical validation before policy promotion |
| P0.3 | Scanner integrity, execution and coverage states | Full external scanner matrix |
| P0.4 | Explicit artifact, platform filters, provenance and source binding | Live attestation with a supported CLI and real signed release |
| P1.1 | Context and bounded syntax and entry-reference checks | Broader SAST coverage, especially C, and semantic reachability |
| P1.2 | External digest catalog and conflict handling | Operator-sourced reference catalog |
| P1.3 | Scoped dependencies, stable groups and package roots | Complex monorepo sampling |
| P1.4 | Database estimates, benchmark and split guard | Independently reviewed real corpus |
| P2.1 | Legacy, context, path-only, top-k and max comparisons | Threshold and long-tail studies on a real corpus |
| P2.2 | Rule counts, Wilson intervals and optional probability diagnostics | No production calibration or automatic weight changes |
| P2.3 | Use profiles, dashboard, reports and comparison | Native macOS and Windows tests and independent schema validation |
| P2.4 | Review, expiry, revocation and audit events | Multi-user authentication outside local scope |

The synthetic-2 fixture has 12 cases. Eleven expected decisions matched, five required review and one had insufficient evidence. The documentation stability pair retained its score and decision. The missing-positive example deliberately has an unsafe label and no supplied detection. The candidate advanced it to the next step. Of three unsafe holdout cases, one advanced and two required review. The holdout contains no safe cases. Do not infer deployment accuracy from these counts.

Input metrics score alert presence per labelled case. The numerator for unsafe_passed is the unsafe eligible count divided by all unsafe cases. unsafe_among_approved divides the same count by all eligible cases. rejected_safe uses safe cases. Review and evidence gaps are separate outcomes. Undefined denominators produce null. JSON groups results by split, adapter and available project dimensions. Rule evidence uses single-finding development samples only. Probability diagnostics require externally supplied outcome_probability, observed_outcome, prediction_source, outcome_definition and horizon. They report Brier score and reliability bins per split. Heuristic priority indices are never used as probabilities.

Before promoting any model, collect 100–200 independently reviewed cases from distinct families across libraries, CLIs, emulators, vendors, tests, credentials, dependencies, CI and supply chains. Include matched benign controls, version changes, missed alerts, small and large projects and clear provenance for every label. Resolve reviewer disagreements or exclude uncertain labels. Keep related versions and forks in one split. Freeze the policy, sample plan and tolerances before viewing an independent holdout. Require no lost confirmed blockers, no additional unsafe approvals versus the active baseline and fewer false blocks with review effort and uncertainty reported. Small samples, unresolved misses or inconsistent scope keep the candidate experimental.
