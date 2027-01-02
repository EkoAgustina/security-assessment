# Risk Scoring Methodology

The original risk score is a heuristic priority index. The calculations below describe the legacy model. Correlated alerts and incomplete coverage limit its interpretation. Neither score is a calibrated estimate of compromise.

## Contextual preview

The preview preserves the legacy score and active policy. It assigns separate evidence to each observation. Points equal 100 times normalized impact, confidence weight and exposure weight. The largest contribution per cluster enters its domain. Within each domain add the largest three using weights 1, 0.20 and 0.10 and limit the sum to 100. Combine the three largest domain values using weights 1, 0.15 and 0.05. Cap at 69 unless strong critical evidence is present, then cap at 100. Inspect the uncapped value as well. More than three independent problems in a domain can be underrepresented. The cap can obscure differences.

The adoption decision prioritizes confirmed high or critical blockers, required coverage gaps, then unresolved reviews. Only the remaining cases are eligible for another evaluation step. Review events affect the experimental view. See [implementation status](IMPLEMENTATION_PROGRESS.md) for validation and limits.


---

## 1. Authoritative Standards & References

1. **NIST SP 800-30 Rev. 1 (2012)** — *Guide for Conducting Risk Assessments*, National Institute of Standards and Technology. Used for qualitative risk bands (`Low`, `Medium`, `High`, `Critical`), risk-as-function-of-impact-and-likelihood framing, and explicit uncertainty/coverage disclosure.
2. **NIST SP 800-218 (2022)** — *Secure Software Development Framework (SSDF) Version 1.1*, National Institute of Standards and Technology. Used to organize scanner outputs into orthogonal software supply-chain security domains (`Third-Party Dependencies`, `Source Code Security (SAST)`, `Exposed Secrets & Credentials`, `IaC & Container Configuration`, `CI/CD Workflow Security`, `Behavioral & Capability Signals`, and `Project Maintenance Posture`).
3. **FIRST CVSS v3.1 (2019) & v4.0 (2023) Specifications** — *Common Vulnerability Scoring System*, Forum of Incident Response and Security Teams. Used for exact CVSS v3.1/v3.0 Base Score vector evaluation and standardized qualitative impact midpoints.
4. **OWASP Risk Rating Methodology** — Open Worldwide Application Security Project. Used to separate technical **Impact** ($I_i$) from static-analysis **Likelihood / Confidence** ($L_i$).
5. **Judea Pearl (1988)** — *Probabilistic Reasoning in Intelligent Systems: Networks of Plausible Inference*, Morgan Kaufmann. Used for the **Noisy-OR** probabilistic independence model governing diminishing-returns aggregation within and across security domains.

---

## 2. Mathematical Model

### Step 1 — Normalized Finding Impact ($I_i \in [0, 1]$)

For each deduplicated finding $i$:
- If `metadata.cvss_vector` contains a valid `CVSS:3.1/...` or `CVSS:3.0/...` vector string, the engine computes the exact official FIRST CVSS v3.x Base Score $\text{BaseScore} \in [0.0, 10.0]$ (using `AV`, `AC`, `PR`, `UI`, `S`, `C`, `I`, `A` and the official FIRST `Roundup` function) and normalizes $I_i = \text{BaseScore} / 10.0$.
- Otherwise (including CVSS v4.0 vectors or non-CVE scanners), `severity` is mapped to official FIRST CVSS qualitative band midpoints:

| Severity | CVSS Midpoint | Normalized Impact ($I_i$) |
| --- | ---: | ---: |
| `CRITICAL` | 9.5 | 0.95 |
| `HIGH` | 8.0 | 0.80 |
| `MEDIUM` | 5.5 | 0.55 |
| `LOW` | 2.5 | 0.25 |
| `INFO` | 0.0 | 0.00 |

### Step 2 — Static-Analysis Likelihood / Confidence Factor ($L_i \in [0, 1]$)

Because static scanners vary substantially in precision and exploitability context, each finding is weighted by a documented likelihood/confidence factor $L_i$:

| Scanner | Finding Condition | Likelihood ($L_i$) | Rationale |
| --- | --- | ---: | --- |
| `osv-scanner` | Verified advisory in manifest/lockfile | 0.80 | Confirmed vulnerable version; static scan cannot prove runtime reachability |
| `grype` | SBOM/directory advisory match in local Grype DB | 0.80 | Static SBOM/lockfile CVE match; deduplicated against `osv-scanner` |
| `syft` | CycloneDX SBOM component/license inventory | 0.00 | Inventory artifact generator (produces 0 vulnerability findings) |
| `trivy` | IaC/container misconfiguration (`CRITICAL`/`HIGH`) | 0.75 | High-impact configuration flaw (e.g., privileged container, open secrets/IAM) |
| `trivy` | IaC/container misconfiguration (`MEDIUM`) | 0.55 | Moderate hardening gap in Dockerfile, Compose, Terraform, or Kubernetes |
| `trivy` | IaC/container misconfiguration (`LOW`) | 0.30 | Low-severity configuration hardening suggestion |
| `trivy` | IaC/container misconfiguration (`INFO`) | 0.00 | Informational notice only |
| `opengrep` | `confidence=HIGH` | 0.90 | High-precision local backdoor/obfuscation/exfiltration rule |
| `opengrep` | `confidence=MEDIUM` (default) | 0.70 | Suspicious pattern requiring contextual review |
| `opengrep` | `confidence=LOW` | 0.45 | Heuristic pattern with higher false-positive potential |
| `gitleaks` | Actionable secret (non-example) | 0.90 | High likelihood of credential exposure if still active |
| `gitleaks` | `possible_placeholder=True` (docs/tests/fixtures/examples) | 0.15 | Likely synthetic test token or documentation example |
| `gitleaks` | `low_signal_hint=True` (low-entropy keymap JSON) | 0.10 | Likely keybinding identifier, not a secret |
| `zizmor` | `confidence=High` (non-hygiene) | 0.80 | Concrete workflow vulnerability (e.g., template injection) |
| `zizmor` | `confidence=Medium` (non-hygiene) | 0.55 | Moderate-confidence workflow security issue |
| `zizmor` | CI hygiene (`unpinned-uses`, `artipacked`) | 0.25 | Supply-chain hardening hygiene rather than direct exploit |
| `zizmor` | `confidence=Low` | 0.20 | Low-confidence static workflow heuristic |
| `actionlint` | Any workflow lint/syntax issue | 0.25 | Configuration/shellcheck hygiene signal |
| `malcontent` | `RiskLevel=CRITICAL` | 0.75 | High-risk binary/script capability indicator |
| `malcontent` | `RiskLevel=HIGH` | 0.35 | Elevated capability signal requiring manual context check |
| `malcontent` | `RiskLevel=MEDIUM` | 0.10 | Common capability indicator (e.g., networking/process spawn) |
| `malcontent-diff` | `RiskLevel=CRITICAL` | 0.85 | Newly introduced or escalated critical capability vs Base Ref |
| `malcontent-diff` | `RiskLevel=HIGH` | 0.60 | Newly introduced or escalated high-risk capability vs Base Ref |
| `malcontent-diff` | `RiskLevel=MEDIUM` | 0.25 | Newly introduced medium capability delta vs Base Ref |
| `guarddog` | `CRITICAL`/`HIGH` heuristic | 0.70 | High-risk npm/PyPI/Go supply-chain execution/exfiltration heuristic |
| `guarddog` | `MEDIUM` heuristic | 0.40 | Moderate supply-chain package/source heuristic |
| `guarddog` | `LOW` heuristic | 0.20 | Low-confidence supply-chain metadata signal |
| `provenance` | Missing release attestation/Cosign (`LOW`) | 0.45 | Supply-chain provenance hygiene warning (never escalates to High/Critical or malware verdict) |
| `scorecard` | Maintenance posture check `< 10` | 0.50 | Repository governance and maintenance posture signal |

Each finding's individual effective risk is:

```math
r_i = I_i \cdot L_i
```

Signal qualification rules:
- **Serious signal:** `severity in {CRITICAL, HIGH}` and $L_i \ge 0.35$.
- **Critical evidence gate:** `severity == CRITICAL` and $L_i \ge 0.50$.

### Step 3 — Per-Domain Diminishing-Returns Aggregation (Noisy-OR) & Anti-Double-Counting

Findings are partitioned into seven NIST SSDF-aligned security domains, each with a domain risk ceiling $M_d$ and maximum volume uplift $\Delta_d$:

| Domain ID | Domain Label | Scanners | Ceiling ($M_d$) | Max Volume Uplift ($\Delta_d$) |
| --- | --- | --- | ---: | ---: |
| `dependencies` | Third-Party Dependencies | `osv-scanner`, `grype`, `syft` | 0.95 | 0.15 |
| `source_code` | Source Code Security (SAST) | `opengrep` | 0.95 | 0.15 |
| `secrets` | Exposed Secrets & Credentials | `gitleaks` | 0.90 | 0.15 |
| `iac_misconfig` | IaC & Container Configuration | `trivy` | 0.80 | 0.15 |
| `ci_cd` | CI/CD Workflow Security | `zizmor`, `actionlint` | 0.70 | 0.15 |
| `behavior` | Behavioral & Capability Signals | `malcontent`, `malcontent-diff`, `guarddog` | 0.85 (0.18 if MEDIUM-only) | 0.12 |
| `posture` | Project Maintenance Posture | `scorecard`, `provenance` | 0.45 | 0.10 |

**Non-Malware Provenance Rule:** Missing GitHub Artifact Attestations or Cosign signatures (`provenance`) are always emitted as `Severity.LOW` with $L_i = 0.45$ ($r_i = 0.1125$) inside the `posture` domain. They never satisfy the serious-signal or Critical evidence gates and are never treated as an automatic malware verdict.

**Cross-Scanner Dependency Advisory Deduplication (Anti-Double-Counting):**
Before aggregating the `dependencies` domain, findings emitted by `osv-scanner` and `grype` are clustered when they refer to the same normalized package name (`package_name.lower()`) **and** share any advisory identifier across primary vulnerability IDs, `aliases`, or `group_ids` (e.g., `GHSA-xxxx` with alias `CVE-2026-1234` from `osv-scanner` and `CVE-2026-1234` from `grype`). Within each duplicate cluster, only the single highest-risk entry ($\max(r_i, I_i)$) enters the Noisy-OR product so scanning with two complementary engines never artificially inflates the score.

Within each active domain $d$, individual finding risks are sorted descending: $r_1 \ge r_2 \ge \dots \ge r_n$.
- Peak single-finding risk: $r_1$.
- Effective domain ceiling: $C_d = \min(M_d, r_1 + \Delta_d)$.
- Volume amplification over remaining findings ($\lambda = 0.35$):

```math
U_d = \begin{cases}
0 & \text{if } n = 1 \\
1 - \prod_{k=2}^{n} (1 - 0.35 \cdot r_k) & \text{if } n > 1
\end{cases}
```

- Domain risk:

```math
R_d = \min\left(M_d, r_1 + \max(0, C_d - r_1) \cdot U_d\right)
```

### Step 4 — Cross-Domain Noisy-OR Aggregation

Combining independent domain risks via complementary probability (Pearl 1988) yields the aggregate risk $R_{\text{total}}$ and `raw_score` (denoted $S_{\text{raw}}$):

```math
R_{\text{total}} = 1 - \prod_{d \in \mathcal{D}_{\text{active}}} (1 - R_d), \qquad S_{\text{raw}} = \text{round}(100 \cdot R_{\text{total}})
```

### Step 5 — Evidence Gates & NIST SP 800-30 Qualitative Bands

Evidence gates ensure high finding volume never produces an unsubstantiated `CRITICAL` verdict:
- **No qualifying `CRITICAL` and no serious signal:** score capped at **44** (maximum `MEDIUM`).
- **No qualifying `CRITICAL` but at least one serious signal:** score capped at **69** (maximum `HIGH`).
- **At least one qualifying `CRITICAL` finding:** score allowed across **70–100** (`CRITICAL`).

| Score Range | Risk Level | Base Verdict |
| --- | --- | --- |
| `70–100` | `CRITICAL` | Critical Risk |
| `45–69` | `HIGH` | High Risk |
| `20–44` | `MEDIUM` | Medium Risk |
| `1–19` | `LOW` | Low Risk |
| `0` (full coverage) | `NONE` | No Findings (Full Coverage) |
| `0` (partial coverage) | `INCOMPLETE` | Incomplete — Manual Review Required |

**Coverage Honesty Rule:** `coverage_complete` is `True` if and only if at least one scanner ran and **every** scanner finished with status `PASS` or `FINDINGS`. Any `SKIPPED`, `ERROR`, `TIMEOUT`, or `NOT_SELECTED` scanner sets `is_partial_score = True` and appends `(Partial — Manual Review Required)` to the verdict.

---

## 3. Worked Numerical Examples

1. **Single confirmed Opengrep `CRITICAL` backdoor (`confidence=HIGH`):**
   - $I_1 = 0.95$, $L_1 = 0.90 \Rightarrow r_1 = 0.855$.
   - $R_{\text{source-code}} = 0.855$, $R_{\text{total}} = 0.855 \Rightarrow \text{score} = 86$ (`CRITICAL`).
2. **200 Malcontent `MEDIUM` capability signals alone:**
   - $I_i = 0.55$, $L_i = 0.10 \Rightarrow r_i = 0.055$.
   - Domain ceiling for MEDIUM-only `behavior` is $M_d = 0.18$, $C_d = \min(0.18, 0.055 + 0.12) = 0.175$.
   - $U_d = 1 - (1 - 0.35 \cdot 0.055)^{199} \approx 0.979 \Rightarrow R_d \approx 0.1725 \Rightarrow \text{score} = 17$ (`LOW`).
3. **Many `HIGH` + `MEDIUM` dependency findings with zero `CRITICAL`:**
   - Even if combined Noisy-OR probability reaches `0.90`, the absence of a qualifying `CRITICAL` finding activates the evidence gate at **69** (`HIGH` — `High Risk`).

---

## 4. Known Limitations of Static Analysis

- **No runtime execution:** Target code is never built or executed; runtime-only malware, dynamic downloads, or environment-dependent exploits cannot be observed directly.
- **Reachability uncertainty:** Lockfile advisories (`osv-scanner`) identify vulnerable package versions present in dependency graphs but do not prove whether vulnerable code paths are invoked at runtime.
- **Contextual capabilities:** Behavioral signals (`malcontent`) and heuristic SAST rules (`opengrep`) flag capabilities that may be legitimate in developer tools, installers, or CLIs and therefore require human review.
