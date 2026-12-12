# Experiment B — Cluster-Aware Power & Precision Analysis

**Status:** Pre-registered planning assumptions recorded `2026-12-11T15:50:00Z` (v1, \(K = 10\)).  
**Amendment (pre-labeling):** Observed extraction under `manifest-v2.json` (\(K = 20\)) with max-share cap applied — see §5 and `amendments.md` (D5, D6). No labels or model verdicts have been viewed.

## 1. Why Raw Finding Count Alone Does Not Establish Power

Static-analysis candidates within the same repository share coding idioms, frameworks, sanitizers, and wrapper helpers. Treating \(N\) candidates across \(K\) repositories as independent Bernoulli trials underestimates standard errors by a factor of \(\sqrt{\text{DEFF}}\), where the Kish design effect is:

\[\text{DEFF} = 1 + (\bar{m} - 1)\rho, \qquad N_{\text{eff}} = \frac{N}{\text{DEFF}}\]

where \(\bar{m} = N / K\) is the mean candidates per repository (adjusted for unequal cluster sizes via \(m^* = \bar{m}(1 + \text{CV}_m^2)\)) and \(\rho\) is the intra-cluster correlation coefficient (ICC).

## 2. Primary Endpoints & Predeclared Decision Thresholds (Claim C2)

| Endpoint | Denominator | Predeclared Pass Criterion | Target Point Estimate for 80% Power |
|---|---|---|---|
| Valid-finding retention recall (\(R_{\text{ret}}\)) | Adjudicated `true_finding` candidates (\(N_{\text{TP}}\)) | 95% cluster-adjusted LCB \(\ge 0.95\) | \(R_{\text{ret}} \ge 0.975\) |
| False-positive removal precision (\(P_{\text{rem}}\)) | Candidates removed by treatment (\(N_{\text{rem}}\)) | 95% cluster-adjusted LCB \(\ge 0.90\) | \(P_{\text{rem}} \ge 0.945\) |
| Exact-CWE macro-F1 | CWE classes with \(\ge 10\) adjudicated labels across \(\ge 2\) repos | Point estimate \(\ge 0.85\) (cluster 95% CI reported) | \(\ge 0.88\) |

## 3. Planning Sensitivity (\(K = 10\) Repositories, \(N = 1{,}000\)) — v1 Pre-Registration

Assume \(K = 10\) distinct repositories (\(\bar{m} = 100\) distinct findings/repo, \(N = 1{,}000\)), with an illustrative 40% true-finding / 55% false-positive / 5% uncertain split (\(N_{\text{TP}} = 400\), \(N_{\text{FP}} = 550\), and ~350 removals).

### 3.1 Retention Recall (\(N_{\text{TP}} = 400\), \(\bar{m}_{\text{TP}} = 40\))

| Assumed ICC (\(\rho\)) | Design Effect (\(\text{DEFF}\)) | Effective \(N_{\text{TP,eff}}\) | Expected One-Sided 95% Margin at \(\hat{R}=0.98\) | Expected 95% LCB at \(\hat{R}=0.98\) | Sufficient for 0.95 LCB? |
|---:|---:|---:|---:|---:|---|
| 0.01 | 1.39 | 288 | 0.014 | 0.966 | Yes |
| 0.03 | 2.17 | 184 | 0.017 | 0.963 | Yes |
| 0.05 | 2.95 | 136 | 0.020 | 0.960 | Yes |
| 0.10 | 4.90 | 82 | 0.025 | 0.955 | Marginal — add repos if \(\hat{\rho} > 0.08\) |

### 3.2 False-Positive Removal Precision (\(N_{\text{rem}} = 350\), \(\bar{m}_{\text{rem}} = 35\))

| Assumed ICC (\(\rho\)) | Design Effect (\(\text{DEFF}\)) | Effective \(N_{\text{rem,eff}}\) | Expected One-Sided 95% Margin at \(\hat{P}=0.95\) | Expected 95% LCB at \(\hat{P}=0.95\) | Sufficient for 0.90 LCB? |
|---:|---:|---:|---:|---:|---|
| 0.01 | 1.34 | 261 | 0.022 | 0.928 | Yes |
| 0.03 | 2.02 | 173 | 0.027 | 0.923 | Yes |
| 0.05 | 2.70 | 130 | 0.031 | 0.919 | Yes |
| 0.10 | 4.40 | 80 | 0.040 | 0.910 | Yes (tight) |

## 4. Pre-Unblinding Sample-Size Verification Rule

1. After Stage-1 extraction (and **before** any reviewer unblinding or model execution), inspect per-repository candidate counts \(m_k\) and compute \(\text{CV}_m\).
2. If total distinct extracted candidates \(N < 1{,}000\), or fewer than 8 repositories yield \(\ge 25\) candidates each, expand the frozen repository panel with additional disjoint open-source repositories (pre-registered with pinned commit SHAs) **before** labeling or model execution begins.
3. No repository may exceed 25% of the pooled sample (`max_k m_k / N <= 0.25`); if a single repository exceeds 25% of candidates, apply stratified deterministic sampling within that repository (preserving CWE strata) prior to labeling and record the exact sampling seed and sampling weights in `extraction-manifest.json`.
4. All primary confidence intervals in `analyze-experiment-b.mjs` use **repository-level cluster bootstrap** (\(B = 10{,}000\), fixed seed) alongside per-repository exact numerators and denominators so no pooled average can mask a per-project failure.

## 5. Observed Extraction Under Manifest v2 (\(K = 20\)) — Pre-Labeling

Recorded **before** any reviewer packet was issued for labeling and **before** any model execution.

| Quantity | Value | Source |
|---|---:|---|
| Repositories (\(K\)) | 20 | `manifest-v2.json` |
| Distinct candidates pre-cap | 1{,}863 | `extraction-v2-panel20-precap/` |
| Distinct candidates post-cap (\(N\)) | 1{,}624 | `extraction-v2-panel20/` |
| Repos with \(\ge 25\) candidates (post-cap) | 8 | `extraction-manifest.json` |
| \(\bar{m} = N/K\) | 81.2 | |
| \(\text{CV}_m\) | 1.395 | |
| Max repo share post-cap | 0.250 | `js-ghost`, `ts-strapi` |
| Meets \(N \ge 1{,}000\) | Yes | |

### 5.1 Max-Share Cap (Rule §4.3)

Pre-cap shares exceeded 25% for `js-ghost` (33.9%) and, after the first cap iteration, `ts-strapi`. Stratified CWE-proportional downsampling (`apply-max-share-cap.mjs`, seed `20261211`) reduced:

- `js-ghost`: 631 → 406 (weight \(631/406\))
- `ts-strapi`: 420 → 406 (weight \(420/406\))

Full sampling log and SHA-256 hashes are in `extraction-v2-panel20/extraction-manifest.json`. The uncapped 1{,}863-candidate set is retained at `extraction-v2-panel20-precap/` as an audit trail and must not be labeled.

### 5.2 Updated Sensitivity at Observed \(N = 1{,}624\), \(K = 20\)

Illustrative 40% / 55% / 5% split on the post-cap pool: \(N_{\text{TP}} \approx 650\), \(N_{\text{FP}} \approx 893\), \(\sim 570\) removals; \(\bar{m}_{\text{TP}} \approx 32.5\), \(\bar{m}_{\text{rem}} \approx 28.5\).

**Retention recall** (\(N_{\text{TP}} = 650\)):

| Assumed ICC (\(\rho\)) | DEFF | \(N_{\text{TP,eff}}\) | Margin at \(\hat{R}=0.98\) | 95% LCB | ≥ 0.95? |
|---:|---:|---:|---:|---:|---|
| 0.01 | 1.315 | 494 | 0.010 | 0.970 | Yes |
| 0.03 | 1.945 | 334 | 0.013 | 0.967 | Yes |
| 0.05 | 2.575 | 252 | 0.015 | 0.965 | Yes |
| 0.10 | 4.150 | 157 | 0.018 | 0.962 | Yes |

**FP-removal precision** (\(N_{\text{rem}} = 570\)):

| Assumed ICC (\(\rho\)) | DEFF | \(N_{\text{rem,eff}}\) | Margin at \(\hat{P}=0.95\) | 95% LCB | ≥ 0.90? |
|---:|---:|---:|---:|---:|---|
| 0.01 | 1.275 | 447 | 0.017 | 0.933 | Yes |
| 0.03 | 1.825 | 312 | 0.020 | 0.930 | Yes |
| 0.05 | 2.375 | 240 | 0.023 | 0.927 | Yes |
| 0.10 | 3.750 | 152 | 0.029 | 0.921 | Yes |

Relative to the v1 \(K = 10\) plan, the expanded panel raises effective sample size at every ICC and leaves headroom for the 0.95 / 0.90 LCB gates even at \(\rho = 0.10\).
