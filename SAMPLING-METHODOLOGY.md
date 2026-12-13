# Sampling methodology (Experiment B)

1. Start from pinned repositories in `manifest-v2.json` (K=20).
2. Run Stage-1 extraction with recorded CLI version and binary digest.
3. Exclude SCA/dependency findings (D2).
4. Normalize paths and attach source context (D4).
5. Deduplicate to distinct candidates.
6. If any repository share exceeds 25%, apply stratified CWE-proportional downsampling (`apply-max-share-cap.mjs`, seed 20261211) until max share ≤ 0.25 (D6).
7. Freeze candidates and generate blinded reviewer packets.

Justification of the 25% cap: `power-analysis.md` §4.3 (`max_k m_k / N <= 0.25`) to limit single-application dominance.
