# Methodology and limitations

AI-assisted static source inspection of reported locations and surrounding context. TP = supported weakness; FP = reported weakness not supported; Info = security observation without established vulnerability; Noise = out-of-scope/non-actionable finding. Empty draft labels mean unresolved, not FP. Mutable action tags were treated as TP; missing Kubernetes hardening as Info when runtime privilege was unverified. These are provisional rubric choices.

Revision 25 states the 158 samples originate exclusively from semgrep-pr.sarif. This package cannot establish comparative precision or recall. Pooled conditional draft precision is 45/80 = 56.25%; coverage 119/158 = 75.32%. Neither is an official human result. No runtime testing, clean-worktree verification or independent human validation is established. Archived HEAD metadata and hashes are retained in original evidence. Exact AI model version and complete prompt log are not established by these artifacts.

Reviewers should label independently before seeing drafts where possible; disclose any prior exposure. Preserve disagreements and uncertainty, compute human agreement before consensus, and document resolution. Sample other engines independently and construct a separate recall catalogue.
