# Labels

The adjudication templates have an empty label on every row. `matthew_label` and `frederico_label` are empty. Draft notes in `review-packets` are not labels. `draft_kappa.py` scores draft words only. It does not compute precision, recall, or F1.

`review-packets/_incoming/reviewer-01/` is an incoming package. It is not an approved reviewer submission. `reviewer1Label`, `reviewer2Label`, and `consensusLabel` are empty. `aiDraftLabel` is not a label.

`review-packets/immich-evidence-packet.json` and `review-packets/_drafts/a.json` and `b.json` are included with the private-key text removed. Each has a sibling `.redaction.txt`. They are not byte-identical to the measurement files.
