# Gate-contract fixture protocol

Written before the scans. Outcomes are pass/fail against this contract.
This is not a vulnerability corpus and not a precision or recall measurement.
The token AKIAIOSFODNN7EXAMPLE is the public AWS documentation example.

Base commit contains only App.java and README.md.
The candidate worktree then adds Secret.java.

1. clean-diff. Secret.java added, no ignore, no config, no baseline.
   Command adds --diff-base BASE.
   Expected: exit non-zero, at least one CWE-798 or critical/high finding on Secret.java, notes.md absent from results.
2. worktree-ignore. The Secret.java line ends with a jokalala-ignore comment. No --diff-base.
   Expected: exit 0 and no findings.
3. base-ignore. Same ignored line, with --diff-base BASE.
   Expected: exit non-zero and the finding remains. Base has no Secret.java, so the comment is not trusted.
4. worktree-config. Ignore removed. .jokalalarc.json disables CWE-798. No --diff-base.
   Expected: exit 0 and no CWE-798 finding.
5. base-config. Same config, with --diff-base BASE.
   Expected: exit non-zero and the CWE-798 finding remains.
6. worktree-baseline. Config removed. accepted.json lists the fingerprint from case 1. --baseline accepted.json. No --diff-base.
   Expected: exit 0 and no findings.
7. base-baseline. Same baseline file, --baseline and --diff-base BASE.
   Expected: exit non-zero and the finding remains.
8. prose. Scan only notes.md, which contains the example key and a relative link.
   Expected: exit 0, file skipped, no findings.
9. parse. Scan parse/Broken.java with --fail-on-parse.
   Expected: exit non-zero because the file has an ERROR node.
