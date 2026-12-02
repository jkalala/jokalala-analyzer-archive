/**
 * Exit-code severity used by the scan command.
 * This is the Stage-1 field. A model annotation stored beside it is not read.
 */

const SEVERITY_RANK: Record<string, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
}

export function gateSeverity(issue: { severity?: string }): string {
  return String(issue.severity || '').toLowerCase()
}

export function cliBlockingDecision(
  issues: ReadonlyArray<{ id?: string; severity?: string }>,
  failOn?: string
): { ids: string[]; blocking: number; exitCode: 0 | 1 } {
  const fail = failOn ? failOn.toLowerCase() : ''
  const floor = fail ? (SEVERITY_RANK[fail] ?? 1) : 0
  const blockingIssues = issues.filter(issue =>
    fail ? (SEVERITY_RANK[gateSeverity(issue)] ?? 1) >= floor : true
  )
  return {
    ids: issues.map(issue => issue.id || ''),
    blocking: blockingIssues.length,
    exitCode: blockingIssues.length > 0 ? 1 : 0,
  }
}
