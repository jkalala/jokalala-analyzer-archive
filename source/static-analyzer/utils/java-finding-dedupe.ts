/**
 * One finding per sink: when a detector proved a taint flow to a sink
 * (`additionalInfo.taintConfirmed`), shallower same-CWE findings from other
 * detectors in the SAME METHOD are the same problem reported twice, usually on
 * the method signature or its annotation line. Keep the one on the sink call.
 *
 * Scoped to one method: a second endpoint with its own sink is a second
 * finding, and so is a different CWE in the same method.
 */

import { buildJavaFlowModel, javaMethodAtIndex } from './java-value-flow'

interface DedupableIssue {
  line: number
  cweId?: string
  additionalInfo?: { taintConfirmed?: unknown } & Record<string, unknown>
}

export function preferConfirmedSinkWithinMethod<T extends DedupableIssue>(
  issues: T[],
  code: string
): T[] {
  const confirmed = issues.filter(
    i => i.additionalInfo?.taintConfirmed === true && i.cweId
  )
  if (confirmed.length === 0) return issues

  const model = buildJavaFlowModel(code)
  const lineStarts: number[] = [0]
  for (let i = 0; i < code.length; i++) {
    if (code[i] === '\n') lineStarts.push(i + 1)
  }
  const indexOfLine = (line: number) =>
    lineStarts[Math.max(0, Math.min(line - 1, lineStarts.length - 1))]!

  /**
   * [headerStart, close] of the method whose BODY contains `line`. The header
   * (annotations + signature) sits between the previous member's end and the
   * body's opening brace, so it is included.
   */
  const methodSpan = (line: number): [number, number] | null => {
    const at = indexOfLine(line)
    const m = javaMethodAtIndex(model, at)
    if (!m) return null
    let headerStart = m.open
    for (let i = m.open - 1; i >= 0; i--) {
      const c = model.blank[i]
      if (c === ';' || c === '}' || c === '{') {
        headerStart = i + 1
        break
      }
      if (i === 0) headerStart = 0
    }
    return [headerStart, m.close]
  }

  const spans = confirmed.map(c => ({
    cwe: c.cweId!,
    line: c.line,
    span: methodSpan(c.line),
  }))

  return issues.filter(issue => {
    if (issue.additionalInfo?.taintConfirmed === true) return true
    return !spans.some(s => {
      if (!s.span || s.cwe !== issue.cweId || s.line === issue.line)
        return false
      const at = indexOfLine(issue.line)
      return at >= s.span[0] && at <= s.span[1]
    })
  })
}
