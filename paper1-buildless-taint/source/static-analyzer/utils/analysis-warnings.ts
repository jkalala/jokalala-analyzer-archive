/**
 * Helpers for reporting analysis passes that were skipped because they threw.
 *
 * A pass that fails inside a try/catch silently removes its findings from the
 * result. Callers log the full failure (stack + file) and also return a short
 * warning in `metadata.analysisWarnings` so a degraded scan is visible to
 * whoever reads the result instead of looking like a clean one.
 */

const MAX_STACK_LINES = 8

/** Error message plus a bounded stack, or the stringified value. */
export function describeFailure(err: unknown): string {
  if (err instanceof Error) {
    const stack = err.stack
    if (stack) return stack.split('\n').slice(0, MAX_STACK_LINES).join('\n')
    return `${err.name}: ${err.message}`
  }
  return String(err)
}

/** One-line message for the result's `analysisWarnings`. */
export function failureSummary(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

/**
 * Log a skipped pass with its stack and file, and return the warning string to
 * attach to the result. `label` is e.g. "java ast-pattern".
 */
export function reportSkippedPass(
  label: string,
  err: unknown,
  filePath: string | undefined,
  warn: (...args: unknown[]) => void = console.warn
): string {
  const where = filePath ? ` (${filePath})` : ''
  warn(`[analysis] ${label} skipped${where}:\n${describeFailure(err)}`)
  return `${label} skipped${where}: ${failureSummary(err)}`
}
