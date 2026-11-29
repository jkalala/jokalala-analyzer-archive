/**
 * Time-budget guard for regex pattern-matching loops.
 *
 * The analyzer never executes submitted code - the actual risk from
 * untrusted input isn't code execution, it's a malicious or pathological
 * source file causing the many source/sink/sanitizer regex patterns (in
 * core/taint-analyzer.ts and the languages/* modules) to run long enough to
 * blow the request's overall time budget.
 *
 * Node can't preempt a single synchronous regex mid-execution, so this
 * can't stop one catastrophically-backtracking pattern from blocking the
 * event loop by itself - that would need running the match in a worker
 * thread with a hard kill. What this DOES guard against is the more common
 * case: a large file times a big pattern set (patterns x lines), and the
 * cumulative cost creeps past budget. Checking the deadline between pattern
 * iterations lets the loop bail out and return partial findings instead of
 * running unbounded.
 */
export class TimeBudget {
  private readonly deadline: number

  constructor(budgetMs: number) {
    this.deadline = Date.now() + budgetMs
  }

  isExpired(): boolean {
    return Date.now() > this.deadline
  }
}

/**
 * Default budget for a single pattern-matching pass over one file.
 * Override with JOKALALA_PATTERN_BUDGET_MS (e.g. a higher value for CI runs
 * where wall-clock latency matters less than completeness).
 *
 * Raised from 4s → 8s after Juice Shop / Roller scans dropped late-file
 * security findings under the old default; security rules still run first
 * via `orderByPriority` when the budget still expires.
 */
export const DEFAULT_PATTERN_MATCH_BUDGET_MS = (() => {
  const fromEnv = Number(process.env.JOKALALA_PATTERN_BUDGET_MS)
  return Number.isFinite(fromEnv) && fromEnv > 0 ? fromEnv : 8000
})()
