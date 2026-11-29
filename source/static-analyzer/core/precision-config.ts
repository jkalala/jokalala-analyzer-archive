/**
 * Precision mode configuration for Stage-2 deterministic gate.
 *
 * `--precision high` (CLI) maps to `PrecisionMode.high` with strict noise reduction.
 */

import type { Severity } from '../types'

export type PrecisionMode = 'default' | 'high'

export interface PrecisionGateConfig {
  mode: PrecisionMode
  /** Minimum confidence (0–1) to emit a finding */
  minConfidence: number
  /** Drop findings below this severity when mode is high */
  severityFloor: Severity | null
  /** Run deterministic FP classifiers (always true when gate enabled) */
  stage2FpFilter: boolean
  /** Allow CWE-1104 hallucinated-import findings */
  cwe1104Enabled: boolean
  /** Cap offline/heuristic Critical findings to High in high mode */
  offlineCriticalSuppression: boolean
}

export const PRECISION_HIGH_DEFAULTS: PrecisionGateConfig = {
  mode: 'high',
  minConfidence: 0.7,
  severityFloor: 'medium',
  stage2FpFilter: true,
  cwe1104Enabled: false,
  offlineCriticalSuppression: true,
}

export const PRECISION_DEFAULT: PrecisionGateConfig = {
  mode: 'default',
  minConfidence: 0,
  severityFloor: null,
  stage2FpFilter: true,
  cwe1104Enabled: true,
  offlineCriticalSuppression: false,
}

export function resolvePrecisionConfig(
  mode?: PrecisionMode | string | null,
  overrides?: Partial<PrecisionGateConfig>
): PrecisionGateConfig {
  const normalized =
    mode === 'high' ? PRECISION_HIGH_DEFAULTS : PRECISION_DEFAULT
  return { ...normalized, ...overrides }
}

const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
}

export function meetsSeverityFloor(
  severity: Severity,
  floor: Severity | null | undefined
): boolean {
  if (!floor) return true
  return (SEVERITY_RANK[severity] ?? 0) >= (SEVERITY_RANK[floor] ?? 0)
}
