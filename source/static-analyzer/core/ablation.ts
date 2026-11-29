/**
 * Ablation stages for the frozen A–G commands.
 * `jokalala scan . --ablation <letter>`. F also requires `--diff-base`.
 */

export type AblationId = 'a' | 'b' | 'c' | 'd' | 'e' | 'f' | 'g'

export interface AblationPlan {
  id: AblationId
  dataFlow: boolean
  taint: boolean
  crossFile: boolean
  classifiers: boolean
  precisionHigh: boolean
  llm: boolean
  requireDiff: boolean
}

const PLANS: Record<AblationId, Omit<AblationPlan, 'id'>> = {
  a: {
    dataFlow: false,
    taint: false,
    crossFile: false,
    classifiers: false,
    precisionHigh: false,
    llm: false,
    requireDiff: false,
  },
  b: {
    dataFlow: true,
    taint: true,
    crossFile: false,
    classifiers: false,
    precisionHigh: false,
    llm: false,
    requireDiff: false,
  },
  c: {
    dataFlow: true,
    taint: true,
    crossFile: true,
    classifiers: false,
    precisionHigh: false,
    llm: false,
    requireDiff: false,
  },
  d: {
    dataFlow: true,
    taint: true,
    crossFile: true,
    classifiers: true,
    precisionHigh: false,
    llm: false,
    requireDiff: false,
  },
  e: {
    dataFlow: true,
    taint: true,
    crossFile: true,
    classifiers: true,
    precisionHigh: true,
    llm: false,
    requireDiff: false,
  },
  f: {
    dataFlow: true,
    taint: true,
    crossFile: true,
    classifiers: true,
    precisionHigh: true,
    llm: false,
    requireDiff: true,
  },
  g: {
    dataFlow: true,
    taint: true,
    crossFile: true,
    classifiers: true,
    precisionHigh: false,
    llm: true,
    requireDiff: false,
  },
}

export function ablationPlan(letter: string | undefined | null): AblationPlan | null {
  if (!letter) return null
  const id = letter.trim().toLowerCase()
  if (!Object.prototype.hasOwnProperty.call(PLANS, id)) return null
  return { id: id as AblationId, ...PLANS[id as AblationId] }
}
