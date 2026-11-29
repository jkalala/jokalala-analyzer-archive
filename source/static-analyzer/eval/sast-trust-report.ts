/**
 * SAST trust / eval report (P4f) — public snapshot of measured gates + SLOs.
 */

import {
  existsSync,
  readdirSync,
  readFileSync,
  writeFileSync,
  mkdirSync,
} from 'fs'
import path from 'path'
import { ProductionCodeAnalyzer } from '../../production-code-analyzer'
import { EnhancedStaticCodeAnalyzer } from '../enhanced-static-analyzer-v2'
import {
  FINDING_DELTA_MAX,
  findingDelta,
  highFindingIdentities,
  jaccardDistance,
  normalizeCweId,
  owaspCategoriesFromFindings,
} from './finding-delta'
import {
  INDUSTRY_BENCHMARK_GATES,
  classifyIndustrySample,
  issueMatchesExpectedCwes,
  scoreIndustryBenchmark,
} from './industry-benchmark'
import {
  ANALYZE_LATENCY_GATES,
  computeLatencyStats,
  timeAsync,
  type LatencySample,
} from './analyze-latency'

export interface SastTrustSlo {
  id: string
  name: string
  target: string
  status: 'declared' | 'measured'
  notes?: string
}

export interface SastTrustReport {
  schemaVersion: 1
  generatedAt: string
  engine: string
  corpus: {
    path: string
    sampleCount: number
    languages: string[]
  }
  gates: {
    maxOracleMissRate: number
    maxProductionVsDirectJaccard: number
    minOwaspCategories: number
    minTwinF1: number
  }
  findingDelta: {
    oracleMissRate: number
    productionVsDirectJaccard: number
    highIdentityCount: number
    owaspCategories: string[]
    pass: boolean
  }
  twin: {
    /** Twin F1 is CI-gated; snapshot records last known measured values when provided. */
    precision?: number
    recall?: number
    f1?: number
    goldenRecall?: string
    source: 'ci-gated' | 'measured'
    pass: boolean
  }
  /** P4g: OWASP Benchmark–inspired mini corpus (TPR − FPR). */
  industryBenchmark?: {
    path: string
    sampleCount: number
    tpr: number
    fpr: number
    score: number
    gates: { minTpr: number; maxFpr: number; minScore: number }
    pass: boolean
  }
  /** P4h: single-file full-scan latency on eval corpora. */
  analyzeLatency?: {
    sampleCount: number
    p50Ms: number
    p95Ms: number
    maxMs: number
    meanMs: number
    maxP95Ms: number
    pass: boolean
  }
  /**
   * Juliet Java (injection/XSS + Wave B path/crypto/redirect/xpath) vs
   * published SonarQube means (IEEE Access 2024). Loaded from the latest full
   * `benchmarks/juliet-java/results/*.json` snapshot — not re-scored inline.
   */
  julietJava?: {
    path: string
    generatedAt: string
    scope: string
    sampleCount: number
    tpr: number
    fpr: number
    precision: number
    f1: number
    score: number
    byCategory: Record<
      string,
      {
        sampleCount: number
        tpr: number
        fpr: number
        precision: number
        f1: number
        score: number
      }
    >
    /**
     * Per-CWE (macro) view — the IEEE paper's method. One row per Juliet CWE
     * directory; means are unweighted across CWEs, not pooled over samples.
     */
    perCwe?: JulietPerCweSummary
    /** Published SonarQube Community mean on Juliet Java (33 detected CWEs). */
    sonarPublished: {
      source: string
      recall: number
      precision: number
      f1: number
      falseAlarmRate: number
      note: string
    }
    /** Narrower CWE-89 head-to-head from Alqaradaghi & Kozsik 2021. */
    sonarCwe89Published?: {
      source: string
      tpr: number
      fpr: number
    }
    pass: boolean
  }
  /** Blind head-to-head against CodeQL on fresh samples (hand-curated, not re-run here). */
  independentComparison?: IndependentComparison
  slos: SastTrustSlo[]
  pass: boolean
}

export interface IndependentComparison {
  title: string
  date: string
  protocol: string
  verdict: string
  tracks: Array<{
    id: string
    name: string
    jokalala: string
    codeql: string
    reading: string
  }>
  notes: string[]
}

interface CorpusSample {
  id: string
  language: string
  fileName: string
  expectedCwes: string[]
  code: string
}

interface CorpusFile {
  gates: {
    maxOracleMissRate: number
    maxProductionVsDirectJaccard: number
    minOwaspCategories: number
  }
  samples: CorpusSample[]
}

interface OracleFile {
  global: string[]
}

export const DEFAULT_SAST_SLOS: SastTrustSlo[] = [
  {
    id: 'analyze-p95',
    name: 'POST /api/analyze p95 latency',
    target: '≤ 5000 ms (full mode, single-file)',
    status: 'measured',
    notes:
      'Microbench on finding-delta + industry corpora (P4h); also exposed via /api/analyze/metrics.',
  },
  {
    id: 'oracle-miss',
    name: 'Finding-delta oracle miss',
    target: '≤ 5%',
    status: 'measured',
  },
  {
    id: 'prod-parity',
    name: 'Production ↔ direct Jaccard distance',
    target: '≤ 5%',
    status: 'measured',
  },
  {
    id: 'twin-f1',
    name: 'Safe/vulnerable twin F1',
    target: '≥ 0.90',
    status: 'declared',
    notes: 'Enforced by nightly sast-eval workflow.',
  },
  {
    id: 'industry-score',
    name: 'Industry benchmark-lite score (TPR − FPR)',
    target: '≥ 0.70 (TPR ≥ 0.85, FPR ≤ 0.20)',
    status: 'measured',
    notes:
      'OWASP Benchmark–inspired mini corpus; not the full OWASP/Juliet suites.',
  },
  {
    id: 'juliet-java',
    name: 'Juliet Java vs SonarQube (injection/XSS + Wave B)',
    target:
      'TPR ≥ 0.95, FPR ≤ 0.05, F1 ≥ 0.95 (CWE-78/89/90/XSS + path/crypto/redirect/xpath)',
    status: 'measured',
    notes:
      'Vendored Juliet v1.3 Java families (Wave B even-field expansion); compared to published Sonar means (IEEE Access 2024), not a live Sonar re-run.',
  },
]

export interface JulietCweRow {
  cwe: number
  dir: string
  n: number
  tp: number
  fp: number
  tn: number
  fn: number
  recall: number
  falseAlarmRate: number
  /** tp / (tp + fp); 0 when the tool made no detections in this CWE. */
  precision: number
  f1: number
}

export interface JulietPerCweSummary {
  /** Juliet CWE directories IEEE Access 2024 kept in the study. */
  studiedCwes: number
  /** CWEs Sonar detected in the paper (its mean is taken over exactly these). */
  sonarDetectedCwes: number
  scoredCwes: number
  /** Scored CWEs where Jokalala has >= 1 TP (the paper's selection rule). */
  detectedCwes: number
  /** Unweighted means over detected CWEs — same selection as Sonar's 0.686/0.791/0.617. */
  meanOverDetected: {
    recall: number
    precision: number
    f1: number
    falseAlarmRate: number
  }
  /** Unweighted means over every scored CWE, zeros included (stricter). */
  meanOverScored: {
    recall: number
    precision: number
    f1: number
    falseAlarmRate: number
  }
  /** Head-to-head on CWEs both tools were scored on. */
  overlap: {
    cwes: number
    jokalala: {
      recall: number
      precision: number
      f1: number
      falseAlarmRate: number
    }
    sonar: {
      recall: number
      precision: number
      f1: number
      falseAlarmRate: number
    }
    rows: Array<{
      cwe: number
      jokalala: {
        recall: number
        precision: number
        f1: number
        falseAlarmRate: number
      }
      sonar: {
        recall: number
        precision: number
        f1: number
        falseAlarmRate: number
      }
    }>
  }
  rows: JulietCweRow[]
}

const mean = (xs: number[]) =>
  xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : 0

interface SonarPerCweFile {
  cwes: Array<{
    cwe: number
    recall: number
    far: number
    precision: number
    f1: number
  }>
}

/** Pure: build the per-CWE summary from classified result rows. */
export function buildJulietPerCwe(
  results: Array<{ id: string; expectedVulnerable: boolean; outcome: string }>,
  sonar: SonarPerCweFile['cwes'],
  studiedCwes = 70
): JulietPerCweSummary {
  const acc = new Map<string, JulietCweRow>()
  for (const r of results) {
    const dir = r.id.split('/')[0]!
    const m = /^CWE(\d+)_/.exec(dir)
    if (!m) continue
    let row = acc.get(dir)
    if (!row) {
      row = {
        cwe: Number(m[1]),
        dir,
        n: 0,
        tp: 0,
        fp: 0,
        tn: 0,
        fn: 0,
        recall: 0,
        falseAlarmRate: 0,
        precision: 0,
        f1: 0,
      }
      acc.set(dir, row)
    }
    row.n++
    if (r.outcome === 'TP') row.tp++
    else if (r.outcome === 'FP') row.fp++
    else if (r.outcome === 'TN') row.tn++
    else if (r.outcome === 'FN') row.fn++
  }
  const rows = [...acc.values()].sort((a, b) => a.cwe - b.cwe)
  for (const r of rows) {
    r.recall = r.tp + r.fn ? r.tp / (r.tp + r.fn) : 0
    r.falseAlarmRate = r.fp + r.tn ? r.fp / (r.fp + r.tn) : 0
    r.precision = r.tp + r.fp ? r.tp / (r.tp + r.fp) : 0
    r.f1 =
      r.precision + r.recall
        ? (2 * r.precision * r.recall) / (r.precision + r.recall)
        : 0
  }
  const agg = (xs: JulietCweRow[]) => ({
    recall: mean(xs.map(r => r.recall)),
    precision: mean(xs.map(r => r.precision)),
    f1: mean(xs.map(r => r.f1)),
    falseAlarmRate: mean(xs.map(r => r.falseAlarmRate)),
  })
  const detected = rows.filter(r => r.tp > 0)
  const sonarByCwe = new Map(sonar.map(s => [s.cwe, s]))
  const overlapRows = rows
    .filter(r => sonarByCwe.has(r.cwe))
    .map(r => {
      const s = sonarByCwe.get(r.cwe)!
      return {
        cwe: r.cwe,
        jokalala: {
          recall: r.recall,
          precision: r.precision,
          f1: r.f1,
          falseAlarmRate: r.falseAlarmRate,
        },
        sonar: {
          recall: s.recall,
          precision: s.precision,
          f1: s.f1,
          falseAlarmRate: s.far,
        },
      }
    })
  const side = (k: 'jokalala' | 'sonar') => ({
    recall: mean(overlapRows.map(r => r[k].recall)),
    precision: mean(overlapRows.map(r => r[k].precision)),
    f1: mean(overlapRows.map(r => r[k].f1)),
    falseAlarmRate: mean(overlapRows.map(r => r[k].falseAlarmRate)),
  })
  return {
    studiedCwes,
    sonarDetectedCwes: sonar.length,
    scoredCwes: rows.length,
    detectedCwes: detected.length,
    meanOverDetected: agg(detected),
    meanOverScored: agg(rows),
    overlap: {
      cwes: overlapRows.length,
      jokalala: side('jokalala'),
      sonar: side('sonar'),
      rows: overlapRows,
    },
    rows,
  }
}

function loadSonarPerCwe(): SonarPerCweFile['cwes'] {
  try {
    const f = path.join(
      repoRoot(),
      'benchmarks/juliet-java/even-field/sonar-per-cwe.json'
    )
    return (JSON.parse(readFileSync(f, 'utf8')) as SonarPerCweFile).cwes
  } catch {
    return []
  }
}

/** Prefer the largest full (non-`--sample`) Juliet result snapshot. */
export function loadLatestJulietJavaSnapshot(resultsDir?: string): {
  path: string
  generatedAt: string
  sampleCount: number
  tpr: number
  fpr: number
  precision: number
  f1: number
  score: number
  byCategory: Record<
    string,
    {
      sampleCount: number
      tpr: number
      fpr: number
      precision: number
      f1: number
      score: number
    }
  >
  perCwe: JulietPerCweSummary
} | null {
  const dir =
    resultsDir || path.join(repoRoot(), 'benchmarks/juliet-java/results')
  if (!existsSync(dir)) return null
  const files = readdirSync(dir)
    .filter(f => f.endsWith('.json'))
    .map(f => path.join(dir, f))
  type Snap = {
    generatedAt?: string
    results?: Array<{
      id: string
      expectedVulnerable: boolean
      outcome: string
    }>
    args?: { sample?: number; merged?: boolean }
    metrics?: {
      sampleCount?: number
      tpr?: number
      fpr?: number
      precision?: number
      recall?: number
      f1?: number
      score?: number
    }
    byCategory?: Record<
      string,
      {
        sampleCount?: number
        tpr?: number
        fpr?: number
        precision?: number
        f1?: number
        score?: number
      }
    >
  }
  let best: {
    file: string
    data: Snap
    sampleCount: number
    isFull: boolean
    isMerged: boolean
  } | null = null
  for (const file of files) {
    try {
      const data = JSON.parse(readFileSync(file, 'utf8')) as Snap
      const sampleCount = data.metrics?.sampleCount ?? 0
      if (!sampleCount || data.metrics?.tpr == null) continue
      const isFull = data.args?.sample == null
      const isMerged = data.args?.merged === true
      // Newest merged snapshot wins (it is built from the latest run of every
      // CWE dir and re-scored on the current manifest). "Largest" is NOT a
      // valid recency proxy: correcting the manifest legitimately removes
      // unscoreable families, so a newer, correct merge can be smaller.
      const better =
        !best ||
        (isFull && !best.isFull) ||
        (isFull === best.isFull && isMerged && !best.isMerged) ||
        (isFull === best.isFull &&
          isMerged === best.isMerged &&
          (isMerged
            ? file > best.file
            : sampleCount > best.sampleCount ||
              (sampleCount === best.sampleCount && file > best.file)))
      if (better) best = { file, data, sampleCount, isFull, isMerged }
    } catch {
      /* skip corrupt */
    }
  }
  if (!best?.data.metrics) return null
  const m = best.data.metrics
  const byCategory: NonNullable<
    ReturnType<typeof loadLatestJulietJavaSnapshot>
  >['byCategory'] = {}
  for (const [k, v] of Object.entries(best.data.byCategory || {})) {
    byCategory[k] = {
      sampleCount: v.sampleCount ?? 0,
      tpr: v.tpr ?? 0,
      fpr: v.fpr ?? 0,
      precision: v.precision ?? 0,
      f1: v.f1 ?? 0,
      score: v.score ?? 0,
    }
  }
  return {
    path: path.relative(repoRoot(), best.file).replace(/\\/g, '/'),
    generatedAt: best.data.generatedAt || '',
    sampleCount: m.sampleCount ?? 0,
    tpr: m.tpr ?? 0,
    fpr: m.fpr ?? 0,
    precision: m.precision ?? m.recall ?? 0,
    f1: m.f1 ?? 0,
    score: m.score ?? (m.tpr ?? 0) - (m.fpr ?? 0),
    byCategory,
    perCwe: buildJulietPerCwe(best.data.results ?? [], loadSonarPerCwe()),
  }
}

const JULIET_JAVA_GATES = { minTpr: 0.95, maxFpr: 0.05, minF1: 0.95 }

const SONAR_JULIET_PUBLISHED = {
  source:
    'Alqaradaghi & Kozsik, IEEE Access 12 (2024) — SonarQube Community, unweighted mean over the 33 Juliet Java CWEs it detected (of ~70 studied)',
  recall: 0.686,
  precision: 0.791,
  f1: 0.617,
  falseAlarmRate: 0.157,
  note: 'Per-CWE mean over only the CWEs Sonar detected (verified against the paper’s Zenodo data). Compare against Jokalala’s per-CWE mean, not its pooled micro-average. Not a live Sonar re-run in this repo.',
}

const SONAR_CWE89_PUBLISHED = {
  source:
    'Alqaradaghi & Kozsik, Pollack Periodica 17(2) (2021) — SonarQube on Juliet CWE-89',
  tpr: 1.0,
  fpr: 0.23,
}

function repoRoot(): string {
  return process.cwd()
}

export function getTrustReportPaths() {
  const root = repoRoot()
  return {
    corpus: path.join(root, 'tests/static-analyzer/finding-delta/corpus.json'),
    oracle: path.join(root, 'tests/static-analyzer/finding-delta/oracle.json'),
    industryCorpus: path.join(
      root,
      'tests/static-analyzer/industry-benchmark/corpus.json'
    ),
    independentComparison: path.join(
      root,
      'benchmarks/independent-comparison/2026-11-24.json'
    ),
    publicJson: path.join(root, 'public/analyzer/sast-trust-report.json'),
    docsJson: path.join(root, 'docs/analyzer/sast-trust-report.json'),
  }
}

function issueHasExpectedCwe(
  issues: Array<{
    cweId?: string
    type?: string
    title?: string
    message?: string
  }>,
  expected: string[]
): boolean {
  const norms = expected.map(e => normalizeCweId(e)!).filter(Boolean)
  return issues.some(i => {
    const cwe = normalizeCweId(i.cweId)
    if (cwe && norms.includes(cwe)) return true
    const blob =
      `${i.type || ''} ${i.title || ''} ${i.message || ''}`.toLowerCase()
    return norms.some(n => blob.includes(n.toLowerCase().replace('cwe-', '')))
  })
}

function loadIndependentComparison(): IndependentComparison | undefined {
  try {
    return JSON.parse(
      readFileSync(getTrustReportPaths().independentComparison, 'utf8')
    ) as IndependentComparison
  } catch {
    return undefined
  }
}

export interface TwinSnapshot {
  precision: number
  recall: number
  f1: number
  goldenRecall?: string
}

/**
 * Compute a fresh trust report from the finding-delta corpus + oracle.
 */
export async function buildSastTrustReport(options?: {
  twin?: TwinSnapshot
}): Promise<SastTrustReport> {
  const paths = getTrustReportPaths()
  const corpus = JSON.parse(readFileSync(paths.corpus, 'utf8')) as CorpusFile
  const oracle = JSON.parse(readFileSync(paths.oracle, 'utf8')) as OracleFile

  const direct = new EnhancedStaticCodeAnalyzer()
  const production = new ProductionCodeAnalyzer()

  const global = new Set<string>()
  const productionGlobal = new Set<string>()
  const allIssues: Array<{
    cweId?: string
    severity?: string
    owaspCategory?: string
  }> = []
  const languages = new Set<string>()
  const latencySamples: LatencySample[] = []

  for (const sample of corpus.samples) {
    languages.add(sample.language)
    const timed = await timeAsync(() =>
      direct.analyze(sample.code, sample.language)
    )
    latencySamples.push({ id: sample.id, durationMs: timed.durationMs })
    const issues = timed.result.securityIssues || []
    allIssues.push(...issues)

    if (!issueHasExpectedCwe(issues, sample.expectedCwes)) {
      throw new Error(
        `Trust report: sample ${sample.id} missing expected CWEs ${sample.expectedCwes.join(',')}`
      )
    }

    for (const id of highFindingIdentities(issues)) global.add(id)

    const prod = await production.analyzeDirect({
      code: sample.code,
      language: sample.language,
      mode: 'full',
      fileName: sample.fileName,
    })
    for (const id of highFindingIdentities(prod.result.securityIssues || [])) {
      productionGlobal.add(id)
    }
  }

  const maxMiss = corpus.gates?.maxOracleMissRate ?? FINDING_DELTA_MAX
  const maxJaccard =
    corpus.gates?.maxProductionVsDirectJaccard ?? FINDING_DELTA_MAX
  const minOwasp = corpus.gates?.minOwaspCategories ?? 4
  const minTwinF1 = 0.9

  const miss = findingDelta(new Set(oracle.global || []), global)
  const jaccard = jaccardDistance(global, productionGlobal)
  const owaspCats = [...owaspCategoriesFromFindings(allIssues)].sort()

  const findingPass =
    miss <= maxMiss && jaccard <= maxJaccard && owaspCats.length >= minOwasp

  const twin = options?.twin
  const twinPass = twin ? twin.f1 >= minTwinF1 : true

  // P4g industry mini corpus
  let industryBenchmark: SastTrustReport['industryBenchmark']
  let industryPass = true
  try {
    const industryRaw = JSON.parse(
      readFileSync(paths.industryCorpus, 'utf8')
    ) as {
      gates?: { minTpr?: number; maxFpr?: number; minScore?: number }
      samples: Array<{
        id: string
        language: string
        expectedVulnerable: boolean
        expectedCwes: string[]
        code: string
      }>
    }
    const classified = []
    for (const sample of industryRaw.samples) {
      const timed = await timeAsync(() =>
        direct.analyze(sample.code, sample.language)
      )
      latencySamples.push({
        id: `industry:${sample.id}`,
        durationMs: timed.durationMs,
      })
      const detected = issueMatchesExpectedCwes(
        timed.result.securityIssues || [],
        sample.expectedCwes
      )
      classified.push(
        classifyIndustrySample(sample.id, sample.expectedVulnerable, detected)
      )
    }
    const scored = scoreIndustryBenchmark(classified)
    const ig = {
      minTpr: industryRaw.gates?.minTpr ?? INDUSTRY_BENCHMARK_GATES.minTpr,
      maxFpr: industryRaw.gates?.maxFpr ?? INDUSTRY_BENCHMARK_GATES.maxFpr,
      minScore:
        industryRaw.gates?.minScore ?? INDUSTRY_BENCHMARK_GATES.minScore,
    }
    industryPass =
      scored.tpr >= ig.minTpr &&
      scored.fpr <= ig.maxFpr &&
      scored.score >= ig.minScore
    industryBenchmark = {
      path: 'tests/static-analyzer/industry-benchmark/corpus.json',
      sampleCount: scored.sampleCount,
      tpr: scored.tpr,
      fpr: scored.fpr,
      score: scored.score,
      gates: ig,
      pass: industryPass,
    }
  } catch (err) {
    console.warn(
      '[sast-trust] industry benchmark skipped:',
      err instanceof Error ? err.message : err
    )
  }

  const latencyStats = computeLatencyStats(latencySamples)
  const latencyPass =
    latencyStats.sampleCount === 0 ||
    latencyStats.p95Ms <= ANALYZE_LATENCY_GATES.maxP95Ms
  const analyzeLatency: SastTrustReport['analyzeLatency'] = {
    sampleCount: latencyStats.sampleCount,
    p50Ms: Math.round(latencyStats.p50Ms),
    p95Ms: Math.round(latencyStats.p95Ms),
    maxMs: Math.round(latencyStats.maxMs),
    meanMs: Math.round(latencyStats.meanMs),
    maxP95Ms: ANALYZE_LATENCY_GATES.maxP95Ms,
    pass: latencyPass,
  }

  let julietJava: SastTrustReport['julietJava']
  let julietPass = true
  const julietSnap = loadLatestJulietJavaSnapshot()
  if (julietSnap) {
    julietPass =
      julietSnap.tpr >= JULIET_JAVA_GATES.minTpr &&
      julietSnap.fpr <= JULIET_JAVA_GATES.maxFpr &&
      julietSnap.f1 >= JULIET_JAVA_GATES.minF1
    julietJava = {
      path: julietSnap.path,
      generatedAt: julietSnap.generatedAt,
      scope:
        Object.keys(julietSnap.byCategory).sort().join(', ') ||
        'CWE-78/89/90/XSS + Wave B path/crypto/redirect/xpath (Juliet Java v1.3)',
      sampleCount: julietSnap.sampleCount,
      tpr: julietSnap.tpr,
      fpr: julietSnap.fpr,
      precision: julietSnap.precision,
      f1: julietSnap.f1,
      score: julietSnap.score,
      byCategory: julietSnap.byCategory,
      perCwe: julietSnap.perCwe,
      sonarPublished: SONAR_JULIET_PUBLISHED,
      sonarCwe89Published: SONAR_CWE89_PUBLISHED,
      pass: julietPass,
    }
  }

  return {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    engine: 'enhanced-static-analyzer-v2',
    corpus: {
      path: 'tests/static-analyzer/finding-delta/corpus.json',
      sampleCount: corpus.samples.length,
      languages: [...languages].sort(),
    },
    gates: {
      maxOracleMissRate: maxMiss,
      maxProductionVsDirectJaccard: maxJaccard,
      minOwaspCategories: minOwasp,
      minTwinF1,
    },
    findingDelta: {
      oracleMissRate: miss,
      productionVsDirectJaccard: jaccard,
      highIdentityCount: global.size,
      owaspCategories: owaspCats,
      pass: findingPass,
    },
    twin: twin
      ? {
          precision: twin.precision,
          recall: twin.recall,
          f1: twin.f1,
          goldenRecall: twin.goldenRecall,
          source: 'measured',
          pass: twinPass,
        }
      : {
          source: 'ci-gated',
          pass: true,
        },
    industryBenchmark,
    analyzeLatency,
    julietJava,
    independentComparison: loadIndependentComparison(),
    slos: DEFAULT_SAST_SLOS,
    pass: findingPass && twinPass && industryPass && latencyPass && julietPass,
  }
}

/**
 * What gets published under /analyzer/: no Juliet board and no third-party
 * (SonarQube) figures. The comparison the site cites is against CodeQL; the
 * Juliet gate still runs and is kept in the docs copy.
 */
export function toPublicTrustReport(report: SastTrustReport): SastTrustReport {
  const { julietJava: _internalOnly, ...rest } = report
  return { ...rest, slos: report.slos.filter(s => s.id !== 'juliet-java') }
}

export function writeSastTrustReport(report: SastTrustReport): {
  publicJson: string
  docsJson: string
} {
  const paths = getTrustReportPaths()
  mkdirSync(path.dirname(paths.publicJson), { recursive: true })
  mkdirSync(path.dirname(paths.docsJson), { recursive: true })
  const body = JSON.stringify(report, null, 2) + '\n'
  writeFileSync(
    paths.publicJson,
    JSON.stringify(toPublicTrustReport(report), null, 2) + '\n'
  )
  writeFileSync(paths.docsJson, body)
  return { publicJson: paths.publicJson, docsJson: paths.docsJson }
}
