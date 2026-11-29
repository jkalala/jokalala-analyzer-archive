/**
 * Jokalala Analyzer HTTP Service
 *
 * Wraps EnhancedStaticCodeAnalyzer for the Rust CLI (loopback only).
 *
 * Endpoints:
 * - GET  /health
 * - GET  /version
 * - POST /api/analyze
 * - POST /api/analyze/batch
 * - POST /api/fix
 */

import crypto from 'crypto'
import express, { Request, Response, NextFunction } from 'express'
import helmet from 'helmet'
import compression from 'compression'
import morgan from 'morgan'
import fs from 'fs'
import path from 'path'
import { createRequire } from 'module'

const VERSION = '1.0.0'
const PORT = process.env.PORT || 3847
const HOST = '127.0.0.1'

function realpathOr(target: string): string {
  try {
    return fs.realpathSync(target)
  } catch {
    return path.resolve(target)
  }
}

function hasAnalyzerTree(dir: string): boolean {
  const base = path.join(dir, 'lib/services/static-analyzer')
  return (
    fs.existsSync(path.join(base, 'enhanced-static-analyzer-v2.ts')) ||
    fs.existsSync(path.join(base, 'enhanced-static-analyzer-v2.js')) ||
    fs.existsSync(base)
  )
}

/** Repo that contains this service. Not taken from the environment. */
function pinnedRepoRoot(): string {
  const candidates = [
    path.resolve(__dirname, '../../..'), // cli-rust/analyzer-service/src → repo
    path.resolve(__dirname, '../../../..'), // dist/ layout
    path.resolve(process.cwd(), '../..'), // cwd=analyzer-service
    path.resolve(process.cwd()), // cwd=repo root
  ]
  for (const candidate of candidates) {
    if (hasAnalyzerTree(candidate)) return realpathOr(candidate)
  }
  return realpathOr(path.resolve(__dirname, '../../..'))
}

/**
 * `JOKALALA_REPO_ROOT` is accepted only when it is the pinned tree, or when
 * `JOKALALA_ALLOW_REPO_ROOT=1` opts into a different tree. Otherwise require()
 * would execute whatever JavaScript that variable points at.
 */
function resolveRepoRoot(): string {
  const pinned = pinnedRepoRoot()
  const requested =
    process.env.JOKALALA_REPO_ROOT || process.env.JOKALALA_MONOREPO_ROOT
  if (!requested) return pinned

  const resolved = realpathOr(path.resolve(requested))
  if (resolved === pinned) return pinned
  if (
    process.env.JOKALALA_ALLOW_REPO_ROOT === '1' &&
    hasAnalyzerTree(resolved)
  ) {
    console.warn(
      '[jokalala-analyzer] Loading analyzer modules from JOKALALA_REPO_ROOT because JOKALALA_ALLOW_REPO_ROOT=1:',
      resolved
    )
    return resolved
  }
  console.warn(
    '[jokalala-analyzer] Ignoring JOKALALA_REPO_ROOT (not this service repo). Set JOKALALA_ALLOW_REPO_ROOT=1 to load another tree:',
    resolved
  )
  return pinned
}

const REPO_ROOT = resolveRepoRoot()

// Downstream pack loaders read these. Overwrite so a rejected env value
// cannot still point require() or pack JSON reads at another directory.
process.env.JOKALALA_REPO_ROOT = REPO_ROOT
process.env.JOKALALA_MONOREPO_ROOT = REPO_ROOT
if (process.env.JOKALALA_PACKS_DIR) {
  const packsDir = path.resolve(process.env.JOKALALA_PACKS_DIR)
  const rel = path.relative(REPO_ROOT, realpathOr(packsDir))
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    console.warn(
      '[jokalala-analyzer] Ignoring JOKALALA_PACKS_DIR outside the trusted repo'
    )
    delete process.env.JOKALALA_PACKS_DIR
  }
}
try {
  if (process.cwd() !== REPO_ROOT) {
    process.chdir(REPO_ROOT)
  }
} catch {
  /* ignore chdir failures (e.g. restricted env) */
}

/** Exclusive create. Returns false when another process already owns the file. */
function writeTokenFile(file: string, token: string): boolean {
  const dir = path.dirname(file)
  fs.mkdirSync(dir, { recursive: true })
  try {
    const fd = fs.openSync(file, 'wx', 0o600)
    try {
      fs.writeSync(fd, `${token}\n`)
    } finally {
      fs.closeSync(fd)
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') return false
    throw err
  }
  try {
    fs.chmodSync(file, 0o600)
  } catch {
    /* Windows ACLs may ignore the mode bits */
  }
  return true
}

function readTokenFile(file: string): string | undefined {
  try {
    const existing = fs.readFileSync(file, 'utf8').trim()
    return existing.length >= 16 ? existing : undefined
  } catch {
    return undefined
  }
}

function persistAnalyzerToken(): string {
  const fromEnv = process.env.JOKALALA_ANALYZER_TOKEN?.trim()
  const token =
    fromEnv && fromEnv.length >= 16
      ? fromEnv
      : crypto.randomBytes(32).toString('hex')
  const home = process.env.USERPROFILE || process.env.HOME
  const files = [path.join(REPO_ROOT, '.jokalala', 'analyzer-token')]
  if (home) files.push(path.join(home, '.jokalala', 'analyzer-token'))

  // The repo file decides the token. A second process adopts it instead of
  // publishing its own, including into the home fallback file.
  const [primary, ...rest] = files
  let createdPrimary = false
  if (primary) {
    try {
      createdPrimary = writeTokenFile(primary, token)
    } catch (err) {
      console.warn(
        '[jokalala-analyzer] Could not write the analyzer token file:',
        err instanceof Error ? err.message : err
      )
    }
  }
  const adopted =
    fromEnv || createdPrimary ? undefined : primary ? readTokenFile(primary) : undefined
  const active = adopted || token
  for (const file of rest) {
    try {
      if (!writeTokenFile(file, active) && createdPrimary) {
        // This process owns the repo token. Refresh a stale home file so a
        // scan started outside the repo still matches.
        fs.writeFileSync(file, `${active}\n`, { mode: 0o600 })
      }
    } catch (err) {
      console.warn(
        '[jokalala-analyzer] Could not write the analyzer token file:',
        err instanceof Error ? err.message : err
      )
    }
  }
  return active
}

const ANALYZER_TOKEN = persistAnalyzerToken()

function tokenMatches(presented: string): boolean {
  const given = Buffer.from(presented)
  const expected = Buffer.from(ANALYZER_TOKEN)
  if (given.length !== expected.length) return false
  return crypto.timingSafeEqual(given, expected)
}

function isLoopbackHostname(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase()
  return host === 'localhost' || host === '127.0.0.1' || host === '::1'
}

function isLoopbackHostHeader(header: string | undefined): boolean {
  if (!header) return false
  try {
    return isLoopbackHostname(new URL(`http://${header}`).hostname)
  } catch {
    return false
  }
}

let EnhancedStaticCodeAnalyzer: any
let LLMEnhancementLayer: any
let loadError: string | undefined

function assertInsideRepo(abs: string): string {
  const existing = [abs, `${abs}.ts`, `${abs}.js`, `${abs}.json`].find(candidate =>
    fs.existsSync(candidate)
  )
  const probe = existing || abs
  const real = realpathOr(probe)
  const rel = path.relative(REPO_ROOT, real)
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`refusing to load ${probe} outside ${REPO_ROOT}`)
  }
  return real
}

/** require() only for a path that realpath-stays inside REPO_ROOT. */
function requireFromRepo(relativePath: string): any {
  return require(assertInsideRepo(path.resolve(REPO_ROOT, relativePath)))
}

function tryLoadAnalyzer(): void {
  const analyzerDir = path.join(REPO_ROOT, 'lib/services/static-analyzer')
  const requireFromRoot = createRequire(path.join(REPO_ROOT, 'package.json'))

  const attempts: Array<() => void> = [
    () => {
      // Load analyzer modules via require (tsx resolves .ts in monorepo)
      const m = requireFromRepo(
        'lib/services/static-analyzer/enhanced-static-analyzer-v2'
      )
      EnhancedStaticCodeAnalyzer = m.EnhancedStaticCodeAnalyzer
      const llm = requireFromRepo(
        'lib/services/static-analyzer/llm/llm-enhancement-layer'
      )
      LLMEnhancementLayer = llm.LLMEnhancementLayer
    },
    () => {
      const m = requireFromRoot(
        assertInsideRepo(
          path.join(analyzerDir, 'enhanced-static-analyzer-v2.ts')
        )
      )
      EnhancedStaticCodeAnalyzer = m.EnhancedStaticCodeAnalyzer
      const llm = requireFromRoot(
        assertInsideRepo(path.join(analyzerDir, 'llm/llm-enhancement-layer.ts'))
      )
      LLMEnhancementLayer = llm.LLMEnhancementLayer
    },
  ]

  const errors: string[] = []
  for (const attempt of attempts) {
    try {
      attempt()
      if (EnhancedStaticCodeAnalyzer) {
        loadError = undefined
        return
      }
    } catch (e) {
      errors.push(e instanceof Error ? e.message : String(e))
    }
  }

  loadError = errors.join(' | ') || 'unknown load failure'
  console.warn(
    '[jokalala-analyzer] Could not load EnhancedStaticCodeAnalyzer from',
    analyzerDir
  )
  console.warn('[jokalala-analyzer] Load errors:', loadError)
  console.warn('[jokalala-analyzer] Running in MOCK mode.')
}

tryLoadAnalyzer()

const app = express()

app.use(helmet())
app.use((req: Request, res: Response, next: NextFunction) => {
  // DNS rebinding presents the attacker's hostname while connecting to loopback.
  if (!isLoopbackHostHeader(req.headers.host)) {
    res.status(403).json({ success: false, error: 'Host must be loopback' })
    return
  }
  const origin = req.headers.origin
  if (typeof origin === 'string' && origin.length > 0) {
    try {
      if (!isLoopbackHostname(new URL(origin).hostname)) {
        res.status(403).json({ success: false, error: 'Origin is not loopback' })
        return
      }
    } catch {
      res.status(403).json({ success: false, error: 'Origin is not loopback' })
      return
    }
  }
  if (req.path === '/health' || req.path === '/version') {
    next()
    return
  }
  const authorization = req.headers.authorization || ''
  const bearer = authorization.startsWith('Bearer ')
    ? authorization.slice('Bearer '.length).trim()
    : ''
  const headerToken = req.headers['x-jokalala-token']
  const presented =
    bearer || (typeof headerToken === 'string' ? headerToken.trim() : '')
  if (!presented || !tokenMatches(presented)) {
    res.status(401).json({ success: false, error: 'Analyzer token required' })
    return
  }
  next()
})
app.use(compression())
// Headroom for cross-file maps: the CLI budgets ~4MB of siblings per request,
// so 32mb absorbs JSON escaping overhead without inviting unbounded bodies.
app.use(express.json({ limit: process.env.JOKALALA_BODY_LIMIT || '32mb' }))
app.use(morgan('combined'))
app.use((_req: Request, res: Response, next: NextFunction) => {
  res.setHeader(
    'X-Jokalala-Analyzer-Mode',
    EnhancedStaticCodeAnalyzer ? 'production' : 'mock'
  )
  next()
})

/** Cap concurrent /api/analyze work so bulk CLI scans cannot OOM the service. */
const ANALYZE_CONCURRENCY = Math.max(
  1,
  Number(process.env.JOKALALA_ANALYZE_CONCURRENCY || 1)
)
let analyzeInFlight = 0
const analyzeWaiters: Array<() => void> = []

async function withAnalyzeSlot<T>(fn: () => Promise<T>): Promise<T> {
  if (analyzeInFlight >= ANALYZE_CONCURRENCY) {
    await new Promise<void>(resolve => analyzeWaiters.push(resolve))
  }
  analyzeInFlight++
  try {
    return await fn()
  } finally {
    analyzeInFlight--
    const next = analyzeWaiters.shift()
    if (next) next()
  }
}

function analyzerMode(): 'production' | 'mock' {
  return EnhancedStaticCodeAnalyzer ? 'production' : 'mock'
}

app.get('/health', (_req: Request, res: Response) => {
  const analyzerAvailable = !!EnhancedStaticCodeAnalyzer
  res.json({
    status: analyzerAvailable ? 'healthy' : 'degraded',
    mode: analyzerMode(),
    timestamp: new Date().toISOString(),
    analyzerAvailable,
    repoRoot: REPO_ROOT,
    ...(loadError && !analyzerAvailable ? { loadError } : {}),
  })
})

app.get('/version', (_req: Request, res: Response) => {
  res.json({
    version: VERSION,
    analyzerVersion: EnhancedStaticCodeAnalyzer ? 'v2' : 'mock',
    mode: analyzerMode(),
    repoRoot: REPO_ROOT,
  })
})

interface RulePackRef {
  id: string
  version?: string
  path?: string
}

interface AnalyzeOptionsBody {
  enableLlm?: boolean
  enableCve?: boolean
  enablePreFilter?: boolean
  minSeverity?: string
  enableTaintAnalysis?: boolean
  enableDataFlowAnalysis?: boolean
  maxTaintDepth?: number
  timeoutMs?: number
  rulePacks?: RulePackRef[]
  fileMap?: Record<string, string>
  entryPath?: string
  /** Include PERF-* / quality findings in securityIssues */
  includeQualityChecks?: boolean
  /** Attach costImpact metadata to PERF findings (default follows quality) */
  includeCostImpact?: boolean
  /** Precision mode: `high` enables strict Stage-2 FP gate */
  precisionMode?: string
  /** Offline/heuristic backend */
  offlineMode?: boolean
  /** Repo has dependency lockfile */
  hasLockfile?: boolean
  /** Ablation letter a–g. Selects data-flow, cross-file, classifiers, and precision. */
  ablation?: string
}

interface AnalyzeRequest {
  code: string
  language?: string
  filePath?: string
  fileName?: string
  fileMap?: Record<string, string>
  entryPath?: string
  rulePacks?: RulePackRef[]
  options?: AnalyzeOptionsBody
}

function pickFileMap(body: AnalyzeRequest): Record<string, string> | undefined {
  return body.fileMap || body.options?.fileMap
}

function pickEntryPath(body: AnalyzeRequest): string | undefined {
  return body.entryPath || body.options?.entryPath
}

function pickRulePacks(body: AnalyzeRequest): RulePackRef[] | undefined {
  return body.rulePacks || body.options?.rulePacks
}

function normalizeConfidence(raw: unknown): number | undefined {
  if (raw == null || raw === '') return undefined
  const n = typeof raw === 'number' ? raw : Number(raw)
  if (!Number.isFinite(n)) return undefined
  if (n <= 1) return Math.round(n * 100)
  return Math.min(100, Math.round(n))
}

/** Map EnhancedStatic / cloud-shaped issues to Rust CLI SecurityIssue JSON. */
/** Source, sink and path lines of a taint flow, for `--diff-report trace`. */
function traceLinesFromDataFlow(flow: any): Array<{ line: number; file?: string }> {
  const nodes = [
    flow?.source,
    flow?.sink,
    ...(Array.isArray(flow?.path) ? flow.path : []),
  ]
  return nodes.flatMap(node => {
    const line = node?.location?.line
    if (!Number.isInteger(line) || line <= 0) return []
    const file = node.location.file
    return [typeof file === 'string' && file ? { line, file } : { line }]
  })
}

/** Sanitizer names on a taint flow; part of the acceptance fingerprint. */
function sanitizerNamesFromDataFlow(flow: any): string[] {
  const list = Array.isArray(flow?.sanitizers) ? flow.sanitizers : []
  return list
    .map((item: any) => (typeof item === 'string' ? item : item?.name))
    .filter((name: unknown): name is string => typeof name === 'string')
    .map((name: string) => name.trim())
    .filter(Boolean)
}

function adaptIssue(issue: any): any {
  const ruleId =
    issue.ruleId || issue.rule_id || issue.rule?.id || undefined
  const issueType =
    issue.type ||
    issue.issueType ||
    issue.title ||
    issue.rule?.name ||
    ruleId ||
    'Security Issue'
  const message =
    issue.message ||
    issue.description ||
    (typeof issueType === 'string' ? issueType : 'Security issue')
  const cweId =
    issue.cweId || issue.cwe_id || issue.cwe || issue.rule?.cweId || undefined

  let severity = String(issue.severity || 'medium').toLowerCase()
  if (severity === 'error') severity = 'high'
  if (severity === 'warning') severity = 'medium'
  if (severity === 'info' || severity === 'note') severity = 'low'

  const concreteFix =
    typeof issue.fix === 'string' &&
    issue.fix.trim() &&
    issue.fix !== issue.recommendation
      ? issue.fix.trim()
      : undefined

  const fixSuggestion =
    concreteFix ||
    issue.fixSuggestion ||
    issue.fix_suggestion ||
    issue.recommendation ||
    undefined

  const tags: string[] = Array.isArray(issue.tags) ? [...issue.tags] : []
  if (!tags.includes('local')) tags.push('local')
  if (ruleId) tags.push(`rule:${ruleId}`)
  if (concreteFix) tags.push('pack-fix')

  const costImpact =
    issue.additionalInfo?.costImpact ||
    issue.costImpact ||
    issue.cost_impact ||
    undefined

  const detectionSources = Array.isArray(issue.detectionSources)
    ? issue.detectionSources.filter((s: unknown) => typeof s === 'string')
    : Array.isArray(issue.detection_sources)
      ? issue.detection_sources.filter((s: unknown) => typeof s === 'string')
      : undefined

  return {
    type: issueType,
    severity,
    line: issue.line ?? issue.startLine ?? 1,
    column: issue.column ?? issue.startColumn,
    endLine: issue.endLine,
    message,
    codeSnippet: issue.codeSnippet || issue.code_snippet || issue.pattern,
    cvssScore: issue.cvssScore ?? issue.cvss_score,
    cweId,
    cveIds: issue.cveIds || issue.cve_ids || issue.cveReferences || [],
    confidence: normalizeConfidence(issue.confidence),
    fixSuggestion,
    references: issue.references || [],
    owaspCategory: issue.owaspCategory || issue.owasp_category,
    ruleId,
    tags,
    costImpact,
    traceLines: traceLinesFromDataFlow(issue.dataFlow),
    sanitizers: sanitizerNamesFromDataFlow(issue.dataFlow),
    detectionSources:
      detectionSources && detectionSources.length > 0
        ? detectionSources
        : undefined,
  }
}

function adaptAnalysisResult(result: any, language: string): any {
  const rawIssues = result?.securityIssues || result?.issues || []
  const securityIssues = Array.isArray(rawIssues)
    ? rawIssues.map(adaptIssue)
    : []

  return {
    securityIssues,
    qualityIssues: result?.qualityIssues || [],
    metadata: {
      language:
        result?.metadata?.language || language,
      durationMs:
        result?.metadata?.durationMs ||
        result?.metadata?.analysisTime ||
        0,
      linesOfCode: result?.metadata?.linesOfCode || 0,
      llmEnhanced: Boolean(result?.metadata?.llmEnhanced),
      cveRagUsed: Boolean(result?.metadata?.cveRagUsed),
      analyzerVersion: VERSION,
      mode: analyzerMode(),
      repoRoot: REPO_ROOT,
      rulePackVersions: result?.metadata?.rulePackVersions,
      loadedRulePackIds: result?.metadata?.loadedRulePackIds,
      // Count of findings silenced by `// jokalala-ignore*` comments, so the
      // CLI can report suppression instead of hiding it.
      suppressedByComments: result?.metadata?.suppressedByComments || 0,
      // Parser failure leaves the data-flow graph empty; the CLI's
      // --fail-on-parse gate depends on seeing it.
      ...(result?.metadata?.parseFailed === true
        ? {
            parseFailed: true,
            parseError: result.metadata.parseError,
            ...(result.metadata.hasParseErrors === true
              ? {
                  hasParseErrors: true,
                  parseErrorCount: result.metadata.parseErrorCount,
                  unparsedFiles: result.metadata.unparsedFiles,
                }
              : {}),
          }
        : {}),
      ...(typeof result?.metadata?.taintDepthTruncations === 'number'
        ? { taintDepthTruncations: result.metadata.taintDepthTruncations }
        : {}),
      // Passes that threw or ran out of time (findings may be missing). Omitted
      // when empty so clean results keep their existing shape.
      ...(Array.isArray(result?.metadata?.analysisWarnings) &&
      result.metadata.analysisWarnings.length > 0
        ? { analysisWarnings: result.metadata.analysisWarnings }
        : {}),
      ...(result?.metadata?.stageMs &&
      typeof result.metadata.stageMs === 'object'
        ? { stageMs: result.metadata.stageMs }
        : {}),
    },
    success: true,
  }
}

function buildAnalyzer(options?: AnalyzeOptionsBody, rulePacks?: RulePackRef[]) {
  const packs = rulePacks?.length ? rulePacks : options?.rulePacks
  return new EnhancedStaticCodeAnalyzer(
    {
      performance: {
        // Sequential stages inside one file — lower peak RSS for bulk CLI scans
        parallelAnalysis: false,
        maxConcurrentAnalyses: 1,
        timeoutMs: options?.timeoutMs,
      },
      security: {
        enableTaintAnalysis: options?.enableTaintAnalysis ?? true,
        enableDataFlowAnalysis: options?.enableDataFlowAnalysis ?? true,
        maxTaintDepth: options?.maxTaintDepth,
      },
      rulePacks: packs,
    },
    options?.enableLlm === false
      ? { enabled: false }
      : (() => {
          try {
            const { resolveStage2LlmConfig } = requireFromRepo(
              'lib/services/static-analyzer/llm/stage2-config'
            ) as {
              resolveStage2LlmConfig: (
                overrides?: Record<string, unknown>
              ) => Record<string, unknown>
            }
            return resolveStage2LlmConfig({ enabled: true })
          } catch {
            return { enabled: true }
          }
        })(),
    options?.enablePreFilter === false
      ? { enabled: false }
      : { enabled: true },
    options?.enableCve === false
      ? { enabled: false }
      : (() => {
          try {
            const { resolveStage2CveConfig } = requireFromRepo(
              'lib/services/static-analyzer/llm/stage2-config'
            ) as {
              resolveStage2CveConfig: () => Record<string, unknown>
            }
            return resolveStage2CveConfig()
          } catch {
            return {
              enabled: true,
              vectorDBProvider: 'in-memory',
              vectorDBEndpoint: '',
              embeddingModel: 'simple',
              topK: 5,
              similarityThreshold: 0.6,
            }
          }
        })(),
  )
}

/** Engine default when the request omits `maxTaintDepth`. */
export const ENGINE_DEFAULT_TAINT_DEPTH = 12

/** Depth the walk will use. Omitted or non-finite values stay at 12. */
export function resolvedMaxTaintDepth(options?: AnalyzeOptionsBody): number {
  const raw = options?.maxTaintDepth
  if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 0) return raw
  return ENGINE_DEFAULT_TAINT_DEPTH
}

/** Reuse one analyzer instance across requests with the same options/packs. */
let sharedAnalyzer: any = null
let sharedAnalyzerKey = ''
let forceAnalyzerUnavailable = false

export function resetSharedAnalyzerForTests(): void {
  sharedAnalyzer = null
  sharedAnalyzerKey = ''
}

/** Test seam: a failed module load must not answer /api/analyze with mock findings. */
export function setAnalyzerUnavailableForTests(unavailable: boolean): void {
  forceAnalyzerUnavailable = unavailable
  resetSharedAnalyzerForTests()
}

function analyzerLoaded(): boolean {
  return !forceAnalyzerUnavailable && !!EnhancedStaticCodeAnalyzer
}

function analyzerUnavailableError(): Error & { status: number } {
  return Object.assign(new Error('Analyzer module failed to load'), {
    status: 500,
  })
}

function getSharedAnalyzer(
  options?: AnalyzeOptionsBody,
  rulePacks?: RulePackRef[]
) {
  if (!analyzerLoaded()) return null
  const packs = rulePacks?.length ? rulePacks : options?.rulePacks
  const maxTaintDepth = resolvedMaxTaintDepth(options)
  const key = JSON.stringify({
    packs: packs || [],
    enableLlm: options?.enableLlm !== false,
    enableCve: options?.enableCve !== false,
    enableTaint: options?.enableTaintAnalysis !== false,
    enableDataFlow: options?.enableDataFlowAnalysis !== false,
    includeQualityChecks: options?.includeQualityChecks === true,
    includeCostImpact: options?.includeCostImpact,
    maxTaintDepth,
  })
  if (!sharedAnalyzer || sharedAnalyzerKey !== key) {
    sharedAnalyzer = buildAnalyzer(
      { ...options, maxTaintDepth },
      rulePacks
    )
    sharedAnalyzerKey = key
  }
  return sharedAnalyzer
}

function toFileMap(
  record: Record<string, string> | undefined
): Map<string, string> | undefined {
  if (!record || typeof record !== 'object') return undefined
  return new Map(Object.entries(record))
}

/**
 * fileMap values are source text. Keys and entryPath are labels, but the
 * analyzer walks entryPath on disk for the nearest package.json. Absolute
 * paths and `..` segments that leave REPO_ROOT are reduced to a basename so
 * that walk stays inside the repo.
 */
function confinePath(input: string | undefined): string | undefined {
  if (!input || typeof input !== 'string') return undefined
  let text = input
  if (text.startsWith('\\\\?\\')) text = text.slice(4)
  else if (text.startsWith('//?/')) text = text.slice(4)
  const slashed = text.replace(/\\/g, '/')
  if (!slashed || slashed === '.' || slashed.split('/').includes('..')) {
    const base = path.basename(slashed)
    return base && base !== '.' && base !== '..' ? base : undefined
  }
  // `C:foo` has no slash, so it is relative to that drive's cwd and can leave
  // the repo. Only `C:\` / `C:/` is a drive-absolute path; both are resolved
  // and confined below.
  const driveRelative = /^[a-zA-Z]:(?![\\/])/.test(text)
  const absolute =
    path.isAbsolute(text) ||
    slashed.startsWith('/') ||
    /^[a-zA-Z]:[\\/]/.test(text) ||
    driveRelative
  if (!absolute) return slashed
  const resolved = path.resolve(text)
  const rel = path.relative(REPO_ROOT, resolved)
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    const base = path.basename(resolved)
    return base && base !== '.' && base !== '..' ? base : undefined
  }
  return resolved
}

function confineFileMap(
  map: Map<string, string> | undefined,
  entry: string | undefined
): { fileMap?: Map<string, string>; entryPath?: string } {
  if (!map) return { entryPath: confinePath(entry) }
  const out = new Map<string, string>()
  const remap = new Map<string, string>()
  for (const [key, value] of map) {
    if (typeof value !== 'string' || value.length > 512 * 1024) continue
    const safe = confinePath(key)
    if (!safe) continue
    remap.set(key, safe)
    out.set(safe, value)
  }
  const entryPath = entry ? remap.get(entry) || confinePath(entry) : undefined
  return { fileMap: out.size > 0 ? out : undefined, entryPath }
}

export async function runAnalyze(body: AnalyzeRequest) {
  const options = body.options
  let code = body.code
  if ((!code || typeof code !== 'string') && options) {
    const map = (body as { fileMap?: Record<string, string> }).fileMap ||
      (options as { fileMap?: Record<string, string> }).fileMap
    const entry =
      (body as { entryPath?: string }).entryPath ||
      (options as { entryPath?: string }).entryPath ||
      body.filePath ||
      body.fileName
    if (map && entry && typeof map[entry] === 'string') {
      code = map[entry]
    }
  }
  if (!code || typeof code !== 'string') {
    // Empty / missing source → empty result (do not 400; CLI may send blank stubs)
    return {
      securityIssues: [],
      qualityIssues: [],
      metadata: {
        language: body.language || 'unknown',
        durationMs: 0,
        linesOfCode: 0,
        emptySource: true,
      },
      success: true,
    } as any
  }
  if (code.length > 512 * 1024) {
    throw Object.assign(new Error('Code must be a string ≤ 512KB'), {
      status: 400,
    })
  }

  const filePath = body.filePath || body.fileName || ''
  const detectedLanguage =
    body.language || detectLanguageFromPath(filePath) || 'unknown'
  const rulePacks = pickRulePacks(body)
  const confined = confineFileMap(
    toFileMap(pickFileMap(body)),
    pickEntryPath(body) || filePath || undefined
  )
  const fileMap = confined.fileMap
  const entryPath = confined.entryPath

  if (!analyzerLoaded()) {
    throw analyzerUnavailableError()
  }

  const analyzer = getSharedAnalyzer(options, rulePacks)
  if (!analyzer) {
    throw analyzerUnavailableError()
  }
  const maxTaintDepth = resolvedMaxTaintDepth(options)
  const result = await analyzer.analyze(code, detectedLanguage, {
    config: {
      rulePacks,
      includeQualityChecks: options?.includeQualityChecks === true,
      includeCostImpact:
        options?.includeCostImpact === true
          ? true
          : options?.includeCostImpact === false
            ? false
            : options?.includeQualityChecks === true
              ? true
              : undefined,
      security: {
        enableTaintAnalysis: options?.enableTaintAnalysis ?? true,
        enableDataFlowAnalysis: options?.enableDataFlowAnalysis ?? true,
        maxTaintDepth,
      },
      performance: {
        timeoutMs: options?.timeoutMs,
        parallelAnalysis: false,
      },
    },
    fileMap,
    entryPath,
    precisionMode:
      options?.precisionMode === 'high' ? 'high' : undefined,
    offlineMode: options?.offlineMode === true,
    hasLockfile: options?.hasLockfile !== false,
    ablation: options?.ablation,
  })

  return adaptAnalysisResult(result, detectedLanguage)
}

export function analyzeFailureBody(error: unknown): {
  status: number
  body: {
    success: false
    error: string
    securityIssues: []
    qualityIssues: []
    metadata: { mode: string; repoRoot: string }
  }
} {
  const status =
    typeof error === 'object' &&
    error !== null &&
    'status' in error &&
    typeof (error as { status?: unknown }).status === 'number'
      ? (error as { status: number }).status
      : 500
  return {
    status,
    body: {
      success: false,
      error: error instanceof Error ? error.message : 'Analysis failed',
      securityIssues: [],
      qualityIssues: [],
      metadata: { mode: analyzerMode(), repoRoot: REPO_ROOT },
    },
  }
}

app.post('/api/analyze', async (req: Request, res: Response) => {
  try {
    const adapted = await withAnalyzeSlot(() =>
      runAnalyze(req.body as AnalyzeRequest)
    )
    res.json(adapted)
  } catch (error: unknown) {
    console.error('Analysis error:', error)
    const failed = analyzeFailureBody(error)
    res.status(failed.status).json(failed.body)
  }
})

interface BatchRequest {
  files: Array<{ path: string; code: string; language?: string }>
  options?: AnalyzeOptionsBody
  rulePacks?: RulePackRef[]
  fileMap?: Record<string, string>
}

app.post('/api/analyze/batch', async (req: Request, res: Response) => {
  try {
    const { files, options, rulePacks, fileMap } = req.body as BatchRequest

    if (!files || !Array.isArray(files)) {
      return res.status(400).json({
        success: false,
        error: 'Files array is required',
      })
    }

    const MAX_BATCH_FILES = 50
    const MAX_FILE_BYTES = 512 * 1024
    if (files.length > MAX_BATCH_FILES) {
      return res.status(400).json({
        success: false,
        error: `Batch limited to ${MAX_BATCH_FILES} files (received ${files.length})`,
      })
    }
    for (const file of files) {
      if (typeof file?.code !== 'string' || file.code.length > MAX_FILE_BYTES) {
        return res.status(400).json({
          success: false,
          error: `Each file code must be a string ≤ ${MAX_FILE_BYTES} bytes`,
        })
      }
    }

    // Sequential, not Promise.all: every file in a batch shares one
    // long-lived analyzer instance (getSharedAnalyzer() below), and several
    // steps in its pipeline (e.g. PatternAnalyzer.createIssue()'s dynamic
    // imports mid-match-loop) await in the middle of using that shared
    // instance's state. Running files concurrently let one file's scan
    // interleave through the same shared engine mid-flight, which was
    // silently corrupting results (observed as duplicate findings that
    // should have been deduplicated, appearing only once enough files were
    // batched together for the interleaving to actually occur).
    const results = await withAnalyzeSlot(async () => {
      const out: Array<{
        path: string
        result: Awaited<ReturnType<typeof runAnalyze>>
      }> = []
      for (const file of files) {
        const adapted = await runAnalyze({
          code: file.code,
          language: file.language,
          filePath: file.path,
          options,
          rulePacks: rulePacks || options?.rulePacks,
          fileMap: fileMap || options?.fileMap,
          entryPath: file.path,
        })
        out.push({ path: file.path, result: adapted })
      }
      return out
    })

    res.json({ results, mode: analyzerMode() })
  } catch (error) {
    console.error('Batch analysis error:', error)
    res.status(500).json({
      success: false,
      error: error instanceof Error ? error.message : 'Batch analysis failed',
    })
  }
})

interface FixRequest {
  issue: {
    type?: string
    severity?: string
    line: number
    message?: string
    description?: string
    cweId?: string
    recommendation?: string
    fixSuggestion?: string
  }
  code: string
  language: string
  filePath?: string
  fileName?: string
}

app.post('/api/fix', async (req: Request, res: Response) => {
  try {
    const { issue, code, language, filePath, fileName } = req.body as FixRequest

    if (!issue || !code || !language) {
      return res.status(400).json({
        success: false,
        error: 'Issue, code, and language are required',
      })
    }

    const lines = code.split('\n')
    const lineIndex = Math.max(0, (issue.line || 1) - 1)
    const vulnerableLine = lines[lineIndex] || ''

    // Prefer shared Hybrid/pack/mechanical adapter from the monorepo when available.
    try {
      const structuralPath = assertInsideRepo(
        path.join(REPO_ROOT, 'lib/services/remediation/structural-fix.ts')
      )
      if (fs.existsSync(structuralPath)) {
        const structural = require(structuralPath) as {
          generateStructuralFix: (opts: any) => Promise<any>
        }
        const result = await structural.generateStructuralFix({
          issue: {
            type: issue.type,
            message: issue.message || (issue as any).description,
            severity: issue.severity,
            line: issue.line,
            endLine: (issue as any).endLine,
            cweId: issue.cweId,
            ruleId: (issue as any).ruleId,
            codeSnippet: (issue as any).codeSnippet,
            fixSuggestion: issue.fixSuggestion,
            fix: (issue as any).fix,
            recommendation: issue.recommendation,
            tags: Array.isArray((issue as any).tags) ? (issue as any).tags : [],
            confidence: (issue as any).confidence,
            language,
          },
          code,
          language,
          filePath: confinePath(filePath || fileName),
          preferLLM: true,
        })
        if (result?.primaryFix) {
          const primaryFix = demoteClientEchoedFix(result.primaryFix, issue)
          return res.json({
            success: true,
            primaryFix,
            alternativeFixes: result.alternativeFixes || [],
            context: result.context,
            method: result.method,
          })
        }
      }
    } catch (err) {
      console.warn(
        '[analyzer-service] structural-fix adapter unavailable, using local fallbacks:',
        err instanceof Error ? err.message : err
      )
    }

    // Prefer concrete pack-declared fixed code (attached during analyze)
    const tags = Array.isArray((issue as any).tags) ? (issue as any).tags : []
    const candidateFix =
      (issue as any).fix ||
      (tags.includes('pack-fix') ? issue.fixSuggestion : undefined)
    if (
      typeof candidateFix === 'string' &&
      candidateFix.trim() &&
      candidateFix.trim() !== vulnerableLine.trim() &&
      !looksLikeProseRecommendation(candidateFix)
    ) {
      return res.json({
        primaryFix: {
          vulnerablePattern: vulnerableLine.trim(),
          fixedCode: candidateFix.trim(),
          confidence: 60,
          explanation:
            'Client-supplied fix text. Confirm before applying; not auto-applicable.',
          autoApplicable: false,
        },
        alternativeFixes: [],
        context: 'pack-fix',
      })
    }

    // Prefer analyzer recommendation text ONLY when it is structural code, never as a comment wrap.
    const recommendation = issue.fixSuggestion || issue.recommendation
    if (
      recommendation &&
      typeof recommendation === 'string' &&
      !looksLikeProseRecommendation(recommendation) &&
      recommendation.trim() !== vulnerableLine.trim()
    ) {
      return res.json({
        primaryFix: {
          vulnerablePattern: vulnerableLine.trim(),
          fixedCode: recommendation.trim(),
          confidence: 75,
          explanation: 'Analyzer-provided structural fix',
          autoApplicable: false,
        },
        alternativeFixes: [],
        context: 'Derived from analyzer recommendation',
      })
    }
    // Prose / comment-only recommendations are advisory — do not emit autofix patches.

    const mockFix = generateMockFix(
      {
        type: issue.type || 'unknown',
        severity: issue.severity || 'medium',
        line: issue.line,
        message: issue.message || '',
      },
      code
    )
    if (mockFix) {
      return res.json(mockFix)
    }

    res.status(404).json({
      success: false,
      error: 'No fix available for this issue',
    })
  } catch (error) {
    console.error('Fix generation error:', error)
    res.status(500).json({
      success: false,
      error: error instanceof Error ? error.message : 'Fix generation failed',
    })
  }
})

/** A patch copied from the request must not be marked safe to apply automatically. */
function demoteClientEchoedFix(primaryFix: any, issue: FixRequest['issue']): any {
  const fixed = typeof primaryFix?.fixedCode === 'string' ? primaryFix.fixedCode.trim() : ''
  if (!fixed) return primaryFix
  const echoed = [issue.fixSuggestion, issue.recommendation, (issue as any).fix].some(
    text => typeof text === 'string' && text.trim() === fixed
  )
  if (!echoed) return primaryFix
  return {
    ...primaryFix,
    autoApplicable: false,
    explanation: primaryFix.explanation
      ? `${primaryFix.explanation} Confirm before applying.`
      : 'Client-supplied fix text. Confirm before applying.',
  }
}

function looksLikeProseRecommendation(text: string): boolean {
  const t = text.trim()
  if (!t) return true
  // Multi-line comment-style recommendations
  if (t.startsWith('// Recommended') || t.startsWith('Use ') || t.startsWith('Never '))
    return true
  if (t.startsWith('Prefer ') || t.startsWith('Avoid ') || t.startsWith('Always '))
    return true
  if (t.includes('\n\nRecommended libraries:')) return true
  // Single-line code-ish replacements usually contain operators or identifiers only
  if (/[=();{}]/.test(t) || /\b(?:const|let|var|function|return|import)\b/.test(t))
    return false
  // Short prose without code punctuation
  return t.length > 80 || /\s{2,}/.test(t)
}

function detectLanguageFromPath(filePath: string): string | null {
  const base = path.basename(filePath).toLowerCase()
  if (base === 'dockerfile' || base.startsWith('dockerfile.')) return 'dockerfile'
  if (base.endsWith('.tf')) return 'terraform'
  if (base.endsWith('.yml') || base.endsWith('.yaml')) {
    if (base.includes('docker-compose')) return 'yaml'
  }

  const ext = path.extname(filePath).toLowerCase()
  const languageMap: Record<string, string> = {
    '.js': 'javascript',
    '.jsx': 'javascript',
    '.ts': 'typescript',
    '.tsx': 'typescript',
    '.py': 'python',
    '.java': 'java',
    '.cs': 'csharp',
    '.go': 'go',
    '.rs': 'rust',
    '.rb': 'ruby',
    '.php': 'php',
    '.c': 'c',
    '.cpp': 'cpp',
    '.h': 'c',
    '.hpp': 'cpp',
    '.tf': 'terraform',
    '.yml': 'yaml',
    '.yaml': 'yaml',
  }
  return languageMap[ext] || null
}

function generateMockAnalysis(code: string, language: string) {
  const issues: any[] = []
  const lines = code.split('\n')

  lines.forEach((line, index) => {
    const lineNum = index + 1
    const lowerLine = line.toLowerCase()

    if (lowerLine.includes('eval(')) {
      issues.push({
        type: 'Code Injection',
        severity: 'critical',
        line: lineNum,
        message: 'eval() can lead to code injection vulnerabilities',
        confidence: 90,
        cweId: 'CWE-95',
      })
    }

    if (
      lowerLine.includes('password') &&
      (lowerLine.includes('=') || lowerLine.includes(':'))
    ) {
      issues.push({
        type: 'Hardcoded Credentials',
        severity: 'high',
        line: lineNum,
        message: 'Possible hardcoded password detected',
        confidence: 75,
        cweId: 'CWE-798',
      })
    }

    if (lowerLine.includes('innerhtml')) {
      issues.push({
        type: 'XSS Risk',
        severity: 'high',
        line: lineNum,
        message: 'innerHTML can lead to XSS vulnerabilities',
        confidence: 85,
        cweId: 'CWE-79',
      })
    }

    if (lowerLine.includes('select') && lowerLine.includes('from')) {
      issues.push({
        type: 'SQL Injection Risk',
        severity: 'high',
        line: lineNum,
        message: 'Potential SQL query - ensure parameterized queries are used',
        confidence: 70,
        cweId: 'CWE-89',
      })
    }
  })

  return {
    securityIssues: issues,
    qualityIssues: [],
    metadata: {
      language,
      durationMs: Math.floor(Math.random() * 100) + 50,
      linesOfCode: lines.length,
      llmEnhanced: false,
      cveRagUsed: false,
      analyzerVersion: 'mock',
      mode: 'mock',
    },
    success: true,
  }
}

function generateMockFix(
  issue: { type: string; severity: string; line: number; message: string },
  code: string
): any | null {
  const lines = code.split('\n')
  const lineIndex = issue.line - 1

  if (lineIndex < 0 || lineIndex >= lines.length) {
    return null
  }

  const vulnerableLine = lines[lineIndex]

  switch (issue.type.toLowerCase()) {
    case 'code injection': {
      // Only offer a structural transform for trivial eval→JSON.parse cases
      if (/eval\s*\(\s*['"`][\[{]/.test(vulnerableLine)) {
        return {
          primaryFix: {
            vulnerablePattern: vulnerableLine.trim(),
            fixedCode: vulnerableLine.replace(/eval\s*\(/i, 'JSON.parse('),
            confidence: 80,
            explanation:
              'Parse JSON with JSON.parse instead of eval',
            autoApplicable: true,
          },
          alternativeFixes: [],
          context: 'Deterministic heuristic fix',
        }
      }
      return null
    }

    case 'hardcoded credentials': {
      const replaced = vulnerableLine.replace(/(['"])[^'"]+\1/, 'process.env.SECRET_VALUE')
      if (replaced === vulnerableLine) return null
      return {
        primaryFix: {
          vulnerablePattern: vulnerableLine.trim(),
          fixedCode: replaced,
          confidence: 70,
          explanation: 'Move credentials to environment variables',
          autoApplicable: false,
        },
        alternativeFixes: [],
        context: 'Deterministic heuristic fix — manual review recommended',
      }
    }

    case 'xss risk':
      return {
        primaryFix: {
          vulnerablePattern: vulnerableLine.trim(),
          fixedCode: vulnerableLine.replace(/innerHTML/gi, 'textContent'),
          confidence: 80,
          explanation:
            'Use textContent instead of innerHTML for untrusted content',
          autoApplicable: true,
        },
        alternativeFixes: [],
        context: 'Deterministic heuristic fix — manual review recommended',
      }

    default:
      return null
  }
}

app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  console.error('Error:', err)
  res.status(500).json({
    success: false,
    error: err.message || 'Internal server error',
  })
})

function startedAsServer(): boolean {
  const entry = (process.argv[1] || '').replace(/\\/g, '/')
  return /server\.(ts|js|mjs|cjs)$/.test(entry)
}

if (startedAsServer() && process.env.JOKALALA_ANALYZER_NO_LISTEN !== '1') {
app.listen(Number(PORT), HOST, () => {
  const mode = EnhancedStaticCodeAnalyzer
    ? 'Production'
    : 'MOCK (no real analyzer)'
  if (!EnhancedStaticCodeAnalyzer) {
    console.warn(
      '[jokalala-analyzer] MOCK MODE: EnhancedStaticCodeAnalyzer failed to load. ' +
        'Clients that honor analyzerAvailable=false will fall back to offline patterns.'
    )
  }
  console.log(`
╔════════════════════════════════════════════════════════════╗
║   Jokalala Analyzer Service                                ║
║   Version: ${VERSION}                                         ║
║   Port:    ${PORT}                                            ║
║   Mode:    ${mode.padEnd(40)}║
║   Repo:    ${REPO_ROOT.slice(0, 48).padEnd(48)}║
║   Auth:    loopback Host + local analyzer token           ║
║   Endpoints: /health /version /api/analyze|/batch|/fix    ║
╚════════════════════════════════════════════════════════════╝
  `)
})
}

export default app
