/**
 * Unified false-positive classifiers for Stage-2 precision gate.
 *
 * Each classifier returns a decision with a stable `classifierId` for audit trails.
 */

import { linesAround, isStaticPathJoinLiteral } from './safe-twin-suppressions'
import { findPythonWeakPrngIssues } from './python-cwe-checks'

export type SourceKind =
  | 'user_input'
  | 'untrusted_user_input'
  | 'env_var'
  | 'literal'
  | 'tempfile'
  | 'trusted_third_party'

export type SinkKind =
  | 'language_execution'
  | 'filesystem'
  | 'network_request'
  | 'dom_html'
  | 'randomness'
  | 'dependency_import'
  | 'unknown'

export type Exploitability = 'high' | 'medium' | 'low' | 'none'

export interface FpClassifierDecision {
  suppress: boolean
  classifierId?: string
  whyNotFp?: string
  sourceKind?: SourceKind
  sinkKind?: SinkKind
  exploitability?: Exploitability
  /** Severity override after calibration */
  severityOverride?: 'critical' | 'high' | 'medium' | 'low' | 'info'
  /** Downgrade instead of suppress */
  downgrade?: boolean
  /** Absolute confidence override (0..1) after calibration */
  confidenceOverride?: number
}

/** CWE-95: ML framework .eval() — torch/nn.Module inference mode, not code injection. */
export function classifyCwe95MlEval(
  code: string,
  line: number,
  matchedText?: string
): FpClassifierDecision | null {
  const { line: lineText, window } = linesAround(code, line, 5, 3)
  const span = matchedText || lineText

  if (!/\.eval\s*\(\s*\)/.test(span) && !/\.eval\s*\(\s*\)/.test(lineText)) {
    return null
  }

  const mlPatterns = [
    /\b(?:self\.)?(?:model|net|network|module|encoder|decoder)\.eval\s*\(\s*\)/,
    /\btorch\.(?:nn\.)?(?:Module|Sequential)\b/,
    /\.train\s*\(\s*false\s*\)/,
    /\.eval\s*\(\s*\)\s*;?\s*\/\/\s*(?:inference|eval mode)/i,
    /\bnn\.Module\b/,
    /\bkeras\.Model\b/,
    /\btensorflow\.keras\b/,
  ]

  if (mlPatterns.some(p => p.test(window) || p.test(lineText))) {
    return {
      suppress: true,
      classifierId: 'ML_EVAL_MODE_FILTER',
      sourceKind: 'literal',
      sinkKind: 'language_execution',
      exploitability: 'none',
    }
  }

  if (/\bast\.literal_eval\b/.test(window)) {
    return {
      suppress: true,
      classifierId: 'AST_LITERAL_EVAL_FILTER',
      sourceKind: 'literal',
      sinkKind: 'language_execution',
      exploitability: 'none',
    }
  }

  if (
    /\b(?:eval|exec)\s*\(/.test(lineText) ||
    /\bnew\s+Function\s*\(/.test(lineText)
  ) {
    return {
      suppress: false,
      classifierId: 'LANGUAGE_EXEC_SINK',
      sourceKind: 'untrusted_user_input',
      sinkKind: 'language_execution',
      exploitability: 'high',
      whyNotFp:
        'Language execution sink (eval/exec/Function) with user-taint risk',
    }
  }

  return null
}

/** CWE-22: suppress literals, tempfiles, fixed internal dirs. */
export function classifyCwe22PathTraversal(
  code: string,
  line: number
): FpClassifierDecision | null {
  const { line: lineText, window } = linesAround(code, line, 8, 2)

  // Browser APIs that happen to be named/called `.open(...)` — window
  // navigation, IndexedDB, XHR — are not filesystem sinks, but the
  // Python-oriented `open(...)` sink patterns (bare `open(`, no receiver
  // restriction) match any of them and raise a CWE-22 finding. Reclassify.
  if (/\b(?:window|indexedDB|xhr|xmlhttprequest)\.open\s*\(/i.test(lineText)) {
    return {
      suppress: true,
      classifierId: 'NON_FILESYSTEM_OPEN_FILTER',
      sinkKind: 'dom_html',
      exploitability: 'none',
    }
  }

  const isPathSink =
    /\b(?:readFile|writeFile|createReadStream|unlink|rmdir|open)\s*\(/.test(
      lineText
    ) ||
    /\bfs\.(?:readFile|writeFile|createReadStream|unlink)\b/.test(lineText) ||
    /\bopen\s*\(/.test(lineText)

  if (!isPathSink) return null

  if (
    /path\.join\s*\(\s*__dirname\s*,\s*['"`][^'"`]+['"`]/.test(window) ||
    /path\.join\s*\(\s*process\.cwd\s*\(\s*\)\s*,\s*['"`]/.test(window)
  ) {
    return {
      suppress: true,
      classifierId: 'PATH_LITERAL_JOIN_FILTER',
      sourceKind: 'literal',
      sinkKind: 'filesystem',
      exploitability: 'none',
    }
  }

  if (isStaticPathJoinLiteral(code, line)) {
    return {
      suppress: true,
      classifierId: 'PATH_LITERAL_JOIN_FILTER',
      sourceKind: 'literal',
      sinkKind: 'filesystem',
      exploitability: 'none',
    }
  }

  if (
    /(?:NamedTemporaryFile|mkstemp|mkdtemp)\s*\([^)]*\)\.name/.test(window) ||
    /tempfile\.(?:NamedTemporaryFile|TemporaryFile)/.test(window)
  ) {
    return {
      suppress: true,
      classifierId: 'TEMPFILE_HANDLE_FILTER',
      sourceKind: 'tempfile',
      sinkKind: 'filesystem',
      exploitability: 'none',
    }
  }

  if (
    /process\.cwd\s*\(\s*\)\s*\+\s*['"`]\/(?:config|static|public)/.test(window)
  ) {
    return {
      suppress: true,
      classifierId: 'FIXED_INTERNAL_DIR_FILTER',
      sourceKind: 'literal',
      sinkKind: 'filesystem',
      exploitability: 'none',
    }
  }

  if (
    /\b(?:req\.(?:params|body|query)|request\.(?:args|form|query_params))\b/.test(
      window
    ) &&
    !/\bpath\.basename\s*\(/.test(window) &&
    !/(?:allowlist|whitelist|allowedPaths|SAFE_DIR)/i.test(window)
  ) {
    return {
      suppress: false,
      classifierId: 'TAINTED_PATH_NO_BASENAME',
      sourceKind: 'untrusted_user_input',
      sinkKind: 'filesystem',
      exploitability: 'high',
      whyNotFp:
        'User-controlled path reaches filesystem API without basename/allowlist',
    }
  }

  return null
}

/** CWE-330/338: suppress PRNG in UI/mock/simulation; flag crypto/auth contexts. */
export function classifyWeakRandomness(
  code: string,
  line: number,
  entryPath?: string
): FpClassifierDecision | null {
  const { line: lineText, window } = linesAround(code, line, 6, 4)

  const hasPrng =
    /\bMath\.random\s*\(\s*\)/.test(lineText) ||
    /\bMath\.random\s*\(\s*\)/.test(window) ||
    /\brandom\.random\s*\(\s*\)/.test(lineText) ||
    /\brandom\.randint\s*\(/.test(lineText) ||
    /\brandom\.randint\s*\(/.test(window)

  if (!hasPrng) {
    return null
  }

  // Python: the crypto-context patterns below are JS-shaped (they need `;`
  // statement separators), so they never recognise `value = str(random.randint(..))`
  // later stored into a cookie/session/token. The scope-aware Python check makes
  // that call precisely (security word on the line, or on a later line that uses
  // the assigned variable), so defer to it for the line it flagged.
  if (
    /\brandom\.\w+\s*\(/.test(lineText) &&
    findPythonWeakPrngIssues(code).some(f => f.line === line)
  ) {
    return {
      suppress: false,
      classifierId: 'PY_WEAK_PRNG_SECURITY_CONTEXT',
      sourceKind: 'literal',
      sinkKind: 'randomness',
      exploitability: 'high',
      whyNotFp:
        'random module value flows into a cookie/session/token/secret context',
      severityOverride: 'high',
    }
  }

  // Spec: only flag when PRNG is *assigned into* security-sensitive names.
  const cryptoAssignment = [
    /\b(?:token|secret|auth|password|session|api[_-]?key|private[_-]?key|csrf)\w*\s*=\s*[^=;\n]*\b(?:Math\.random|random\.(?:random|randint|choice))\b/i,
    /\b(?:generateToken|createSession|resetPassword|issueOtp|makeSecret)\s*\([^)]*\b(?:Math\.random|random\.(?:random|randint))\b/i,
    // Two-statement idiom: compute a PRNG value into a plain-named var, then
    // assign (directly or via a wrapper call like String(x)) into a
    // security-sensitive name a few lines later. Without this, the
    // Math.floor(Math.random() * N) "UI array pick" safe-context pattern
    // below unconditionally suppresses this — the exact shape every
    // OWASP-Benchmark-JS CWE-330/338 "bad" fixture uses. Leading `\w*`
    // (not `\b`) on the keyword group matters: it lets the keyword match
    // mid-identifier (e.g. "rememberMeKey"), matching the equivalent
    // js-insecure-random-token JSON rule pattern's keyword-anywhere idiom.
    /(\w+)\s*=[^;\n]*\b(?:Math\.random|random\.(?:random|randint|choice))\b[^;\n]*;[\s\S]{0,200}?\w*(?:token|secret|password|nonce|otp|sessionId|session_id|apiKey|api_key|key|salt|csrf|credential)\w*\s*=[^;\n]*\b\1\b/i,
  ]
  if (cryptoAssignment.some(p => p.test(window))) {
    return {
      suppress: false,
      classifierId: 'WEAK_RANDOM_CRYPTO_CONTEXT',
      sourceKind: 'literal',
      sinkKind: 'randomness',
      exploitability: 'high',
      whyNotFp:
        'Non-cryptographic PRNG assigned to authentication or token context',
      severityOverride: 'high',
    }
  }

  const safeContexts = [
    /\b(?:mock|fixture|demo|sample|placeholder|skeleton|shimmer)\b/i,
    /\b(?:layout|position|offset|animation|transition|opacity|hue|color)\b/i,
    /\b(?:ChartStyle|chartConfig|theme\.colors)\b/,
    /\buseMemo\s*\(\s*\(\)\s*=>\s*\{/,
    /\b(?:shuffle|sort).*\bMath\.random\b/,
    /\b(?:simulation|simulate|monte.?carlo|risk[_-]?score)\b/i,
    /\b(?:metric|metrics|granularity|time.?series|chart.?data|data.?points)\b/i,
    /\b(?:generateMock|mockData|fakeData|samplePoints)\b/i,
    /\bcase\s+['"`](?:requests|errors|latency|tokens|cost|fallbacks)['"`]/,
    // Array pick / UI layout: Math.floor(Math.random() * keys.length)
    /\bMath\.floor\s*\(\s*Math\.random\s*\(\s*\)\s*\*/,
    /\bDate\.now\s*\(\s*\).*Math\.random|Math\.random.*Date\.now/,
  ]

  if (safeContexts.some(p => p.test(window))) {
    return {
      suppress: true,
      classifierId: 'UI_MOCK_RANDOM_FILTER',
      sourceKind: 'literal',
      sinkKind: 'randomness',
      exploitability: 'none',
    }
  }

  const path = (entryPath || '').replace(/\\/g, '/')
  if (
    /(?:^|\/)(?:components|ui)\//i.test(path) ||
    /\.demo\./i.test(path) ||
    /\/mocks?\//i.test(path)
  ) {
    return {
      suppress: true,
      classifierId: 'UI_PATH_RANDOM_FILTER',
      sourceKind: 'literal',
      sinkKind: 'randomness',
      exploitability: 'none',
    }
  }

  // Java Juliet / servlet point-flaws treat any Math.random / java.util.Random
  // as CWE-338 (no token-assignment required). Keep JS/TS noise suppression.
  if (
    /\bimport\s+java\.|\bpublic\s+class\s+\w+|\bjavax\.servlet\b/.test(code)
  ) {
    return {
      suppress: false,
      classifierId: 'JAVA_WEAK_PRNG',
      sourceKind: 'literal',
      sinkKind: 'randomness',
      exploitability: 'medium',
      whyNotFp: 'Java weak PRNG (Math.random / java.util.Random) is CWE-338',
      severityOverride: 'high',
    }
  }

  // Ambiguous Math.random (metrics export ids, layout helpers) — suppress noise
  return {
    suppress: true,
    classifierId: 'NON_CRYPTO_RANDOM_FILTER',
    sourceKind: 'literal',
    sinkKind: 'randomness',
    exploitability: 'none',
  }
}

/** CWE-79: suppress shadcn/chart CSS config; downgrade trusted 3rd-party HTML. */
export function classifyCwe79Xss(
  code: string,
  line: number
): FpClassifierDecision | null {
  const { line: lineText, window } = linesAround(code, line, 8, 4)

  if (
    /\b(?:ChartStyle|ChartContainer)\b/.test(window) ||
    /\bchartConfig\b.*\bcolor\b/.test(window) ||
    /--(?:chart|color)-[\w-]+/.test(window)
  ) {
    return {
      suppress: true,
      classifierId: 'CHART_STYLE_CSS_FILTER',
      sourceKind: 'literal',
      sinkKind: 'dom_html',
      exploitability: 'none',
    }
  }

  // Developer-controlled JSON-LD / SEO schemas via Script + JSON.stringify
  if (
    /dangerouslySetInnerHTML/.test(window) &&
    /JSON\.stringify\s*\(/.test(window) &&
    /(?:application\/ld\+json|ld\+json|faqSchema|breadcrumbSchema|webPageSchema|aiServicesSchema|schema)\b/.test(
      window
    )
  ) {
    return {
      suppress: true,
      classifierId: 'JSON_LD_SCHEMA_FILTER',
      sourceKind: 'literal',
      sinkKind: 'dom_html',
      exploitability: 'none',
    }
  }

  if (
    /\b(?:step\.instructions|google\.maps|maps\.googleapis)\b/.test(window) ||
    /\btrustedHtml\b/i.test(window)
  ) {
    return {
      suppress: false,
      downgrade: true,
      classifierId: 'TRUSTED_THIRD_PARTY_HTML',
      sourceKind: 'trusted_third_party',
      sinkKind: 'dom_html',
      exploitability: 'low',
      severityOverride: 'low',
    }
  }

  if (
    /\b(?:dangerouslySetInnerHTML|innerHTML|v-html)\b/.test(lineText) &&
    /\b(?:req\.(?:body|query)|request\.(?:args|form))\b/.test(window) &&
    !/\b(?:DOMPurify|sanitize|escapeHtml)\b/.test(window)
  ) {
    return {
      suppress: false,
      classifierId: 'UNSANITIZED_USER_HTML',
      sourceKind: 'untrusted_user_input',
      sinkKind: 'dom_html',
      exploitability: 'high',
      whyNotFp: 'Unsanitized user input reaches HTML/DOM sink',
      severityOverride: 'high',
    }
  }

  return null
}

const JWT_STRUCTURAL_RE =
  /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}/
const ELEVATED_ROLE_RE =
  /service[_-]?role|service-role|admin|superadmin|\broot\b|owner|superuser/i
const ELEVATED_CLAIM_KEYS = [
  'role',
  'scope',
  'scopes',
  'permissions',
  'permission',
  'access_level',
]
const ELEVATED_BOOL_KEYS = ['admin', 'is_admin', 'superuser', 'root']

/** Base64url-decode a JWT's payload segment and parse it as JSON. Returns
 * null on any malformed/non-JWT/non-JSON input — never throws. */
function decodeJwtPayload(jwt: string): Record<string, unknown> | null {
  const parts = jwt.split('.')
  if (parts.length !== 3) return null
  try {
    const json = Buffer.from(parts[1], 'base64url').toString('utf8')
    const parsed = JSON.parse(json)
    return parsed && typeof parsed === 'object' ? parsed : null
  } catch {
    return null
  }
}

function findElevatedClaim(
  payload: Record<string, unknown>
): { key: string; value: unknown } | null {
  for (const key of ELEVATED_CLAIM_KEYS) {
    const value = payload[key]
    if (typeof value === 'string' && ELEVATED_ROLE_RE.test(value)) {
      return { key, value }
    }
    if (
      Array.isArray(value) &&
      value.some(v => typeof v === 'string' && ELEVATED_ROLE_RE.test(v))
    ) {
      return { key, value }
    }
  }
  for (const key of ELEVATED_BOOL_KEYS) {
    if (payload[key] === true) return { key, value: true }
  }
  return null
}

/**
 * App localStorage / IndexedDB *key names* (e.g. `STORAGE_KEY = 'drivemaster_law_cache'`)
 * are not credentials. Suppress unless the literal looks like a real secret.
 */
export function classifyBenignStorageKeyName(
  code: string,
  line: number,
  matchedText?: string
): FpClassifierDecision | null {
  const { line: lineText } = linesAround(code, line, 1, 1)
  const span = `${lineText}\n${matchedText || ''}`

  if (/(?:eyJ|AIza|sk-[A-Za-z0-9]|AKIA[0-9A-Z]{16}|Bearer\s)/.test(span)) {
    return null
  }

  const looksLikeKeyDecl =
    /\b(?:STORAGE_KEY|CACHE_KEY|SYNC[_A-Z]*KEY|LAST_SYNC|QUEUE_KEY|DB_NAME|STORE_NAME)\b/.test(
      lineText
    ) ||
    /\b(?:readonly\s+)?(?:storage|cache|sync|queue)[_A-Za-z0-9]*\s*=\s*['"`][a-z0-9_]{6,}['"`]/i.test(
      lineText
    )

  if (!looksLikeKeyDecl) return null

  return {
    suppress: true,
    classifierId: 'STORAGE_KEY_NAME_FILTER',
    sourceKind: 'literal',
    sinkKind: 'unknown',
    exploitability: 'none',
  }
}

/** Severity calibration for hardcoded secrets. */
export function calibrateSecretSeverity(
  code: string,
  line: number,
  message?: string,
  matchedText?: string
): FpClassifierDecision | null {
  const { line: lineText, window } = linesAround(code, line, 2, 2)
  const span = `${window}\n${message || ''}`

  const jwtCandidate =
    (matchedText && JWT_STRUCTURAL_RE.exec(matchedText)?.[0]) ||
    JWT_STRUCTURAL_RE.exec(span)?.[0]
  if (jwtCandidate) {
    const payload = decodeJwtPayload(jwtCandidate)
    if (payload) {
      const elevated = findElevatedClaim(payload)
      if (elevated) {
        return {
          suppress: false,
          classifierId: 'JWT_ELEVATED_CLAIM_DECODED',
          severityOverride: 'critical',
          confidenceOverride: 0.92,
          exploitability: 'high',
          whyNotFp: `Decoded JWT payload claims elevated privilege (${elevated.key}=${JSON.stringify(elevated.value)})`,
        }
      }
    }
    // Decode failed, or decoded with no elevated claim — fall through to the
    // existing plaintext-proximity checks below (never throw on bad input).
  }

  if (
    /service[_-]?role/i.test(span) &&
    /(?:eyJ|supabase|sb_secret)/i.test(span)
  ) {
    return {
      suppress: false,
      classifierId: 'SUPABASE_SERVICE_ROLE',
      severityOverride: 'critical',
      exploitability: 'high',
      whyNotFp:
        'Hardcoded Supabase service_role JWT bypasses Row Level Security',
    }
  }

  if (/AKIA[0-9A-Z]{16}/.test(lineText)) {
    return {
      suppress: false,
      classifierId: 'AWS_ACCESS_KEY_ID',
      severityOverride: 'critical',
      confidenceOverride: 0.9,
      exploitability: 'high',
      whyNotFp:
        'Hardcoded AWS access key id (jokalala.secrets/aws-access-key-id is critical)',
    }
  }

  if (
    /(?:AIza|sk-[a-zA-Z0-9]{20,})/.test(lineText) ||
    /\b(?:api[_-]?key|anon[_-]?key)\s*=\s*['"`][^'"`]{8,}/i.test(lineText)
  ) {
    return {
      suppress: false,
      classifierId: 'HARDCODED_API_KEY',
      severityOverride: 'high',
      exploitability: 'medium',
      whyNotFp: 'Hardcoded API key or anon JWT in source',
    }
  }

  if (/https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d+)?/.test(span)) {
    return {
      suppress: false,
      downgrade: true,
      classifierId: 'LOCALHOST_INTERNAL',
      severityOverride: 'info',
      exploitability: 'none',
    }
  }

  return null
}

/** Suppress guarded integer underflow patterns. */
export function classifyGuardedMath(
  code: string,
  line: number
): FpClassifierDecision | null {
  const { window } = linesAround(code, line, 6, 2)
  if (/\bidx\s*-\s*1\b/.test(window) && /\bidx\s*===?\s*0\b/.test(window)) {
    return {
      suppress: true,
      classifierId: 'GUARDED_UNDERFLOW_FILTER',
      exploitability: 'none',
    }
  }
  return null
}

/** CWE-352: Next.js App Router JSON/API routes — CSRF not applicable (Bearer/session APIs). */
export function classifyCwe352NextApiCsrf(
  code: string,
  line: number,
  entryPath?: string
): FpClassifierDecision | null {
  const pathHint = (entryPath || code.slice(0, 200)).replace(/\\/g, '/')
  if (!/\/app\/api\//i.test(pathHint) && !/app\/api\//i.test(pathHint)) {
    return null
  }

  const { window } = linesAround(code, line, 20, 15)
  const isApiRoute =
    /NextRequest|NextResponse/.test(window) ||
    /export\s+async\s+function\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/.test(
      window
    ) ||
    /\/app\/api\/[^'"\s]+\/route\.(?:ts|tsx|js)/i.test(pathHint)

  if (!isApiRoute) return null

  const hasModernAuth =
    /Authorization|Bearer\s+|getServerSession|getToken|auth\s*\(|verifyApiKey|resolveAnalysisAuth|requireAuth|withAuth|session\.user|apiKey/i.test(
      window
    )
  const isJsonApi =
    /request\.json\s*\(\)|req\.json\s*\(\)|NextResponse\.json|application\/json/i.test(
      window
    )

  if (hasModernAuth || isJsonApi || /route\.ts/i.test(pathHint)) {
    return {
      suppress: true,
      classifierId: 'NEXTJS_API_CSRF_FILTER',
      sourceKind: 'literal',
      sinkKind: 'unknown',
      exploitability: 'none',
    }
  }

  return null
}

/** CWE-835: bounded iteration in Next.js route handlers (DB rows / array map). */
export function classifyCwe835RouteLoop(
  code: string,
  line: number,
  entryPath?: string
): FpClassifierDecision | null {
  const pathHint = (entryPath || '').replace(/\\/g, '/')
  if (pathHint && !/\/route\.(?:ts|tsx|js)$/i.test(pathHint)) {
    return null
  }
  if (!pathHint && !/\/app\/api\//i.test(code.slice(0, 500))) {
    return null
  }

  const { line: lineText, window } = linesAround(code, line, 10, 8)
  if (!/\b(?:while|for)\s*\(/.test(lineText)) return null

  if (
    /for\s*\(\s*(?:let|const|var)\s+\w+\s*=/.test(window) &&
    /\w+\s*[<>=]+\s*\w+\.length/.test(window)
  ) {
    return {
      suppress: true,
      classifierId: 'BOUNDED_FOR_LOOP_FILTER',
      exploitability: 'none',
    }
  }

  if (
    /for\s*\(\s*const\s+\w+\s+of\s+/.test(window) &&
    /await\s+/.test(window)
  ) {
    return {
      suppress: true,
      classifierId: 'ASYNC_FOREACH_ROUTE_FILTER',
      exploitability: 'none',
    }
  }

  if (/\.map\s*\(|\.forEach\s*\(|\.filter\s*\(/.test(window)) {
    return {
      suppress: true,
      classifierId: 'ARRAY_HOF_ROUTE_FILTER',
      exploitability: 'none',
    }
  }

  return null
}

/** CWE-117: structured/admin diagnostic logs without raw req body/query. */
export function classifyCwe117LogInjection(
  code: string,
  line: number
): FpClassifierDecision | null {
  const { line: lineText, window } = linesAround(code, line, 12, 4)
  if (!/\bconsole\.(?:log|info|warn|error|debug)\s*\(/.test(lineText)) {
    return null
  }
  if (
    /\breq\.(?:body|query|params)\b/.test(lineText) ||
    /searchParams\.get\s*\(/.test(lineText)
  ) {
    return null
  }
  if (
    /\b(?:validatedData|parsed|schema\.parse|z\.object|existingUser\.id|user\.id)\b/.test(
      window
    ) ||
    /RBAC|role assigned|role updated|assigning/i.test(window)
  ) {
    return {
      suppress: true,
      classifierId: 'VALIDATED_DIAGNOSTIC_LOG_FILTER',
      exploitability: 'none',
    }
  }
  return null
}

/** CWE-400: suppress simple literal regex without nested quantifiers (ReDoS FP). */
export function classifyCwe400ReDos(
  code: string,
  line: number
): FpClassifierDecision | null {
  const { line: lineText, window } = linesAround(code, line, 4, 2)
  const hasRegex =
    /new\s+RegExp\s*\(|\/[^/\n]{1,80}\/[gimsuy]*/.test(lineText) ||
    /Regular expression vulnerable/i.test(window)
  if (!hasRegex) return null

  // Nested quantifiers / classic ReDoS shape — keep
  if (/\([^)]*[+*][^)]*\)[+*]|\([^)]*[+*]\)\{/.test(window)) {
    return {
      suppress: false,
      classifierId: 'REDOS_NESTED_QUANTIFIER',
      exploitability: 'medium',
      whyNotFp: 'Nested quantifiers can cause catastrophic backtracking',
    }
  }

  // Short literal patterns / split / replace — typically FP
  if (
    /\/(?:\\[sdw.]|[A-Za-z0-9_\\.[\]|+*?()^-]){1,40}\/[gimsuy]*/.test(
      lineText
    ) ||
    /\.split\s*\(\s*\/|\.replace\s*\(\s*\/|\.match\s*\(\s*\//.test(lineText)
  ) {
    return {
      suppress: true,
      classifierId: 'SIMPLE_REGEX_REDOS_FILTER',
      exploitability: 'none',
    }
  }

  return {
    suppress: true,
    classifierId: 'HEURISTIC_REDOS_FILTER',
    exploitability: 'none',
  }
}

/** CWE-20: suppress when Zod/Yup validation precedes the sink. */
export function classifyCwe20ValidatedInput(
  code: string,
  line: number
): FpClassifierDecision | null {
  const { line: lineText, window } = linesAround(code, line, 25, 5)

  // Literal same-origin navigation / fixed relative redirect — not user-controlled
  if (
    /(?:window\.location|location\.(?:href|assign|replace)|router\.(?:push|replace))\s*=\s*['"`]\//.test(
      lineText
    ) ||
    /(?:window\.location|location\.(?:href|assign|replace)|router\.(?:push|replace))\s*\(\s*['"`]\//.test(
      lineText
    )
  ) {
    return {
      suppress: true,
      classifierId: 'LITERAL_SAME_ORIGIN_REDIRECT_FILTER',
      exploitability: 'none',
    }
  }

  if (
    /\b(?:z\.object|zod|schema\.parse|schema\.safeParse|yup\.object|validatedData|parseWithZod)\b/.test(
      window
    )
  ) {
    return {
      suppress: true,
      classifierId: 'SCHEMA_VALIDATED_INPUT_FILTER',
      exploitability: 'none',
    }
  }
  return null
}

/** CWE-778: missing security logging is quality noise, not an exploit sink. */
export function classifyCwe778MissingLogging(): FpClassifierDecision {
  return {
    suppress: true,
    classifierId: 'MISSING_LOGGING_NOISE_FILTER',
    exploitability: 'none',
  }
}

/** CWE-918: path-only on fixed/env base → suppress under precision high (spec: downgrade to info). */
export function classifyCwe918PathOnly(
  code: string,
  line: number
): FpClassifierDecision | null {
  const { window } = linesAround(code, line, 15, 8)
  const hasEnvBase =
    /\bprocess\.env\.[A-Z0-9_]+\b/.test(window) ||
    /\b(?:BASE_URL|API_URL|BACKEND_URL|INTERNAL_URL)\b/.test(window)
  const hasUserHost =
    /\b(?:req\.(?:body|query)\.[A-Za-z_$]*url|new\s+URL\s*\(\s*req\.)/i.test(
      window
    ) || /https?:\/\/\$\{/.test(window)
  if (hasUserHost) {
    return {
      suppress: false,
      classifierId: 'SSRF_USER_HOST_CONTROL',
      sourceKind: 'untrusted_user_input',
      sinkKind: 'network_request',
      exploitability: 'high',
      severityOverride: 'critical',
      whyNotFp: 'Host parameter is dynamically constructed from user input',
    }
  }
  if (hasEnvBase || /Dynamic path (?:concatenation|con)/i.test(window)) {
    return {
      suppress: true,
      classifierId: 'SSRF_PATH_ONLY_ON_FIXED_BASE',
      sourceKind: 'env_var',
      sinkKind: 'network_request',
      exploitability: 'low',
    }
  }
  return null
}

/**
 * CWE-1275: cookie options often set sameSite via a spread config object
 * a few lines away — do not flag when sameSite: 'lax'|'strict' is in scope.
 */
export function classifyCwe1275SameSitePresent(
  code: string,
  line: number
): FpClassifierDecision | null {
  const { line: lineText, window } = linesAround(code, line, 25, 15)
  if (
    !/cookie|Set-Cookie|sameSite/i.test(lineText) &&
    !/cookie|Set-Cookie/i.test(window)
  ) {
    return null
  }
  if (
    /sameSite\s*:\s*['"`](?:lax|strict)['"`]/i.test(window) ||
    /SameSite=(?:Lax|Strict)/i.test(window)
  ) {
    return {
      suppress: true,
      classifierId: 'SAMESITE_PRESENT_IN_CONFIG',
      exploitability: 'none',
    }
  }
  return null
}

/**
 * CWE-613: jwt.sign / session often take expiresIn from a nearby constant
 * (TOKEN_EXPIRY = '1h') rather than an inline property.
 */
export function classifyCwe613SessionExpiryPresent(
  code: string,
  line: number
): FpClassifierDecision | null {
  const {
    line: lineText,
    window,
    beforeWindow,
  } = linesAround(code, line, 30, 8)
  if (
    !/jwt\.sign|express-session|maxAge|expiresIn|TOKEN_EXPIRY|SESSION_TTL/i.test(
      window
    )
  ) {
    return null
  }

  // Inline expiresIn / exp / maxAge already on the call
  if (
    /expiresIn\s*:|maxAge\s*:|\bexp\s*:/.test(lineText) ||
    /expiresIn\s*:|maxAge\s*:/.test(window)
  ) {
    return {
      suppress: true,
      classifierId: 'SESSION_EXPIRY_INLINE',
      exploitability: 'none',
    }
  }

  // jwt.sign(..., { ...expiresIn: TOKEN_EXPIRY }) or options spread from const
  const expiryConst =
    /(?:const|let|var)\s+(TOKEN_EXPIRY|SESSION_(?:TTL|EXPIRY|MAX_AGE)|JWT_EXPIRES?(?:_IN)?)\s*=\s*['"`][^'"`]+['"`]/.exec(
      beforeWindow + '\n' + window
    )
  if (expiryConst) {
    const name = expiryConst[1]
    if (new RegExp(`\\b${name}\\b`).test(window)) {
      return {
        suppress: true,
        classifierId: 'SESSION_EXPIRY_CONST_REF',
        exploitability: 'none',
      }
    }
  }

  // Spread options object that defines expiresIn nearby
  if (
    /\{\s*\.\.\.[A-Za-z_$][\w$]*/.test(window) &&
    /expiresIn\s*:\s*['"`][^'"`]+['"`]/.test(beforeWindow + '\n' + window)
  ) {
    return {
      suppress: true,
      classifierId: 'SESSION_EXPIRY_SPREAD_CONFIG',
      exploitability: 'none',
    }
  }

  return null
}

export function inferSourceKind(code: string, line: number): SourceKind {
  const { window } = linesAround(code, line, 10, 5)
  if (/\bprocess\.env\b/.test(window)) return 'env_var'
  if (
    /\b(?:req\.(?:body|query|params)|request\.(?:args|form|query_params))\b/.test(
      window
    )
  ) {
    return 'untrusted_user_input'
  }
  if (/\btempfile\b|\bNamedTemporaryFile\b/.test(window)) return 'tempfile'
  if (/\b(?:google\.maps|step\.instructions|trustedHtml)\b/.test(window)) {
    return 'trusted_third_party'
  }
  return 'literal'
}

function cweNumber(cweId?: string): string {
  const m = (cweId || '').match(/CWE-(\d+)/i)
  return m ? m[1] : ''
}

export function inferSinkKind(cweId?: string, type?: string): SinkKind {
  const num = cweNumber(cweId)
  const t = (type || '').toLowerCase()
  if (num === '95' || num === '94' || t.includes('eval')) {
    return 'language_execution'
  }
  if (num === '22' || t.includes('path')) return 'filesystem'
  if (num === '918' || t.includes('ssrf')) return 'network_request'
  if (num === '79' || t.includes('xss')) return 'dom_html'
  if (num === '330' || num === '338' || t.includes('random')) {
    return 'randomness'
  }
  if (num === '1104' || t.includes('hallucinat')) {
    return 'dependency_import'
  }
  return 'unknown'
}
