/**
 * P1 safe-twin suppressions for JS/TS/Python/Java Top CWEs.
 *
 * Structural / lookback heuristics that kill known false positives:
 * - Parameterized SQL ($N / ? / %s + bind args)
 * - DOMPurify (or named sanitizer) → innerHTML
 * - Allowlisted command execution / safe subprocess list argv
 * - Validated path + path.join before read
 * - shlex.quote before os.system
 * - Java PreparedStatement / HtmlEscape / canonical path
 */

import {
  isJavaConstantSinkInput,
  isJavaHtmlEscaped,
  isJavaLdapEscaped,
  isJavaPreparedStatementSafe,
  isJavaSpringDataQuerySafe,
  isJavaValidatedPath,
} from './java-cwe-checks'
import { isJavaNioPathGuarded } from './java-sink-guards'
import {
  isJavaBoundParamQuery,
  isJavaNonHtmlResponse,
} from './java-injection-guards'
import {
  analyzeJavaServletFlow,
  type ServletFlowResult,
} from './java-servlet-flow'
import {
  cweIs,
  findUnsignedTypedArrayUnderflow,
  isJsFamily,
  lineHasChildProcessSink,
  lineIsNonCommandExec,
} from './js-precision-guards'
import {
  isEnvConfiguredOutboundRequest,
  OUTBOUND_HTTP_SINK,
} from './ssrf-patterns'

export type SafeTwinReason =
  | 'constant_on_all_paths'
  | 'parameterized_sql'
  | 'html_sanitizer'
  | 'command_allowlist'
  | 'validated_path'
  | 'env_secret'
  | 'url_allowlist'
  | 'diagnostic_log'
  | 'ldap_escape'
  | 'csrf_protected'
  | 'validated_body'
  | 'not_applicable'

export interface SafeTwinDecision {
  suppress: boolean
  reason?: SafeTwinReason
  confidence: number
}

export function linesAround(
  code: string,
  line1Based: number,
  before = 12,
  after = 0
) {
  const lines = (code || '').split(/\r?\n/)
  const idx = Math.max(0, line1Based - 1)
  const start = Math.max(0, idx - before)
  const end = Math.min(lines.length, idx + 1 + after)
  return {
    lines,
    line: lines[idx] || '',
    window: lines.slice(start, end).join('\n'),
    beforeWindow: lines.slice(start, idx).join('\n'),
  }
}

/** True when path.join uses only __dirname/process.cwd + string literals. */
export function isStaticPathJoinLiteral(
  code: string,
  issueLine: number
): boolean {
  const { window } = linesAround(code, issueLine, 5, 2)
  for (const m of window.matchAll(
    /path\.join\s*\(\s*(?:__dirname|process\.cwd\s*\(\s*\))\s*,([^)]+)\)/g
  )) {
    const args = (m[1] || '')
      .split(',')
      .map(s => s.trim())
      .filter(Boolean)
    if (args.length > 0 && args.every(a => /^['"`][^'"`]*['"`]$/.test(a))) {
      return true
    }
  }
  return false
}

/** Known auto-parameterizing SQL tagged-template clients (Neon, postgres.js, Prisma …). */
const SAFE_SQL_TAG_RE =
  /\b(?:sql|neon|postgres|sql\.query|(?:\w+\.)?\$queryRaw)(?:\s*\.\s*query)?(?:<[^>]+>)?\s*`/

/** True when a DB query call uses placeholders + bound parameters. */
export function isParameterizedSqlCall(line: string): boolean {
  const trimmed = line.trim()
  // Neon / postgres.js / Vercel Postgres / Drizzle / Kysely: tag`…${x}…`
  if (SAFE_SQL_TAG_RE.test(trimmed)) {
    return true
  }
  if (
    /\b(?:db\.)?(?:execute|insert|update|delete|select)\s*\(\s*(?:sql|neon|postgres)(?:<[^>]+>)?\s*`/.test(
      trimmed
    )
  ) {
    return true
  }
  if (
    /\.(?:query|execute|executeQuery|raw)\s*\(\s*(['"`])[\s\S]*?\1\s*,\s*[\[(]/.test(
      trimmed
    ) ||
    /\.(?:query|execute|executeQuery|raw)\s*\(\s*(['"`])[\s\S]*?\$\d+[\s\S]*?\1\s*,/.test(
      trimmed
    ) ||
    /\.?\bexecute\s*\(\s*(['"])(?:[^'"\\]|\\.)*?(?:%s|\?|(?:\{\d+\}))(?:[^'"\\]|\\.)*\1\s*,\s*[\[(]/.test(
      trimmed
    )
  ) {
    return true
  }
  // Multi-line style: query(sql, [params]) where sql is a prior const with $1
  if (/\.(?:query|execute)\s*\(\s*[A-Za-z_$][\w$]*\s*,\s*\[/.test(trimmed)) {
    return true
  }
  if (
    /\$\d+/.test(trimmed) &&
    /\.(?:query|execute)\s*\(/.test(trimmed) &&
    /,\s*[\[(]/.test(trimmed)
  ) {
    return true
  }
  if (
    (/\?(?![?=])/.test(trimmed) || /%s/.test(trimmed)) &&
    /(?:\.\s*execute|(?:^|[^\w.])execute)\s*\(/.test(trimmed) &&
    /,\s*[\[(]/.test(trimmed) &&
    !/\s*%\s*\(/.test(trimmed)
  ) {
    return true
  }
  return false
}

/**
 * client.query(text, params) where text may interpolate allowlisted column/order
 * fragments but values go through $N / ? in a separate params array.
 */
export function isSafeColumnFragmentQuery(
  code: string,
  issueLine: number
): boolean {
  const { window } = linesAround(code, issueLine, 30, 6)
  // `client.query(text, params)` with the parameters in a variable is searched
  // over the same window as the inline-array forms: the finding is usually
  // reported on the line that builds the SQL, not on the call line.
  const sink =
    /\.(?:query|execute)\s*\(\s*[A-Za-z_$][\w$]*\s*,\s*[\[(]/.test(window) ||
    /\.(?:query|execute)\s*\(\s*`[\s\S]*?`\s*,\s*[\[(]/.test(window) ||
    /\.(?:query|execute)\s*\(\s*[A-Za-z_$][\w$]*\s*,\s*[A-Za-z_$][\w$]*/.test(
      window
    )
  if (!sink) return false
  if (!/\$\d+|\?(?![?=])/.test(window)) return false

  // Any ${…} must be identifier-position (ORDER/GROUP BY / allowlisted column)
  // or gated by an allowlist / undefined check.
  const templates = [...window.matchAll(/`([^`\\]*(?:\\.[^`\\]*)*)`/g)]
  for (const t of templates) {
    const body = t[1] || ''
    if (!/\$\{/.test(body)) continue
    const withoutIdPos = body
      .replace(/(?:ORDER|GROUP)\s+BY\s+\$\{[^}]+\}(?:\s+(?:ASC|DESC))?/gi, '')
      .replace(/\$\d+/g, '')
    if (!/\$\{/.test(withoutIdPos)) continue
    if (
      !/(?:allowlist|whitelist|ALLOWED_|SORT_FIELDS|safeColumns|SAFE_COLUMNS|\.includes\s*\()/i.test(
        window
      ) &&
      !/if\s*\(\s*[A-Za-z_$][\w$]*\s*(?:!==?|===?)\s*(?:undefined|null)/.test(
        window
      )
    ) {
      return false
    }
  }
  return true
}

/**
 * Same-origin relative fetch / axios — not SSRF (no scheme / host control).
 * Matches fetch('/api/...'), fetch(`/api/${id}`), axios.get('/api/...').
 */
export function isRelativeSameOriginFetch(line: string): boolean {
  // Protocol-relative //host is NOT safe
  if (/fetch\s*\(\s*['"`]\/\//.test(line)) return false
  if (
    /(?:fetch|axios\.(?:get|post|put|patch|delete)|\$\.(?:get|post))\s*\(\s*['"`]\/(?!\/)/.test(
      line
    )
  ) {
    return true
  }
  // Variable holding a relative template built on the same line
  if (/(?:fetch|axios\.(?:get|post))\s*\(\s*`\/(?!\/)[^`]*`/.test(line)) {
    return true
  }
  return false
}

/** Prose / email / recommendation text — not an SQL sink. */
export function isNonSqlProseContext(line: string): boolean {
  const t = line.trim()
  // Explicit SQL sinks keep findings
  if (/\.(?:query|execute|executeQuery|raw)\s*\(/.test(t)) return false
  if (SAFE_SQL_TAG_RE.test(t)) return false
  if (/\b(?:mysql_query|mysqli_query|pg_query|cursor\.execute)\s*\(/.test(t)) {
    return false
  }
  // Email / HTML / markdown / recommendation strings
  if (
    /\b(?:text|html|subject|body|message|recommendation|description|hint|title)\s*[:=]/.test(
      t
    )
  ) {
    return true
  }
  if (
    /(?:Visit our|unsubscribe|preferences|Hello |Account Request|Update to version)/i.test(
      t
    )
  ) {
    return true
  }
  // Documentation / example corpora
  if (
    /\b(?:secureCode|vulnerableCode|example|badExample|goodExample)\s*[:=]/.test(
      t
    )
  ) {
    return true
  }
  if (
    /^\s*(?:\/\/|\/\*|\*)/.test(t) &&
    /\b(?:SELECT|UPDATE|example)\b/i.test(t)
  ) {
    return true
  }
  return false
}

/** True when sink line is concat/template interpolation of untrusted shape. */
export function isDangerousSqlArgShape(line: string): boolean {
  // Neon / postgres.js / Drizzle / Kysely tagged templates auto-bind.
  if (SAFE_SQL_TAG_RE.test(line)) {
    return false
  }
  if (
    /\+\s*(?:req\.|request\.|userId|id|search|term|input|user_id)/i.test(line)
  ) {
    return true
  }
  if (
    /`[^`]*\$\{[^}]+\}[^`]*`/.test(line) &&
    /\.(?:query|execute)/.test(line)
  ) {
    return true
  }
  if (
    /['"`][^'"`]*['"`]\s*\+/.test(line) &&
    /(?:\.(?:query|execute)|(?:^|[^\w.])execute)\s*\(/.test(line)
  ) {
    return true
  }
  if (
    /(?:\.(?:query|execute)|(?:^|[^\w.])execute)\s*\(\s*f['"]/.test(line) ||
    (/execute\s*\(\s*['"][^'"]*%s[^'"]*['"]\s*%\s*/.test(line) &&
      !/,\s*[\[(]/.test(line))
  ) {
    return true
  }
  return false
}

/**
 * Look back for `const x = DOMPurify.sanitize(...)` then `innerHTML = x`.
 */
export function isHtmlSanitizedAssignment(
  code: string,
  issueLine: number,
  extraCode?: string
): boolean {
  const { line, beforeWindow } = linesAround(code, issueLine, 20)
  if (!/\.innerHTML\s*=/.test(line) && !/dangerouslySetInnerHTML/.test(line)) {
    return false
  }

  if (/DOMPurify\.sanitize|escapeHtml|sanitizeHtml/.test(line)) {
    return true
  }

  const rhsMatch = line.match(
    /(?:\.innerHTML\s*=\s*|dangerouslySetInnerHTML\s*:\s*\{\s*__html\s*:\s*)([A-Za-z_$][\w$]*)/
  )
  if (!rhsMatch) return false
  const ident = rhsMatch[1]

  const assignRe = new RegExp(
    `(?:const|let|var)\\s+${ident}\\s*=\\s*(?:DOMPurify\\.sanitize|escapeHtml|sanitizeHtml)\\s*\\(`
  )
  if (assignRe.test(beforeWindow)) return true

  // P2/P2c: ident = foo(...) where foo returns DOMPurify.sanitize(...)
  // (local or exported from a relative import dependency corpus)
  const callAssign = beforeWindow.match(
    new RegExp(
      `(?:const|let|var)\\s+${ident}\\s*=\\s*([A-Za-z_$][\\w$]*)\\s*\\(`
    )
  )
  if (callAssign) {
    const fn = callAssign[1]
    const search = extraCode ? `${code}\n${extraCode}` : code
    const fnSanitize = new RegExp(
      `(?:export\\s+)?(?:async\\s+)?function\\s+${fn}\\s*\\([^)]*\\)\\s*\\{[\\s\\S]{0,800}?return\\s+(?:DOMPurify\\.sanitize|escapeHtml|sanitizeHtml)\\s*\\(`
    )
    if (fnSanitize.test(search)) return true
    const cjsSanitize = new RegExp(
      `(?:exports|module\\.exports)\\.${fn}\\s*=\\s*(?:async\\s+)?function[\\s\\S]{0,800}?return\\s+(?:DOMPurify\\.sanitize|escapeHtml|sanitizeHtml)\\s*\\(`
    )
    if (cjsSanitize.test(search)) return true
    // arrow: const foo = (...) => DOMPurify.sanitize(
    const arrowSanitize = new RegExp(
      `(?:export\\s+)?(?:const|let|var|function)\\s+${fn}\\s*=\\s*(?:async\\s*)?\\([^)]*\\)\\s*=>\\s*(?:DOMPurify\\.sanitize|escapeHtml|sanitizeHtml)\\s*\\(`
    )
    if (arrowSanitize.test(search)) return true
  }

  return false
}

const OPTION_INJECT_BIN =
  /^(?:find|tar|gtar|git|rsync|curl|wget|ssh|scp|sftp|python|python3|perl|ruby|php|node|npm|npx|pip|pip3|java|mysql|psql|sqlite3|openssl|unzip|zip|7z|7za|ffmpeg|busybox)$/i

/**
 * `subprocess.run(["find", target, ...])` is not safe merely because the shell
 * is off: `find`, `tar`, and `git` read a non-literal argument as an option.
 * `subprocess.run(["echo", name])` stays a safe list.
 */
export function optionInjectingArgv(text: string): boolean {
  const m = text.match(
    /subprocess\.(?:run|call|Popen)\s*\(\s*\[([\s\S]*?)\]/
  )
  if (!m) return false
  const parts = m[1].split(',')
  const bin = (parts[0] || '').trim().match(/^['"]([^'"]+)['"]$/)
  if (!bin || !OPTION_INJECT_BIN.test(bin[1])) return false
  return parts.slice(1).some(part => {
    const t = part.trim()
    return t.length > 0 && !/^['"][^'"]*['"]$/.test(t)
  })
}

/** Python/JS safe subprocess: list argv and no shell=True. */
export function isSafeSubprocessCall(line: string): boolean {
  if (!/subprocess\.(?:run|call|Popen)\s*\(/.test(line)) return false
  if (/shell\s*=\s*True/.test(line)) return false
  if (optionInjectingArgv(line)) return false
  return /subprocess\.(?:run|call|Popen)\s*\(\s*\[/.test(line)
}

/**
 * Node child_process safe twin: command + array argv passed separately
 * (execFile/spawn), no shell:true. Array-style args to a non-shell
 * executable are never parsed by a shell, so string concatenation in the
 * command name cannot inject additional commands.
 */
export function isSafeSpawnCall(line: string): boolean {
  if (!/\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(/.test(line)) {
    return false
  }
  if (/shell\s*:\s*true/.test(line)) return false
  return /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*[^,()]+,\s*\[/.test(
    line
  )
}

/** Python: shlex.quote applied before os.system / shell invocation. */
export function isShlexQuotedCommand(code: string, issueLine: number): boolean {
  const { line, beforeWindow } = linesAround(code, issueLine, 20)
  if (!/os\.system\s*\(|subprocess\.(?:run|call|Popen)\s*\(/.test(line)) {
    return false
  }
  if (/shlex\.quote\s*\(/.test(line)) return true
  const argMatch = line.match(
    /(?:os\.system|subprocess\.(?:run|call|Popen))\s*\(\s*([A-Za-z_][\w]*)/
  )
  if (!argMatch) return false
  const v = argMatch[1]
  return new RegExp(
    `${v}\\s*=\\s*shlex\\.quote\\s*\\(|shlex\\.quote\\s*\\([^)]*\\)`
  ).test(beforeWindow)
}

/**
 * Allowlisted exec: previous lines contain includes on the same cmd var.
 */
export function isAllowlistedCommandExec(
  code: string,
  issueLine: number
): boolean {
  const { line, beforeWindow } = linesAround(code, issueLine, 25)
  if (!/\b(?:exec|execSync|spawn|spawnSync)\s*\(/.test(line)) {
    return false
  }
  // A single constant string. A template literal only counts when it has no
  // `${...}` interpolation: `exec(`ping ${host}`)` is built from input.
  if (
    /exec(?:Sync)?\s*\(\s*(?:'[^'\n]+'|"[^"\n]+"|`[^`$\n]+`)\s*\)/.test(line)
  ) {
    return true
  }

  const argMatch = line.match(
    /\b(?:exec|execSync|spawn|spawnSync)\s*\(\s*([A-Za-z_$][\w$]*)/
  )
  if (!argMatch) return false
  const cmdVar = argMatch[1]

  const allowRe = new RegExp(
    `(?:allowed\\w*|allowlist|whitelist|safeCommands)\\s*\\.\\s*includes\\s*\\(\\s*${cmdVar}\\s*\\)|` +
      `${cmdVar}\\s*(?:===|==)\\s*['"\`]|` +
      `includes\\s*\\(\\s*${cmdVar}\\s*\\)`
  )
  return allowRe.test(beforeWindow)
}

/**
 * Path access is only a safe twin when a real traversal guard is present.
 * Bare path.join / path.resolve / missing-file HTTP status checks do NOT sanitize.
 */
export function isValidatedPathAccess(
  code: string,
  issueLine: number
): boolean {
  const { window } = linesAround(code, issueLine, 25, 10)
  const hasRead =
    /\b(?:readFile|readFileSync|createReadStream|writeFile|sendFile)\s*\(/.test(
      window
    )
  if (!hasRead) return false

  // Strip directory components before join/read
  if (/path\.basename\s*\(/.test(window)) return true

  // Canonicalize then enforce base-directory containment
  if (
    /(?:path\.(?:resolve|normalize)|realpath(?:Sync)?)\s*\(/.test(window) &&
    /\.startsWith\s*\(/.test(window)
  ) {
    return true
  }

  // Strict filename allowlist + explicit reject (not a bare missing-file 400)
  const hasAllowlistTest =
    /\/\^[^/\n]+\$\/\.test\s*\(\s*\w+\s*\)/.test(window) ||
    new RegExp(
      String.raw`(?:allowed\w*|allowlist|whitelist|SAFE_NAME)\s*\.test\s*\(\s*\w+\s*\)`
    ).test(window)
  const hasPathReject =
    /Invalid filename|Invalid path|path traversal|not allowed|throw new Error/.test(
      window
    )
  return Boolean(hasAllowlistTest && hasPathReject)
}

/**
 * Env-configured or static-base outbound fetch — not SSRF when user taint
 * does not reach host/scheme (see ssrf-patterns / ssrf-triage).
 */
export function isEnvOrBackendConfiguredFetch(
  code: string,
  issueLine: number
): boolean {
  const { window } = linesAround(code, issueLine, 25, 12)
  if (!OUTBOUND_HTTP_SINK.test(window)) return false
  return isEnvConfiguredOutboundRequest(window)
}

/**
 * SSRF / open-redirect safe twins: URL or path checked with startsWith
 * against an allowlist (or relative-path guard) before fetch/redirect.
 */
export function isAllowlistedUrlOrRedirect(
  code: string,
  issueLine: number
): boolean {
  // Look both above and below: findings may anchor on the source assignment
  // (req.query.url) while the allowlist guard and sink appear on later lines.
  const { window, beforeWindow } = linesAround(code, issueLine, 20, 12)
  const sink =
    /\b(?:fetch|axios\.(?:get|post)|res\.redirect|redirect)\s*\(/.test(
      window
    ) || /https?\.(?:get|request)\s*\(/.test(window)
  if (!sink) return false

  // Relative-path open-redirect guard: next.startsWith('/')
  if (/\.startsWith\s*\(\s*['"`]\/['"`]\s*\)/.test(window)) {
    return true
  }

  // Allowlist / whitelist Set or array + startsWith / includes check
  const hasAllowlistDecl =
    /(?:allowed|allowlist|whitelist|ALLOWED|SAFE_HOSTS)\b/.test(window) ||
    /new\s+Set\s*\(/.test(window)
  const hasPrefixOrHostCheck =
    /\.startsWith\s*\(/.test(window) ||
    /\.includes\s*\(/.test(window) ||
    /\.has\s*\(/.test(window) ||
    /some\s*\(\s*\w+\s*=>\s*\w+\.startsWith/.test(window)
  // Require evidence the sink is after a guard in the same window
  return (
    hasAllowlistDecl &&
    hasPrefixOrHostCheck &&
    (beforeWindow.length > 0 || /\bif\s*\(/.test(window))
  )
}

function isInterpolatedSqlText(text: string): boolean {
  return (
    /(?:^|[^\w])f(?:'''|"""|['"])/.test(text) &&
    /\{[^}\n]+\}/.test(text) &&
    /\b(?:SELECT|INSERT|UPDATE|DELETE|ORDER\s+BY)\b/i.test(text)
  )
}

/**
 * True when this line's SQL is an f-string (or a variable assigned from one).
 * A `?` placeholder in the same statement does not make `ORDER BY {col}` safe.
 */
export function sqlArgIsInterpolated(
  code: string,
  issueLine: number
): boolean {
  const { line, beforeWindow } = linesAround(code, issueLine, 6, 0)
  if (isInterpolatedSqlText(line)) return true
  const m = line.match(
    /(?:\.(?:query|execute|executemany)|(?:^|[^\w.])(?:execute|executemany))\s*\(\s*([A-Za-z_]\w*)/
  )
  if (!m) return false
  const name = m[1]
  const assigned = new RegExp(`\\b${name}\\s*=\\s*[^\\n]+`).exec(beforeWindow)
  return !!assigned && isInterpolatedSqlText(assigned[0])
}

/**
 * Parameterized query snippet window (safe twin / access-control noise).
 */
export function isSafeParameterizedSqlSnippet(
  code: string,
  issueLine: number
): boolean {
  const { window, line } = linesAround(code, issueLine, 12, 8)
  if (SAFE_SQL_TAG_RE.test(line) || SAFE_SQL_TAG_RE.test(window)) {
    return true
  }
  if (isSafeColumnFragmentQuery(code, issueLine)) {
    return true
  }
  if (isJavaSpringDataQuerySafe(code, issueLine)) {
    return true
  }
  if (!/(?:\.(?:query|execute)|(?:^|[^\w.])execute)\s*\(/.test(window)) {
    // Java PreparedStatement window
    if (
      /prepareStatement\s*\(/.test(window) &&
      /\.set(?:String|Int|Long|Object)\s*\(/.test(window)
    ) {
      return true
    }
    return false
  }
  if (isDangerousSqlArgShape(window)) return false
  // `%s` is a bind placeholder for Python DB-API, but inside Java's
  // String.format / .formatted it is plain string interpolation (injectable).
  const javaFormatsString = /String\s*\.\s*format\s*\(|\.formatted\s*\(/.test(
    window
  )
  return (
    (/\$\d+/.test(window) ||
      /\?(?![?=])/.test(window) ||
      (!javaFormatsString && /%s/.test(window))) &&
    /,\s*[\[(]/.test(window) &&
    !/\s*%\s*\(/.test(window)
  )
}

/** Diagnostic server logging — OAuth error params, catch blocks, webhook metadata (not log forging). */
export function isDiagnosticConsoleLog(line: string): boolean {
  const t = line.trim()
  if (!/\bconsole\.(?:log|info|warn|error|debug)\s*\(/.test(t)) {
    return false
  }
  if (
    /\breq\.(?:body|query|params)\b/.test(t) ||
    /searchParams\.get\s*\(/.test(t) ||
    /\$\{req\b/.test(t) ||
    /\$\{body\b/.test(t) ||
    /\$\{params\b/.test(t) ||
    /\$\{query\b/.test(t)
  ) {
    return false
  }
  const lower = t.toLowerCase()
  return (
    /oauth|webhook|\[github|\[google|\[agent |callback error|login failed|error stopping|error deleting/i.test(
      lower
    ) ||
    /rbac role|role assigned|role updated|assigning \w+|no rbac role/i.test(
      lower
    ) ||
    /console\.(?:log|info)\s*\(\s*[`'"][^`'"]*\$\{(?:existingUser|user)\.(?:id|role)/.test(
      t
    ) ||
    /console\.(?:error|warn)\s*\(\s*['"`][^'"`]*['"`]\s*,\s*(?:error|err)\b/.test(
      t
    )
  )
}

/**
 * NextAuth/Auth.js ships default CSRF protection (SameSite cookies + CSRF
 * token) for its own routes; NestJS route guards (`@UseGuards`) or an
 * explicit `@Public()` marker document that auth/CSRF is handled at the
 * framework layer rather than missing.
 */
export function isFrameworkCsrfProtected(
  code: string,
  issueLine: number
): boolean {
  if (/\bnext-auth\b|\bNextAuth\s*\(/.test(code)) {
    return true
  }
  const { window } = linesAround(code, issueLine, 15, 2)
  return /@UseGuards\s*\(|@Public\s*\(\s*\)/.test(window)
}

/**
 * Mongo/Mongoose query object built from a Zod/Joi-validated body — typed
 * fields can't smuggle `$where`/operator-injection payloads.
 */
export function isValidatedNoSqlQuery(
  code: string,
  issueLine: number
): boolean {
  const { line, beforeWindow } = linesAround(code, issueLine, 20)
  if (
    !/\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany)\s*\(/.test(
      line
    )
  ) {
    return false
  }
  if (/\.(?:parse|safeParse|validate)\s*\(/.test(line)) {
    return true
  }
  const rhsMatch = line.match(
    /\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany)\s*\(\s*\{?\s*([A-Za-z_$][\w$]*)/
  )
  if (!rhsMatch) return false
  const ident = rhsMatch[1]
  const assignRe = new RegExp(
    `(?:const|let|var)\\s+${ident}\\s*=\\s*[A-Za-z_$][\\w$]*\\s*\\.\\s*(?:parse|safeParse|validate)\\s*\\(`
  )
  return assignRe.test(beforeWindow)
}

/**
 * Does `cwe` ("CWE-789") name exactly CWE number `n`? A plain substring test
 * confuses ids that merely contain another id's digits (CWE-789 contains 78
 * and 89, CWE-690 contains 90), which silently applies the wrong family's
 * suppression logic.
 */
export const isCwe = (cwe: string, n: string): boolean =>
  new RegExp(`(?<![0-9])${n}(?![0-9])`).test(cwe)

/**
 * Decide whether a finding on a given line should be suppressed as a safe twin.
 */
const SERVLET_AUTH_CWES = [22, 78, 79, 80, 81, 83, 89, 90, 501, 614, 643]
let servletCache: { code: string; res: ServletFlowResult } | null = null

function servletFlowRefutes(code: string, cwe: string, line: number): boolean {
  const n = Number(/(\d+)/.exec(cwe)?.[1] ?? 0)
  if (!SERVLET_AUTH_CWES.includes(n)) return false
  if (!servletCache || servletCache.code !== code) {
    let res: ServletFlowResult = { findings: [], analysed: [], safe: new Map() }
    try {
      res = analyzeJavaServletFlow(code)
    } catch {
      /* an analysis failure must never hide a finding */
    }
    servletCache = { code, res }
  }
  const { res } = servletCache
  if (!res.analysed.some(([a, b]) => line >= a && line <= b)) return false
  const family = n === 80 || n === 81 || n === 83 ? 79 : n
  return !res.findings.some(f => {
    const k = Number(/(\d+)/.exec(f.cweId)?.[1] ?? 0)
    return k === n || k === family
  })
}

export function shouldSuppressSafeTwin(opts: {
  code: string
  line: number
  cweId?: string
  type?: string
  matchedText?: string
  language?: string
  /** Cross-file dependency sources (P2c) */
  extraCode?: string
}): SafeTwinDecision {
  const cwe = (opts.cweId || '').toUpperCase()
  const type = (opts.type || '').toLowerCase()
  const { line: lineText } = linesAround(opts.code, opts.line, 0)

  // JS/TS: rules written as raw regexes match things that only look like the
  // sink. RegExp#exec is not child_process.exec, and Number arithmetic cannot
  // underflow; only a write into an unsigned typed array wraps.
  if (isJsFamily(opts.language)) {
    if (cweIs(cwe, '78') && /\b(?:exec|execSync)\s*\(/.test(lineText)) {
      // Suppress only on POSITIVE evidence that this is not a command (a
      // RegExp#exec, a locally defined exec). An unrecognised receiver, such
      // as an injected or aliased child_process, stays reported.
      if (
        lineIsNonCommandExec(opts.code, opts.line) &&
        !lineHasChildProcessSink(opts.code, opts.line)
      ) {
        return { suppress: true, reason: 'not_applicable', confidence: 0.92 }
      }
    }
    if (cweIs(cwe, '191')) {
      const real = findUnsignedTypedArrayUnderflow(opts.code).some(
        f => f.line === opts.line
      )
      if (!real) {
        return { suppress: true, reason: 'not_applicable', confidence: 0.92 }
      }
    }
  }

  const isLogInjection =
    isCwe(cwe, '117') ||
    isCwe(cwe, '20') ||
    type.includes('log_injection') ||
    type.includes('log injection')
  if (isLogInjection && isDiagnosticConsoleLog(lineText)) {
    return { suppress: true, reason: 'diagnostic_log', confidence: 0.93 }
  }

  // CWE-95: ML framework .eval() inference mode — not language eval()
  const isCodeInjection =
    isCwe(cwe, '95') ||
    isCwe(cwe, '94') ||
    type.includes('eval') ||
    type.includes('code_injection') ||
    /\b(?:eval|exec)\s*\(/.test(lineText)
  if (isCodeInjection) {
    if (
      /\b(?:self\.)?(?:model|net|network|module)\.eval\s*\(\s*\)/.test(
        lineText
      ) ||
      /\b(?:self\.)?(?:model|net|network|module)\.eval\s*\(\s*\)/.test(
        linesAround(opts.code, opts.line, 5, 2).window
      )
    ) {
      return { suppress: true, reason: 'command_allowlist', confidence: 0.96 }
    }
    if (/\bast\.literal_eval\b/.test(lineText)) {
      return { suppress: true, reason: 'command_allowlist', confidence: 0.95 }
    }
  }

  // CWE-330: UI/mock Math.random — not cryptographic weakness
  if (
    (isCwe(cwe, '330') || isCwe(cwe, '338') || /random/i.test(type)) &&
    /\bMath\.random\s*\(\s*\)/.test(lineText)
  ) {
    const { window } = linesAround(opts.code, opts.line, 6, 4)
    if (
      /\b(?:mock|ChartStyle|layout|animation|shimmer|placeholder|simulation)\b/i.test(
        window
      )
    ) {
      return { suppress: true, reason: 'diagnostic_log', confidence: 0.9 }
    }
  }

  // CWE-22: path.join(__dirname, 'static/...') literals
  if (
    (isCwe(cwe, '22') || type.includes('path')) &&
    (isStaticPathJoinLiteral(opts.code, opts.line) ||
      /path\.join\s*\(\s*__dirname\s*,\s*['"`]/.test(lineText))
  ) {
    return { suppress: true, reason: 'validated_path', confidence: 0.94 }
  }

  const isSql =
    isCwe(cwe, '89') ||
    type.includes('sql') ||
    /\.(?:query|execute)\s*\(/.test(lineText) ||
    /(?:^|[^\w.])execute\s*\(/.test(lineText)
  // `cursor.execute(ordered_sql, (v,))` is not safe just because a `?` sits in
  // the string: the identifier may be an f-string (`ORDER BY {order_col}`).
  const interpolatedSql = sqlArgIsInterpolated(opts.code, opts.line)
  if (isSql && !interpolatedSql) {
    if (isNonSqlProseContext(lineText)) {
      return { suppress: true, reason: 'parameterized_sql', confidence: 0.9 }
    }
    if (isParameterizedSqlCall(lineText) && !isDangerousSqlArgShape(lineText)) {
      return { suppress: true, reason: 'parameterized_sql', confidence: 0.95 }
    }
    // Multi-line: const query = '...$1'; await db.query(query, [id])
    if (isSafeParameterizedSqlSnippet(opts.code, opts.line)) {
      return { suppress: true, reason: 'parameterized_sql', confidence: 0.9 }
    }
  }

  if (
    (type.includes('access') ||
      type.includes('authorization') ||
      isCwe(cwe, '284') ||
      isCwe(cwe, '862')) &&
    isSafeParameterizedSqlSnippet(opts.code, opts.line)
  ) {
    return { suppress: true, reason: 'parameterized_sql', confidence: 0.9 }
  }

  if (
    !interpolatedSql &&
    isSafeParameterizedSqlSnippet(opts.code, opts.line)
  ) {
    return { suppress: true, reason: 'parameterized_sql', confidence: 0.85 }
  }

  const isXss =
    isCwe(cwe, '79') || type.includes('xss') || /\.innerHTML\s*=/.test(lineText)
  if (
    isXss &&
    isHtmlSanitizedAssignment(opts.code, opts.line, opts.extraCode)
  ) {
    return { suppress: true, reason: 'html_sanitizer', confidence: 0.92 }
  }

  const isCmd =
    isCwe(cwe, '78') ||
    type.includes('command') ||
    /\bexec(?:Sync)?\s*\(/.test(lineText) ||
    /os\.system\s*\(/.test(lineText) ||
    /subprocess\.(?:run|call|Popen)\s*\(/.test(lineText)
  if (isCmd) {
    if (isAllowlistedCommandExec(opts.code, opts.line)) {
      return { suppress: true, reason: 'command_allowlist', confidence: 0.9 }
    }
    const cmdWindow = linesAround(opts.code, opts.line, 1, 12).window
    if (!optionInjectingArgv(cmdWindow) && isSafeSubprocessCall(lineText)) {
      return { suppress: true, reason: 'command_allowlist', confidence: 0.92 }
    }
    if (isSafeSpawnCall(lineText)) {
      return { suppress: true, reason: 'command_allowlist', confidence: 0.93 }
    }
    if (isShlexQuotedCommand(opts.code, opts.line)) {
      return { suppress: true, reason: 'command_allowlist', confidence: 0.9 }
    }
  }

  const isCsrf = isCwe(cwe, '352') || type.includes('csrf')
  if (isCsrf && isFrameworkCsrfProtected(opts.code, opts.line)) {
    return { suppress: true, reason: 'csrf_protected', confidence: 0.85 }
  }

  const isNoSql =
    isCwe(cwe, '943') || type.includes('nosql') || type.includes('no_sql')
  if (isNoSql && isValidatedNoSqlQuery(opts.code, opts.line)) {
    return { suppress: true, reason: 'validated_body', confidence: 0.88 }
  }

  const isPath =
    isCwe(cwe, '22') || type.includes('path') || type.includes('traversal')
  if (isPath && isValidatedPathAccess(opts.code, opts.line)) {
    return { suppress: true, reason: 'validated_path', confidence: 0.88 }
  }

  const isSsrfOrRedirect =
    isCwe(cwe, '918') ||
    isCwe(cwe, '601') ||
    type.includes('ssrf') ||
    type.includes('redirect') ||
    type.includes('open redirect')
  if (isSsrfOrRedirect) {
    if (isRelativeSameOriginFetch(lineText)) {
      return { suppress: true, reason: 'url_allowlist', confidence: 0.95 }
    }
    if (isEnvOrBackendConfiguredFetch(opts.code, opts.line)) {
      return { suppress: true, reason: 'url_allowlist', confidence: 0.93 }
    }
    if (isAllowlistedUrlOrRedirect(opts.code, opts.line)) {
      return { suppress: true, reason: 'url_allowlist', confidence: 0.9 }
    }
  }

  // Servlet flow pass: inside a servlet entry method it fully interpreted, a
  // finding it did not confirm is a constant-forced safe twin (the value was
  // overwritten with a literal on every path to the sink).
  if (
    (opts.language === 'java' ||
      /HttpServletRe(?:quest|sponse)/.test(opts.code)) &&
    servletFlowRefutes(opts.code, cwe, opts.line)
  ) {
    return { suppress: true, reason: 'constant_on_all_paths', confidence: 0.95 }
  }

  // Java-specific safe twins (PreparedStatement / HtmlEscape / canonical path /
  // LDAP escape / Juliet goodG2B hardcoded source)
  if (
    opts.language === 'java' ||
    /\bprepareStatement\b|\bgetParameter\b|\bgetWriter\b|\.search\s*\(/.test(
      opts.code
    )
  ) {
    if (
      (isCwe(cwe, '89') || type.includes('sql')) &&
      (isJavaPreparedStatementSafe(opts.code, opts.line) ||
        isJavaSpringDataQuerySafe(opts.code, opts.line) ||
        // Literal prefix + helper(params), values bound via setParameter after.
        isJavaBoundParamQuery(opts.code, opts.line))
    ) {
      return { suppress: true, reason: 'parameterized_sql', confidence: 0.93 }
    }
    // A JSON / text/plain / XML response body is not interpreted as HTML.
    if (
      (isCwe(cwe, '79') || type.includes('xss')) &&
      isJavaNonHtmlResponse(opts.code, opts.line)
    ) {
      return { suppress: true, reason: 'not_applicable', confidence: 0.85 }
    }
    if (
      (isCwe(cwe, '89') ||
        isCwe(cwe, '78') ||
        isCwe(cwe, '79') ||
        cwe === 'CWE-90' ||
        isCwe(cwe, '22') ||
        isCwe(cwe, '601') ||
        isCwe(cwe, '643') ||
        isCwe(cwe, '113') ||
        isCwe(cwe, '134') ||
        type.includes('sql') ||
        type.includes('command') ||
        type.includes('xss') ||
        type.includes('ldap') ||
        type.includes('path') ||
        type.includes('traversal') ||
        type.includes('redirect') ||
        type.includes('xpath')) &&
      isJavaConstantSinkInput(opts.code, opts.line)
    ) {
      return { suppress: true, reason: 'parameterized_sql', confidence: 0.9 }
    }
    // NIO: `Path p = base.resolve(x).normalize(); if (!p.startsWith(base)) throw
    // ...;` before the use. Variable-specific, dominating, and the failing
    // branch must leave; a bare `startsWith` somewhere in a window is not one.
    if (
      (isCwe(cwe, '22') ||
        type.includes('path') ||
        type.includes('traversal')) &&
      isJavaNioPathGuarded(opts.code, opts.line)
    ) {
      return { suppress: true, reason: 'validated_path', confidence: 0.92 }
    }
    if (
      (isCwe(cwe, '79') || type.includes('xss')) &&
      isJavaHtmlEscaped(opts.code, opts.line)
    ) {
      return { suppress: true, reason: 'html_sanitizer', confidence: 0.9 }
    }
    if (
      (isCwe(cwe, '22') ||
        type.includes('path') ||
        type.includes('traversal')) &&
      isJavaValidatedPath(opts.code, opts.line)
    ) {
      return { suppress: true, reason: 'validated_path', confidence: 0.9 }
    }
    if (
      (cwe === 'CWE-90' || type.includes('ldap')) &&
      isJavaLdapEscaped(opts.code, opts.line)
    ) {
      return { suppress: true, reason: 'ldap_escape', confidence: 0.9 }
    }
    // Juliet goodB2G XPath: StringEscapeUtils.escapeXml before evaluate
    if (
      (isCwe(cwe, '643') || type.includes('xpath')) &&
      /StringEscapeUtils\.escapeXml|escapeXml\s*\(/.test(
        linesAround(opts.code, opts.line, 12, 2).window
      )
    ) {
      return { suppress: true, reason: 'html_sanitizer', confidence: 0.9 }
    }
  }

  // P2b: sink uses parameter fed only via DOMPurify.sanitize at call sites
  if (
    (isCwe(cwe, '79') ||
      type.includes('xss') ||
      /\.innerHTML\s*=/.test(lineText)) &&
    isParamFedOnlyBySanitizer(opts.code, opts.line)
  ) {
    return { suppress: true, reason: 'html_sanitizer', confidence: 0.88 }
  }

  return { suppress: false, confidence: 0 }
}

/**
 * True when innerHTML assigns a param and every local call feeds sanitize(...).
 */
export function isParamFedOnlyBySanitizer(
  code: string,
  issueLine: number
): boolean {
  const { line } = linesAround(code, issueLine, 0)
  const rhs = line.match(/\.innerHTML\s*=\s*([A-Za-z_$][\w$]*)/)
  if (!rhs) return false
  const param = rhs[1]

  // Function that declares this param (nearest declaration above the sink)
  const before = code.split(/\r?\n/).slice(0, issueLine).join('\n')
  const decl = [
    ...before.matchAll(/function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{/g),
  ].pop()
  if (!decl) return false
  const fn = decl[1]
  const params = decl[2]
  if (!new RegExp(`\\b${param}\\b`).test(params)) return false

  // All calls: fn( DOMPurify.sanitize(...) )
  const callRe = new RegExp(`\\b${fn}\\s*\\(([^;\\n]*)\\)`, 'g')
  let calls = 0
  let sanitizedCalls = 0
  let m: RegExpExecArray | null
  while ((m = callRe.exec(code)) !== null) {
    const prefix = code.slice(Math.max(0, m.index - 12), m.index)
    if (/function\s+$/.test(prefix)) continue
    calls++
    const arg = m[1] || ''
    if (/DOMPurify\.sanitize|escapeHtml|sanitizeHtml\s*\(/.test(arg)) {
      sanitizedCalls++
    }
  }
  return calls > 0 && calls === sanitizedCalls
}
