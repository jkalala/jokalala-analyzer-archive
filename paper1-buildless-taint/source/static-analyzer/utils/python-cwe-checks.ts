/**
 * Python CWE helpers (P1b) — structural + optional tree-sitter AST walk.
 *
 * Detects dangerous vs safe shapes for CWE-89 / CWE-78 without depending on
 * the JS-centric regex packs alone.
 */

import type { ASTNode } from '../types'
import { parsePythonToASTNode } from './python-ast-adapter'
import { getPythonFlow, type PythonProject } from './python-flow'

export interface PythonCweFinding {
  cweId: string
  line: number
  column: number
  type: string
  description: string
  recommendation: string
  /** Defaults to 'critical' / 0.85 in the engine when omitted (legacy AST checks). */
  severity?: 'critical' | 'high' | 'medium' | 'low'
  confidence?: number
  /** Produced by the flow pass (a source->sink path was followed), i.e. data-flow evidence. */
  flow?: boolean
}

// ---------------------------------------------------------------------------
// Function-scope-aware checks (text based; no tree-sitter dependency).
// These need "is this call in a security context?" which a single regex in the
// rule pack cannot express without firing on every dice roll / UI cookie.
// ---------------------------------------------------------------------------

/** Words that make a function a security context for PRNG use. */
const SECURITY_CONTEXT_RE =
  /cookie|session|token|secret|passw(?:or)?d|passwd|\botp\b|\bsalt\w*|csrf|remember|credential|signature|captcha|api_?key|secret_?key|private_?key|auth(?:enticat|oriz|_)\w*|\bauth\b|\bnonce\b/i

const WEAK_PRNG_FUNCS =
  'getrandbits|randbytes|random|randint|randrange|choice|choices|sample|shuffle|uniform|gauss|normalvariate|triangular|betavariate|expovariate|gammavariate|lognormvariate|vonmisesvariate|paretovariate|weibullvariate'

interface PyScope {
  /** 0-based inclusive start line, exclusive end line. */
  start: number
  end: number
}

function indentOf(line: string): number {
  return line.match(/^\s*/)![0].replace(/\t/g, '    ').length
}

function stripPyComment(line: string): string {
  // Good enough for scope heuristics: drop `# ...` not inside a quote.
  let quote: string | null = null
  for (let i = 0; i < line.length; i++) {
    const c = line[i]
    if (quote) {
      if (c === '\\') i++
      else if (c === quote) quote = null
    } else if (c === '"' || c === "'") quote = c
    else if (c === '#') return line.slice(0, i)
  }
  return line
}

function pythonDefScopes(lines: string[]): PyScope[] {
  const scopes: PyScope[] = []
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^(\s*)(?:async\s+)?def\s+\w+\s*\(/)
    if (!m) continue
    const indent = indentOf(lines[i])
    let end = i + 1
    for (; end < lines.length; end++) {
      if (!lines[end].trim()) continue
      if (indentOf(lines[end]) <= indent) break
    }
    scopes.push({ start: i, end })
  }
  return scopes
}

/** Innermost `def` containing `line`, else the whole file. */
function scopeFor(scopes: PyScope[], line: number, total: number): PyScope {
  let best: PyScope | null = null
  for (const s of scopes) {
    if (line >= s.start && line < s.end) {
      if (!best || s.end - s.start < best.end - best.start) best = s
    }
  }
  return best ?? { start: 0, end: total }
}

/** Text of a balanced `(...)` call starting at the `(` at `open`. String aware. */
function balancedCallText(code: string, open: number): string {
  let depth = 0
  let quote: string | null = null
  for (let i = open; i < code.length; i++) {
    const c = code[i]
    if (quote) {
      if (c === '\\') i++
      else if (c === quote) quote = null
      continue
    }
    if (c === '"' || c === "'") quote = c
    else if (c === '(') depth++
    else if (c === ')') {
      depth--
      if (depth === 0) return code.slice(open, i + 1)
    }
  }
  return code.slice(open, open + 400)
}

function lineOfOffset(code: string, offset: number): number {
  let n = 1
  for (let i = 0; i < offset && i < code.length; i++) if (code[i] === '\n') n++
  return n
}

/**
 * CWE-338: `random.*` (not SystemRandom/secrets) whose value is used in a
 * security context — either the call line itself mentions a security word, or
 * the variable it is assigned to later appears on a line that does.
 */
export function findPythonWeakPrngIssues(code: string): PythonCweFinding[] {
  const lines = code.split('\n')
  const scopes = pythonDefScopes(lines)
  const out: PythonCweFinding[] = []

  // Names imported directly: `from random import randint, choice`
  const imported = new Set<string>()
  for (const m of code.matchAll(/^\s*from\s+random\s+import\s+([^\n#]+)/gm)) {
    for (const part of m[1].replace(/[()]/g, '').split(',')) {
      const name = part
        .trim()
        .split(/\s+as\s+/)
        .pop()!
        .trim()
      if (
        new RegExp(`^(?:${WEAK_PRNG_FUNCS})$`).test(
          part.trim().split(/\s+as\s+/)[0]
        )
      )
        imported.add(name)
    }
  }
  const callRe = new RegExp(
    `\\brandom\\.(?:${WEAK_PRNG_FUNCS})\\s*\\(` +
      (imported.size
        ? `|(?<![\\w.])(?:${[...imported].join('|')})\\s*\\(`
        : ''),
    'g'
  )

  for (let i = 0; i < lines.length; i++) {
    const line = stripPyComment(lines[i])
    callRe.lastIndex = 0
    const m = callRe.exec(line)
    if (!m) continue
    const scope = scopeFor(scopes, i, lines.length)
    const scopeLines = lines.slice(scope.start, scope.end).map(stripPyComment)

    let inSecurityContext = SECURITY_CONTEXT_RE.test(line)
    if (!inSecurityContext) {
      const assign = line.match(/^\s*(\w+)\s*(?::[^=]+)?=\s*(?!=)/)
      if (assign) {
        const v = new RegExp(`\\b${assign[1]}\\b`)
        for (let j = i + 1; j < scopeLines.length + scope.start; j++) {
          const l = scopeLines[j - scope.start]
          if (v.test(l) && SECURITY_CONTEXT_RE.test(l)) {
            inSecurityContext = true
            break
          }
        }
      }
    }
    if (!inSecurityContext) continue

    out.push({
      cweId: 'CWE-338',
      line: i + 1,
      column: m.index,
      type: 'weak_random',
      description:
        'The random module is not cryptographically secure; its output is predictable and must not be used for tokens, cookies, session ids or other secrets',
      recommendation:
        'Use the secrets module (secrets.token_urlsafe, secrets.token_hex, secrets.randbelow) or random.SystemRandom',
      severity: 'high',
      confidence: 0.75,
    })
  }
  return out
}

/**
 * CWE-614: `set_cookie(...)` without `secure=True` (and `SESSION_COOKIE_SECURE
 * = False`-style settings). A non-literal `secure=<expr>` is not flagged since
 * it may well evaluate to True; cookie deletions (max_age/expires = 0) are skipped.
 */
export function findPythonInsecureCookieIssues(
  code: string
): PythonCweFinding[] {
  const out: PythonCweFinding[] = []
  const lines = code.split('\n')

  for (const m of code.matchAll(/\.set_cookie\s*(?=\()/g)) {
    const start = m.index! + m[0].length
    const call = balancedCallText(code, start)
    const lineNo = lineOfOffset(code, m.index!)
    if (/^\s*#/.test(lines[lineNo - 1] || '')) continue
    if (/\b(?:max_age|expires)\s*=\s*0\b/.test(call)) continue
    const secure = call.match(/\bsecure\s*=\s*([^,)\n]+)/)
    if (secure && !/^\s*False\s*$/.test(secure[1])) continue
    out.push({
      cweId: 'CWE-614',
      line: lineNo,
      column: m.index! - code.lastIndexOf('\n', m.index!) - 1,
      type: 'insecure_cookie',
      description:
        'Cookie is set without the Secure attribute, so it can be sent over plain HTTP and intercepted',
      recommendation:
        'Pass secure=True (and httponly=True, samesite="Lax") to set_cookie',
      severity: 'medium',
      confidence: 0.8,
    })
  }

  for (let i = 0; i < lines.length; i++) {
    if (
      /^\s*(?:SESSION|CSRF|LANGUAGE)_COOKIE_SECURE\s*=\s*False\b/.test(lines[i])
    ) {
      out.push({
        cweId: 'CWE-614',
        line: i + 1,
        column: 0,
        type: 'insecure_cookie',
        description:
          'Framework cookie is configured without the Secure attribute',
        recommendation: 'Set the *_COOKIE_SECURE setting to True in production',
        severity: 'medium',
        confidence: 0.8,
      })
    }
  }
  return out
}

/**
 * Hard-coded secrets assigned through a subscript or attribute: `app.config['SECRET_KEY'] = 'x'`,
 * `app.secret_key = 'x'`. The generic rule-engine pattern only sees `NAME = 'x'`, and the entropy
 * detector ignores short/low-entropy values, but a literal session-signing key is a hard-coded
 * credential however weak it looks.
 */
export function findPythonHardcodedSecretIssues(
  code: string
): PythonCweFinding[] {
  const out: PythonCweFinding[] = []
  const NAME =
    '(?:SECRET(?:_KEY)?|JWT_SECRET(?:_KEY)?|SIGNING_KEY|ENCRYPTION_KEY|HMAC_KEY|API_KEY|AUTH_TOKEN|PASSWORD|PASSWD)'
  const subscript = new RegExp(
    '\\[\\s*[\'"](?:\\w*_)?' +
      NAME +
      '[\'"]\\s*\\]\\s*=\\s*([\'"])([^\'"\\n]+)\\1\\s*$',
    'i'
  )
  const attr = new RegExp(
    '\\.(?:secret_key|\\w*_?(?:secret|password|api_key|signing_key))\\s*=\\s*([\'"])([^\'"\\n]+)\\1\\s*$',
    'i'
  )
  const lines = code.split('\n')
  for (let i = 0; i < lines.length; i++) {
    const text = stripPyComment(lines[i]).replace(/\r$/, '')
    if (/^\s*#/.test(text)) continue
    if (!subscript.test(text) && !attr.test(text)) continue
    out.push({
      cweId: 'CWE-798',
      line: i + 1,
      column: 0,
      type: 'hardcoded_secret',
      description:
        'A secret (signing key / password / API key) is hard-coded in source, so anyone with the code can forge sessions or tokens',
      recommendation:
        'Load the secret from the environment or a secret manager (os.environ["SECRET_KEY"]) and rotate the committed value',
      severity: 'high',
      confidence: 0.8,
    })
  }
  return out
}

/**
 * API-misuse shapes the pattern rules miss: HMAC compared with ==, a host
 * suffix allow-list in front of urlopen, ElementTree aliases, a check outside
 * a lock, a mutable default, and an open() that is never closed.
 */
export function findPythonApiMisuseIssues(code: string): PythonCweFinding[] {
  const findings: PythonCweFinding[] = []
  const lines = code.split('\n')
  const aliases = elementTreeAliases(code)
  const scopes = pythonDefScopes(lines)
  const covered = new Set<string>()

  for (const scope of scopes) {
    const body = lines.slice(scope.start, scope.end)
    const push = (
      indexInBody: number,
      finding: Omit<PythonCweFinding, 'line' | 'column'>
    ) => {
      const line = scope.start + indexInBody + 1
      const key = `${line}:${finding.cweId}`
      if (covered.has(key)) return
      covered.add(key)
      findings.push({ ...finding, line, column: 0 })
    }

    const timing = hmacComparedWithEquality(body)
    if (timing !== null) {
      push(timing, {
        cweId: 'CWE-208',
        type: 'timing_attack',
        description:
          'HMAC or digest compared with ==, which leaks the match through timing. Use hmac.compare_digest()',
        recommendation:
          'Compare digests with hmac.compare_digest(expected, provided)',
        severity: 'high',
        confidence: 0.86,
      })
    }

    const ssrf = weakHostAllowlistBeforeUrlopen(body)
    if (ssrf !== null) {
      push(ssrf, {
        cweId: 'CWE-918',
        type: 'ssrf',
        description:
          'Outbound request is allowed by a host prefix or suffix check, which userinfo (@) and lookalike DNS names bypass',
        recommendation:
          'Allow a host only when parsed.hostname equals an allow-list entry or ends with a suffix that starts with a dot',
        severity: 'high',
        confidence: 0.84,
      })
    }

    const toctou = checkOutsideLock(body)
    if (toctou !== null) {
      push(toctou, {
        cweId: 'CWE-367',
        type: 'toctou',
        description:
          'Shared state is read outside the lock and written inside it, so concurrent callers can pass the check on a stale value',
        recommendation:
          'Read, check, and update the shared value inside the same lock',
        severity: 'high',
        confidence: 0.8,
      })
    }

    for (const index of elementTreeSinks(body, aliases)) {
      push(index, {
        cweId: 'CWE-611',
        type: 'xxe',
        description:
          'XML parsed with the standard ElementTree, which resolves external entities on untrusted input',
        recommendation:
          'Reject document types, or parse untrusted XML with defusedxml',
        severity: 'high',
        confidence: 0.82,
      })
      push(index, {
        cweId: 'CWE-776',
        type: 'xml_bomb',
        description:
          'XML parsed with the standard ElementTree, which expands entities and can exhaust memory on untrusted input',
        recommendation:
          'Parse untrusted XML with defusedxml, which refuses entity expansion',
        severity: 'high',
        confidence: 0.82,
      })
    }

    for (const index of unclosedOpens(body)) {
      push(index, {
        cweId: 'CWE-772',
        type: 'resource_leak',
        description:
          'File opened and never closed on this path, including when a later statement raises',
        recommendation: 'Open the file with a with statement',
        severity: 'medium',
        confidence: 0.78,
      })
    }

    const mutable = mutableDefaultArg(body)
    if (mutable !== null) {
      push(mutable, {
        cweId: 'CWE-665',
        type: 'mutable_default',
        description:
          'Mutable default argument is shared across calls, so one caller can see another caller\'s appended state',
        recommendation: 'Default the argument to None and create a new list or dict inside the function',
        severity: 'medium',
        confidence: 0.9,
      })
    }

    const confused = intCheckAllowsBool(body)
    if (confused !== null) {
      push(confused, {
        cweId: 'CWE-843',
        type: 'type_confusion',
        description:
          'isinstance(..., int) is true for bool, so True passes a privilege or level check',
        recommendation:
          'Reject bool explicitly (isinstance(value, int) and not isinstance(value, bool))',
        severity: 'medium',
        confidence: 0.74,
      })
    }
  }

  return findings
}

function elementTreeAliases(code: string): Set<string> {
  const names = new Set<string>()
  for (const match of code.matchAll(
    /import\s+xml\.etree\.ElementTree(?:\s+as\s+([A-Za-z_]\w*))?/g
  )) {
    if (match[1]) names.add(match[1])
  }
  for (const match of code.matchAll(
    /from\s+xml\.etree\s+import\s+ElementTree(?:\s+as\s+([A-Za-z_]\w*))?/g
  )) {
    names.add(match[1] || 'ElementTree')
  }
  for (const match of code.matchAll(
    /from\s+xml\.etree\.ElementTree\s+import\s+([^\n#]+)/g
  )) {
    for (const part of match[1].split(',')) {
      const alias = part.trim().match(/^(?:fromstring|parse)(?:\s+as\s+([A-Za-z_]\w*))?$/)
      if (alias) names.add(alias[1] || part.trim().split(/\s+as\s+/)[0])
    }
  }
  return names
}

function hmacComparedWithEquality(body: string[]): number | null {
  const text = body.map(stripPyComment).join('\n')
  if (!/hmac\.(?:new|HMAC)\s*\(|hashlib\.\w+\s*\(|\.hexdigest\s*\(|\.digest\s*\(/.test(text))
    return null
  if (/compare_digest\s*\(/.test(text)) return null
  for (let i = 0; i < body.length; i++) {
    const line = stripPyComment(body[i])
    const cmp = line.match(
      /(?:return\s+)?([A-Za-z_]\w*)\s*(?:==|!=)\s*([A-Za-z_]\w*)/
    )
    if (!cmp) continue
    if (/sig|digest|hmac|token|expected|provided|secret|hash/i.test(cmp[1] + cmp[2])) {
      return i
    }
  }
  return null
}

function weakHostAllowlistBeforeUrlopen(body: string[]): number | null {
  const text = body.map(stripPyComment).join('\n')
  const checks = [
    ...text.matchAll(
      /\.(netloc|hostname)\s*\.\s*(endswith|startswith)\s*\(\s*([^)]*)\)/g
    ),
  ]
  if (checks.length === 0) return null
  // hostname.endswith(".example.com") stops at a DNS label, and userinfo is
  // not part of hostname. netloc still includes userinfo, and a suffix with
  // no leading dot also matches a lookalike such as notexample.com.
  const bounded = checks.every(([, receiver, method, argument]) => {
    const literal = String(argument)
      .trim()
      .match(/^(['"])(\.[^'"]*)\1\s*,?\s*$/)
    return receiver === 'hostname' && method === 'endswith' && literal !== null
  })
  if (bounded) return null
  if (!/urlopen\s*\(|urllib\.request\.Request\s*\(/.test(text)) return null
  for (let i = 0; i < body.length; i++) {
    if (/urlopen\s*\(/.test(stripPyComment(body[i]))) return i
  }
  for (let i = 0; i < body.length; i++) {
    if (/urllib\.request\.Request\s*\(/.test(stripPyComment(body[i]))) return i
  }
  return null
}

function elementTreeSinks(body: string[], aliases: Set<string>): number[] {
  if (aliases.size === 0) return []
  const escape = (name: string) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const bare = [...aliases].filter(name => name === 'fromstring' || name === 'parse')
  const qualified = [...aliases].filter(name => name !== 'fromstring' && name !== 'parse')
  const parts: string[] = []
  if (qualified.length > 0) {
    parts.push(`(?:${qualified.map(escape).join('|')})\\.(?:fromstring|parse)`)
  }
  if (bare.length > 0) {
    parts.push(`(?:${bare.map(escape).join('|')})`)
  }
  if (parts.length === 0) return []
  const call = new RegExp(`\\b(?:${parts.join('|')})\\s*\\(\\s*([^)]*)`)
  const hits: number[] = []
  for (let i = 0; i < body.length; i++) {
    const line = stripPyComment(body[i])
    const match = line.match(call)
    if (!match) continue
    if (/^\s*['"]/.test(match[1] || '')) continue
    hits.push(i)
  }
  return hits
}

function checkOutsideLock(body: string[]): number | null {
  for (let i = 0; i < body.length; i++) {
    const header = stripPyComment(body[i])
    const withMatch = header.match(/^\s*with\s+(.+):/)
    if (!withMatch || !/lock/i.test(withMatch[1])) continue
    const withIndent = indentOf(body[i])
    const written: string[] = []
    for (let j = i + 1; j < body.length; j++) {
      if (body[j].trim() && indentOf(body[j]) <= withIndent) break
      const assign = stripPyComment(body[j]).match(
        /([A-Za-z_]\w*)(?:\s*\[[^\]]*\])+\s*=(?!=)/
      )
      if (assign) written.push(assign[1])
    }
    for (const name of written) {
      const read = new RegExp(`\\b${name}\\s*\\[`)
      for (let k = 0; k < i; k++) {
        if (read.test(stripPyComment(body[k]))) return k
      }
    }
  }
  return null
}

function unclosedOpens(body: string[]): number[] {
  const hits: number[] = []
  const text = body.map(stripPyComment).join('\n')
  for (let i = 0; i < body.length; i++) {
    const line = stripPyComment(body[i])
    if (/\bwith\s+open\s*\(/.test(line)) continue
    const opened = line.match(/\b([A-Za-z_]\w*)\s*=\s*open\s*\(/)
    if (!opened) continue
    const name = opened[1]
    const closer = new RegExp(`\\b${name}\\s*\\.\\s*close\\s*\\(`)
    if (closer.test(text)) continue
    const managed = new RegExp(`\\b(?:async\\s+)?with\\b[^:\\n]*\\b${name}\\b`)
    if (managed.test(text)) continue
    hits.push(i)
  }
  return hits
}

function mutableDefaultArg(body: string[]): number | null {
  const signature = signatureText(body)
  if (/=\s*(?:\[\]|\{\}|list\(\)|dict\(\)|set\(\))/.test(signature)) return 0
  return null
}

/** True or False can satisfy this comparison when Python treats them as 1 and 0. */
function comparisonAdmitsBool(operator: string, value: number): boolean {
  return [0, 1].some(candidate => {
    switch (operator) {
      case '>':
        return candidate > value
      case '>=':
        return candidate >= value
      case '<':
        return candidate < value
      case '<=':
        return candidate <= value
      case '==':
        return candidate === value
      case '!=':
        return candidate !== value
      default:
        return false
    }
  })
}

function intCheckAllowsBool(body: string[]): number | null {
  const text = body.map(stripPyComment).join('\n')
  for (let i = 0; i < body.length; i++) {
    const line = stripPyComment(body[i])
    const checked = line.match(/isinstance\s*\(\s*(.+?)\s*,\s*int\s*\)/i)
    if (!checked) continue
    const subject = checked[1].trim()
    if (!/(?:access|role|level|priv|admin|permission)/i.test(subject)) continue
    const comparisons = [...line.matchAll(/(>=|>)\s*(-?\d+(?:\.\d+)?)/g)]
    if (!comparisons.some(match => comparisonAdmitsBool(match[1], Number(match[2])))) {
      continue
    }
    const rejected = new RegExp(
      `not\\s+isinstance\\s*\\(\\s*${subject.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*,\\s*bool\\s*\\)`,
      'i'
    )
    if (rejected.test(text)) continue
    return i
  }
  return null
}

/** def-line through the closing parenthesis of its parameter list. */
function signatureText(body: string[]): string {
  let depth = 0
  let started = false
  let buf = ''
  for (const raw of body) {
    const line = stripPyComment(raw)
    buf += `${line}\n`
    for (const c of line) {
      if (c === '(') {
        depth++
        started = true
      } else if (c === ')') {
        depth--
        if (started && depth === 0) return buf
      }
    }
  }
  return buf
}

function walk(node: ASTNode, visit: (n: ASTNode) => void): void {
  visit(node)
  const body = node.body
  if (Array.isArray(body)) {
    for (const child of body) walk(child, visit)
  }
  if (node.init && typeof node.init === 'object') {
    walk(node.init as ASTNode, visit)
  }
  if (Array.isArray(node.arguments)) {
    for (const arg of node.arguments) {
      if (arg && typeof arg === 'object') walk(arg as ASTNode, visit)
    }
  }
  const expressions = (node as { expressions?: ASTNode[] }).expressions
  if (Array.isArray(expressions)) {
    for (const e of expressions) walk(e, visit)
  }
}

function calleeName(node: ASTNode): string {
  const callee = node.callee as { name?: string; value?: string } | undefined
  return String(callee?.name || callee?.value || node.value || '')
}

function argText(arg: ASTNode | undefined): string {
  if (!arg) return ''
  return String(arg.value || (arg as { name?: string }).name || '')
}

function isStringConcatOrFString(text: string): boolean {
  return (
    /\+/.test(text) ||
    /^f['"]/.test(text.trim()) ||
    /%\s*(?:\(|[A-Za-z_])/.test(text)
  )
}

function isParameterizedExecuteCall(node: ASTNode): boolean {
  const args = (node.arguments || []) as ASTNode[]
  if (args.length < 2) return false
  const sql = argText(args[0])
  const bind = argText(args[1])
  const hasPlaceholder = /%s|\?|\$\d+|\{0\}/.test(sql)
  const hasBind = /^\s*[\[(]/.test(bind) || args[1]?.type === 'Literal'
  // Prefer: second arg looks like tuple/list
  return hasPlaceholder && (hasBind || args.length >= 2)
}

/**
 * Scan Python AST for Top CWE shapes (high-confidence sinks only).
 */
export async function findPythonCweIssues(
  code: string
): Promise<PythonCweFinding[]> {
  let ast: ASTNode
  try {
    ast = await parsePythonToASTNode(code)
  } catch {
    return []
  }

  const findings: PythonCweFinding[] = []

  walk(ast, node => {
    if (node.type !== 'CallExpression') return
    const name = calleeName(node)
    const line = node.loc?.start.line || 1
    const column = node.loc?.start.column || 0
    const full = String(node.value || '')

    // CWE-89: execute / cursor.execute with concat / f-string
    if (/\.execute$|^execute$/.test(name) || /\.execute\s*\(/.test(full)) {
      if (isParameterizedExecuteCall(node)) {
        return
      }
      const first = argText((node.arguments || [])[0] as ASTNode)
      if (isStringConcatOrFString(first) || isStringConcatOrFString(full)) {
        findings.push({
          cweId: 'CWE-89',
          line,
          column,
          type: 'sql_injection',
          description:
            'SQL query built via string concatenation or formatting (Python)',
          recommendation:
            'Use parameterized queries: cursor.execute("...%s...", (value,))',
        })
      }
    }

    // CWE-78: os.system / subprocess with shell string
    if (
      name === 'os.system' ||
      /\bos\.system\b/.test(full) ||
      /subprocess\.(?:run|call|Popen)/.test(name) ||
      /subprocess\.(?:run|call|Popen)/.test(full)
    ) {
      if (/subprocess\.(?:run|call|Popen)\s*\(\s*\[/.test(full)) {
        if (!/shell\s*=\s*True/.test(full)) return
      }
      const first = argText((node.arguments || [])[0] as ASTNode)
      if (
        isStringConcatOrFString(first) ||
        isStringConcatOrFString(full) ||
        /shell\s*=\s*True/.test(full)
      ) {
        findings.push({
          cweId: 'CWE-78',
          line,
          column,
          type: 'command_injection',
          description:
            'OS command built from dynamic string or shell=True (Python)',
          recommendation:
            'Prefer subprocess.run([...], shell=False) and shlex.quote when needed',
        })
      }
    }
  })

  return findings
}

/** Taint-backed findings for sinks the name-based TaintAnalyzer lacks (see python-flow.ts). */
export function findPythonFlowIssues(
  code: string,
  project?: PythonProject | null
): PythonCweFinding[] {
  return getPythonFlow(code, project).findings
}
