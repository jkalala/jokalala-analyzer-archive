/**
 * Next.js / React checks the pattern rules miss:
 * - exported async functions in a top-level `"use server"` file that mutate
 *   data without an auth or session call (CWE-306)
 * - a component prop or function parameter used as `<a href>`, `router.push`,
 *   or `location.href` without an http(s) protocol check (CWE-79)
 */

export interface NextReactFinding {
  cweId: string
  line: number
  column: number
  type: string
  description: string
  recommendation: string
  severity: 'high'
  confidence: number
}

const MUTATION =
  /\b(?:db|prisma)\s*\.\s*\$?executeRaw(?:Unsafe)?\s*\(|\b(?:db|prisma)\s*\.\s*(?:[A-Za-z_$][\w$]*\s*\.\s*)?(?:create|createMany|update|updateMany|delete|deleteMany|upsert)\s*\(|\bfetch\s*\(|\bfs\s*\.\s*(?:promises\s*\.\s*)?(?:writeFile|appendFile|rm|unlink|mkdir|rmdir|rename|copyFile|cp|truncate|chmod|chown|symlink|link)(?:Sync)?\s*\(/

const AUTH_CALL =
  /\b(?:cookies|headers|auth|getServerSession|currentUser|verifySession)\s*\(/

const SKIP_NAMES = new Set([
  'string',
  'number',
  'boolean',
  'any',
  'unknown',
  'object',
  'void',
  'never',
  'null',
  'undefined',
  'Promise',
  'Record',
  'Array',
  'Readonly',
  'Partial',
  'Pick',
  'Omit',
  'as',
  'typeof',
  'extends',
  'keyof',
])

interface FnScope {
  line: number
  params: Set<string>
  body: string
  bodyIndex: number
}

export function findNextReactIssues(code: string): NextReactFinding[] {
  const source = blankComments(code)
  const findings: NextReactFinding[] = []
  if (hasTopLevelUseServer(source)) {
    findings.push(...findUnauthenticatedServerActions(source))
  }
  findings.push(...findDynamicHrefInjections(source))
  return findings
}

function hasTopLevelUseServer(code: string): boolean {
  for (const line of code.split('\n')) {
    const trimmed = line.trim()
    if (!trimmed) continue
    return /^(['"])use server\1;?$/.test(trimmed)
  }
  return false
}

function findUnauthenticatedServerActions(code: string): NextReactFinding[] {
  const findings: NextReactFinding[] = []
  const header = /\bexport\s+async\s+function\s+[A-Za-z_$][\w$]*\s*\(/g
  let match: RegExpExecArray | null
  while ((match = header.exec(code)) !== null) {
    if (isInString(code, match.index)) continue
    const scope = readFunctionAfterParen(code, match.index + match[0].length - 1)
    if (!scope) continue
    const scanned = blankStrings(scope.body)
    if (!MUTATION.test(scanned) || AUTH_CALL.test(scanned)) continue
    findings.push({
      cweId: 'CWE-306',
      line: lineAt(code, match.index),
      column: columnAt(code, match.index),
      type: 'missing_authentication',
      description:
        'Exported server action mutates data or calls the network without cookies(), auth(), or another session check, so the generated POST endpoint is public',
      recommendation:
        'Read the session (cookies(), headers(), auth(), getServerSession(), currentUser(), or verifySession()) and reject missing credentials before the mutation',
      severity: 'high',
      confidence: 0.84,
    })
    header.lastIndex = scope.bodyIndex + scope.body.length
  }
  return findings
}

function findDynamicHrefInjections(code: string): NextReactFinding[] {
  const findings: NextReactFinding[] = []
  const header =
    /\b(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+[A-Za-z_$][\w$]*\s*\(|\b(?:export\s+)?(?:const|let)\s+[A-Za-z_$][\w$]*\s*=\s*(?:async\s*)?(?:<[^>\n]*>\s*)?\(/g
  let match: RegExpExecArray | null
  while ((match = header.exec(code)) !== null) {
    if (isInString(code, match.index)) continue
    const paren = match.index + match[0].lastIndexOf('(')
    const scope = readFunctionAfterParen(code, paren)
    if (!scope) continue
    for (const sink of hrefSinks(scope)) {
      const name = untrustedUrlName(sink.expr, scope)
      if (!name) continue
      const at = scope.bodyIndex + sink.offset
      findings.push({
        cweId: 'CWE-79',
        line: lineAt(code, at),
        column: columnAt(code, at),
        type: 'javascript_uri',
        description: `Component prop or parameter \`${name}\` is used as a URL without an http(s) check, so a \`javascript:\` value runs when the link is opened`,
        recommendation:
          'Allow the URL only when its protocol is http: or https: (parse it with new URL and check protocol) before assigning href, router.push, or location.href',
        severity: 'high',
        confidence: 0.8,
      })
    }
    header.lastIndex = scope.bodyIndex + scope.body.length
  }
  return findings
}

interface UrlSink {
  expr: string
  offset: number
}

function hrefSinks(scope: FnScope): UrlSink[] {
  const body = scope.body
  const sinks: UrlSink[] = []
  const patterns = [
    /<a\b(?:[^>"']|"[^"]*"|'[^']*'|`[^`]*`)*?\bhref\s*=\s*\{([^{}]*)\}/g,
    /\b(?:router|navigation)\s*\.\s*(?:push|replace)\s*\(\s*([^)]*)\)/g,
    /\b(?:window\s*\.)?location\s*\.\s*href\s*=\s*([^;\n]+)/g,
  ]
  for (const pattern of patterns) {
    let match: RegExpExecArray | null
    while ((match = pattern.exec(body)) !== null) {
      if (isInString(body, match.index)) continue
      sinks.push({ expr: match[1] || '', offset: match.index })
    }
  }
  return sinks
}

function untrustedUrlName(expr: string, scope: FnScope): string | null {
  const text = expr.trim()
  if (!text || /^['"]/.test(text)) return null
  if (/^`\s*https?:\/\//.test(text) || /^`\s*\//.test(text)) return null
  const id = identifierOf(text)
  if (!id) return null
  const source = scope.params.has(id) ? id : aliasOf(id, scope)
  if (!source || hasProtocolGuard(scope.body, source) || hasProtocolGuard(scope.body, id))
    return null
  return source
}

function identifierOf(expr: string): string | null {
  const name = expr.match(/^[A-Za-z_$][\w$]*/)
  return name ? name[0] : null
}

function aliasOf(name: string, scope: FnScope): string | null {
  const re = new RegExp(
    `\\b(?:const|let|var)\\s+${name}\\s*=\\s*([A-Za-z_$][\\w$]*)\\b`
  )
  const assigned = scope.body.match(re)
  if (!assigned || !scope.params.has(assigned[1])) return null
  return assigned[1]
}

function hasProtocolGuard(body: string, name: string): boolean {
  const n = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const startsWithHttp = new RegExp(
    `\\b${n}\\b[\\s\\S]{0,180}?\\.startsWith\\s*\\(\\s*['"\`]https?:`,
    'i'
  )
  if (startsWithHttp.test(body)) return true
  // Reading `.protocol` is not a guard. The value has to be allowlisted
  // against http: or https: before the original URL is used as a sink.
  const allowlisted = new RegExp(
    `\\b${n}\\b[\\s\\S]{0,120}?\\.protocol\\b[\\s\\S]{0,50}?['"\`]https?:|` +
      `['"\`]https?:['"\`][\\s\\S]{0,50}?\\b${n}\\b[\\s\\S]{0,120}?\\.protocol\\b|` +
      `new\\s+URL\\s*\\(\\s*${n}\\b[\\s\\S]{0,80}?\\.protocol\\b[\\s\\S]{0,160}?['"\`]https?:|` +
      `['"\`]https?:['"\`][\\s\\S]{0,160}?new\\s+URL\\s*\\(\\s*${n}\\b[\\s\\S]{0,80}?\\.protocol\\b`,
    'i'
  )
  return allowlisted.test(body)
}

function readFunctionAfterParen(code: string, parenIndex: number): FnScope | null {
  const sigEnd = matchCloser(code, parenIndex, '(', ')')
  if (sigEnd < 0) return null
  const params = bindingsFromSignature(code.slice(parenIndex + 1, sigEnd))
  let i = sigEnd + 1
  let inReturn = false
  let typeBrace = 0
  let angle = 0
  let quote: string | null = null
  let prev = ''
  for (; i < code.length; i++) {
    const ch = code[i]
    if (quote) {
      if (ch === '\\') {
        i++
        continue
      }
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch
      continue
    }
    if (ch === '<' && code[i + 1] !== '=' && code[i + 1] !== '<') {
      angle++
      prev = '<'
      continue
    }
    if (ch === '>' && angle > 0 && code[i - 1] !== '=') {
      angle--
      prev = '>'
      continue
    }
    if (/\s/.test(ch)) continue
    if (ch === ':' && angle === 0 && typeBrace === 0) {
      inReturn = true
      prev = ':'
      continue
    }
    if (ch === '{' && angle === 0) {
      if (typeBrace > 0) {
        typeBrace++
        prev = '{'
        continue
      }
      if (inReturn && (prev === ':' || prev === '|' || prev === '&')) {
        typeBrace = 1
        prev = '{'
        continue
      }
      const bodyEnd = matchCloser(code, i, '{', '}')
      if (bodyEnd < 0) return null
      return {
        line: lineAt(code, parenIndex),
        params,
        body: code.slice(i + 1, bodyEnd),
        bodyIndex: i + 1,
      }
    }
    if (ch === '}' && angle === 0 && typeBrace > 0) {
      typeBrace--
      prev = '}'
      continue
    }
    prev = ch
  }
  return null
}

function bindingsFromSignature(signature: string): Set<string> {
  const names = new Set<string>()
  let token = ''
  let depth = 0
  let inType = false
  const flush = () => {
    const name = token.trim()
    token = ''
    if (/^[A-Za-z_$][\w$]*$/.test(name) && !SKIP_NAMES.has(name)) names.add(name)
  }
  for (let i = 0; i < signature.length; i++) {
    const ch = signature[i]
    if (ch === '{' || ch === '[' || ch === '(') {
      if (!inType) flush()
      depth++
      continue
    }
    if (ch === '}' || ch === ']' || ch === ')') {
      if (!inType) flush()
      depth = Math.max(0, depth - 1)
      continue
    }
    if (ch === ':') {
      flush()
      if (depth === 0) inType = true
      continue
    }
    if (ch === ',') {
      if (!inType) flush()
      if (depth === 0) inType = false
      continue
    }
    if (ch === '=' && depth === 0) {
      flush()
      inType = true
      continue
    }
    if (!inType && /[A-Za-z0-9_$]/.test(ch)) token += ch
    else if (!inType && token) flush()
  }
  flush()
  return names
}

function matchCloser(
  code: string,
  openIndex: number,
  open: string,
  close: string
): number {
  let depth = 0
  let quote: string | null = null
  for (let i = openIndex; i < code.length; i++) {
    const ch = code[i]
    if (quote) {
      if (ch === '\\') {
        i++
        continue
      }
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch
      continue
    }
    if (ch === open) depth++
    else if (ch === close && --depth === 0) return i
  }
  return -1
}

function blankComments(code: string): string {
  const noBlock = code.replace(/\/\*[\s\S]*?\*\//g, match =>
    match.replace(/[^\n]/g, ' ')
  )
  return noBlock
    .split('\n')
    .map(line => {
      let quote: string | null = null
      for (let i = 0; i < line.length; i++) {
        const ch = line[i]
        if (quote) {
          if (ch === '\\') {
            i++
            continue
          }
          if (ch === quote) quote = null
          continue
        }
        if (ch === '"' || ch === "'" || ch === '`') {
          quote = ch
          continue
        }
        if (ch === '/' && line[i + 1] === '/') return line.slice(0, i)
      }
      return line
    })
    .join('\n')
}

function blankStrings(code: string): string {
  return code.replace(
    /(['"`])(?:\\.|(?!\1)[\s\S])*?\1/g,
    match => match[0] + ' '.repeat(Math.max(0, match.length - 2)) + match[0]
  )
}

function isInString(code: string, index: number): boolean {
  let quote: string | null = null
  for (let i = 0; i < index; i++) {
    const ch = code[i]
    if (quote) {
      if (ch === '\\') {
        i++
        continue
      }
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch
  }
  return quote !== null
}

function lineAt(code: string, index: number): number {
  let line = 1
  for (let i = 0; i < index && i < code.length; i++) if (code[i] === '\n') line++
  return line
}

function columnAt(code: string, index: number): number {
  const nl = code.lastIndexOf('\n', index - 1)
  return index - nl
}
