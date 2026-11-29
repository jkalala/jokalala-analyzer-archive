/**
 * Guards that keep the Java injection / XSS checks from flagging code that
 * cannot carry attacker data. Each narrows a SINK or an OPERAND; none touches
 * the list of taint sources, so Juliet / OWASP Benchmark recall is unaffected
 * (their sources are `getParameter`, `readLine`, `ResultSet.getString`, ... and
 * their sinks are `response.getWriter().println(...)` / `executeQuery(...)`).
 *
 * Found by blind triage of Apache Roller (benchmarks/realapp/INJECTION_PRECISION.md):
 *   A  SQL text inside a string literal matched as a tainted identifier
 *   B  literal-prefix + helper-built JPQL whose values are bound afterwards
 *   C  print/println/write on something that is not an HTTP response
 *   D  response is JSON / text/plain / XML, not HTML
 *   E  operands are constants, i18n values or author-set tag attributes
 *   F  escape functions the sanitizer list did not know
 *
 * No imports from java-cwe-checks.ts (it imports this module).
 */

// ---------------------------------------------------------------------------
// Small text helpers
// ---------------------------------------------------------------------------

const STRING_LITERAL_RE =
  /"""[\s\S]*?"""|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/g

/** Replace the contents of every string / char literal with `""`. */
export function stripStringLiterals(text: string): string {
  return text.replace(STRING_LITERAL_RE, '""')
}

/** Split on top-level `sep` (outside parens, brackets, braces and literals). */
function splitTopLevel(text: string, sep: string): string[] {
  const parts: string[] = []
  let depth = 0
  let cur = ''
  let quote = ''
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!
    if (quote) {
      cur += c
      if (c === '\\') {
        cur += text[++i] ?? ''
      } else if (c === quote) {
        quote = ''
      }
      continue
    }
    if (c === '"' || c === "'") {
      quote = c
      cur += c
    } else if (c === '(' || c === '[' || c === '{') {
      depth++
      cur += c
    } else if (c === ')' || c === ']' || c === '}') {
      depth--
      cur += c
    } else if (c === sep && depth === 0) {
      parts.push(cur)
      cur = ''
    } else {
      cur += c
    }
  }
  if (cur.trim()) parts.push(cur)
  return parts
}

/** Statement (up to the first top-level `;`) that contains source offset `index`. */
export function javaStatementAt(code: string, index: number): string {
  let start = index
  for (let i = index - 1, n = 0; i >= 0 && n < 800; i--, n++) {
    const c = code[i]
    if (c === ';' || c === '{' || c === '}') {
      start = i + 1
      break
    }
    start = i
  }
  let depth = 0
  let quote = ''
  let end = index
  const limit = Math.min(code.length, index + 1500)
  for (; end < limit; end++) {
    const c = code[end]!
    if (quote) {
      if (c === '\\') end++
      else if (c === quote) quote = ''
      continue
    }
    if (c === '"' || c === "'") quote = c
    else if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') depth--
    else if (c === ';' && depth <= 0) break
  }
  return code.slice(start, end)
}

function offsetOfLine(code: string, line: number): number {
  let at = 0
  for (let i = 1; i < line; i++) {
    const nl = code.indexOf('\n', at)
    if (nl === -1) break
    at = nl + 1
  }
  return at
}

// ---------------------------------------------------------------------------
// D: response content type
// ---------------------------------------------------------------------------

const NON_HTML_TYPE_RE =
  /^(?:application\/(?:json|[\w.+-]*\+json|x-ndjson|xml|[\w.+-]*\+xml|octet-stream|javascript|pdf|zip)|text\/(?:plain|xml|csv|json|javascript))\b/i

const NON_HTML_CONSTANT_RE =
  /\b(?:MediaType|ContentType)\s*\.\s*(?:APPLICATION_JSON(?:_VALUE|_UTF8)?|APPLICATION_XML(?:_VALUE)?|TEXT_PLAIN(?:_VALUE)?|TEXT_XML(?:_VALUE)?|APPLICATION_OCTET_STREAM(?:_VALUE)?)\b/

/**
 * True when the response being written at `line` was given a non-HTML content
 * type earlier in the same method (or by a `@Produces` / `produces =` on it),
 * so the browser will not interpret the body as HTML. Unknown or `text/html`
 * stays reportable; a content type set by a helper elsewhere is not seen.
 */
export function isJavaNonHtmlResponse(code: string, line: number): boolean {
  const lines = code.split(/\r?\n/)
  const idx = Math.min(Math.max(0, line - 1), lines.length - 1)
  // A method declaration line (modifiers optional), not a statement or control
  // keyword: `void b(HttpServletResponse r) {`, `protected void doGet(...,`.
  const SIGNATURE_RE =
    /^\s*(?!(?:if|else|for|while|switch|catch|try|do|return|new|throw|synchronized|case)\b)(?:(?:public|protected|private|static|final|abstract|native|synchronized)\s+)*(?:<[^>]+>\s+)?[\w.]+(?:<[^>]*>)?(?:\[\])*\s+\w+\s*\([^;]*$/
  let found: string | null = null
  let sawHtml = false
  for (let i = idx; i >= Math.max(0, idx - 120); i--) {
    const text = lines[i]!
    const ct =
      /setContentType\s*\(\s*"([^"]*)"/.exec(text)?.[1] ??
      /(?:setHeader|addHeader)\s*\(\s*"Content-Type"\s*,\s*"([^"]*)"/i.exec(
        text
      )?.[1]
    if (ct !== undefined) {
      if (/^\s*text\/html|xhtml/i.test(ct)) sawHtml = true
      else if (NON_HTML_TYPE_RE.test(ct.trim())) found = found ?? ct
      else sawHtml = true // unknown type: do not guess
      if (found !== null || sawHtml) break
    }
    if (
      NON_HTML_CONSTANT_RE.test(text) &&
      /setContentType|@Produces|produces/.test(text)
    ) {
      found = found ?? 'constant'
      break
    }
    if (/@Produces\s*\(|produces\s*=/.test(text)) {
      if (/json|plain|xml|octet/i.test(text)) found = found ?? 'produces'
      else sawHtml = true
      break
    }
    // Stop at the enclosing method's signature (annotations above it are read
    // by the @Produces check on the next iterations).
    if (SIGNATURE_RE.test(text) && i < idx) {
      for (let j = i; j >= Math.max(0, i - 6); j--) {
        if (/@Produces\s*\(|produces\s*=/.test(lines[j]!)) {
          if (/json|plain|xml|octet/i.test(lines[j]!))
            found = found ?? 'produces'
          break
        }
      }
      break
    }
  }
  return found !== null && !sawHtml
}

// ---------------------------------------------------------------------------
// C: is the print/println/write receiver an HTTP response?
// ---------------------------------------------------------------------------

/**
 * XSS needs an HTTP response to write into. A file that never mentions a
 * servlet/Spring response type, `getWriter()`, `sendError` or a JSP/Struts
 * result cannot write to a browser: print/write there goes to a stream, socket
 * or file (image codecs, SVN handlers, XML pretty printers). Without this check
 * every `out.write(a + b)` in a library was reported as XSS.
 */
export function javaFileHasResponseContext(code: string): boolean {
  return /\b(?:(?:javax|jakarta)\.servlet|TagSupport|BodyTagSupport|SimpleTagSupport|HttpServletRequest|HttpServletResponse|ServletResponse|HttpServletResponseWrapper|ServerHttpResponse|ServerResponse|ResponseEntity|ResponseBody|PageContext|JspWriter|ActionContext|getWriter\s*\(|getOutputStream\s*\(|sendError\s*\(|sendRedirect\s*\()/.test(
    code
  )
}

const LOGGER_RECEIVER_RE =
  /^(?:this\s*\.\s*)?(?:_?m?_?[Ll]og(?:ger)?|LOG(?:GER)?|\w*Logger|\w*LOGGER)$/

/**
 * True only when the receiver is PROVABLY not an HTTP response writer:
 * `System.out/err`, a logger, or a local assigned from a file / in-memory
 * stream. An unknown receiver is NOT excluded (it may be a response writer
 * stored in a variable), so recall on real servlet code is unchanged.
 */
export function isNonResponseWriterReceiver(
  receiver: string,
  code: string
): boolean {
  const r = receiver.replace(/\s+/g, '').trim()
  if (!r) return false
  if (/^System\.(?:out|err)$/.test(r)) return true
  if (LOGGER_RECEIVER_RE.test(r)) return true
  if (!/^[A-Za-z_]\w*$/.test(r)) return false
  const assign = new RegExp(`\\b${r}\\s*=\\s*([^;]+);`, 'g')
  let m: RegExpExecArray | null
  let nonResponse = false
  while ((m = assign.exec(code)) !== null) {
    const rhs = m[1]!
    if (
      /get(?:Writer|OutputStream)\s*\(|\bresponse\b|\bresp\b|\bres\b/.test(rhs)
    ) {
      return false
    }
    if (
      /new\s+(?:\w+\.)*(?:File\w*|Buffered(?:Writer|OutputStream)|PrintWriter|PrintStream|StringWriter|ByteArray\w*)\s*\(|Files\s*\.\s*new\w+\s*\(|System\s*\.\s*(?:out|err)/.test(
        rhs
      )
    ) {
      nonResponse = true
    }
  }
  return nonResponse
}

// ---------------------------------------------------------------------------
// E / F: benign operands and escape functions
// ---------------------------------------------------------------------------

/** Escape / encode calls that neutralize HTML, XML or script context. */
export const ESCAPE_CALL_RE =
  /(?:^|[.\s(])(?:escape(?:Html\d?|HTML|Xml\d*|XML|EcmaScript|JavaScript|Json)|htmlEscape|forHtml\w*|forXml\w*|forJavaScript\w*|forCssString|forUriComponent|escapeHTML)\s*\(/

function lastAssignmentsOf(name: string, code: string): string[] {
  const re = new RegExp(`(?<![\\w.])${name}\\s*=(?!=)\\s*([^;]+);`, 'g')
  const out: string[] = []
  let m: RegExpExecArray | null
  while ((m = re.exec(code)) !== null) out.push(m[1]!.trim())
  return out
}

/** JSP tag handler whose private fields are set from the tag's own attributes. */
function isTagAttributeField(
  code: string,
  name: string,
  sources: ReadonlySet<string>
): boolean {
  if (!/\bextends\s+(?:[\w.]*\.)?(?:Body|Simple)?TagSupport\b/.test(code)) {
    return false
  }
  if (sources.has(name)) return false
  const declared = new RegExp(
    `\\b(?:private|protected)\\s+(?:final\\s+)?[\\w<>.]+\\s+${name}\\b`
  ).test(code)
  if (!declared) return false
  for (const rhs of lastAssignmentsOf(name, code)) {
    if (/^"/.test(rhs) || /^-?\d/.test(rhs) || rhs === 'null') continue
    if (/^[A-Za-z_]\w*$/.test(rhs) && !sources.has(rhs)) continue // setter parameter
    return false
  }
  return true
}

const I18N_CALL_RE =
  /^(?:[\w.]*(?:[Bb]undle|[Mm]essages?|[Ii]18[Nn]|[Rr]esources?|[Mm]essageSource))\s*\.\s*(?:getString|getMessage|get|getText)\s*\(([^)]*)\)$/

function isConstantLike(op: string): boolean {
  return (
    /^-?\d[\w.]*$/.test(op) ||
    /^'(?:[^'\\]|\\.)'$/.test(op) ||
    /^(?:[A-Za-z_]\w*\.)*[A-Z][A-Z0-9_]*$/.test(op)
  )
}

function isBenignOperand(
  rawOp: string,
  code: string,
  sources: ReadonlySet<string>
): boolean {
  let op = rawOp.trim()
  // strip enclosing parens and casts
  op = op.replace(/^\(\s*(?:String|int|long)\s*\)\s*/, '')
  if (!op) return true
  if (/^"/.test(op) && /"$/.test(op)) return true
  if (isConstantLike(op)) return true
  if (ESCAPE_CALL_RE.test(op)) return true
  const i18n = I18N_CALL_RE.exec(op)
  if (i18n) {
    const args = stripStringLiterals(i18n[1]!)
    if (/^[\s,""\d]*$/.test(args)) return true
  }
  if (/^[A-Za-z_]\w*$/.test(op)) {
    if (sources.has(op)) return false
    if (isTagAttributeField(code, op, sources)) return true
    // F: variable-level — every assignment is an escape call
    const rhs = lastAssignmentsOf(op, code)
    if (rhs.length > 0 && rhs.every(r => ESCAPE_CALL_RE.test(r))) return true
  }
  return false
}

/**
 * True when every operand written to the sink is a literal, a constant, an
 * i18n bundle value, an author-set JSP tag attribute, or an escaped value.
 * `args` are the sink call's argument texts; each is split on top-level `+`.
 * Anything unrecognized keeps the finding (conservative).
 */
export function javaOperandsAreBenign(
  code: string,
  args: readonly string[],
  sources: ReadonlySet<string>
): boolean {
  let seen = 0
  for (const arg of args) {
    for (const op of splitTopLevel(arg, '+')) {
      seen++
      if (!isBenignOperand(op, code, sources)) return false
    }
  }
  return seen > 0
}

/** Text of the arguments of the first call in `stmt` whose name matches `callRe`. */
export function javaCallArgs(stmt: string, callRe: RegExp): string[] {
  const re = new RegExp(callRe.source, callRe.flags.replace('g', ''))
  const m = re.exec(stmt)
  if (!m) return []
  let i = m.index + m[0].length // just past '('
  let depth = 1
  let quote = ''
  let end = i
  for (; end < stmt.length; end++) {
    const c = stmt[end]!
    if (quote) {
      if (c === '\\') end++
      else if (c === quote) quote = ''
      continue
    }
    if (c === '"' || c === "'") quote = c
    else if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') {
      depth--
      if (depth === 0) break
    }
  }
  return splitTopLevel(stmt.slice(i, end), ',')
}

// ---------------------------------------------------------------------------
// B: JPQL / SQL assembled from literals + helper calls, values bound afterwards
// ---------------------------------------------------------------------------

const PARAMS_LIST_RE =
  /\b(?:params|args|binds?|bindings|bindParams|parameters|queryParams|paramList)\b/
const RAW_REQUEST_RE =
  /getParameter\s*\(|getHeaders?\s*\(|getQueryString\s*\(|getCookies\s*\(|\.readLine\s*\(|getInputStream\s*\(/

/**
 * `"SELECT ... " + helper(criteria, params)` where `params` collects the values
 * and the query is bound afterwards with `.setParameter(i, params.get(i))`.
 * Every top-level operand of the SQL argument must be a literal, the params
 * list, or a call that receives the params list; a bare variable operand keeps
 * the finding. Neither the fragments nor the values come from the request here.
 */
export function isJavaBoundParamQuery(code: string, line: number): boolean {
  const stmt = javaStatementAt(code, offsetOfLine(code, line))
  const q = stmt.indexOf('"')
  if (q === -1) return false
  const stripped = stripStringLiterals(stmt)
  if (!PARAMS_LIST_RE.test(stripped)) return false
  if (RAW_REQUEST_RE.test(stripped)) return false

  // First argument of the call, starting at its first string literal.
  const tail = stmt.slice(q)
  const firstArg = splitTopLevel(tail, ',')[0] ?? ''
  const operands = splitTopLevel(firstArg, '+').map(o => o.trim())
  if (operands.length < 2) return false
  const operandsOk = operands.every(op => {
    if (/^"/.test(op) && /"$/.test(op)) return true
    if (PARAMS_LIST_RE.test(stripStringLiterals(op))) return true
    return false
  })
  if (!operandsOk) return false

  // The query is bound after being built: `.setParameter(i + 1, params.get(i))`.
  const after = code.slice(
    offsetOfLine(code, line),
    offsetOfLine(code, line) + stmt.length + 900
  )
  return /\.setParameter\s*\(\s*[^,;]+,\s*\w+\s*(?:\.get\s*\(|\[)/.test(after)
}
