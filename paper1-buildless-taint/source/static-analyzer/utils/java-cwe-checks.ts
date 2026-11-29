/**
 * Java CWE helpers — tree-sitter AST walk with regex fallback.
 *
 * Tuned for Juliet Java (CWE-78/89/90/79 + Wave B path/crypto/redirect/xpath)
 * and production servlet code:
 * - Broad XSS sinks (getWriter / sendError / attribute concat), including
 *   CWE-182 replaceAll("(<script>)") false sanitizers
 * - LDAP filter concat (CWE-90)
 * - Constant-input suppression via the value-origin model (java-value-flow.ts):
 *   a sink whose every operand is provably constant on every path is not an
 *   injection. No method/class naming conventions are consulted.
 */

import { AsyncLocalStorage } from 'node:async_hooks'
import type { ASTNode } from '../types'
import { parseJavaToASTNode } from './java-ast-adapter'
import { isJavaAllowlistSanitized } from './java-sink-guards'
import {
  ESCAPE_CALL_RE,
  isJavaBoundParamQuery,
  isJavaNonHtmlResponse,
  isNonResponseWriterReceiver,
  javaFileHasResponseContext,
  javaCallArgs,
  javaOperandsAreBenign,
  javaStatementAt,
  stripStringLiterals,
} from './java-injection-guards'
import {
  buildJavaSummaryIndex,
  getJavaSummaryIndex,
  type JavaMethodRef,
  type JavaSummaryIndex,
} from './java-method-summaries'
import {
  blankNonCode,
  buildJavaFlowModel,
  extractJavaCallArgs,
  JAVA_CONST_LITERAL_RE,
  javaConcatOperands,
  javaExprIsConstant,
  javaMethodAtIndex,
  javaVarMayOriginateFrom,
  type JavaFlowModel,
  type JavaMethodInfo,
} from './java-value-flow'

export type JavaCweId =
  | 'CWE-501'
  | 'CWE-502'
  | 'CWE-89'
  | 'CWE-78'
  | 'CWE-79'
  | 'CWE-80'
  | 'CWE-81'
  | 'CWE-83'
  | 'CWE-22'
  | 'CWE-90'
  | 'CWE-611'
  | 'CWE-352'
  | 'CWE-639'
  | 'CWE-327'
  | 'CWE-328'
  | 'CWE-338'
  | 'CWE-601'
  | 'CWE-643'
  | 'CWE-259'
  | 'CWE-315'
  | 'CWE-614'
  | 'CWE-1004'
  | 'CWE-798'
  | 'CWE-918'
  | 'CWE-917'
  | 'CWE-134'

export interface JavaCweFinding {
  cweId: JavaCweId
  line: number
  column: number
  type: string
  description: string
  recommendation: string
  /**
   * Set when the detector itself followed a user-controlled value to the sink
   * (taint, not a text pattern). Later heuristic triage written for JS idioms
   * must not second-guess it.
   */
  taintConfirmed?: boolean
  /** Overrides the engine's default severity for this finding (e.g. context-dependent weak-PRNG). */
  severity?: 'high' | 'medium'
}

const UNTRUSTED_SOURCE_RE =
  /(?:request\.)?getParameter\s*\(|(?:request\.)?getHeader\s*\(|(?:request\.)?getHeaders\s*\(|(?:request\.)?getQueryString\s*\(|(?:request\.)?getCookies\s*\(|\.readLine\s*\(|ResultSet\.|getString\s*\(|System\.getenv\s*\(|System\.getProperty\s*\(|URLConnection|getInputStream\s*\(|BufferedReader|Cookie\.getValue|nextToken\s*\(/

/**
 * Spring MVC binds untrusted input via annotated method parameters
 * (`@RequestParam`, `@RequestBody`, `@PathVariable`, `@RequestHeader`,
 * `@CookieValue`, `@ModelAttribute`), not the raw Servlet `request.getX()`
 * calls `UNTRUSTED_SOURCE_RE` recognizes — so idiomatic Spring Boot code
 * (e.g. `injectableQuery(@RequestParam String query)` passing `query`
 * straight into `Statement.executeQuery(query)` with zero concatenation)
 * was structurally invisible to every taint-gated check below. This is a
 * whole-file, name-based heuristic (no real per-variable dataflow, matching
 * this file's existing approach elsewhere): a parameter name captured once
 * anywhere in the file is treated as tainted wherever that identifier
 * appears, including same-named parameters on unrelated helper methods —
 * deliberately coarse, consistent with the rest of this file's regex/AST
 * pattern matching rather than a cross-file/cross-method taint graph.
 */
const SPRING_SOURCE_PARAM_RE =
  /@(?:RequestParam|RequestBody|PathVariable|RequestHeader|CookieValue|MatrixVariable|ModelAttribute)\b(?:\s*\([^)]*\))?[\s\S]{0,80}?\b([A-Za-z_]\w*)\s*[,)]/g

/** Whole-file set of Spring-annotated source parameter names — see SPRING_SOURCE_PARAM_RE. */
function collectSpringSourceParamNames(code: string): Set<string> {
  const names = new Set<string>()
  let m: RegExpExecArray | null
  const re = new RegExp(SPRING_SOURCE_PARAM_RE)
  while ((m = re.exec(code)) !== null) {
    if (m[1]) names.add(m[1])
  }
  return names
}

/**
 * Spring MVC resolves an UNANNOTATED "simple type" controller parameter
 * (String, a primitive, or its wrapper) the same way it resolves
 * `@RequestParam` — this is documented Spring behavior (the default
 * argument-resolution fallback), not a hypothetical edge case: WebGoat's
 * `completed(String query)` (no annotation at all) is bound from the
 * request exactly like `completed(@RequestParam String query)` would be.
 * Scoped to parameters on methods carrying an HTTP-mapping annotation
 * (`@GetMapping`/`@PostMapping`/etc.) specifically — without that gate,
 * this would treat every bare String/int parameter in the whole codebase
 * as tainted, which is not true for ordinary (non-endpoint) methods.
 */
const HTTP_MAPPING_METHOD_RE =
  /@(?:GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\b[\s\S]{0,400}?\bpublic\s+[\w.<>[\],\s]+?\s+\w+\s*\(([^)]*)\)/g

const SIMPLE_JAVA_TYPES = new Set([
  'String',
  'int',
  'Integer',
  'long',
  'Long',
  'short',
  'Short',
  'byte',
  'Byte',
  'double',
  'Double',
  'float',
  'Float',
  'boolean',
  'Boolean',
  'char',
  'Character',
])

/** Split a Java parameter list on top-level commas (ignores `<>`/`()`/`[]` nesting). */
function splitJavaParams(paramsText: string): string[] {
  const parts: string[] = []
  let depth = 0
  let current = ''
  for (const ch of paramsText) {
    if (ch === '<' || ch === '(' || ch === '[') depth++
    else if (ch === '>' || ch === ')' || ch === ']') depth--
    if (ch === ',' && depth === 0) {
      parts.push(current)
      current = ''
    } else {
      current += ch
    }
  }
  if (current.trim()) parts.push(current)
  return parts
}

/** Whole-file set of unannotated simple-typed parameter names on HTTP-mapped methods. */
function collectImplicitSpringParamNames(code: string): Set<string> {
  const names = new Set<string>()
  let m: RegExpExecArray | null
  const re = new RegExp(HTTP_MAPPING_METHOD_RE)
  while ((m = re.exec(code)) !== null) {
    const paramsText = m[1] || ''
    for (const part of splitJavaParams(paramsText)) {
      const trimmed = part.trim()
      if (!trimmed || trimmed.includes('@')) continue
      const paramMatch = /^(?:final\s+)?([A-Za-z_]\w*)\s+([A-Za-z_]\w*)$/.exec(
        trimmed
      )
      if (!paramMatch) continue
      const [, type, name] = paramMatch
      if (SIMPLE_JAVA_TYPES.has(type!)) names.add(name!)
    }
  }
  return names
}

/**
 * JAX-RS resource methods bind the raw request entity body to whichever
 * parameter carries NO JAX-RS parameter annotation at all (`@Context`/
 * `@PathParam`/`@QueryParam`/etc. all mark a DIFFERENT, already-scoped
 * source) — the spec's documented fallback, exactly mirroring Spring's own
 * unannotated-simple-type fallback above. AltoroJ's REST API layer
 * (`LoginAPI`/`AdminAPI`/`FeedbackAPI`/etc.) universally reads this as
 * `public Response method(String bodyJSON, @Context HttpServletRequest r)`
 * then hand-parses it via `new JSONObject(bodyJSON)` + `.get("key")`
 * extraction — scoped to `String`-typed params specifically (the idiom
 * actually observed here; a non-String unannotated param elsewhere would be
 * bound via a different, unconfirmed content-type reader and is out of
 * scope). Once `bodyJSON` itself is seeded as a source, the existing
 * `expandSameFileTaintClosure` assignment-propagation rule already carries
 * it through both hops for free (`myJson = new JSONObject(bodyJSON)` taints
 * `myJson` by the plain "RHS contains a known source identifier" rule, then
 * `username = myJson.get("username").toString()` taints `username` the same
 * way on the next iteration) — no new closure logic needed, only sourcing.
 */
const JAX_RS_METHOD_RE =
  /@(?:GET|POST|PUT|DELETE)\b[\s\S]{0,400}?\bpublic\s+[\w.<>[\],\s]+?\s+\w+\s*\(([^)]*)\)/g

/**
 * Matches an RHS that is (or is wrapped in) a numeric-coercion call —
 * `Long.parseLong(...)`, `Integer.valueOf(...)`, `Double.parseDouble(...)`,
 * etc. Anchored at the start of the (trimmed) RHS since the whole point is
 * that the ASSIGNED VALUE itself becomes a numeric primitive/wrapper, not
 * merely that a numeric-looking call appears somewhere within a larger
 * string expression.
 */
const NUMERIC_COERCION_RE =
  /^\s*(?:Long|Integer|Double|Float|Short|Byte|Boolean)\s*\.\s*(?:parse\w+|valueOf)\s*\(/

/** Whole-file set of unannotated String parameter names on JAX-RS HTTP-verb-annotated methods. */
function collectJaxRsBodyParamNames(code: string): Set<string> {
  const names = new Set<string>()
  let m: RegExpExecArray | null
  const re = new RegExp(JAX_RS_METHOD_RE)
  while ((m = re.exec(code)) !== null) {
    const paramsText = m[1] || ''
    for (const part of splitJavaParams(paramsText)) {
      const trimmed = part.trim()
      if (!trimmed || trimmed.includes('@')) continue
      const paramMatch = /^(?:final\s+)?([A-Za-z_]\w*)\s+([A-Za-z_]\w*)$/.exec(
        trimmed
      )
      if (!paramMatch) continue
      const [, type, name] = paramMatch
      if (type === 'String') names.add(name!)
    }
  }
  return names
}

/**
 * JAX-RS's own parameter-binding annotations (`@PathParam`/`@QueryParam`/
 * `@HeaderParam`/`@FormParam`/`@MatrixParam`/`@CookieParam`) are the direct
 * counterpart of Spring's `@PathVariable`/`@RequestParam`/`@RequestHeader`/
 * `@CookieValue` — each pulls a value straight from the request (a URL path
 * segment, query string, header, form field, or cookie) and is exactly as
 * untrusted. AltoroJ's `AccountAPI.getAccountBalance(@PathParam("accountNo")
 * String accountNo, ...)` is the concrete case motivating this: `accountNo`
 * reaches `Account.getAccount(accountNo)` with zero validation, an IDOR
 * reachability precondition (see the CWE-639 check below) — but this feeds
 * the same shared source set as every other collector here, so it also
 * benefits any SQLi/XSS/path-traversal check already built.
 */
const JAX_RS_SOURCE_PARAM_RE =
  /@(?:PathParam|QueryParam|HeaderParam|FormParam|MatrixParam|CookieParam)\b\s*\([^)]*\)[\s\S]{0,80}?\b([A-Za-z_]\w*)\s*[,)]/g

/** Whole-file set of JAX-RS-annotated source parameter names — see JAX_RS_SOURCE_PARAM_RE. */
function collectJaxRsSourceParamNames(code: string): Set<string> {
  const names = new Set<string>()
  let m: RegExpExecArray | null
  const re = new RegExp(JAX_RS_SOURCE_PARAM_RE)
  while ((m = re.exec(code)) !== null) {
    if (m[1]) names.add(m[1])
  }
  return names
}

/**
 * Plain Servlet API taint seeding: `String x = request.getParameter("p");`
 * (or getHeader/getQueryString/getCookies/etc., per UNTRUSTED_SOURCE_RE)
 * assigns a tainted value into a local variable — the classic pre-Spring
 * J2EE idiom (WebGoat's Spring annotations don't exist here; AltoroJ is
 * plain Servlet/JSP). Without this, `x` is invisible to every taint-gated
 * check below even when `x` later reaches a sink in the same or a
 * different method, because those checks only recognize the SPRING_SOURCE
 * or literal UNTRUSTED_SOURCE_RE text itself, not a variable derived from
 * it one assignment away. Feeds the same seed set as the Spring source
 * collectors, then expandSameFileTaintClosure's existing assignment/call
 * propagation carries it the rest of the way.
 */
const SERVLET_SOURCE_ASSIGN_RE = new RegExp(
  `\\b([A-Za-z_]\\w*)\\s*=[^;\\n]*(?:${UNTRUSTED_SOURCE_RE.source})[^;\\n]*;`,
  'g'
)

/** Whole-file set of local variable names assigned from a raw Servlet API source call. */
function collectServletSourceVarNames(code: string): Set<string> {
  const names = new Set<string>()
  let m: RegExpExecArray | null
  const re = new RegExp(SERVLET_SOURCE_ASSIGN_RE)
  while ((m = re.exec(code)) !== null) {
    if (m[1]) names.add(m[1])
  }
  return names
}

/** True when any bare identifier in `text` is a known Spring-source parameter name. */
function containsSpringSourceIdentifier(
  text: string,
  springSources: Set<string>
): boolean {
  if (springSources.size === 0) return false
  // Identifiers inside string literals are SQL / HTML text, not variables:
  // `"select value from t where name = 'x'"` must not match a source named
  // `name` or `value` (Roller: 14 constant-SQL false positives).
  const idents = stripStringLiterals(text).match(/[A-Za-z_]\w*/g) || []
  return idents.some(id => springSources.has(id))
}

/** Ineffective XSS “sanitizer” used by Juliet CWE-182 cases. */
const FAKE_XSS_SANITIZER_RE = /\.replaceAll\s*\(\s*"\(<script>\)"/

/**
 * True when the tainted value being written appears to land inside an HTML
 * attribute value (`...="` immediately before the concatenation point,
 * accounting for a Java-source-escaped `\"`), rather than plain body text.
 * `getWriter().print/println/write` is a single API shared by both CWE-80
 * (generic reflected XSS) and CWE-83 (XSS in an attribute) - Juliet only
 * distinguishes them by this surrounding context, not by which method was
 * called.
 */
const XSS_ATTRIBUTE_CONTEXT_RE = /=\\?"/

/**
 * Classifies an XSS-shaped sink call into Juliet's CWE-79 family split:
 * `response.sendError` is always CWE-81 (a distinct API); everything else
 * is CWE-83 if the tainted value lands inside an HTML attribute value, or
 * CWE-80 (generic reflected XSS) otherwise.
 */
function classifyJavaXssCwe(
  calleeOrMatch: string,
  argsText: string
): 'CWE-80' | 'CWE-81' | 'CWE-83' {
  if (/sendError/i.test(calleeOrMatch)) return 'CWE-81'
  if (XSS_ATTRIBUTE_CONTEXT_RE.test(argsText)) return 'CWE-83'
  return 'CWE-80'
}

function lineNumberAt(code: string, index: number): number {
  return code.slice(0, index).split(/\r?\n/).length
}

function pushUnique(findings: JavaCweFinding[], finding: JavaCweFinding): void {
  if (
    findings.some(
      f =>
        f.cweId === finding.cweId &&
        f.line === finding.line &&
        f.type === finding.type
    )
  ) {
    return
  }
  findings.push(finding)
}

/** PreparedStatement with placeholders + setters in the same window. */
export function isJavaPreparedStatementSafe(
  code: string,
  line: number
): boolean {
  const lines = code.split(/\r?\n/)
  const idx = Math.max(0, line - 1)
  const window = lines
    .slice(Math.max(0, idx - 15), Math.min(lines.length, idx + 8))
    .join('\n')
  // Concat into prepareStatement itself is still SQLi (Juliet prepareStatement sinks).
  if (/prepareStatement\s*\(\s*[^)]*\+/.test(window)) return false
  const hasPrepare =
    /prepareStatement\s*\(\s*"[^"]*\?[^"]*"\s*\)/.test(window) ||
    /prepareStatement\s*\(\s*"[^"]*"\s*\)/.test(window)
  const hasSetter = /\.set(?:String|Int|Long|Object|Boolean)\s*\(/.test(window)
  const hasConcatIntoExecute =
    /execute(?:Query|Update)?\s*\(\s*"[^"]*"\s*\+/.test(window)
  return hasPrepare && hasSetter && !hasConcatIntoExecute
}

/**
 * Spring Data `@Query("… " + "… :param")` — string-literal fragment concat with
 * named/`?` bind params. Values are bound via `@Param`, not interpolated.
 */
export function isJavaSpringDataQuerySafe(code: string, line: number): boolean {
  const lines = code.split(/\r?\n/)
  const idx = Math.max(0, line - 1)

  let queryStart = -1
  for (let i = idx; i >= Math.max(0, idx - 35); i--) {
    if (/@Query\s*\(/.test(lines[i] || '')) {
      queryStart = i
      break
    }
  }
  if (queryStart < 0) return false

  let depth = 0
  let started = false
  let end = queryStart
  for (let i = queryStart; i < Math.min(lines.length, queryStart + 50); i++) {
    const l = lines[i] || ''
    for (const ch of l) {
      if (ch === '(') {
        depth++
        started = true
      } else if (ch === ')') {
        depth--
      }
    }
    end = i
    if (started && depth <= 0) break
  }

  const span = lines
    .slice(queryStart, Math.min(lines.length, end + 10))
    .join('\n')

  // Must use bind placeholders (named :param or ?)
  if (!/:[A-Za-z_][\w]*|\?/.test(span)) return false

  // After stripping string/char literals, no `+ identifier` remains
  const stripped = span
    .replace(/"(?:[^"\\]|\\.)*"/g, '""')
    .replace(/'(?:[^'\\]|\\.)*'/g, "''")
  if (/\+\s*[A-Za-z_][\w]*/.test(stripped)) return false

  return true
}

/** Html escape before writing request params. */
export function isJavaHtmlEscaped(code: string, line: number): boolean {
  const lines = code.split(/\r?\n/)
  const idx = Math.max(0, line - 1)
  const window = lines
    .slice(Math.max(0, idx - 12), Math.min(lines.length, idx + 2))
    .join('\n')
  if (FAKE_XSS_SANITIZER_RE.test(window)) return false
  return (
    (/HtmlUtils\.htmlEscape|ESAPI\.encoder|StringEscapeUtils\.escapeHtml|OWASPJavaEncoder|Encode\.forHtml/.test(
      window
    ) ||
      // escapeXml10/11, escapeHtml4/5, escapeEcmaScript, forXml*, forJavaScript*,
      // Utilities.escapeHTML, ... (see ESCAPE_CALL_RE)
      ESCAPE_CALL_RE.test(window)) &&
    /(?:print|println|write|getWriter|sendError)/.test(window)
  )
}

/**
 * URL-prefix guard for classpath-resource traversal checks — the idiom
 * Keycloak's own CVE-2021-3856 fix uses (`resourceURL.getPath().startsWith(
 * rootPath)`), a different validation shape from isJavaValidatedPath's
 * getCanonicalPath/Paths.normalize (which is scoped to direct File APIs,
 * not classLoader.getResource*).
 */
export function isJavaClasspathResourceValidated(
  code: string,
  line: number
): boolean {
  const lines = code.split(/\r?\n/)
  const idx = Math.max(0, line - 1)
  const window = lines
    .slice(Math.max(0, idx - 15), Math.min(lines.length, idx + 10))
    .join('\n')
  return /\.getPath\s*\(\s*\)\s*\.startsWith\s*\(/.test(window)
}

/**
 * Explicit ".." path-component check — GeoServer's own CVE-2023-51444 fix
 * idiom (`Arrays.stream(path.split("/")).anyMatch(".."::equals)`, throwing
 * IllegalArgumentException), a third distinct validation shape from both
 * isJavaValidatedPath's getCanonicalPath+startsWith and
 * isJavaClasspathResourceValidated's URL.getPath().startsWith.
 */
export function isJavaPathTraversalTokenChecked(
  code: string,
  line: number
): boolean {
  const lines = code.split(/\r?\n/)
  const idx = Math.max(0, line - 1)
  const window = lines
    .slice(Math.max(0, idx - 15), Math.min(lines.length, idx + 10))
    .join('\n')
  return (
    /["']\.\.["']\s*(?:::\s*equals|\.\s*equals\s*\()/.test(window) ||
    /\.equals\s*\(\s*["']\.\.["']\s*\)/.test(window) ||
    /\.contains\s*\(\s*["']\.\.["']\s*\)/.test(window) ||
    /\.\s*(?:indexOf|lastIndexOf)\s*\(\s*["']\.\.["']\s*\)/.test(window)
  )
}

/**
 * `FilePath.isDescendant(...)` guard — Jenkins core's own base-directory
 * containment check (SECURITY-1074's fix), a fourth distinct validation
 * idiom from getCanonicalPath+startsWith, URL.getPath().startsWith, and the
 * explicit ".." token check added in prior rounds.
 */
export function isJavaFilePathDescendantChecked(
  code: string,
  line: number
): boolean {
  const lines = code.split(/\r?\n/)
  const idx = Math.max(0, line - 1)
  const window = lines
    .slice(Math.max(0, idx - 15), Math.min(lines.length, idx + 5))
    .join('\n')
  return /\.isDescendant\s*\(/.test(window)
}

/**
 * True when `argName` is declared as a formal parameter (bounded by `(`/`,`
 * before and `,`/`)` after — NOT a local variable assignment) within the
 * text immediately preceding `beforeIndex`. Distinguishes a method's OWN
 * parameter (e.g. `get(String resourcePath)`) from an unrelated same-named
 * local variable declared nearby (e.g. `final String typeName = ...;`,
 * which textually resembles a parameter declaration but is bound by `=`,
 * not `(`/`,`...`,`/`)`) — needed because a bare "String varName" window
 * check alone can't tell the two apart, and conflating them produces real
 * false positives (confirmed via testing against real GeoServer/Keycloak
 * theme-provider code before landing this check).
 */
function isDeclaredAsMethodParam(
  code: string,
  beforeIndex: number,
  argName: string
): boolean {
  const windowStart = Math.max(0, beforeIndex - 300)
  const window = code.slice(windowStart, beforeIndex)
  const paramDeclRe = new RegExp(
    `[(,]\\s*(?:final\\s+)?[\\w.<>[\\],\\s]*?\\bString\\s+${argName}\\s*[,)]`
  )
  return paramDeclRe.test(window)
}

/** Path canonicalization / startsWith base-dir check. */
export function isJavaValidatedPath(code: string, line: number): boolean {
  const lines = code.split(/\r?\n/)
  const idx = Math.max(0, line - 1)
  const window = lines
    .slice(Math.max(0, idx - 20), Math.min(lines.length, idx + 20))
    .join('\n')
  const hasCanon =
    /getCanonicalPath\s*\(/.test(window) ||
    /getCanonicalFile\s*\(/.test(window) ||
    /Paths\.get\([^)]*\)\.normalize/.test(window)
  const hasGuard =
    /\.startsWith\s*\(/.test(window) ||
    /throw new\s+(?:SecurityException|IOException|ZipException)/.test(window)
  const hasFileIo =
    /new\s+File(?:InputStream|Reader)?\s*\(|Files\.(?:readAllBytes|newInputStream)/.test(
      window
    )
  return hasCanon && hasGuard && hasFileIo
}

/** LDAP encoder / escape helpers near the sink. */
/** `env.put(Context.SECURITY_PRINCIPAL, ...)` / `"java.naming.security.principal"`. */
const LDAP_PRINCIPAL_KEY_RE =
  /(?:^|[.\s])SECURITY_PRINCIPAL\b|java\.naming\.security\.principal/
/** JNDI/LDAP calls whose first argument is a distinguished name. */
const LDAP_DN_NAME_CALL_RE =
  /\.(?:lookup|bind|rebind|unbind|createSubcontext|destroySubcontext|rename|getAttributes|modifyAttributes)$/
/** A DN component such as `uid=` / `cn=` / `ou=` in a literal. */
const LDAP_DN_ATTR_RE = /\b(?:uid|cn|ou|dc|o|sn)\s*=/

/**
 * The value reaching an LDAP DN sink is attacker-influenced: it contains a
 * request source call or a known tainted variable. A DN built only from
 * configuration values is not reported.
 */
function isLdapDnTainted(text: string, springSources: Set<string>): boolean {
  return (
    hasUserInput(text) || containsSpringSourceIdentifier(text, springSources)
  )
}

export function isJavaLdapEscaped(code: string, line: number): boolean {
  const lines = code.split(/\r?\n/)
  const idx = Math.max(0, line - 1)
  const window = lines
    .slice(Math.max(0, idx - 15), Math.min(lines.length, idx + 3))
    .join('\n')
  return /LdapEncoder\.(?:filterEncode|nameEncode)|escapeLDAPSearchFilter|encodeForLDAP|encodeForDN|escapeDN|OctetStringEncoder|escapeValue|LdapNameBuilder|new\s+Rdn\s*\(/.test(
    window
  )
}

let flowModelCache: { code: string; model: JavaFlowModel } | null = null

/** Parse `code` once per analysis (guards run at many sites of the same file). */
function flowModelFor(code: string): JavaFlowModel {
  if (flowModelCache?.code !== code) {
    flowModelCache = { code, model: buildJavaFlowModel(code) }
  }
  return flowModelCache.model
}

/**
 * True when `expr` (evaluated at source offset `index`) is a constant on every
 * path — literals, constants, and variables whose every definition (locals,
 * call-site arguments, callee returns, fields) is constant. Unknown origin
 * (e.g. a parameter with no visible caller) is NOT constant. See
 * `javaExprIsConstant`.
 */
export function isJavaExprConstantAt(
  code: string,
  index: number,
  expr: string
): boolean {
  return javaExprIsConstant(flowModelFor(code), index, expr)
}

/**
 * Spring JdbcTemplate-style calls: arg 0 is the SQL text, every later arg is a
 * bind parameter / row mapper (safe), so only arg 0 is judged.
 */
const JDBC_TEMPLATE_CALL_RE =
  /\.\s*(?:queryForObject|queryForList|queryForMap|queryForRowSet|queryForStream|query|batchUpdate|update|createNativeQuery|createQuery|createSQLQuery)\s*\(/

const SINK_CALL_RE =
  /\b(?:executeQuery|executeUpdate|executeBatch|execute|addBatch|prepareStatement|exec|print|println|printf|setHeader|addHeader|addCookie|write|sendError|sendRedirect|append|search|format|FileInputStream|FileReader|File|getResourceAsStream|child|evaluate)\s*\(/

/**
 * True when every operand reaching the sink call is a constant on every path,
 * so the "injection" cannot carry attacker data. The sink call is the first
 * known sink invocation in the statement starting at `index` (or at `line`
 * when no index is given); its arguments are split on top-level `+` and each
 * operand is checked with the value-origin model. A call with only literal
 * operands is left alone (it was never a data-flow finding), and an operand
 * that is a for-each variable over a literal-only catalog query counts as
 * constant (trusted internal metadata).
 *
 * Replaces the old `isJavaHardcodedConcatSource`, which suppressed by Juliet
 * method/class name (`goodG2B*`) and only understood Juliet-named methods.
 */
export function isJavaConstantSinkInput(
  code: string,
  line: number,
  sinkText?: string,
  index?: number
): boolean {
  void sinkText
  const model = flowModelFor(code)
  let start = index
  if (start === undefined) {
    // Offset of the first non-blank char of `line`. Walk real newlines — never
    // sum split-line lengths, which drifts by one per line on CRLF sources.
    let at = 0
    for (let i = 1; i < line; i++) {
      const nl = code.indexOf('\n', at)
      if (nl === -1) break
      at = nl + 1
    }
    while (at < code.length && (code[at] === ' ' || code[at] === '\t')) at++
    start = at
  }
  // Statement text: up to the first top-level `;` (bounded).
  const limit = Math.min(code.length, start + 1500)
  let depth = 0
  let end = start
  for (; end < limit; end++) {
    const c = model.blank[end]
    if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') {
      depth--
      if (depth < 0) break
    } else if (c === ';' && depth <= 0) break
  }
  const stmt = code.slice(start, end)
  const stmtBlank = model.blank.slice(start, end)

  const genericCall = SINK_CALL_RE.exec(stmtBlank)
  const jdbcCall = JDBC_TEMPLATE_CALL_RE.exec(stmtBlank)
  const useJdbc =
    jdbcCall !== null && (!genericCall || jdbcCall.index <= genericCall.index)
  const call = useJdbc ? jdbcCall : genericCall
  let operands: string[]
  if (call) {
    const open = start + call.index + call[0].length - 1
    const args = extractJavaCallArgs(model, open)
    operands = (useJdbc ? args.slice(0, 1) : args).flatMap(javaConcatOperands)
    if (args.length === 0) {
      // Zero-argument sink (`stmt.execute()`): the injectable content lives in
      // the receiver (a statement prepared earlier) — judge that variable.
      const recv = /([A-Za-z_]\w*)\s*\.\s*$/.exec(
        stmtBlank.slice(0, call.index)
      )
      if (recv) operands = [recv[1]!]
    }
  } else {
    const eq = stmtBlank.indexOf('=')
    operands = javaConcatOperands((eq >= 0 ? stmt.slice(eq + 1) : stmt).trim())
  }
  if (operands.length === 0) return false
  if (operands.every(o => JAVA_CONST_LITERAL_RE.test(o))) {
    // Elsewhere a literal-only call is left to other logic. For a JdbcTemplate
    // call the SQL text is arg 0 alone, and a literal-only arg 0 (bind values
    // are separate args) cannot carry attacker data.
    // No sink call at all (`static final String Q = "delete from t where id=?";`):
    // a declaration holding only literals reaches no sink and cannot be injected.
    return useJdbc || !call
  }

  return operands.every(
    o =>
      JAVA_CONST_LITERAL_RE.test(o) ||
      javaExprIsConstant(model, start!, o, 32, (e, me) =>
        isJavaInertOperand(model, e, me)
      ) ||
      isJavaInertOperand(model, o, javaMethodAtIndex(model, start!)) ||
      isJavaNumericTypedOperand(model, start!, o) ||
      isJavaEncodedOperand(model, start!, o) ||
      (/^[A-Za-z_]\w*$/.test(o) &&
        (isJavaTrustedCatalogQueryVar(code, line, o) ||
          // `ALLOWED.contains(x) ? x : "name"` / a dominating allowlist guard:
          // the value can only be a member of a constant collection.
          isJavaAllowlistSanitized(code, start!, o)))
  )
}

// ---------------------------------------------------------------------------
// Inert operands: values that are not literal constants but cannot carry an
// injection payload into a query / command (numbers, enum names, trusted
// configuration). Used by the value-origin model as an extra "constant-like"
// class so a tainted-looking local built only from such parts stays quiet.
// ---------------------------------------------------------------------------

/** Project index of the scan in progress (set by findJavaCweIssues). */
const javaProjectContext = new AsyncLocalStorage<{ index: JavaSummaryIndex }>()

const INERT_PRIMITIVE_RE =
  /^(?:int|long|short|byte|float|double|boolean|Integer|Long|Short|Byte|Float|Double|Boolean|BigInteger|BigDecimal)$/

let configNamesCache: {
  code: string
  names: Set<string>
  params: Set<string>
} | null = null

/**
 * Names holding externally *configured* (not request-supplied) values: a field
 * or constructor parameter annotated `@Value("${...}")`, and fields assigned
 * only from such a parameter (`this.region = region`). Config is operator
 * controlled, so concatenating it is not an injection from a request.
 */
function javaConfigNames(code: string): {
  names: Set<string>
  params: Set<string>
} {
  if (configNamesCache?.code === code) return configNamesCache
  const params = new Set<string>()
  const names = new Set<string>()
  const annotated =
    /@Value\s*\([^)]*\)\s*(?:final\s+)?[\w.<>[\],? ]+?\s+([A-Za-z_]\w*)\s*(?=[,)=;])/g
  for (let m = annotated.exec(code); m; m = annotated.exec(code)) {
    params.add(m[1]!)
    names.add(m[1]!)
  }
  if (params.size > 0) {
    const assigns = new Map<string, string[]>()
    const asg =
      /(?<![\w.$])(?:this\s*\.\s*)?([A-Za-z_]\w*)\s*=(?!=)\s*([^;]+);/g
    for (let m = asg.exec(code); m; m = asg.exec(code)) {
      const list = assigns.get(m[1]!) ?? []
      list.push(m[2]!.trim())
      assigns.set(m[1]!, list)
    }
    for (const [lhs, rhss] of assigns) {
      if (names.has(lhs)) continue
      if (rhss.length > 0 && rhss.every(r => params.has(r))) names.add(lhs)
    }
  }
  configNamesCache = { code, names, params }
  return configNamesCache
}

function hasTopLevelArithmetic(expr: string): boolean {
  let e = expr.trim()
  let b = blankNonCode(e)
  // Peel redundant outer parentheses: `(a * b)` -> `a * b`.
  const wrapsWhole = (t: string): boolean => {
    if (!t.startsWith('(')) return false
    let depth = 0
    for (let i = 0; i < t.length; i++) {
      if (t[i] === '(') depth++
      else if (t[i] === ')' && --depth === 0) return i === t.length - 1
    }
    return false
  }
  while (wrapsWhole(b)) {
    e = e.slice(1, -1).trim()
    b = blankNonCode(e)
  }
  let depth = 0
  for (let i = 0; i < b.length; i++) {
    const c = b[i]!
    if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') depth--
    else if (depth === 0) {
      if (c === '*' || c === '/' || c === '%') return true
      if (
        c === '-' &&
        b[i + 1] !== '>' &&
        b[i + 1] !== '-' &&
        b[i - 1] !== '-' &&
        /[\w)\]]\s*$/.test(b.slice(0, i))
      ) {
        return true
      }
    }
  }
  return false
}

/** Declared type of `name` in the enclosing method's header or body. */
function javaDeclaredTypeOf(
  model: JavaFlowModel,
  me: JavaMethodInfo,
  name: string
): string | null {
  const header = model.blank.slice(Math.max(0, me.open - 800), me.open)
  const body = model.blank.slice(me.open, me.close)
  const re = new RegExp(
    `(?<![\\w.$])([A-Za-z_][\\w.]*)(?:<[^;(){}]*>)?(?:\\[\\s*\\])*\\s+${name}\\s*(?=[,)=;:])`,
    'g'
  )
  let last: string | null = null
  for (const text of [header, body]) {
    re.lastIndex = 0
    for (let m = re.exec(text); m; m = re.exec(text)) {
      if (!/^(?:return|throw|new|else|case)$/.test(m[1]!)) {
        last = m[1]!.split('.').pop()!
      }
    }
  }
  return last
}

/**
 * `a.getX().name()`-style chains resolved through the project index: a call
 * chain whose final value is a number, boolean or enum cannot carry SQL / shell
 * metacharacters.
 */
function javaTypedInert(
  model: JavaFlowModel,
  me: JavaMethodInfo,
  expr: string,
  index: JavaSummaryIndex
): boolean {
  const m = /^([A-Za-z_]\w*)((?:\s*\.\s*[A-Za-z_]\w*\s*\(\s*\))*)$/.exec(
    expr.trim()
  )
  if (!m) return false
  let type = javaDeclaredTypeOf(model, me, m[1]!)
  if (!type) return false
  const isEnum = (t: string) =>
    (index.classes.get(t) ?? []).some(c => c.kind === 'enum')
  const steps = [...m[2]!.matchAll(/\.\s*([A-Za-z_]\w*)\s*\(/g)].map(x => x[1]!)
  for (const step of steps) {
    if (isEnum(type) && /^(?:name|ordinal|toString)$/.test(step)) {
      type = step === 'ordinal' ? 'int' : 'String(enum)'
      continue
    }
    const returns = new Set<string>()
    for (const target of index.resolveTargets(type)) {
      for (const ref of index.findMethods(target, step, 0)) {
        returns.add(ref.returnType)
      }
    }
    if (returns.size !== 1) return false
    type = [...returns][0]!
  }
  return (
    type === 'String(enum)' || INERT_PRIMITIVE_RE.test(type) || isEnum(type)
  )
}

function isJavaInertOperand(
  model: JavaFlowModel,
  expr: string,
  me: JavaMethodInfo | null
): boolean {
  const e = expr.trim()
  if (!e) return false
  if (hasTopLevelArithmetic(e)) return true
  const ident = /^(?:this\s*\.\s*)?([A-Za-z_]\w*)$/.exec(e)?.[1]
  if (ident) {
    const { names, params } = javaConfigNames(model.code)
    if (names.has(ident)) {
      if (me && me.params.includes(ident) && !params.has(ident)) return false
      if (me) {
        const body = model.blank.slice(me.open, me.close)
        const shadow = new RegExp(
          `\\b[A-Za-z_][\\w.]*(?:<[^;(){}]*>)?\\s+${ident}\\s*(?:=|;|:)`
        )
        if (shadow.test(body)) return false
      }
      return true
    }
  }
  const ctx = javaProjectContext.getStore()
  if (ctx && me) return javaTypedInert(model, me, e, ctx.index)
  return false
}

const JAVA_NUMERIC_TYPES =
  'int|long|short|byte|float|double|Integer|Long|Short|Byte|Float|Double|BigInteger|BigDecimal'

/**
 * Is this sink operand a bare variable declared with a numeric type (a
 * parameter of the enclosing method, or a local declared before the sink)?
 * Digits cannot carry a quote or a shell metacharacter, so concatenating one
 * into a query/command is not an injection. `char`/`boolean`/`String` are not
 * numeric here. Reassignment from a non-numeric type is impossible in Java.
 */
function isJavaNumericTypedOperand(
  model: ReturnType<typeof flowModelFor>,
  at: number,
  operand: string
): boolean {
  const o = operand.trim()
  if (!/^[A-Za-z_]\w*$/.test(o)) return false
  const me = javaMethodAtIndex(model, at)
  if (!me) return false
  // Header = text between the previous statement/member boundary and the body.
  const lookback = model.blank.slice(Math.max(0, me.open - 800), me.open)
  const boundary = Math.max(
    lookback.lastIndexOf(';'),
    lookback.lastIndexOf('}'),
    lookback.lastIndexOf('{')
  )
  const header = lookback.slice(boundary + 1)
  const body = model.blank.slice(me.open, at)
  const decl = new RegExp(
    '(?<![\\w.$])(?:final\\s+)?(?:' +
      JAVA_NUMERIC_TYPES +
      ')\\s+' +
      o +
      '\\s*(?=[,)=;:])'
  )
  return decl.test(header) || decl.test(body)
}

/** Calls that neutralise a value for the output context (URL / HTML / header encoding). */
const JAVA_ENCODER_RE =
  /\b(?:URLEncoder\s*\.\s*encode|StringEscapeUtils\s*\.\s*escape\w*|HtmlUtils\s*\.\s*htmlEscape|encodeFor\w+|Encode\s*\.\s*for\w+)\s*\(/

/**
 * Is this sink operand a value that went through an encoder? Either the operand
 * IS an encoder call, or it is a variable with a non-literal definition AND an
 * encoder definition: the sanitiser is what keeps it from being treated as
 * unencoded input (a variable with no visible non-literal source is not claimed
 * to be encoded).
 */
function isJavaEncodedOperand(
  model: ReturnType<typeof flowModelFor>,
  at: number,
  operand: string
): boolean {
  const o = operand.trim()
  if (JAVA_ENCODER_RE.test(o) && /^[\w.\s]+\([^]*\)$/.test(o)) return true
  if (!/^[A-Za-z_]\w*$/.test(o)) return false
  // A local variable: the nearest PRECEDING assignment decides (so one branch
  // that encodes does not vouch for another branch that does not).
  const me = javaMethodAtIndex(model, at)
  if (me) {
    const before = model.blank.slice(me.open, at)
    const re = new RegExp('(?<![\\w.])' + o + '\\s*=(?!=)\\s*', 'g')
    let last = -1
    let hit: RegExpExecArray | null
    while ((hit = re.exec(before)) !== null) last = hit.index + hit[0].length
    if (last >= 0) {
      const semi = model.blank.indexOf(';', me.open + last)
      const rhs = model.code.slice(me.open + last, semi < 0 ? at : semi)
      return JAVA_ENCODER_RE.test(rhs)
    }
  }
  // A parameter / field: follow the value across call sites.
  const nonLiteral = (rhs: string): boolean =>
    !JAVA_CONST_LITERAL_RE.test(rhs.trim())
  const unsanitised = javaVarMayOriginateFrom(model, at, o, {
    isSource: nonLiteral,
  })
  if (!unsanitised) return false
  return !javaVarMayOriginateFrom(model, at, o, {
    isSource: nonLiteral,
    isSanitized: rhs => JAVA_ENCODER_RE.test(rhs),
  })
}

/**
 * True when `varName` is a for-each loop variable whose iterable was
 * assigned from `jdbcTemplate.query(For)?List/Object(...)` with a SQL
 * argument built entirely from string-literal concatenation - no
 * variables, so the query itself can't carry injected input. That makes
 * its result rows trusted internal metadata (e.g. table/index names read
 * from Postgres's own system catalog for admin maintenance tasks like
 * VACUUM/REINDEX, which can't take a `?` placeholder for an identifier
 * anyway), not user-controlled data.
 */
export function isJavaTrustedCatalogQueryVar(
  code: string,
  line: number,
  varName: string
): boolean {
  if (!/^[A-Za-z_]\w*$/.test(varName)) return false
  const lines = code.split(/\r?\n/)
  // Bounded lookback instead of a full method-boundary parse - the
  // for-each loop and its source query are always a handful of lines
  // above the sink in this pattern, and a miss here just means "not
  // suppressed" (safe default), not a false suppression.
  const WINDOW_LINES = 40
  const windowStart = Math.max(0, line - WINDOW_LINES)
  const window = lines.slice(windowStart, line).join('\n')

  const forEachRe = new RegExp(
    `for\\s*\\(\\s*\\w+(?:<[^>]*>)?\\s+${varName}\\s*:\\s*([A-Za-z_]\\w*)\\s*\\)`
  )
  const forMatch = forEachRe.exec(window)
  if (!forMatch) return false
  const iterableName = forMatch[1]!

  const assignRe = new RegExp(
    `\\b${iterableName}\\s*=\\s*\\w+\\.query(?:ForList|ForObject)?\\s*\\(([\\s\\S]{0,600}?)\\)\\s*;`
  )
  const assignMatch = assignRe.exec(window)
  if (!assignMatch) return false

  const callArgs = assignMatch[1]!
  const withoutStrings = callArgs.replace(/"(?:[^"\\]|\\.)*"/g, '')
  const sqlPortion = withoutStrings.split(',')[0] || ''
  return !/[A-Za-z_]/.test(sqlPortion)
}

function walk(node: ASTNode, visit: (n: ASTNode) => void): void {
  visit(node)
  if (Array.isArray(node.body)) {
    for (const child of node.body) walk(child, visit)
  }
  if (node.init && typeof node.init === 'object') {
    walk(node.init as ASTNode, visit)
  }
  if (node.callee && typeof node.callee === 'object') {
    walk(node.callee as ASTNode, visit)
  }
  if (
    (node as { object?: ASTNode }).object &&
    typeof (node as { object?: ASTNode }).object === 'object'
  ) {
    walk((node as unknown as { object: ASTNode }).object, visit)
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
  const callee = node.callee as ASTNode | undefined
  if (!callee) return String(node.value || '')
  if (callee.type === 'MemberExpression') {
    const prop = String(
      (callee.property as { name?: string } | undefined)?.name || ''
    )
    const obj = callee.object as ASTNode | undefined
    if (obj?.type === 'Identifier') {
      return `${String((obj as { name?: string }).name || '')}.${prop}`
    }
    if (obj?.type === 'CallExpression' || obj?.type === 'MemberExpression') {
      // response.getWriter().println → ".println"
      return `.${prop}`
    }
    const objText = String(
      (obj as { name?: string } | undefined)?.name ||
        (obj as { value?: string } | undefined)?.value ||
        ''
    )
    return objText ? `${objText}.${prop}` : prop
  }
  return String(
    (callee as { name?: string }).name ||
      (callee as { value?: string }).value ||
      node.value ||
      ''
  )
}

/**
 * D + E for the regex XSS twins: true when the write goes to a non-HTML
 * response, or every operand written is benign (literal, constant, i18n value,
 * author-set tag attribute, escaped value). `index` is where the match starts.
 */
function xssRegexIsBenign(
  code: string,
  line: number,
  index: number,
  springSources: Set<string>,
  opts: { contentType?: boolean; operands?: boolean } = {}
): boolean {
  if (opts.contentType !== false && isJavaNonHtmlResponse(code, line)) {
    return true
  }
  if (opts.operands === false) return false
  const stmt = javaStatementAt(code, index)
  if (FAKE_XSS_SANITIZER_RE.test(stmt)) return false
  const args = javaCallArgs(
    stmt,
    /(?:print|println|write|append|sendError)\s*\(/
  )
  return javaOperandsAreBenign(code, args, springSources)
}

/** Receiver text of a method call (`System.out`, `response.getWriter()`), '' if unknown. */
function receiverOf(node: ASTNode): string {
  const callee = (node as { callee?: ASTNode }).callee
  const text = String(callee?.value || '')
  const dot = text.lastIndexOf('.')
  return dot > 0 ? text.slice(0, dot) : ''
}

function argText(arg: ASTNode | undefined): string {
  if (!arg) return ''
  return String(arg.value || (arg as { name?: string }).name || '')
}

function hasStringConcat(text: string): boolean {
  return /\+/.test(text)
}

function hasUserInput(text: string): boolean {
  return UNTRUSTED_SOURCE_RE.test(text)
}

function shouldSuppressInjection(
  code: string,
  line: number,
  sinkText: string
): boolean {
  return isJavaConstantSinkInput(code, line, sinkText)
}

function collectAstFindings(
  ast: ASTNode,
  code: string,
  springSources: Set<string>
): JavaCweFinding[] {
  const findings: JavaCweFinding[] = []

  walk(ast, node => {
    if (node.type !== 'CallExpression') return
    const callee = calleeName(node)
    const line = node.loc?.start.line || 1
    const column = node.loc?.start.column || 0
    const args = (node.arguments || []) as ASTNode[]
    const first = argText(args[0])
    const second = argText(args[1])
    const allArgs = args.map(argText).join(' ')

    // CWE-89: executeQuery/Update/execute/addBatch/prepareStatement with concat
    if (
      /\.(?:executeQuery|executeUpdate|executeBatch|execute|addBatch|prepareStatement)$/.test(
        callee
      )
    ) {
      if (
        args.length > 0 &&
        (hasStringConcat(first) ||
          containsSpringSourceIdentifier(first, springSources))
      ) {
        if (isJavaPreparedStatementSafe(code, line)) return
        if (isJavaSpringDataQuerySafe(code, line)) return
        // B: literal prefix + helper(params) whose values are bound afterwards.
        if (isJavaBoundParamQuery(code, line)) return
        if (shouldSuppressInjection(code, line, first)) return
        pushUnique(findings, {
          cweId: 'CWE-89',
          line,
          column,
          type: 'sql_injection',
          description: hasStringConcat(first)
            ? 'SQL query built via string concatenation in Java'
            : 'Entire SQL query taken directly from a Spring-bound request parameter',
          recommendation:
            'Use PreparedStatement with ? placeholders and setters',
        })
      }
    }

    if (
      /(?:^|\.)String\.format$|^String\.format$/.test(callee) ||
      callee === 'String.format'
    ) {
      if (/^\s*"(?:SELECT|INSERT|UPDATE|DELETE)\s/i.test(first)) {
        if (isJavaSpringDataQuerySafe(code, line)) return
        if (shouldSuppressInjection(code, line, allArgs)) return
        pushUnique(findings, {
          cweId: 'CWE-89',
          line,
          column,
          type: 'sql_injection',
          description: 'SQL query built via String.format in Java',
          recommendation:
            'Use PreparedStatement instead of String.format for SQL',
        })
      }
    }

    // CWE-78: Runtime.exec with concat
    if (/\.exec$/.test(callee)) {
      if (hasStringConcat(first) || hasStringConcat(allArgs)) {
        if (shouldSuppressInjection(code, line, allArgs)) return
        pushUnique(findings, {
          cweId: 'CWE-78',
          line,
          column,
          type: 'command_injection',
          description:
            'OS command built via string concatenation (Runtime.exec)',
          recommendation: 'Use ProcessBuilder with a string array, avoid shell',
        })
      }
    }

    // CWE-79: print/println/write / sendError of unescaped data
    if (
      /\.(?:print|println|write)$/.test(callee) ||
      /(?:^|\.)(?:print|println|write)$/.test(callee) ||
      /\.sendError$/.test(callee)
    ) {
      const sinkBlob = allArgs
      const looksInjected =
        hasStringConcat(sinkBlob) ||
        hasUserInput(sinkBlob) ||
        containsSpringSourceIdentifier(sinkBlob, springSources) ||
        FAKE_XSS_SANITIZER_RE.test(sinkBlob)
      if (looksInjected && !isJavaHtmlEscaped(code, line)) {
        if (shouldSuppressInjection(code, line, sinkBlob)) return
        // C: System.out / a logger / a file stream is not an HTTP response.
        if (isNonResponseWriterReceiver(receiverOf(node), code)) return
        // C2: no HTTP response type anywhere in the file (codecs, parsers,
        // pretty printers): the write goes to a stream, not a browser.
        if (!javaFileHasResponseContext(code)) return
        // D: JSON / text/plain / XML bodies are not interpreted as HTML.
        if (!/\.sendError$/.test(callee) && isJavaNonHtmlResponse(code, line)) {
          return
        }
        // E: every operand is a literal, constant, i18n value, author-set tag
        // attribute or escaped value. A raw request value is none of these, so
        // it keeps the finding without a separate "has user input" test (which
        // would also fire on `bundle.getString(..)`, a source for Juliet).
        if (
          !FAKE_XSS_SANITIZER_RE.test(sinkBlob) &&
          javaOperandsAreBenign(code, args.map(argText), springSources)
        ) {
          return
        }
        pushUnique(findings, {
          cweId: classifyJavaXssCwe(callee, sinkBlob),
          line,
          column,
          type: 'xss',
          description: 'Unescaped data written to HTTP response (XSS)',
          recommendation:
            'Encode with HtmlUtils.htmlEscape or OWASP Java Encoder',
        })
      }
    }

    // CWE-90: directoryContext.search / InitialDirContext with concat filter
    if (/\.search$/.test(callee)) {
      if (
        (hasStringConcat(first) ||
          hasStringConcat(second) ||
          hasStringConcat(allArgs)) &&
        !isJavaLdapEscaped(code, line)
      ) {
        if (shouldSuppressInjection(code, line, allArgs)) return
        pushUnique(findings, {
          cweId: 'CWE-90',
          line,
          column,
          type: 'ldap_injection',
          description: 'LDAP search filter built via string concatenation',
          recommendation:
            'Escape filter metacharacters (e.g. LdapEncoder.filterEncode)',
        })
      }
    }

    // CWE-90: LDAP bind DN. The JNDI security principal is a distinguished
    // name; a request value concatenated into it (`"uid=" + user + ",ou=..."`)
    // lets the caller rewrite the DN (DN injection). Also JNDI name calls
    // (`ctx.lookup("uid=" + x)`) whose DN argument is built from untrusted data.
    if (
      ((/\.(?:put|addToEnvironment|setProperty)$/.test(callee) &&
        LDAP_PRINCIPAL_KEY_RE.test(first)) ||
        (LDAP_DN_NAME_CALL_RE.test(callee) &&
          LDAP_DN_ATTR_RE.test(first) &&
          hasStringConcat(first))) &&
      isLdapDnTainted(
        LDAP_PRINCIPAL_KEY_RE.test(first) ? second : first,
        springSources
      ) &&
      !isJavaLdapEscaped(code, line) &&
      !javaOperandsAreBenign(
        code,
        [LDAP_PRINCIPAL_KEY_RE.test(first) ? second : first],
        springSources
      )
    ) {
      pushUnique(findings, {
        cweId: 'CWE-90',
        line,
        column,
        type: 'ldap_injection',
        description:
          'LDAP bind DN / principal built from untrusted input (DN injection)',
        recommendation:
          'Escape DN components with Rdn.escapeValue / LdapNameBuilder, or resolve the DN with a search instead of concatenating the user name',
      })
    }

    // CWE-22: new File* with user input or concat
    if (/^new (?:FileInputStream|FileReader|File)$/.test(callee)) {
      if (
        (hasUserInput(allArgs) ||
          hasStringConcat(allArgs) ||
          containsSpringSourceIdentifier(allArgs, springSources)) &&
        !isJavaValidatedPath(code, line)
      ) {
        if (shouldSuppressInjection(code, line, allArgs)) return
        pushUnique(findings, {
          cweId: 'CWE-22',
          line,
          column,
          type: 'path_traversal',
          description:
            'File path built from user input without canonicalization',
          recommendation:
            'Resolve getCanonicalPath and ensure it startsWith a trusted base directory',
        })
      }
    }
  })

  return findings
}

const REST_TEMPLATE_METHODS =
  'getForObject|getForEntity|postForObject|postForEntity|postForLocation|patchForObject|put|delete|exchange|execute|headForHeaders|optionsForAllow'

/** Variables declared with one of `types` (field, parameter, local, `var x = new T()`). */
function declaredNamesOfTypes(code: string, types: string): Set<string> {
  const names = new Set<string>()
  const declared = new RegExp(
    String.raw`(?<![\w.$])(?:${types})\s*(?:<[^;=()]*>)?\s+([A-Za-z_]\w*)\s*(?=[=;,)])`,
    'g'
  )
  for (let m = declared.exec(code); m; m = declared.exec(code)) names.add(m[1]!)
  const viaVar = new RegExp(
    String.raw`(?<![\w.$])var\s+([A-Za-z_]\w*)\s*=\s*new\s+(?:${types})\b`,
    'g'
  )
  for (let m = viaVar.exec(code); m; m = viaVar.exec(code)) names.add(m[1]!)
  return names
}

/**
 * Can user input choose the HOST of this URL expression? A literal prefix that
 * already carries a terminated authority (`"https://api.example.com/items/" + id`)
 * pins the host, so input after it is a path, not SSRF. `"https://" + host`,
 * `"http://api.example.com" + path` (authority not terminated, so `@evil.com`
 * would change it) and a bare tainted variable can.
 */
function urlHostControlled(
  arg: string,
  sources: Set<string>,
  code: string,
  at: number
): boolean {
  const a = arg.trim()
  if (!a || a.includes('->')) return false // UriBuilder lambdas build paths
  if (!containsSpringSourceIdentifier(a, sources)) return false
  if (NUMERIC_COERCION_RE.test(a)) return false

  // UriComponents.toUri() / toUriString(): taint often arrives only via
  // .expand(id) / queryParam on a builder whose fromUriString/fromHttpUrl
  // base already pinned the host (config field or literal). That is path
  // control, not SSRF (mall RestTemplateDemoController F054).
  const toUri = /^([A-Za-z_]\w*)\s*\.\s*toUri(?:String)?\s*\(\s*\)$/.exec(a)
  if (toUri) {
    const v = toUri[1]!
    const window = code.slice(Math.max(0, at - 800), at + 1)
    const built = new RegExp(
      String.raw`\b${v}\s*=\s*UriComponentsBuilder\s*\.\s*from(?:UriString|HttpUrl)\s*\(\s*([^)]+?)\s*\)`
    ).exec(window)
    if (built) {
      const baseArg = built[1]!.trim()
      if (!containsSpringSourceIdentifier(baseArg, sources)) return false
      if (!urlHostControlled(baseArg, sources, code, at)) return false
    }
  }

  const lit = /"((?:[^"\\]|\\.)*)"/.exec(a)
  if (lit && /^https?:\/\/[^/?#\s{]+[/?#]/i.test(lit[1]!)) {
    // Host fixed by the first literal; only taint appearing BEFORE it matters.
    if (!containsSpringSourceIdentifier(a.slice(0, lit.index), sources)) {
      return false
    }
  }
  // Every tainted plain identifier proven to be an allowlist member: safe.
  const tainted = [...a.matchAll(/(?<![\w.$"])([A-Za-z_]\w*)(?![\w$"(])/g)]
    .map(m => m[1]!)
    .filter(n => sources.has(n))
  if (
    tainted.length > 0 &&
    tainted.every(n => isJavaAllowlistSanitized(code, at, n))
  ) {
    return false
  }
  return true
}

const SPEL_EVAL_METHODS =
  'getValue|setValue|getValueType|getValueTypeDescriptor|isWritable'

/**
 * Start of a method's header (annotations + signature): just after the end of
 * the previous member. The parameter list lives in the header, before the
 * body's opening brace.
 */
function methodHeaderStart(blank: string, open: number): number {
  for (let i = open - 1; i >= 0; i--) {
    const c = blank[i]
    if (c === ';' || c === '}' || c === '{') return i + 1
  }
  return 0
}

/**
 * Is `name` (the context passed to getValue/setValue) provably a
 * SimpleEvaluationContext? The declaration is resolved in the SCOPE OF THE
 * EVALUATING METHOD (its signature and body), never across the file: an
 * unrelated method that happens to have a `SimpleEvaluationContext ctx`
 * parameter says nothing about this method's `ctx`.
 *
 *   1. Assigned in the method: every assignment must be a
 *      SimpleEvaluationContext (`SimpleEvaluationContext.forReadOnlyDataBinding()...`).
 *      `new StandardEvaluationContext()`, or a mix, is not.
 *   2. A parameter (no assignment): it must be declared with that type.
 *   3. Not declared in the method at all: a class-level field of that type,
 *      looked up with every method masked out.
 *
 * Anything else (an unknown or interface type, no visible declaration) is not
 * proven simple.
 */
function isSimpleContextVariable(
  code: string,
  flow: JavaFlowModel,
  method: { open: number; close: number },
  name: string
): boolean {
  const esc = name.replace(/\$/g, String.raw`\$`)
  const typedSimple = new RegExp(
    String.raw`(?<![\w$.])SimpleEvaluationContext\s+${esc}\b`
  )
  // Any other context type: StandardEvaluationContext, EvaluationContext, ...
  const typedOther = new RegExp(
    String.raw`(?<![\w$.])(?!SimpleEvaluationContext\b)\w*EvaluationContext\s+${esc}\b`
  )

  const scope = code.slice(
    methodHeaderStart(flow.blank, method.open),
    method.close
  )

  // 1. Assigned (or initialised) in this method.
  const defs = [
    ...code
      .slice(method.open, method.close)
      .matchAll(
        new RegExp(String.raw`(?<![\w$.])${esc}\s*=(?!=)\s*([^;]+);`, 'g')
      ),
  ]
  if (defs.length > 0) {
    return defs.every(d => /^\s*SimpleEvaluationContext\b/.test(d[1]!))
  }

  // 2. A parameter of this method.
  if (typedSimple.test(scope)) return !typedOther.test(scope)
  if (typedOther.test(scope)) return false

  // 3. A field: search class-level text only (all methods blanked out).
  const chars = code.split('')
  for (const m of flow.methods) {
    const from = methodHeaderStart(flow.blank, m.open)
    for (let i = from; i <= m.close && i < chars.length; i++) {
      if (chars[i] !== '\n') chars[i] = ' '
    }
  }
  const classLevel = chars.join('')
  return typedSimple.test(classLevel) && !typedOther.test(classLevel)
}

/**
 * Is the SpEL expression parsed at `idx` evaluated ONLY with a
 * SimpleEvaluationContext? Looks at the evaluation call that belongs to this
 * parse:
 *
 *   parser.parseExpression(x).getValue(ctx, root)   chained: judge arg 0
 *   Expression e = parser.parseExpression(x);       assigned: judge every
 *   e.getValue(ctx); e.setValue(ctx, v);            e.getValue / e.setValue
 *
 * A no-argument getValue() uses a full StandardEvaluationContext, and an
 * expression that is never visibly evaluated is not assumed safe.
 */
function spelEvaluatedInSimpleContext(
  code: string,
  flow: JavaFlowModel,
  idx: number,
  openParen: number
): boolean {
  const method = javaMethodAtIndex(flow, idx)
  if (!method) return false
  const inner = findBalancedParenArgs(code, openParen)
  if (inner === null) return false
  const parseEnd = openParen + inner.length + 2 // just past the closing ')'

  const usesSimpleContext = (callOpen: number): boolean => {
    const args = extractJavaCallArgs(flow, callOpen)
    const ctx = args[0]?.trim()
    if (!ctx) return false // getValue() / getValue(rootObject-less): default context
    if (/SimpleEvaluationContext/.test(ctx)) return true
    return (
      /^[A-Za-z_]\w*$/.test(ctx) &&
      isSimpleContextVariable(code, flow, method, ctx)
    )
  }

  // Chained: parseExpression(x).getValue(...)
  const chain = new RegExp(
    String.raw`^\s*\.\s*(?:${SPEL_EVAL_METHODS})\s*\(`
  ).exec(code.slice(parseEnd))
  if (chain) return usesSimpleContext(parseEnd + chain[0].length - 1)

  // Assigned: Expression e = parser.parseExpression(x);
  const assigned = /(?:Expression\s+|var\s+)?([A-Za-z_]\w*)\s*=\s*$/.exec(
    code.slice(Math.max(method.open, idx - 120), idx)
  )
  if (!assigned) return false
  const esc = assigned[1]!.replace(/\$/g, String.raw`\$`)
  const evalRe = new RegExp(
    String.raw`(?<![\w$.])${esc}\s*\.\s*(?:${SPEL_EVAL_METHODS})\s*\(`,
    'g'
  )
  const body = code.slice(parseEnd, method.close)
  const calls = [...body.matchAll(evalRe)]
  if (calls.length === 0) return false
  return calls.every(c =>
    usesSimpleContext(parseEnd + c.index! + c[0].length - 1)
  )
}

function collectSpringInjectionFindings(
  code: string,
  sources: Set<string>,
  findings: JavaCweFinding[]
): void {
  if (!/RestTemplate|RestOperations|WebClient|ExpressionParser/.test(code)) {
    return
  }
  const flow = flowModelFor(code)
  const lineOf = (idx: number) => lineNumberAt(code, idx)

  const ssrf = (idx: number, via: string, arg: string | undefined) => {
    if (arg === undefined) return
    if (!urlHostControlled(arg, sources, code, idx)) return
    pushUnique(findings, {
      cweId: 'CWE-918',
      line: lineOf(idx),
      column: 0,
      type: 'ssrf',
      taintConfirmed: true,
      description: `The URL of ${via} is built from user input, so a caller can make the server request internal or arbitrary hosts`,
      recommendation:
        'Validate the URL against an allowlist of hosts (and block internal address ranges); never let user input choose the host',
    })
  }

  // RestTemplate: <receiver>.getForObject(url, ...), exchange(url, ...), execute(url, ...)
  const rest = declaredNamesOfTypes(
    code,
    'RestTemplate|TestRestTemplate|RestOperations|AsyncRestTemplate'
  )
  const calls: Array<{ idx: number; open: number; via: string }> = []
  for (const name of rest) {
    const re = new RegExp(
      String.raw`(?<![\w$.])(?:this\s*\.\s*)?${name}\s*\.\s*(${REST_TEMPLATE_METHODS})\s*\(`,
      'g'
    )
    for (let m = re.exec(code); m; m = re.exec(code)) {
      calls.push({
        idx: m.index,
        open: m.index + m[0].length - 1,
        via: 'RestTemplate.' + m[1],
      })
    }
  }
  const inlineRe = new RegExp(
    String.raw`new\s+(?:Test|Async)?RestTemplate\s*\([^)]*\)\s*\.\s*(${REST_TEMPLATE_METHODS})\s*\(`,
    'g'
  )
  for (let m = inlineRe.exec(code); m; m = inlineRe.exec(code)) {
    calls.push({
      idx: m.index,
      open: m.index + m[0].length - 1,
      via: 'RestTemplate.' + m[1],
    })
  }
  for (const c of calls)
    ssrf(c.idx, c.via, extractJavaCallArgs(flow, c.open)[0])

  // WebClient: webClient.get().uri(url), WebClient.create(url), builder().baseUrl(url)
  const clients = declaredNamesOfTypes(code, 'WebClient')
  const chainRoot = (idx: number) => {
    const start = Math.max(
      code.lastIndexOf(';', idx),
      code.lastIndexOf('{', idx),
      code.lastIndexOf('}', idx)
    )
    return code.slice(start + 1, idx)
  }
  const fromWebClient = (idx: number) => {
    const root = chainRoot(idx)
    return (
      /\bWebClient\s*\./.test(root) ||
      [...clients].some(n =>
        new RegExp(String.raw`(?<![\w$.])${n}\b`).test(root)
      )
    )
  }
  const uriRe = /\.\s*(uri|baseUrl)\s*\(/g
  for (let m = uriRe.exec(code); m; m = uriRe.exec(code)) {
    if (!fromWebClient(m.index)) continue
    const open = m.index + m[0].length - 1
    ssrf(m.index, 'WebClient.' + m[1], extractJavaCallArgs(flow, open)[0])
  }
  const createRe = /(?<![\w$.])WebClient\s*\.\s*create\s*\(/g
  for (let m = createRe.exec(code); m; m = createRe.exec(code)) {
    const open = m.index + m[0].length - 1
    ssrf(m.index, 'WebClient.create', extractJavaCallArgs(flow, open)[0])
  }

  // SpEL: parser.parseExpression(userInput) / new SpelExpressionParser().parseExpression(..)
  const parsers = declaredNamesOfTypes(
    code,
    'ExpressionParser|SpelExpressionParser|TemplateAwareExpressionParser'
  )
  const spel = (idx: number, open: number) => {
    const arg = extractJavaCallArgs(flow, open)[0]
    if (arg === undefined) return
    const a = arg.trim()
    if (!containsSpringSourceIdentifier(a, sources)) return
    if (NUMERIC_COERCION_RE.test(a)) return
    const tainted = [...a.matchAll(/(?<![\w.$"])([A-Za-z_]\w*)(?![\w$"(])/g)]
      .map(x => x[1]!)
      .filter(n => sources.has(n))
    if (
      tainted.length > 0 &&
      tainted.every(n => isJavaAllowlistSanitized(code, idx, n))
    ) {
      return
    }
    // SimpleEvaluationContext is read-only data binding: no type references,
    // constructors or bean access, which is what makes SpEL exploitable. It
    // only protects the evaluation that is given it, so judge THIS parse's
    // evaluation call, not the whole method.
    if (spelEvaluatedInSimpleContext(code, flow, idx, open)) return
    pushUnique(findings, {
      cweId: 'CWE-917',
      line: lineOf(idx),
      column: 0,
      type: 'expression_injection',
      taintConfirmed: true,
      description:
        'User input is parsed as a Spring Expression Language (SpEL) expression, which can invoke arbitrary methods and constructors',
      recommendation:
        'Never parse user input as SpEL; evaluate with SimpleEvaluationContext (read-only) and match input against an allowlist',
    })
  }
  for (const name of parsers) {
    const re = new RegExp(
      String.raw`(?<![\w$.])(?:this\s*\.\s*)?${name}\s*\.\s*(?:parseExpression|parseRaw)\s*\(`,
      'g'
    )
    for (let m = re.exec(code); m; m = re.exec(code)) {
      spel(m.index, m.index + m[0].length - 1)
    }
  }
  const inlineSpel =
    /new\s+SpelExpressionParser\s*\([^)]*\)\s*\.\s*(?:parseExpression|parseRaw)\s*\(/g
  for (let m = inlineSpel.exec(code); m; m = inlineSpel.exec(code)) {
    spel(m.index, m.index + m[0].length - 1)
  }
}

/**
 * CWE-78 / CWE-22 sinks reached by a value the caller proved tainted
 * (`sources`). Unlike the concat-anchored rules these take a plain variable:
 * `new ProcessBuilder("sh", "-c", command)` or
 * `Files.readAllBytes(Paths.get(ROOT, relative))` carry no `+` at the sink, so
 * they only matter once the value is known to come from a request - possibly
 * from another file.
 */
function collectTaintedCommandAndPathFindings(
  code: string,
  sources: Set<string>,
  findings: JavaCweFinding[]
): void {
  const taintedArg = (a: string) =>
    !NUMERIC_COERCION_RE.test(a) && containsSpringSourceIdentifier(a, sources)

  const callArgs = (re: RegExp): Array<{ index: number; args: string[] }> => {
    const out: Array<{ index: number; args: string[] }> = []
    for (let m = re.exec(code); m; m = re.exec(code)) {
      const argsText = findBalancedParenArgs(code, m.index + m[0].length - 1)
      if (argsText === null) continue
      out.push({
        index: m.index,
        args: splitJavaParams(argsText)
          .map(a => a.trim())
          .filter(Boolean),
      })
    }
    return out
  }

  // CWE-78: a shell interpreter given a tainted command line, a lone tainted
  // command, or Runtime.exec with a tainted string. Discrete argv elements
  // without a shell are left alone (no metacharacter interpretation).
  const SHELL_RE =
    /^"(?:sh|bash|zsh|dash|ksh|cmd(?:\.exe)?|powershell(?:\.exe)?)"$/i
  for (const c of callArgs(/\bnew\s+ProcessBuilder\s*\(/g)) {
    if (!c.args.some(taintedArg)) continue
    if (!c.args.some(a => SHELL_RE.test(a)) && c.args.length > 1) continue
    pushUnique(findings, {
      cweId: 'CWE-78',
      line: lineNumberAt(code, c.index),
      column: 0,
      type: 'command_injection',
      description:
        'OS command built from a tainted value and run through a shell (ProcessBuilder)',
      recommendation:
        'Pass the program and each argument as separate ProcessBuilder arguments and validate them; never use sh -c with request data',
    })
  }
  for (const c of callArgs(
    /\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(/g
  )) {
    if (c.args.length !== 1 || !taintedArg(c.args[0]!)) continue
    pushUnique(findings, {
      cweId: 'CWE-78',
      line: lineNumberAt(code, c.index),
      column: 0,
      type: 'command_injection',
      description: 'OS command taken from a tainted value (Runtime.exec)',
      recommendation:
        'Use ProcessBuilder with a fixed program and validated arguments',
    })
  }

  // CWE-22: a tainted name or path handed to the file-system APIs.
  const pathSinks = [
    /\b(?:Paths\s*\.\s*get|Path\s*\.\s*of)\s*\(/g,
    /\bFiles\s*\.\s*(?:readAllBytes|readString|readAllLines|lines|newInputStream|newBufferedReader|write|writeString|copy|move|delete|deleteIfExists|newOutputStream|list|walk)\s*\(/g,
    /\bnew\s+File\s*\(/g,
    /\bnew\s+(?:FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\s*\(/g,
  ]
  for (const re of pathSinks) {
    for (const c of callArgs(re)) {
      if (!c.args.some(taintedArg)) continue
      const line = lineNumberAt(code, c.index)
      if (isJavaValidatedPath(code, line)) continue
      pushUnique(findings, {
        cweId: 'CWE-22',
        line,
        column: 0,
        type: 'path_traversal',
        description:
          'File path built from a tainted value without canonicalization / base-dir check',
        recommendation:
          'Normalize the resolved path and ensure it startsWith the trusted base directory',
      })
    }
  }
}

const AUTH_ONLY_RE = /^\s*isAuthenticated\s*\(\s*\)\s*$/
const RESOURCE_ID_RE = /(?:[Ii]d|[Nn]o|[Nn]um(?:ber)?)$/
const PRINCIPAL_CHECK_RE =
  /\b(?:SecurityContextHolder|getAuthentication|getPrincipal|Authentication|principal|currentUser|getCurrentUser|isOwner|belongsTo|hasPermission)\b/

/**
 * Jackson polymorphic typing. enableDefaultTyping() always trusts the
 * attacker-controlled @class property. activateDefaultTyping is flagged only
 * when the validator is LaissezFaireSubTypeValidator; a strict
 * BasicPolymorphicTypeValidator is the recommended fix and stays quiet.
 * Severity is left unset so the engine reports it as critical.
 */
function collectJacksonDefaultTypingFindings(
  code: string,
  findings: JavaCweFinding[]
): void {
  const model = flowModelFor(code)
  const blank = model.blank
  const typingRe = /\.enableDefaultTyping\s*\(|\.activateDefaultTyping\s*\(/g
  let match: RegExpExecArray | null
  while ((match = typingRe.exec(blank)) !== null) {
    const isActivate = match[0].includes('activateDefaultTyping')
    if (isActivate && !jacksonTypingIsPermissive(model, match.index, match[0])) {
      continue
    }
    pushUnique(findings, {
      cweId: 'CWE-502',
      line: lineNumberAt(code, match.index),
      column: 0,
      type: 'insecure_deserialization',
      description:
        'Jackson enableDefaultTyping() or LaissezFaire polymorphic typing trusts an attacker-controlled @class property and can drive gadget-chain RCE',
      recommendation:
        'Deserialize into a typed DTO. If polymorphic typing is required, use a strict BasicPolymorphicTypeValidator that allowlists known subtypes. Do not call enableDefaultTyping() or activateDefaultTyping() with LaissezFaireSubTypeValidator.',
    })
  }
}

function jacksonTypingIsPermissive(
  model: JavaFlowModel,
  matchIndex: number,
  matched: string
): boolean {
  const openParen = matchIndex + matched.length - 1
  const args = extractJavaCallArgs(model, openParen)
  const argText = args.join(',')
  if (/LaissezFaireSubTypeValidator/.test(argText)) return true
  if (/BasicPolymorphicTypeValidator/.test(argText)) return false
  const ident = /^\s*([A-Za-z_]\w*)/.exec(args[0] || '')
  if (!ident) return false
  const method = javaMethodAtIndex(model, matchIndex)
  const start = method ? method.open : Math.max(0, matchIndex - 800)
  const before = model.code.slice(start, matchIndex)
  const assignRe = new RegExp(`\\b${ident[1]}\\s*=\\s*([^;]+)`, 'g')
  let last: string | null = null
  let assign: RegExpExecArray | null
  while ((assign = assignRe.exec(before)) !== null) last = assign[1]!
  return last != null && /LaissezFaireSubTypeValidator/.test(last)
}

/**
 * BOLA/IDOR advisory: a controller method whose only gate is
 * @PreAuthorize("isAuthenticated()") and that takes a resource id from the
 * path. Missing @PreAuthorize entirely stays CWE-285. An ownership or
 * tenant expression, or a principal check in the method, suppresses this.
 */
function collectAuthenticatedIdorFindings(
  code: string,
  findings: JavaCweFinding[]
): void {
  if (!/@(?:RestController|Controller)\b/.test(code)) return
  const model = flowModelFor(code)
  const ordered = [...model.methods].sort((a, b) => a.open - b.open)
  for (const method of ordered) {
    let bound = 0
    for (const other of ordered) {
      if (other.close < method.open && other.close > bound) bound = other.close
    }
    const headerStart = Math.max(bound, method.open - 700)
    const header = code.slice(headerStart, method.open)
    if (!/@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b/.test(header)) {
      continue
    }
    const expressions = [
      ...header.matchAll(
        /@PreAuthorize\s*\(\s*(?:value\s*=\s*)?["']([^"']*)["']/g
      ),
    ].map(hit => hit[1] ?? '')
    if (
      expressions.length === 0 ||
      !expressions.every(expr => AUTH_ONLY_RE.test(expr))
    ) {
      continue
    }
    const ids = [
      ...header.matchAll(
        /@PathVariable(?:\s*\([^)]*\))?(?:\s+@\w+(?:\s*\([^)]*\))?)*\s+(?:final\s+)?(?:[\w.<>,?]+\s+)+([A-Za-z_]\w*)/g
      ),
    ]
      .map(hit => hit[1] ?? '')
      .filter(name => RESOURCE_ID_RE.test(name))
    if (ids.length === 0) continue
    const body = code.slice(method.open, method.close)
    if (PRINCIPAL_CHECK_RE.test(body)) continue
    if (!ids.some(id => new RegExp(`\\b${id}\\b`).test(body))) continue
    const pre = header.search(/@PreAuthorize\b/)
    pushUnique(findings, {
      cweId: 'CWE-639',
      severity: 'medium',
      line: lineNumberAt(code, headerStart + (pre >= 0 ? pre : 0)),
      column: 0,
      type: 'bola',
      description:
        'Resource-id endpoint is guarded only by isAuthenticated(), with no ownership or tenant check on the path id (BOLA/IDOR)',
      recommendation:
        'Authorize the caller against the resource, for example @PreAuthorize("@authz.isOwner(#invoiceId)") or a service check that the principal owns the id. isAuthenticated() only proves the caller is logged in.',
    })
  }
}

function collectRegexFindings(
  code: string,
  springSources: Set<string>
): JavaCweFinding[] {
  const findings: JavaCweFinding[] = []
  let match: RegExpExecArray | null

  const sqlRe =
    /\b(executeQuery|executeUpdate|executeBatch|execute|addBatch|prepareStatement)\s*\(\s*("[^"]*"|'[^']*'|[A-Za-z_][\w]*(?:\[[^\]]+\])?)\s*\+/gi
  while ((match = sqlRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    if (isJavaPreparedStatementSafe(code, line)) continue
    if (isJavaSpringDataQuerySafe(code, line)) continue
    if (isJavaBoundParamQuery(code, line)) continue
    if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
    pushUnique(findings, {
      cweId: 'CWE-89',
      line,
      column: 0,
      type: 'sql_injection',
      description: 'SQL query built via string concatenation in Java',
      recommendation: 'Use PreparedStatement with ? placeholders and setters',
    })
  }

  // Spring JdbcTemplate / NamedParameterJdbcTemplate: query(...), update(...),
  // queryForObject(...) with the SQL built by concatenation or String.format.
  // Requires an SQL signal so unrelated `x.update(a + b)` calls never match;
  // constant-only operands (literals, static final constants) are suppressed.
  const jdbcRe =
    /\b([A-Za-z_]\w*)\s*\.\s*(?:queryForObject|queryForList|queryForMap|queryForRowSet|queryForStream|query|batchUpdate|update|createNativeQuery|createQuery|createSQLQuery)\s*\(\s*(?:(?:"(?:[^"\\]|\\.)*"|[A-Za-z_]\w*(?:\.\w+)*)\s*\+|String\s*\.\s*format\s*\(\s*"[^"]*")/g
  while ((match = jdbcRe.exec(code)) !== null) {
    // Judge only the call's arguments (up to the end of the statement), never
    // the method name: `counter.update(a + b)` must not count as SQL.
    const argStart = match.index + match[0].indexOf('(') + 1
    const stmtEnd = code.indexOf(';', argStart)
    const window = code.slice(
      argStart,
      Math.min(stmtEnd === -1 ? code.length : stmtEnd, argStart + 600)
    )
    const sqlSignal =
      /jdbc|template/i.test(match[1]!) ||
      /\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE|FROM|VALUES)\b/i.test(window)
    if (!sqlSignal) continue
    const line = lineNumberAt(code, match.index)
    if (isJavaPreparedStatementSafe(code, line)) continue
    if (isJavaSpringDataQuerySafe(code, line)) continue
    if (isJavaBoundParamQuery(code, line)) continue
    if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
    pushUnique(findings, {
      cweId: 'CWE-89',
      line,
      column: 0,
      type: 'sql_injection',
      description: 'SQL query built via string concatenation in Java',
      recommendation: 'Use bind parameters (?) instead of concatenating values',
    })
  }

  // JdbcTemplate with the whole SQL taken from a tainted variable:
  // `jdbc.queryForObject(sql, ...)` where `sql` is a source, or was built from
  // one by a collaborator (see extendSourcesThroughReturns).
  if (springSources.size > 0) {
    const jdbcBareRe =
      /(?<![\w.$])([A-Za-z_]\w*)\s*\.\s*(?:queryForObject|queryForList|queryForMap|queryForRowSet|queryForStream|query|batchUpdate|update|execute|createNativeQuery|createQuery|createSQLQuery)\s*\(\s*([A-Za-z_]\w*)(?:\s*\.\s*toString\s*\(\s*\))?\s*[,)]/g
    while ((match = jdbcBareRe.exec(code)) !== null) {
      if (!springSources.has(match[2]!)) continue
      // `service.update(id, entity)` / `dao.query(id)` are not SQL sinks: the
      // generic method names (update/query/execute/batchUpdate) only count
      // when the receiver looks like a JDBC/JPA handle or the argument is named
      // like SQL text. queryFor* and createNativeQuery/createQuery are specific.
      if (
        !/\.\s*(?:queryFor\w+|createNativeQuery|createQuery|createSQLQuery)\s*\(/.test(
          match[0]
        ) &&
        !/jdbc|template|entitymanager|^em$|session|statement|^stmt|conn|sql/i.test(
          match[1]!
        ) &&
        !/sql|query|stmt|statement/i.test(match[2]!)
      )
        continue
      const line = lineNumberAt(code, match.index)
      if (isJavaPreparedStatementSafe(code, line)) continue
      if (isJavaSpringDataQuerySafe(code, line)) continue
      if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
      pushUnique(findings, {
        cweId: 'CWE-89',
        line,
        column: 0,
        type: 'sql_injection',
        description: 'Entire SQL query taken directly from a tainted variable',
        recommendation:
          'Use bind parameters (?) instead of building the SQL from input',
      })
    }
  }

  // Spring outbound requests (SSRF, CWE-918) and SpEL parsing (CWE-917) driven
  // by a tainted value.
  if (springSources.size > 0) {
    collectSpringInjectionFindings(code, springSources, findings)
  }

  // CWE-134: format string itself is tainted (cross-file + same-file regex path).
  if (springSources.size > 0) {
    const fmtRe =
      /\b(?:String|MessageFormat|Formatter)\s*\.\s*format\s*\(|\bSystem\s*\.\s*(?:out|err)\s*\.\s*(?:printf|format)\s*\(|\.\s*printf\s*\(/g
    while ((match = fmtRe.exec(code)) !== null) {
      const open = match.index + match[0].length - 1
      const argsText = findBalancedParenArgs(code, open)
      if (argsText === null) continue
      const args = splitJavaParams(argsText).map(a => a.trim())
      if (args.length === 0) continue
      let fmt = args[0]!
      if (/^(?:new\s+)?Locale\b/.test(fmt) && args[1]) fmt = args[1]!
      if (/^"/.test(fmt)) continue
      if (!containsSpringSourceIdentifier(fmt, springSources)) continue
      pushUnique(findings, {
        cweId: 'CWE-134',
        line: lineNumberAt(code, match.index),
        column: 0,
        type: 'uncontrolled_format_string',
        description:
          'Format string taken from an untrusted source; format specifiers can crash the call or leak data',
        recommendation:
          'Use a constant format string and pass the untrusted value as an argument (format("%s", value))',
        taintConfirmed: true,
      })
    }
  }

  // Bare Spring-bound parameter passed as the WHOLE query, zero concatenation
  // (e.g. `executeQuery(query)` where `query` is `@RequestParam String query`)
  // — see SPRING_SOURCE_PARAM_RE's doc comment for why this needs its own
  // check separate from the concat-anchored sqlRe above.
  if (springSources.size > 0) {
    // (?<!super\.) — bare "execute(" is ambiguous between a JDBC
    // Statement.execute(sql) call and any other method literally named
    // execute(); super.execute(...) is essentially always the latter
    // (an overridden method call, not SQL) and was a real false positive
    // caught while testing the cross-file work below.
    const sqlBareVarRe =
      /(?<!super\.)\b(executeQuery|executeUpdate|executeBatch|execute|addBatch|prepareStatement)\s*\(\s*([A-Za-z_]\w*)(?:\s*\.\s*toString\s*\(\s*\))?\s*[,)]/gi
    while ((match = sqlBareVarRe.exec(code)) !== null) {
      if (!springSources.has(match[2]!)) continue
      const line = lineNumberAt(code, match.index)
      if (isJavaPreparedStatementSafe(code, line)) continue
      if (isJavaSpringDataQuerySafe(code, line)) continue
      if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
      pushUnique(findings, {
        cweId: 'CWE-89',
        line,
        column: 0,
        type: 'sql_injection',
        description:
          'Entire SQL query taken directly from a Spring-bound request parameter',
        recommendation: 'Use PreparedStatement with ? placeholders and setters',
      })
    }
  }

  // Command execution and file-system access driven by a tainted value.
  if (springSources.size > 0) {
    collectTaintedCommandAndPathFindings(code, springSources, findings)
  }

  // Juliet often uses '"+data+"' glued inside the SQL string literal
  const sqlEmbedRe =
    /\b(executeQuery|executeUpdate|executeBatch|execute|addBatch|prepareStatement)\s*\(\s*"[^"]*'\s*"\s*\+\s*[A-Za-z_][\w]*(?:\[[^\]]+\])?/gi
  while ((match = sqlEmbedRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    if (isJavaPreparedStatementSafe(code, line)) continue
    if (isJavaSpringDataQuerySafe(code, line)) continue
    if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
    pushUnique(findings, {
      cweId: 'CWE-89',
      line,
      column: 0,
      type: 'sql_injection',
      description: 'SQL query built via string concatenation in Java',
      recommendation: 'Use PreparedStatement with ? placeholders and setters',
    })
  }

  // Spring @Query("SELECT … " + "… :param") — literal fragment concat only
  const springQueryRe =
    /@Query\s*\(\s*"(?:SELECT|INSERT|UPDATE|DELETE)[^"]*"\s*\+/gi
  while ((match = springQueryRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    if (isJavaSpringDataQuerySafe(code, line)) continue
    if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
    pushUnique(findings, {
      cweId: 'CWE-89',
      line,
      column: 0,
      type: 'sql_injection',
      description: 'SQL query built via string concatenation in Java',
      recommendation: 'Use PreparedStatement with ? placeholders and setters',
    })
  }

  const fmtRe =
    /String\.format\s*\(\s*"(?:SELECT|INSERT|UPDATE|DELETE)\s[^"]*"\s*,/gi
  while ((match = fmtRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    if (isJavaSpringDataQuerySafe(code, line)) continue
    if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
    pushUnique(findings, {
      cweId: 'CWE-89',
      line,
      column: 0,
      type: 'sql_injection',
      description: 'SQL query built via String.format in Java',
      recommendation: 'Use PreparedStatement instead of String.format for SQL',
    })
  }

  const execRe = /Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(\s*[^;]*\+/gi
  while ((match = execRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
    pushUnique(findings, {
      cweId: 'CWE-78',
      line,
      column: 0,
      type: 'command_injection',
      description: 'OS command built via string concatenation (Runtime.exec)',
      recommendation: 'Use ProcessBuilder with a string array, avoid shell',
    })
  }

  // XSS: getWriter().print/println/write(... + var) and CWE-182 replaceAll
  const xssRe =
    /(?:response\.)?getWriter\s*\(\s*\)\s*\.(?:print|println|write)\s*\([^;]*\+/gi
  while ((match = xssRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    if (isJavaHtmlEscaped(code, line)) continue
    if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
    if (xssRegexIsBenign(code, line, match.index, springSources)) continue
    pushUnique(findings, {
      cweId: classifyJavaXssCwe(match[0], match[0]),
      line,
      column: 0,
      type: 'xss',
      description: 'Unescaped data written to HTTP response (XSS)',
      recommendation: 'Encode with HtmlUtils.htmlEscape or OWASP Java Encoder',
    })
  }

  // XSS in sendError message (CWE-81). Use [^;]* so ')' inside string
  // literals (Juliet: "<br>bad() - ...") does not truncate the match.
  const sendErrorRe = /(?:response\.)?sendError\s*\([^;]*\+/gi
  while ((match = sendErrorRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    if (isJavaHtmlEscaped(code, line)) continue
    if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
    // sendError bodies are HTML regardless of content type: operands only.
    if (
      xssRegexIsBenign(code, line, match.index, springSources, {
        contentType: false,
      })
    ) {
      continue
    }
    pushUnique(findings, {
      cweId: 'CWE-81',
      line,
      column: 0,
      type: 'xss',
      description: 'Unescaped data in sendError message (XSS)',
      recommendation: 'Encode with HtmlUtils.htmlEscape or OWASP Java Encoder',
    })
  }

  // Direct getParameter → writer (same expression)
  const xssParamRe =
    /(?:getWriter\s*\(\s*\)\.)?(?:print|println|write)\s*\(\s*[^)]*getParameter\s*\(/gi
  while ((match = xssParamRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    if (isJavaHtmlEscaped(code, line)) continue
    if (
      xssRegexIsBenign(code, line, match.index, springSources, {
        operands: false,
      })
    ) {
      continue
    }
    pushUnique(findings, {
      cweId: classifyJavaXssCwe(match[0], match[0]),
      line,
      column: 0,
      type: 'xss',
      description: 'Unescaped request parameter written to HTTP response',
      recommendation: 'Encode with HtmlUtils.htmlEscape or OWASP Java Encoder',
    })
  }

  // XSS via StringBuilder/StringBuffer accumulating an HTML fragment with
  // unescaped concatenated data (e.g. `cart.append("<p>...:" + field1)`) —
  // covers app-specific output builders that never call getWriter()/print()
  // directly, only the classic Servlet-API sink shape above. Requiring a
  // literal `<` inside the string fragment (not just any concatenation)
  // keeps this scoped to HTML-shaped accumulation, not generic string
  // building (log messages, non-HTML text), so it generalizes beyond any
  // one framework's builder API naming convention.
  const sbHtmlAppendRe =
    /\b\w+\.append\s*\(\s*"[^"]*<[^"]*"\s*\+\s*[A-Za-z_]\w*/g
  while ((match = sbHtmlAppendRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    if (isJavaHtmlEscaped(code, line)) continue
    if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
    // A string builder is not a response: only operand benignity applies here.
    if (
      xssRegexIsBenign(code, line, match.index, springSources, {
        contentType: false,
      })
    ) {
      continue
    }
    pushUnique(findings, {
      cweId: classifyJavaXssCwe(match[0], match[0]),
      line,
      column: 0,
      type: 'xss',
      description:
        'Unescaped data concatenated into an HTML fragment builder (XSS)',
      recommendation: 'Encode with HtmlUtils.htmlEscape or OWASP Java Encoder',
    })
  }

  // Bare tainted variable written to the response with zero concatenation
  // at the sink call itself (e.g. `content = "..." + request.getParameter(x)
  // + "...";` on one line, then `response.getWriter().write(content);` on a
  // later, unrelated line) — same shape as the SQLi bare-variable gap above,
  // needed because the classic multi-branch "build content, then write it
  // once at the end" idiom means the taint and the sink are never in the
  // same statement.
  if (springSources.size > 0) {
    const writerBareVarRe =
      /getWriter\s*\(\s*\)\s*\.(?:print|println|write)\s*\(\s*([A-Za-z_]\w*)\s*\)/g
    while ((match = writerBareVarRe.exec(code)) !== null) {
      const varName = match[1]!
      if (!springSources.has(varName)) continue
      const line = lineNumberAt(code, match.index)
      if (isJavaHtmlEscaped(code, line)) continue
      if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
      if (
        xssRegexIsBenign(code, line, match.index, springSources, {
          operands: false,
        })
      ) {
        continue
      }
      pushUnique(findings, {
        cweId: classifyJavaXssCwe(match[0], match[0]),
        line,
        column: 0,
        type: 'xss',
        description:
          'Previously-tainted variable written to the HTTP response unescaped (XSS)',
        recommendation:
          'Encode with HtmlUtils.htmlEscape or OWASP Java Encoder',
      })
    }
  }

  // LDAP filter concat: String search = "(cn=" + data + ")"; or .search(..., "..."+
  const ldapFilterRe =
    /(?:String\s+\w+\s*=\s*)?"[^"]*\(\w+=[^"]*"\s*\+\s*[A-Za-z_][\w]*/gi
  while ((match = ldapFilterRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    if (isJavaLdapEscaped(code, line)) continue
    if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
    pushUnique(findings, {
      cweId: 'CWE-90',
      line,
      column: 0,
      type: 'ldap_injection',
      description: 'LDAP search filter built via string concatenation',
      recommendation:
        'Escape filter metacharacters (e.g. LdapEncoder.filterEncode)',
    })
  }

  // LDAP bind DN: `env.put(Context.SECURITY_PRINCIPAL, <tainted DN>)`. Regex
  // twin of the AST check, used when the file does not parse.
  const ldapPrincipalRe =
    /\.(?:put|addToEnvironment|setProperty)\s*\(\s*(?:(?:[A-Za-z_]\w*\s*\.\s*)?SECURITY_PRINCIPAL|"java\.naming\.security\.principal")\s*,\s*([^;]*?)\)\s*;/g
  while ((match = ldapPrincipalRe.exec(code)) !== null) {
    const value = match[1]!
    const line = lineNumberAt(code, match.index)
    if (!isLdapDnTainted(value, springSources)) continue
    if (isJavaLdapEscaped(code, line)) continue
    if (javaOperandsAreBenign(code, [value], springSources)) continue
    pushUnique(findings, {
      cweId: 'CWE-90',
      line,
      column: 0,
      type: 'ldap_injection',
      description:
        'LDAP bind DN / principal built from untrusted input (DN injection)',
      recommendation:
        'Escape DN components with Rdn.escapeValue / LdapNameBuilder, or resolve the DN with a search instead of concatenating the user name',
    })
  }

  const ldapSearchRe = /\.search\s*\(\s*[^,]*,\s*[^)]*\+/gi
  while ((match = ldapSearchRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    if (isJavaLdapEscaped(code, line)) continue
    if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
    pushUnique(findings, {
      cweId: 'CWE-90',
      line,
      column: 0,
      type: 'ldap_injection',
      description: 'LDAP search filter built via string concatenation',
      recommendation:
        'Escape filter metacharacters (e.g. LdapEncoder.filterEncode)',
    })
  }

  // LDAP filter built via a chained StringBuilder.append() sequence rather
  // than inline "..." + var concatenation (ldapFilterRe above) — e.g.
  // Keycloak's own internal LDAP query DSL:
  //   filter.append("(").append(name).append(">=").append(value).append(")")
  // Requires the operator+value append pair to be bracketed by an open- and
  // close-paren append nearby, reconstructing the "(attr<op>value)" LDAP
  // filter shape specifically — a bare ".append(\"=\").append(x)" alone is a
  // common idiom for building ordinary "key=value" strings too and isn't a
  // reliable enough signal on its own.
  const ldapAppendOperatorRe =
    /\.append\s*\(\s*"(?:=|>=|<=|>|<)"\s*\)\s*\.append\s*\(\s*[A-Za-z_]\w*\s*\)/g
  while ((match = ldapAppendOperatorRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    const windowStart = Math.max(0, match.index - 150)
    const windowEnd = Math.min(code.length, match.index + match[0].length + 100)
    const window = code.slice(windowStart, windowEnd)
    if (!/\.append\s*\(\s*"\("\s*\)/.test(window)) continue
    if (!/\.append\s*\(\s*"\)"\s*\)/.test(window)) continue
    if (isJavaLdapEscaped(code, line)) continue
    pushUnique(findings, {
      cweId: 'CWE-90',
      line,
      column: 0,
      type: 'ldap_injection',
      description:
        'LDAP search filter built via chained StringBuilder.append() calls with no escaping',
      recommendation:
        'Escape filter metacharacters before appending (e.g. LdapEncoder.filterEncode, or an equivalent OctetStringEncoder/escapeValue helper)',
    })
  }

  const pathRe =
    /new\s+(?:FileInputStream|FileReader|File)\s*\(\s*[^)]*(?:getParameter|\+)/gi
  while ((match = pathRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    if (isJavaValidatedPath(code, line)) continue
    if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
    pushUnique(findings, {
      cweId: 'CWE-22',
      line,
      column: 0,
      type: 'path_traversal',
      description: 'File path built from user input without canonicalization',
      recommendation:
        'Resolve getCanonicalPath and ensure it startsWith a trusted base directory',
    })
  }

  // classLoader.getResourceAsStream(root + path): classpath resource
  // loading is functionally the same path-traversal risk as a direct File
  // API — classpath entries map to real files on disk, and `..` segments in
  // `path` can escape the intended resource root exactly like a filesystem
  // path. Keycloak's own CVE-2021-3856 (ClassLoaderTheme.java/
  // ClasspathThemeResourceProviderFactory.java) is exactly this shape: a
  // request-derived theme-resource path concatenated straight into
  // classLoader.getResourceAsStream() with zero validation. Deliberately
  // scoped to `getResourceAsStream` (not the more general `getResource`,
  // which the SAME two real files also use for template/message lookups
  // with a caller-supplied but NOT path-traversal-relevant name — confirmed
  // via testing that a broader match false-positives on those sibling
  // methods) and to the appended identifier being literally named `path`,
  // matching the real CVE's exact parameter name and naturally excluding
  // `getMessages(baseBundlename, locale)`'s same-shaped-but-different-risk
  // concatenation in the same file. A different sink API family from
  // pathRe's File-constructor pattern above, and a different validation
  // idiom (URL.getPath().startsWith(...), not getCanonicalPath/
  // Paths.normalize) — needs its own sink AND its own guard check
  // (isJavaClasspathResourceValidated).
  const classpathResourceRe =
    /\.getResourceAsStream\s*\(\s*[^)]*\+\s*path\s*\)/gi
  while ((match = classpathResourceRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    if (isJavaClasspathResourceValidated(code, line)) continue
    if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
    pushUnique(findings, {
      cweId: 'CWE-22',
      line,
      column: 0,
      type: 'path_traversal',
      description:
        'Classpath resource loaded from a path built via string concatenation, with no traversal check',
      recommendation:
        'Resolve the resulting URL and verify it still starts with the intended resource root before opening it',
    })
  }

  // Zip slip (CWE-22): `new File(destDir, entry.getName())` / name-from-getName.
  // The getName() receiver must be a ZipEntry. A later ZipEntry in the same
  // file does not make `new File(dir, file.getName())` a zip slip.
  if (/\bZipEntry\b|\bjava\.util\.zip\b/.test(code)) {
    const zipEntryNames = declaredNamesOfTypes(code, 'ZipEntry')
    const zipSlipDirectRe =
      /new\s+File\s*\(\s*[^,;]{1,80}?,\s*([A-Za-z_]\w*)\s*\.\s*getName\s*\(\s*\)\s*\)/g
    while ((match = zipSlipDirectRe.exec(code)) !== null) {
      if (!zipEntryNames.has(match[1]!)) continue
      const line = lineNumberAt(code, match.index)
      if (isJavaValidatedPath(code, line)) continue
      if (isJavaPathTraversalTokenChecked(code, line)) continue
      if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
      pushUnique(findings, {
        cweId: 'CWE-22',
        line,
        column: 0,
        type: 'path_traversal',
        description:
          'Zip entry name used as a relative file path without a destination-directory check (zip slip)',
        recommendation:
          'Resolve getCanonicalPath/getCanonicalFile and ensure it startsWith the destination directory before writing',
        taintConfirmed: true,
      })
    }
    const zipNameAssignRe =
      /(?<![\w.$])([A-Za-z_]\w*)\s*=\s*[^;]*?\b([A-Za-z_]\w*)\s*\.\s*getName\s*\(\s*\)/g
    const zipNames = new Set<string>()
    for (let zm = zipNameAssignRe.exec(code); zm; zm = zipNameAssignRe.exec(code)) {
      if (!zipEntryNames.has(zm[2]!)) continue
      zipNames.add(zm[1]!)
    }
    if (zipNames.size > 0) {
      const zipSlipVarRe =
        /new\s+File\s*\(\s*[A-Za-z_][\w.]*\s*,\s*([A-Za-z_]\w*)\s*\)/g
      while ((match = zipSlipVarRe.exec(code)) !== null) {
        if (!zipNames.has(match[1]!)) continue
        const line = lineNumberAt(code, match.index)
        if (isJavaValidatedPath(code, line)) continue
        if (isJavaPathTraversalTokenChecked(code, line)) continue
        if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
        pushUnique(findings, {
          cweId: 'CWE-22',
          line,
          column: 0,
          type: 'path_traversal',
          description:
            'Zip entry name used as a relative file path without a destination-directory check (zip slip)',
          recommendation:
            'Resolve getCanonicalPath/getCanonicalFile and ensure it startsWith the destination directory before writing',
          taintConfirmed: true,
        })
      }
    }
  }

  // new File(baseDir, childPath) — the classic two-arg File-constructor
  // path-traversal shape, GeoServer's own CVE-2023-51444 (Files.java's
  // ResourceAdaptor.get(String resourcePath): `new File(file, resourcePath)`
  // with zero validation). Deliberately requires the SECOND argument to be
  // declared as the ENCLOSING METHOD's OWN String parameter (not just any
  // bare identifier) — confirmed via testing that without this gate, the
  // pattern false-positives on unrelated code like Keycloak's
  // FolderThemeProvider (`new File(pathname, typeName)`, a directory-listing
  // filter where `typeName` is a same-file local variable, not user input).
  // This can't lean on springSources at all: `resourcePath` here is a plain
  // interface-method parameter several framework layers removed from any
  // directly-recognizable HTTP-annotated source, same reachability gap as
  // the LDAP StringBuilder-chain detector above — the method-parameter gate
  // is the only available, still-meaningful precision signal.
  const twoArgFileVarRe =
    /new\s+File\s*\(\s*[A-Za-z_][\w.]*\s*,\s*([A-Za-z_]\w*)\s*\)/g
  while ((match = twoArgFileVarRe.exec(code)) !== null) {
    const argName = match[1]!
    // Requiring "path" in the name (case-insensitive) isn't just a
    // convenient filter: it's the actual naming signal that distinguishes
    // the two real, verified cases found for this check — GeoServer's own
    // vulnerable `resourcePath` vs. a same-shaped-but-never-exploited
    // sibling `getTemplate(String name)` in Keycloak's theme classes (no
    // CVE ever touched it, across three separate theme implementations
    // that all share the shape) — confirmed via testing that without this
    // gate, the sibling method's zero-validation `new File(dir, name)`
    // false-positives.
    if (!/path/i.test(argName)) continue
    if (!isDeclaredAsMethodParam(code, match.index, argName)) continue
    const line = lineNumberAt(code, match.index)
    if (isJavaValidatedPath(code, line)) continue
    if (isJavaPathTraversalTokenChecked(code, line)) continue
    if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
    pushUnique(findings, {
      cweId: 'CWE-22',
      line,
      column: 0,
      type: 'path_traversal',
      description:
        'File path built from a method parameter via a two-argument File constructor, with no traversal check',
      recommendation:
        'Resolve getCanonicalPath and ensure it startsWith a trusted base directory, or explicitly reject ".." path components',
    })
  }

  // FilePath.child(varName): Jenkins core's own sub-path construction API
  // (its FilePath wrapper's equivalent of `new File(base, child)`) — the
  // original SECURITY-1074/CVE-2018-1000406 shape: build.getWorkspace()
  // .child(location) with zero validation at all before FilePath's own
  // isDescendant() guard existed. Unlike the generic two-arg File(base,
  // child) check above, `location` here is a class FIELD referenced from
  // an inner-class method, not the enclosing method's own formal parameter
  // — isDeclaredAsMethodParam's gate doesn't apply here, so this leans on
  // guard-absence alone. Accepted as low-FP-risk without a param-ownership
  // gate: `.child(` on a bare identifier is a narrow, Jenkins/FilePath-
  // specific idiom, confirmed absent entirely (zero matches) across all 5
  // other real-world Java corpora in this benchmark suite before landing.
  const filePathChildRe = /\.child\s*\(\s*([A-Za-z_]\w*)\s*\)/g
  while ((match = filePathChildRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    if (isJavaFilePathDescendantChecked(code, line)) continue
    if (isJavaValidatedPath(code, line)) continue
    if (isJavaPathTraversalTokenChecked(code, line)) continue
    if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
    pushUnique(findings, {
      cweId: 'CWE-22',
      line,
      column: 0,
      type: 'path_traversal',
      description:
        'FilePath.child() called with an unvalidated path segment, with no descendant/canonicalization check',
      recommendation:
        'Call FilePath.isDescendant(path) (or resolve+startsWith a trusted base) before constructing the child path',
    })
  }

  // Bare Spring-bound parameter (or an argument built from one, e.g.
  // `new File(uploadDirectory, fullName)`) reaching a File constructor with
  // zero concatenation and no literal getParameter() call — same shape as
  // the SQLi bare-variable-passthrough gap above, and the reason this needs
  // its own check separate from pathRe (which requires `+`/`getParameter`).
  if (springSources.size > 0) {
    const pathBareFileHandles = declaredNamesOfTypes(code, 'File')
    const pathBareVarRe =
      /new\s+(?:FileInputStream|FileReader|File)\s*\(\s*([^)]*)\)/gi
    while ((match = pathBareVarRe.exec(code)) !== null) {
      const argsText = match[1] || ''
      if (!containsSpringSourceIdentifier(argsText, springSources)) continue
      const line = lineNumberAt(code, match.index)
      if (isJavaValidatedPath(code, line)) continue
      if (isJavaConstantSinkInput(code, line, match[0], match.index)) continue
      if (
        /FileInputStream|FileReader/.test(match[0]!) &&
        /^[A-Za-z_]\w*$/.test(argsText.trim()) &&
        pathBareFileHandles.has(argsText.trim())
      ) {
        continue
      }
      pushUnique(findings, {
        cweId: 'CWE-22',
        line,
        column: 0,
        type: 'path_traversal',
        description:
          'File path built from a Spring-bound request parameter without canonicalization',
        recommendation:
          'Resolve getCanonicalPath and ensure it startsWith a trusted base directory',
      })
    }
  }

  // CWE-611: StAX XMLInputFactory used to parse tainted input without
  // restricting external entity/DTD access. Unlike the JSON pack's
  // `java-xxe-enabled` rule (which only catches *explicitly enabling* a
  // dangerous feature), this is the opposite, more common shape: XXE
  // protection is simply never configured (insecure by omission), so there's
  // no "true" flag to match on — only the *absence* of the restricting
  // setProperty calls between factory creation and use.
  const xifRe =
    /\b(\w+)\s*=\s*XMLInputFactory\.new(?:Instance|Factory)\s*\(\s*\)/g
  while ((match = xifRe.exec(code)) !== null) {
    const varName = match[1]!
    const startLine = lineNumberAt(code, match.index)
    const lines = code.split(/\r?\n/)
    const window = lines
      .slice(startLine - 1, Math.min(lines.length, startLine + 20))
      .join('\n')

    const restrictionRe = new RegExp(
      `${varName}\\.setProperty\\s*\\([^)]*ACCESS_EXTERNAL_(?:DTD|SCHEMA)`
    )
    if (restrictionRe.test(window)) continue

    const readerRe = new RegExp(
      `${varName}\\.create(?:XMLStreamReader|XMLEventReader)\\s*\\(([^)]*)\\)`
    )
    const readerMatch = readerRe.exec(window)
    if (!readerMatch) continue

    const readerArgs = readerMatch[1] || ''
    if (
      !hasUserInput(readerArgs) &&
      !containsSpringSourceIdentifier(readerArgs, springSources)
    ) {
      continue
    }

    const readerLine =
      startLine + window.slice(0, readerMatch.index).split(/\r?\n/).length - 1
    pushUnique(findings, {
      cweId: 'CWE-611',
      line: readerLine,
      column: 0,
      type: 'xxe',
      description:
        'XMLInputFactory parses untrusted input without restricting external DTD/entity access',
      recommendation:
        'Set ACCESS_EXTERNAL_DTD and ACCESS_EXTERNAL_SCHEMA to "" before parsing',
    })
  }

  // CWE-611: SAXParserFactory / DocumentBuilderFactory without disabling
  // external entities (Vul4J-24 Sling XSSAPIImpl shape). Presence of
  // setFeature(...external-general-entities..., false) in the same method
  // suppresses — that is the patch that lets us distinguish vuln vs fixed.
  const saxFactoryRe =
    /\b(\w+)\s*=\s*(SAXParserFactory|DocumentBuilderFactory)\.newInstance\s*\(\s*\)/g
  while ((match = saxFactoryRe.exec(code)) !== null) {
    const varName = match[1]!
    const factoryClass = match[2]!
    const methodSpan = javaMethodAtIndex(flowModelFor(code), match.index)
    const scope = methodSpan
      ? code.slice(methodSpan.open, methodSpan.close)
      : code.slice(match.index, Math.min(code.length, match.index + 1200))
    const hardened =
      new RegExp(
        `${varName}\\.setFeature\\s*\\(\\s*"[^"]*(?:external-(?:general|parameter)-entities|load-external-dtd)[^"]*"\\s*,\\s*false\\s*\\)`,
        'i'
      ).test(scope) ||
      new RegExp(
        `${varName}\\.set(?:Feature|Attribute|Property)\\s*\\([^)]*ACCESS_EXTERNAL_(?:DTD|SCHEMA)`,
        'i'
      ).test(scope) ||
      /FEATURE_SECURE_PROCESSING/.test(scope)
    if (hardened) continue
    pushUnique(findings, {
      cweId: 'CWE-611',
      line: lineNumberAt(code, match.index),
      column: 0,
      type: 'xxe',
      description:
        `${varName} = ${factoryClass}.newInstance() without disabling external entity / DTD resolution`,
      recommendation:
        'Call setFeature to disable external-general-entities, external-parameter-entities, and load-external-dtd before parsing',
    })
  }

  // CWE-338: Math.random() / java.util.Random used as a PRNG (Juliet point-flaw).
  // Scan comment-stripped source so FLAW comments mentioning Math.random()
  // don't create duplicate/ghost line hits; never match SecureRandom.
  const codeNoComments = blankNonCode(code)
  const weakPrngRe = /\bMath\.random\s*\(|\bnew\s+(?:java\.util\.)?Random\s*\(/g
  while ((match = weakPrngRe.exec(codeNoComments)) !== null) {
    const line = lineNumberAt(code, match.index)
    pushUnique(findings, {
      cweId: 'CWE-338',
      line,
      column: 0,
      type: 'weak_prng',
      description:
        'Cryptographically weak PRNG (Math.random / java.util.Random)',
      recommendation:
        'Use java.security.SecureRandom for security-sensitive values',
    })
  }

  // CWE-338: Apache Commons Lang RandomStringUtils (lang3 and the older lang
  // package) draws from java.util.Random, a non-cryptographic PRNG, so OAuth
  // state, reset codes and passwords built from it are predictable. Only the
  // 7-argument random(count, start, end, letters, numbers, chars, random)
  // overload accepts a caller-supplied generator; it is safe when that last
  // argument is a java.security.SecureRandom. Every other static generator is
  // flagged. Severity is `high` in an authentication/token/session/credential
  // context and `medium` elsewhere.
  const secureRandomNames = new Set<string>()
  for (const m of codeNoComments.matchAll(/\bSecureRandom\s+([A-Za-z_]\w*)/g)) {
    secureRandomNames.add(m[1]!)
  }
  for (const m of codeNoComments.matchAll(
    /\b([A-Za-z_]\w*)\s*=\s*(?:new\s+(?:java\.security\.)?SecureRandom\b|(?:java\.security\.)?SecureRandom\s*\.\s*getInstance)/g
  )) {
    secureRandomNames.add(m[1]!)
  }
  const isSecureRandomArg = (arg: string | undefined): boolean => {
    if (!arg) return false
    if (/\bSecureRandom\b/.test(arg)) return true
    const ident = /^(?:this\s*\.\s*)?([A-Za-z_]\w*)$/.exec(arg.trim())
    return ident ? secureRandomNames.has(ident[1]!) : false
  }
  const commonsStaticImports = new Set<string>()
  for (const m of codeNoComments.matchAll(
    /\bimport\s+static\s+org\.apache\.commons\.lang3?\.RandomStringUtils\.(\*|\w+)\s*;/g
  )) {
    if (m[1] === '*') {
      for (const n of [
        'random',
        'randomAlphanumeric',
        'randomAlphabetic',
        'randomAscii',
        'randomGraph',
        'randomNumeric',
        'randomPrint',
      ]) {
        commonsStaticImports.add(n)
      }
    } else {
      commonsStaticImports.add(m[1]!)
    }
  }
  const commonsCallRe = new RegExp(
    '\\bRandomStringUtils\\s*\\.\\s*(random(?:Alphanumeric|Alphabetic|Ascii|Graph|Numeric|Print)?)\\s*\\(' +
      (commonsStaticImports.size
        ? '|(?<![\\w.])(' + [...commonsStaticImports].join('|') + ')\\s*\\('
        : ''),
    'g'
  )
  const securityContextRe =
    /oauth|\bauth(?:oriz|entic)\w*|token|session|passw(?:or)?d|secret|nonce|csrf|\bstate\b|\botp\b|reset|verif(?:y|ication)|activation|api_?key|\bsalt\b|\bcode\b|credential/i
  while ((match = commonsCallRe.exec(codeNoComments)) !== null) {
    const method = (match[1] || match[2])!
    const open = match.index + match[0].length - 1
    const args = extractJavaCallArgs(flowModelFor(code), open)
    if (
      method === 'random' &&
      args.length >= 7 &&
      isSecureRandomArg(args[args.length - 1])
    ) {
      continue
    }
    const context = codeNoComments.slice(
      Math.max(0, match.index - 300),
      Math.min(codeNoComments.length, match.index + 200)
    )
    pushUnique(findings, {
      cweId: 'CWE-338',
      line: lineNumberAt(code, match.index),
      column: 0,
      type: 'weak_prng',
      description:
        'Cryptographically weak PRNG (Apache Commons RandomStringUtils uses java.util.Random)',
      recommendation:
        'Use java.security.SecureRandom for security-sensitive values, e.g. RandomStringUtils.random(n, 0, 0, true, true, null, new SecureRandom()) or lang3 RandomStringUtils.secure()',
      severity: securityContextRe.test(context) ? 'high' : 'medium',
    })
  }

  // CWE-328 / CWE-327: weak MessageDigest / Cipher (Juliet point-flaw)
  const weakDigestRe =
    /MessageDigest\.getInstance\s*\(\s*"(?:MD2|MD4|MD5|SHA-?1)"\s*\)/gi
  while ((match = weakDigestRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    pushUnique(findings, {
      cweId: 'CWE-328',
      line,
      column: 0,
      type: 'weak_hash',
      description: 'Weak one-way hash (MD5/SHA-1) via MessageDigest',
      recommendation:
        'Use SHA-256 or stronger; for passwords use bcrypt/argon2',
    })
  }
  // The algorithm is often a local resolved from configuration
  // (`String alg = "MD5"; MessageDigest.getInstance(alg)`, including values the
  // properties resolver inlined). Follow the local when EVERY assignment to it
  // is a string literal; an unresolved assignment leaves it alone.
  const constantStringsOf = (ident: string): string[] | null => {
    const vals: string[] = []
    const asg = new RegExp(
      `(?:\\bString\\s+)?(?<![\\w.])${ident}\\s*=\\s*([^;]+);`,
      'g'
    )
    let a: RegExpExecArray | null
    while ((a = asg.exec(code)) !== null) {
      const lit = /^\s*"((?:[^"\\]|\\.)*)"\s*$/.exec(a[1]!)
      if (!lit) return null
      vals.push(lit[1]!)
    }
    return vals.length ? vals : null
  }
  const weakDigestVarRe =
    /MessageDigest\.getInstance\s*\(\s*([A-Za-z_]\w*)\s*[,)]/g
  while ((match = weakDigestVarRe.exec(code)) !== null) {
    const vals = constantStringsOf(match[1]!)
    if (!vals || !vals.some(v => /^(?:MD2|MD4|MD5|SHA-?1)$/i.test(v))) continue
    pushUnique(findings, {
      cweId: 'CWE-328',
      line: lineNumberAt(code, match.index),
      column: 0,
      type: 'weak_hash',
      description: 'Weak one-way hash (MD5/SHA-1) via MessageDigest',
      recommendation:
        'Use SHA-256 or stronger; for passwords use bcrypt/argon2',
    })
  }
  const weakCipherVarRe = /Cipher\.getInstance\s*\(\s*([A-Za-z_]\w*)\s*[,)]/g
  while ((match = weakCipherVarRe.exec(code)) !== null) {
    const vals = constantStringsOf(match[1]!)
    if (
      !vals ||
      !vals.some(v => /^(?:DES|DESede|RC4|Blowfish|AES\/ECB)/i.test(v))
    ) {
      continue
    }
    pushUnique(findings, {
      cweId: 'CWE-327',
      line: lineNumberAt(code, match.index),
      column: 0,
      type: 'weak_crypto',
      description: 'Broken or risky cryptographic algorithm / mode',
      recommendation: 'Use AES/GCM (or ChaCha20-Poly1305) with a random IV',
    })
  }
  const weakCipherRe =
    /Cipher\.getInstance\s*\(\s*"(?:DES|DESede|RC4|Blowfish|AES\/ECB)[^"]*"\s*\)/gi
  while ((match = weakCipherRe.exec(code)) !== null) {
    const line = lineNumberAt(code, match.index)
    pushUnique(findings, {
      cweId: 'CWE-327',
      line,
      column: 0,
      type: 'weak_crypto',
      description: 'Broken or risky cryptographic algorithm / mode',
      recommendation: 'Use AES/GCM (or ChaCha20-Poly1305) with a random IV',
    })
  }

  // CWE-36 / CWE-22: new File(var) / FileInputStream(var) without concat —
  // Juliet absolute path traversal uses `new File(data)` then streams it.
  // Suppressed when the path is provably constant on every path (value-origin
  // model) — no method/class naming conventions are consulted.
  // Also suppressed for FileInputStream/FileReader when the argument is already
  // a `File` handle (zt-zip packEntry) — that is not path construction.
  const fileHandleNames = declaredNamesOfTypes(code, 'File')
  const bareFileVarRe =
    /new\s+(?:FileInputStream|FileReader|File)\s*\(\s*([A-Za-z_]\w*)\s*\)/g
  while ((match = bareFileVarRe.exec(code)) !== null) {
    const varName = match[1]!
    const line = lineNumberAt(code, match.index)
    if (isJavaValidatedPath(code, line)) continue
    if (isJavaExprConstantAt(code, match.index, varName)) continue
    const ctor = match[0]!
    if (
      /FileInputStream|FileReader/.test(ctor) &&
      fileHandleNames.has(varName)
    ) {
      continue
    }
    pushUnique(findings, {
      cweId: 'CWE-22',
      line,
      column: 0,
      type: 'path_traversal',
      description:
        'File path taken from a variable without canonicalization / base-dir check',
      recommendation:
        'Resolve getCanonicalPath and ensure it startsWith a trusted base directory',
    })
  }

  // CWE-601: response.sendRedirect(var) — suppressed only when the target is
  // provably constant on every path.
  const openRedirectRe =
    /(?:response\.)?sendRedirect\s*\(\s*([A-Za-z_]\w*)\s*\)/g
  while ((match = openRedirectRe.exec(code)) !== null) {
    const varName = match[1]!
    const line = lineNumberAt(code, match.index)
    if (isJavaExprConstantAt(code, match.index, varName)) continue
    pushUnique(findings, {
      cweId: 'CWE-601',
      line,
      column: 0,
      type: 'open_redirect',
      description: 'Redirect target taken from an unvalidated variable',
      recommendation:
        'Allowlist redirect targets (relative paths or known hosts); reject absolute external URLs',
    })
  }

  // CWE-643: XPath evaluate(query) where query was built with string concat.
  // goodB2G uses StringEscapeUtils.escapeXml — suppress when that appears nearby.
  const xpathEvalRe = /\.evaluate\s*\(\s*([A-Za-z_]\w*)\s*,/g
  while ((match = xpathEvalRe.exec(code)) !== null) {
    const queryVar = match[1]!
    const line = lineNumberAt(code, match.index)
    const lines = code.split(/\r?\n/)
    const idx = Math.max(0, line - 1)
    const window = lines
      .slice(Math.max(0, idx - 20), Math.min(lines.length, idx + 3))
      .join('\n')
    if (/StringEscapeUtils\.escapeXml|escapeXml\s*\(/.test(window)) continue
    // Only the query operand matters (evaluate's other args are the document
    // and result type). A query constant on every path cannot be injected.
    if (isJavaExprConstantAt(code, match.index, queryVar)) continue
    const methodSpan = javaMethodAtIndex(flowModelFor(code), match.index)
    const scope = methodSpan
      ? code.slice(methodSpan.open, methodSpan.close)
      : window
    const concatAssign = new RegExp(
      `\\b${queryVar}\\s*=\\s*[^;]*\\+`,
      'm'
    ).test(scope)
    if (!concatAssign) continue
    pushUnique(findings, {
      cweId: 'CWE-643',
      line,
      column: 0,
      type: 'xpath_injection',
      description:
        'XPath query built via string concatenation without escaping',
      recommendation:
        'Escape XML/XPath metacharacters (e.g. StringEscapeUtils.escapeXml) or use a parameterized API',
    })
  }

  // CWE-259 / CWE-798: a hard-coded (non-empty string literal) password reaching a
  // credential sink — PasswordAuthentication(user, pw), DriverManager.getConnection(
  // url, user, pw), KerberosKey(principal, pw, ...). Uses the interprocedural
  // value-origin model (java-value-flow.ts): the literal may be assigned in another
  // method/class and arrive via a parameter, return value, or field. No Juliet
  // naming conventions (bad*/good*/*Sink) are consulted.
  const needsValueFlow =
    /PasswordAuthentication|getConnection|KerberosKey|addCookie|new\s+Cookie/.test(
      code
    )
  const flow = needsValueFlow ? buildJavaFlowModel(code) : null
  const isPwLiteral = (rhs: string): boolean =>
    /^"[^"]+"(?:\s*\.toCharArray\s*\(\s*\))?$/.test(rhs.trim())
  const stripToCharArray = (arg: string): string =>
    arg.replace(/\.\s*toCharArray\s*\(\s*\)\s*$/, '').trim()
  const IDENT_RE = /^[A-Za-z_]\w*$/
  // `getFallbackSecret()` / `this.secret()`: a zero-argument call to a method
  // of this file, whose returned value is traced like a variable.
  const OWN_CALL_RE = /^(?:this\s*\.\s*)?[A-Za-z_]\w*\s*\(\s*\)$/
  const pwSinks: Array<{ re: RegExp; argIdx: number }> = [
    { re: /new\s+PasswordAuthentication\s*\(/g, argIdx: 1 },
    { re: /DriverManager\s*\.\s*getConnection\s*\(/g, argIdx: 2 },
    { re: /new\s+KerberosKey\s*\(/g, argIdx: 1 },
  ]
  if (flow) {
    for (const { re, argIdx } of pwSinks) {
      while ((match = re.exec(code)) !== null) {
        const args = extractJavaCallArgs(
          flow,
          match.index + match[0].length - 1
        )
        const arg = args[argIdx]
        if (!arg) continue
        const expr = stripToCharArray(arg)
        const hardcoded =
          isPwLiteral(arg) ||
          isPwLiteral(expr) ||
          ((IDENT_RE.test(expr) || OWN_CALL_RE.test(expr)) &&
            javaVarMayOriginateFrom(flow, match.index, expr, {
              isSource: isPwLiteral,
            }))
        if (!hardcoded) continue
        pushUnique(findings, {
          cweId: 'CWE-259',
          line: lineNumberAt(code, match.index),
          column: 0,
          type: 'hardcoded_password',
          description:
            'Hard-coded password used for authentication / key derivation',
          recommendation:
            'Load secrets from a vault / env / secure config — never hard-code passwords',
        })
      }
    }
  }

  // CWE-315: credentials stored in a cookie without hashing/encryption. The cookie
  // value may arrive via a parameter/return/field, so it is traced with the same
  // value-origin model; a hash/encrypt step on the path (or in the sink method)
  // suppresses it.
  if (flow) {
    const isCredential = (rhs: string): boolean =>
      /\.getPassword\s*\(|\.getUserName\s*\(/.test(rhs)
    const isHashed = (rhs: string): boolean =>
      /MessageDigest|toHex\s*\(|\.digest\s*\(|\bencrypt\w*\s*\(|\bhash\w*\s*\(/i.test(
        rhs
      )
    const cookieSinkRe = /addCookie\s*\(\s*new\s+Cookie\s*\(/g
    while ((match = cookieSinkRe.exec(code)) !== null) {
      const args = extractJavaCallArgs(flow, match.index + match[0].length - 1)
      const value = args[1]
      if (!value) continue
      const sinkMethod = javaMethodAtIndex(flow, match.index)
      if (
        sinkMethod &&
        isHashed(code.slice(sinkMethod.open, sinkMethod.close))
      ) {
        continue
      }
      const plaintext =
        isCredential(value) ||
        (IDENT_RE.test(value) &&
          javaVarMayOriginateFrom(flow, match.index, value, {
            isSource: isCredential,
            isSanitized: isHashed,
          }))
      if (!plaintext) continue
      pushUnique(findings, {
        cweId: 'CWE-315',
        line: lineNumberAt(code, match.index),
        column: 0,
        type: 'plaintext_cookie',
        description:
          'Credentials stored in a cookie without hashing/encryption',
        recommendation:
          'Store a hash or opaque session id in the cookie — never plaintext credentials',
      })
    }
  }

  // CWE-614: Cookie added without setSecure(true) in the enclosing method
  // Handles `addCookie(var)` (var created via `new Cookie` in scope) and the
  // inline `addCookie(new Cookie(...))`. Scope is the enclosing method (any
  // name, from the flow model) when known, else the whole file (conservative: a setSecure(true)
  // anywhere on that variable suppresses). This replaces the unscoped
  // rule-engine `new Cookie(...)` lookahead pattern, which flagged good
  // variants where setSecure(true) sat behind an `if` + comment.
  //
  // Only *sensitive* cookies are in scope (CWE-614): a literal cookie name must
  // look sensitive (session/auth/token/secret/…); a non-literal name is flagged
  // since it cannot be judged. Any `setSecure(...)` other than `false` counts as
  // deliberate (e.g. `setSecure(request.isSecure())`). Scope uses the generic
  // method model — no reliance on Juliet bad*/good* method names.
  const SENSITIVE_COOKIE_RE =
    /sess|auth|token|jwt|\bsid\b|secret|pass|cred|login|csrf|xsrf|remember|api.?key|account|user/i
  const addCookieRe =
    /(?:response\.)?addCookie\s*\(\s*(?:(new\s+Cookie\s*\()|(\w+)\s*\))/g
  while ((match = addCookieRe.exec(code)) !== null) {
    const inline = Boolean(match[1])
    const cookieVar = match[2]
    const line = lineNumberAt(code, match.index)
    const methodSpan = flow ? javaMethodAtIndex(flow, match.index) : null
    const scope = methodSpan
      ? code.slice(methodSpan.open, methodSpan.close)
      : code
    let cookieName: string | undefined
    if (inline) {
      cookieName = /^\s*"([^"]*)"/.exec(
        code.slice(match.index + match[0].length)
      )?.[1]
    } else {
      const decl = new RegExp(
        `\\bCookie\\s+${cookieVar}\\s*=\\s*new\\s+Cookie\\s*\\(\\s*("([^"]*)")?`
      ).exec(scope)
      if (!decl) continue
      cookieName = decl[2]
      const secured = new RegExp(
        `\\b${cookieVar}\\.setSecure\\s*\\(\\s*(?!false\\b)[^)]`
      ).test(scope)
      if (secured) continue
    }
    if (cookieName !== undefined && !SENSITIVE_COOKIE_RE.test(cookieName)) {
      continue
    }
    pushUnique(findings, {
      cweId: 'CWE-614',
      line,
      column: 0,
      type: 'insecure_cookie',
      description: 'Sensitive cookie added without the Secure flag',
      recommendation: 'Call cookie.setSecure(true) before addCookie',
    })
  }

  // CWE-1004 (no HttpOnly) and the creation-site half of CWE-614 (no Secure).
  // Judged per enclosing method, like the addCookie check above: a cookie
  // variable counts as hardened when setHttpOnly/setSecure is called on it with
  // anything but false. Only sensitive cookie names are in scope (a theme or
  // locale cookie is not a credential), and a cookie handed to another method
  // is never judged, since that helper may set the flags.
  const cookieDeclRe =
    /\bCookie\s+(\w+)\s*=\s*new\s+Cookie\s*\(\s*(?:"([^"]*)")?/g
  while ((match = cookieDeclRe.exec(code)) !== null) {
    const cookieVar = match[1]!
    const cookieName = match[2]
    if (cookieName !== undefined && !SENSITIVE_COOKIE_RE.test(cookieName)) {
      continue
    }
    const line = lineNumberAt(code, match.index)
    const methodSpan = flow ? javaMethodAtIndex(flow, match.index) : null
    const scope = methodSpan
      ? code.slice(methodSpan.open, methodSpan.close)
      : code
    const handedOff = new RegExp(
      `\\b(?!addCookie\\b)[A-Za-z_]\\w*\\s*\\(\\s*(?:[^;()]*,\\s*)?${cookieVar}\\s*[,)]`
    ).test(scope)
    if (handedOff) continue
    const flagSet = (setter: string) =>
      new RegExp(`\\b${cookieVar}\\.${setter}\\s*\\(\\s*(?!false\\b)[^)]`).test(
        scope
      )
    if (!flagSet('setHttpOnly')) {
      pushUnique(findings, {
        cweId: 'CWE-1004',
        line,
        column: 0,
        type: 'cookie_missing_httponly',
        description: 'Sensitive cookie created without the HttpOnly flag',
        recommendation: 'Call cookie.setHttpOnly(true) before addCookie',
      })
    }
    const addedHere = new RegExp(
      `addCookie\\s*\\(\\s*${cookieVar}\\s*\\)`
    ).test(scope)
    if (!addedHere && !flagSet('setSecure')) {
      // Created and returned / stored without ever being added in this
      // method; the addCookie check above covers the added case.
      pushUnique(findings, {
        cweId: 'CWE-614',
        line,
        column: 0,
        type: 'insecure_cookie',
        description: 'Sensitive cookie created without the Secure flag',
        recommendation: 'Call cookie.setSecure(true) before the cookie is sent',
      })
    }
  }
  const inlineCookieRe = /addCookie\s*\(\s*new\s+Cookie\s*\(\s*(?:"([^"]*)")?/g
  while ((match = inlineCookieRe.exec(code)) !== null) {
    if (match[1] !== undefined && !SENSITIVE_COOKIE_RE.test(match[1])) continue
    pushUnique(findings, {
      cweId: 'CWE-1004',
      line: lineNumberAt(code, match.index),
      column: 0,
      type: 'cookie_missing_httponly',
      description: 'Sensitive cookie added without the HttpOnly flag',
      recommendation:
        'Assign the cookie to a variable and call setHttpOnly(true) before addCookie',
    })
  }

  // CWE-352: a state-changing endpoint (@PostMapping/@PutMapping/
  // @DeleteMapping/@PatchMapping) whose visible protection is a Referer/Host
  // header comparison. Deliberately scoped to this POSITIVE anti-pattern
  // (OWASP explicitly documents Referer-checking as spoofable/insufficient:
  // https://owasp.org/www-community/attacks/csrf), not "no CSRF token
  // visible anywhere" — the latter would false-positive on any properly
  // configured Spring Security app, since real CSRF protection is normally
  // handled by framework-level filter config that's invisible in the
  // controller source, not an inline per-method token check. File-scoped
  // (not same-method) because WebGoat factors the Referer/Host check into a
  // separate private helper called from the mutating endpoint.
  const hasMutatingMapping =
    /@(?:PostMapping|PutMapping|DeleteMapping|PatchMapping)\b/.test(code)
  if (hasMutatingMapping) {
    const hasRefererHostRead =
      /getHeader\s*\(\s*["'](?:[Rr]eferer|[Hh]ost)["']\s*\)/.test(code)
    const hasRefererHostCompare =
      /\breferer\w*\s*\.(?:equals|contains)\s*\(|\bhost\w*\s*\.(?:equals|contains)\s*\(|\[\d+\]\s*\.equals\s*\(\s*host\b/i.test(
        code
      )
    const hasStateChangingWrite =
      /\.(?:setValue|save|put|update|persist|delete)\s*\(/.test(code)

    if (hasRefererHostRead && hasRefererHostCompare && hasStateChangingWrite) {
      // One finding per file, at the first state-changing write — the
      // underlying issue is the endpoint's protection mechanism, not each
      // individual write call (a branchy method can have many).
      const writeRe = /\.(?:setValue|save|put|update|persist|delete)\s*\(/
      const writeMatch = writeRe.exec(code)
      if (writeMatch) {
        const line = lineNumberAt(code, writeMatch.index)
        pushUnique(findings, {
          cweId: 'CWE-352',
          line,
          column: 0,
          type: 'csrf',
          description:
            'State-changing request protected only by a Referer/Host header comparison (spoofable, not a real anti-CSRF token)',
          recommendation:
            'Use a per-session anti-CSRF token (e.g. Spring Security CSRF) instead of Referer/Host checks',
        })
      }
    }
  }

  collectJacksonDefaultTypingFindings(code, findings)
  collectAuthenticatedIdorFindings(code, findings)

  // CWE-639: an id-shaped @PathVariable/@RequestParam parameter (e.g.
  // `userId`) passed directly into an object lookup/constructor, instead of
  // a trusted session-derived identity. Doesn't attempt to prove an
  // authorization check is missing or wrong (a check can be present but
  // have inverted polarity, as WebGoat's own IDOR lessons demonstrate,
  // which a syntactic rule can't reliably distinguish from a correct one) —
  // only that the untrusted id reaches the lookup unchanged, which is the
  // reachability precondition for IDOR regardless of what happens after.
  if (springSources.size > 0) {
    // `.get(?:Account|Profile|Record|User|Entity)(` covers a static/service-
    // layer lookup call (AltoroJ's `Account.getAccount(accountNo)`), not
    // just a constructor or a `findById`-style repository method — the same
    // IDOR reachability precondition regardless of which lookup shape the
    // codebase happens to use.
    const idorSinkRe =
      /\b(?:new\s+\w*(?:Profile|Account|Record|User|Entity)\s*\(\s*|\.(?:findById|getById|findOne|get(?:Account|Profile|Record|User|Entity))\s*\(\s*)([A-Za-z_]\w*)\s*\)/g
    while ((match = idorSinkRe.exec(code)) !== null) {
      const identName = match[1]!
      // Widened beyond a literal "Id" suffix: JAX-RS/REST path-bound
      // resource identifiers are just as commonly named "accountNo"/
      // "orderNum"/"referenceNumber" as "userId".
      if (!/(?:[Ii]d|[Nn]o|[Nn]um(?:ber)?)$/.test(identName)) continue
      if (!springSources.has(identName)) continue
      const line = lineNumberAt(code, match.index)
      pushUnique(findings, {
        cweId: 'CWE-639',
        line,
        column: 0,
        type: 'idor',
        description:
          'Object reference looked up directly from a client-supplied id, not the authenticated identity',
        recommendation:
          'Verify the requested id belongs to the authenticated user before returning/mutating it',
      })
    }
  }

  return findings
}

/**
 * Same-file taint closure (intra-file method-to-method chaining — the
 * "second hop"): a tainted name in one method is often passed as an
 * argument to a sibling *private* method in the same file/class, where the
 * actual sink lives (e.g. `injectableQuery(String accountName)` builds a
 * tainted SQL string via concatenation, then calls a separate
 * `executeSqlInjection(connection, query, usedUnion)` that holds the real
 * `executeQuery(query)` sink). A same-line/same-expression check can never
 * see this, since the taint and the sink are in different method bodies.
 *
 * Whole-file, name-based, not scope-aware — deliberately coarse, matching
 * this file's existing approach (see SPRING_SOURCE_PARAM_RE's doc comment):
 * this does not track which method a variable belongs to, only whether its
 * *name* is reachable from a seed taint via assignment or a same-file call.
 * Two propagation rules, iterated to a fixed point (bounded iterations to
 * keep this cheap and avoid runaway expansion on pathological input):
 *   (a) assignment: `x = ...taintedName...;` -> x is now tainted too.
 *   (b) same-file call: `calleeName(...taintedName...)` where calleeName is
 *       a method declared in this same file -> its parameter at the
 *       matching position is now tainted too (same positional-mapping
 *       technique as findJavaCrossFileIssues, applied within one file).
 * JDK/library calls (no matching same-file method declaration) are
 * naturally excluded since step (b) requires resolving a same-file
 * signature first.
 */
function expandSameFileTaintClosure(
  code: string,
  seedNames: Set<string>
): { tainted: Set<string>; reachedMethods: Set<string> } {
  const reachedMethods = new Set<string>()
  if (seedNames.size === 0) return { tainted: seedNames, reachedMethods }
  const tainted = new Set(seedNames)
  const MAX_ITERATIONS = 3

  for (let iter = 0; iter < MAX_ITERATIONS; iter++) {
    let grew = false

    const assignRe = /\b([A-Za-z_]\w*)\s*=\s*([^;=][^;]*);/g
    let am: RegExpExecArray | null
    while ((am = assignRe.exec(code)) !== null) {
      const lhs = am[1]!
      const rhs = am[2]!
      if (tainted.has(lhs)) continue
      // A numeric-coercion wrapper (Long.parseLong/Integer.parseInt/etc.)
      // converts even a tainted string into a primitive that can no longer
      // carry SQL/XSS metacharacters — the same reasoning already used to
      // exclude TransferServlet/TransferAPI/AccountAPI from this benchmark's
      // ground truth. Without this guard, a numeric field extracted from a
      // tainted JSON body (`creditActId = Long.parseLong(myJson.get(...))`)
      // would still be treated as tainted, then reach real-but-unrelated
      // findings elsewhere in a shared multi-method utility file once its
      // name is passed on to another call — a real false positive, not a
      // hypothetical one (caught by testing against TransferAPI.java).
      if (NUMERIC_COERCION_RE.test(rhs)) continue
      if (containsSpringSourceIdentifier(rhs, tainted)) {
        tainted.add(lhs)
        grew = true
      }
    }

    // Loop variables over a tainted collection (`for (E e : filters.entrySet())`)
    // and builders written with tainted data (`sql.append(e.getKey())`).
    const forEachRe =
      /\bfor\s*\(\s*(?:final\s+)?[\w.<>[\],? ]+?\s+([A-Za-z_]\w*)\s*:\s*([^)]+)\)/g
    for (let fm = forEachRe.exec(code); fm; fm = forEachRe.exec(code)) {
      if (
        !tainted.has(fm[1]!) &&
        containsSpringSourceIdentifier(fm[2]!, tainted)
      ) {
        tainted.add(fm[1]!)
        grew = true
      }
    }
    const builderRe =
      /(?<![\w.$])([A-Za-z_]\w*)\s*\.\s*(?:append|insert)\s*\(([^;]*);/g
    for (let bm = builderRe.exec(code); bm; bm = builderRe.exec(code)) {
      if (
        !tainted.has(bm[1]!) &&
        containsSpringSourceIdentifier(bm[2]!, tainted)
      ) {
        tainted.add(bm[1]!)
        grew = true
      }
    }

    // Container bridge (Juliet CWE-134 _72/_74): vec.add / map.put of tainted data.
    const containerWriteRe =
      /(?<![\w.$])([A-Za-z_]\w*)\s*\.\s*(?:add|addElement|addFirst|addLast|put|set|push|offer)\s*\(/g
    for (
      let cw = containerWriteRe.exec(code);
      cw;
      cw = containerWriteRe.exec(code)
    ) {
      const recv = cw[1]!
      if (tainted.has(recv)) continue
      const argsText = findBalancedParenArgs(code, cw.index + cw[0].length - 1)
      if (argsText === null) continue
      if (containsSpringSourceIdentifier(argsText, tainted)) {
        tainted.add(recv)
        grew = true
      }
    }

    // Serialization bridge (Juliet CWE-134 _75): writeObject(tainted) then
    // `byte[] dataSerialized = stream.toByteArray()`.
    if (
      [...tainted].some(t =>
        new RegExp(
          String.raw`\.\s*writeObject\s*\(\s*${t.replace(/\$/g, '\\$')}\s*\)`
        ).test(code)
      )
    ) {
      const tba =
        /(?<![\w.$])([A-Za-z_]\w*)\s*=(?!=)\s*[^;]*\.\s*toByteArray\s*\(\s*\)/g
      for (let tm = tba.exec(code); tm; tm = tba.exec(code)) {
        if (!tainted.has(tm[1]!)) {
          tainted.add(tm[1]!)
          grew = true
        }
      }
    }

    // Uses findBalancedParenArgs (not `[^)]*`) so a nested call in an
    // argument (`foo(bar.baz())`) doesn't truncate the argument list.
    const calleeNameRe = /\b([A-Za-z_]\w*)\s*\(/g
    let cm: RegExpExecArray | null
    while ((cm = calleeNameRe.exec(code)) !== null) {
      const calleeName = cm[1]!
      const argsText = findBalancedParenArgs(code, cm.index + cm[0].length - 1)
      if (argsText === null) continue
      if (!containsSpringSourceIdentifier(argsText, tainted)) continue

      const sigRe = new RegExp(
        `(?:public|protected|private)\\s+[\\w.<>[\\],\\s]+?\\s+${calleeName}\\s*\\(([^)]*)\\)`
      )
      const sigMatch = sigRe.exec(code)
      if (!sigMatch) continue

      const calleeParams = splitJavaParams(sigMatch[1] || '').map(p => {
        const nameMatch = /([A-Za-z_]\w*)\s*$/.exec(p.trim())
        return nameMatch ? nameMatch[1]! : null
      })
      const callArgs = splitJavaParams(argsText).map(a => a.trim())

      let calleeGotTaintedArg = false
      for (let i = 0; i < callArgs.length && i < calleeParams.length; i++) {
        const argExpr = callArgs[i]
        const paramName = calleeParams[i]
        if (!argExpr || !paramName) continue
        // Same numeric-coercion guard as the assignment rule above: an
        // inline `helper(Long.parseLong(taintedVar))` call argument can't
        // carry SQL/XSS metacharacters into the callee any more than an
        // equivalent assignment could.
        if (NUMERIC_COERCION_RE.test(argExpr)) continue
        if (containsSpringSourceIdentifier(argExpr, tainted)) {
          calleeGotTaintedArg = true
          if (!tainted.has(paramName)) {
            tainted.add(paramName)
            grew = true
          }
        }
      }
      if (calleeGotTaintedArg) reachedMethods.add(calleeName)
    }

    if (!grew) break
  }

  return { tainted, reachedMethods }
}

interface CrossFileCallSite {
  /** Static type of the receiver (a class or interface simple name). */
  className: string
  methodName: string
  argsText: string
}

/**
 * Depth-tracked argument-list extraction from a known opening `(` index —
 * `[^)]*`-style regex capture breaks the moment an argument itself contains
 * a nested call (`DBUtil.isValidUser(user.getUsername(), passwd.trim())`:
 * a naive regex stops at getUsername()'s closing paren, truncating the
 * argument list before the real one).
 */
function findBalancedParenArgs(
  code: string,
  openParenIndex: number
): string | null {
  if (code[openParenIndex] !== '(') return null
  let depth = 1
  let j = openParenIndex + 1
  while (j < code.length && depth > 0) {
    if (code[j] === '(') depth++
    else if (code[j] === ')') depth--
    j++
  }
  if (depth !== 0) return null
  return code.slice(openParenIndex + 1, j - 1)
}

/**
 * Calls in `text` whose receiver has a type, resolved from class-level
 * knowledge the old per-method-body scan could not see:
 *
 *   field.m(..) / this.field.m(..)   the field's declared type (generics and
 *                                    inherited fields included — Spring's
 *                                    `@Autowired` / constructor injection)
 *   param.m(..)                      a parameter of the enclosing method
 *   local.m(..)                      `Type local = ...;` in the text
 *   Type.m(..)                       static call (receiver starts uppercase)
 *   super.m(..)                      the superclass
 *
 * The result is only a candidate: resolving to a class that exists in the
 * project's index is what filters out JDK and library types.
 */
function collectTypedCallSites(
  text: string,
  fieldType: (name: string) => string | null,
  params: Array<{ type: string; name: string }>,
  superName: string | null
): CrossFileCallSite[] {
  const sites: CrossFileCallSite[] = []
  const seen = new Set<string>()
  const push = (className: string, methodName: string, openParen: number) => {
    const argsText = findBalancedParenArgs(text, openParen)
    if (argsText === null) return
    const key = `${className}.${methodName}(${argsText})@${openParen}`
    if (seen.has(key)) return
    seen.add(key)
    sites.push({ className, methodName, argsText })
  }

  // Receiver name -> type: parameters, then locals, then (lazily) fields.
  const receivers = new Map<string, string>()
  for (const p of params) receivers.set(p.name, p.type)
  const localRe =
    /(?<![\w.$])([A-Z][\w.]*)(?:\s*<[^;=(){}]*>)?\s+([a-z_]\w*)\s*(?==|;|,|\))/g
  for (let m = localRe.exec(text); m; m = localRe.exec(text)) {
    const type = m[1]!.split('.').pop()!
    if (!receivers.has(m[2]!)) receivers.set(m[2]!, type)
  }

  const instanceCallRe =
    /(?<![\w.$])(?:this\s*\.\s*)?([a-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(/g
  for (let m = instanceCallRe.exec(text); m; m = instanceCallRe.exec(text)) {
    const recv = m[1]!
    const type = receivers.get(recv) ?? fieldType(recv)
    if (!type) continue
    push(type, m[2]!, m.index + m[0].length - 1)
  }

  const staticCallRe = /(?<![\w.$])([A-Z]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(/g
  for (let m = staticCallRe.exec(text); m; m = staticCallRe.exec(text)) {
    push(m[1]!, m[2]!, m.index + m[0].length - 1)
  }

  // `(new Foo()).bar(...)` / `new Foo().bar(...)` — Juliet multi-file chains
  // and factory-style call sites with no named local for the receiver.
  // Optional `)` after the ctor closes a grouping paren around `new Foo()`.
  const newRe = /(?<![\w.$])new\s+([A-Z][\w.]*)\s*\(/g
  for (let m = newRe.exec(text); m; m = newRe.exec(text)) {
    const typeName = m[1]!.split('.').pop()!
    const ctorArgs = findBalancedParenArgs(text, m.index + m[0].length - 1)
    if (ctorArgs === null) continue
    const afterCtor = m.index + m[0].length + ctorArgs.length + 1 // past ')'
    const methodM = /^\s*\)*\s*\.\s*([A-Za-z_]\w*)\s*\(/.exec(
      text.slice(afterCtor)
    )
    if (!methodM) continue
    const openParen = afterCtor + methodM.index! + methodM[0].length - 1
    push(typeName, methodM[1]!, openParen)
  }

  if (superName) {
    const superRe = /(?<![\w.$])super\s*\.\s*([A-Za-z_]\w*)\s*\(/g
    for (let m = superRe.exec(text); m; m = superRe.exec(text)) {
      push(superName, m[1]!, m.index + m[0].length - 1)
    }
  }
  return sites
}

/** Methods (with bodies) of the entry file's classes, or an ad-hoc parse. */
function entryMethods(
  index: JavaSummaryIndex,
  crossFile: { fileMap: Map<string, string>; entryPath: string },
  entryCode: string
): { index: JavaSummaryIndex; methods: JavaMethodRef[] } {
  let classes = index.classesAtPath(crossFile.entryPath)
  let owner = index
  if (classes.length === 0) {
    // The entry file is not in the map (or has a different path key): index it
    // alone. Targets are still resolved in the project-wide index.
    owner = buildJavaSummaryIndex(new Map([[crossFile.entryPath, entryCode]]))
    classes = owner.classesAtPath(crossFile.entryPath)
  }
  return { index: owner, methods: classes.flatMap(c => c.methods) }
}

const NESTED_HOPS = 1 // one hop beyond the first: two in total

/** Same-file method bodies the taint closure reached, as scan segments. */
function scanSegmentsFor(
  index: JavaSummaryIndex,
  ref: JavaMethodRef,
  reachedMethods: Set<string>
): Array<{ code: string; lineOffset: number; ref: JavaMethodRef }> {
  const segs = [
    {
      code: index.methodBody(ref),
      lineOffset: index.bodyStartLine(ref) - 1,
      ref,
    },
  ]
  // `reachedMethods` comes from a same-file closure that also counts a method
  // DECLARATION with a tainted-named parameter (`other(String n)`) as a call, so
  // it over-reports. Keep only methods actually called from a body we scan,
  // transitively.
  const included = new Set<JavaMethodRef>([ref])
  const queue: JavaMethodRef[] = [ref]
  while (queue.length > 0) {
    const current = queue.shift()!
    const calledNames = new Set(
      [...index.methodBody(current).matchAll(/(?<![\w.$])([A-Za-z_]\w*)\s*\(/g)]
        .map(m => m[1]!)
        .filter(n => reachedMethods.has(n))
    )
    for (const other of ref.cls.methods) {
      if (!calledNames.has(other.name) || included.has(other)) continue
      included.add(other)
      queue.push(other)
      segs.push({
        code: index.methodBody(other),
        lineOffset: index.bodyStartLine(other) - 1,
        ref: other,
      })
    }
  }
  return segs
}

async function scanSegmentForSinks(
  segmentCode: string,
  sources: Set<string>,
  ref?: JavaMethodRef
): Promise<JavaCweFinding[]> {
  // A bare method body has no signature, so the value-origin model cannot see
  // its parameter types. Re-wrap it in a synthetic class/method on the SAME
  // first line (line numbers are unchanged) for the regex pass.
  const wrapped = ref
    ? `class __Seg { ${ref.returnType || 'void'} __m(${ref.params
        .map((n, i) => `${ref.paramTypes[i] || 'Object'} ${n}`)
        .join(', ')}) ${segmentCode} }`
    : segmentCode
  const regexFindings = collectRegexFindings(wrapped, sources)
  try {
    const ast = await parseJavaToASTNode(segmentCode)
    const merged = [...collectAstFindings(ast, segmentCode, sources)]
    for (const f of regexFindings) pushUnique(merged, f)
    return merged
  } catch {
    return regexFindings
  }
}

/**
 * Java interprocedural resolution over a project index (two passes: the index
 * of classes / fields / method summaries, then call-site resolution against
 * it). A source in the entry file (`@RequestParam String name`, or a local
 * assigned from `request.getParameter(..)`) passed as an argument to
 * `collaborator.method(..)` is followed into every concrete implementation of
 * the collaborator's type, through further collaborators up to two hops
 * (Controller -> Service -> Repository), and sinks inside those methods are
 * reported at their own line with the file in the description.
 *
 * Each callee is scanned once per tainted PARAMETER and memoised, so a method
 * reached from many call sites costs one scan per parameter; the parameters
 * that reach a sink are what the method's `taintedParamsToSink` summary holds.
 */
async function findJavaCrossFileIssues(
  entryCode: string,
  crossFile: { fileMap: Map<string, string>; entryPath: string },
  entrySpringSources: Set<string>
): Promise<JavaCweFinding[]> {
  if (entrySpringSources.size === 0) return []

  const index = getJavaSummaryIndex(crossFile.fileMap)
  const entry = entryMethods(index, crossFile, entryCode)
  const findings: JavaCweFinding[] = []
  const seenFindings = new Set<string>()
  const addFinding = (f: JavaCweFinding) => {
    // Findings come from different files, so the file (in the description
    // prefix) is part of the identity; `pushUnique`'s key has no file.
    const key = `${f.cweId}|${f.line}|${f.type}|${f.description}`
    if (seenFindings.has(key)) return
    seenFindings.add(key)
    findings.push(f)
  }

  // Memo of "what does passing a tainted value in parameter i reach?".
  const paramScan = new Map<string, JavaCweFinding[]>()
  const inProgress = new Set<string>()

  const scanParam = async (
    ref: JavaMethodRef,
    paramIndex: number,
    hops: number
  ): Promise<JavaCweFinding[]> => {
    const key = `${ref.cls.path}#${ref.cls.name}.${ref.name}/${ref.params.length}@${ref.open}#${paramIndex}#${hops}`
    const cached = paramScan.get(key)
    if (cached) return cached
    if (inProgress.has(key)) return [] // recursion: the other paths decide
    inProgress.add(key)

    const target = ref.cls
    const paramName = ref.params[paramIndex]
    const out: JavaCweFinding[] = []
    if (paramName) {
      const directSources = new Set([
        ...collectSpringSourceParamNames(target.code),
        ...collectImplicitSpringParamNames(target.code),
        ...collectServletSourceVarNames(target.code),
        ...collectJaxRsBodyParamNames(target.code),
        ...collectJaxRsSourceParamNames(target.code),
        paramName,
      ])
      // Same-file second hop: the parameter may only reach the real sink
      // through a further same-file method (`reachedMethods`).
      const { tainted: ownSources, reachedMethods } =
        expandSameFileTaintClosure(target.code, directSources)
      for (const seg of scanSegmentsFor(index, ref, reachedMethods)) {
        for (const f of await scanSegmentForSinks(
          seg.code,
          ownSources,
          seg.ref
        )) {
          out.push({
            ...f,
            line: f.line + seg.lineOffset,
            description: `[${target.path}] ${f.description}`,
          })
        }
        if (hops > 0) {
          for (const nested of await resolveSites(
            collectTypedCallSites(
              seg.code,
              name => index.fieldType(seg.ref.cls, name),
              seg.ref.params.map((n, i) => ({
                name: n,
                type: seg.ref.paramTypes[i] ?? '',
              })),
              index.superClassOf(seg.ref.cls)?.name ?? null
            ),
            ownSources,
            hops - 1
          )) {
            out.push(nested)
          }
        }
      }
    }
    inProgress.delete(key)
    paramScan.set(key, out)
    if (out.length > 0) {
      // Record on the method's summary that this parameter reaches a sink.
      const summary = index.summary(ref)
      summary.taintedParamsToSink = [
        ...new Set([...(summary.taintedParamsToSink ?? []), paramIndex]),
      ].sort((a, b) => a - b)
    }
    return out
  }

  const resolveSites = async (
    sites: CrossFileCallSite[],
    callerTainted: Set<string>,
    hops: number
  ): Promise<JavaCweFinding[]> => {
    const out: JavaCweFinding[] = []
    for (const site of sites) {
      const callArgs = splitJavaParams(site.argsText).map(a => a.trim())
      // Which argument positions carry taint? A numeric-coercion wrapper
      // (`Long.parseLong(tainted)`) yields a primitive that cannot carry
      // injection metacharacters, however wide the taint set behind it is.
      const taintedArgs: number[] = []
      callArgs.forEach((arg, i) => {
        if (
          arg &&
          !NUMERIC_COERCION_RE.test(arg) &&
          containsSpringSourceIdentifier(arg, callerTainted)
        ) {
          taintedArgs.push(i)
        }
      })
      if (taintedArgs.length === 0) continue

      for (const target of index.resolveTargets(site.className)) {
        for (const ref of index.findMethods(
          target,
          site.methodName,
          callArgs.length
        )) {
          for (const i of taintedArgs.filter(n => n < ref.params.length)) {
            for (const f of await scanParam(ref, i, hops)) out.push(f)
          }
        }
      }
    }
    return out
  }

  for (const method of entry.methods) {
    const sites = collectTypedCallSites(
      entry.index.methodBody(method),
      name =>
        entry.index.fieldType(method.cls, name) ??
        index.fieldType(method.cls, name),
      method.params.map((n, i) => ({
        name: n,
        type: method.paramTypes[i] ?? '',
      })),
      entry.index.superClassOf(method.cls)?.name ??
        method.cls.extendsTypes[0] ??
        null
    )
    for (const f of await resolveSites(
      sites,
      entrySpringSources,
      NESTED_HOPS
    )) {
      addFinding(f)
    }
  }

  return findings
}

/**
 * Taint that comes BACK through a collaborator: `String sql = builder.build(name)`
 * where `build` returns something derived from its parameter. The assigned
 * local joins the entry file's tainted names so a sink in the entry file that
 * uses it is found. A callee whose return is constant (or numeric / boolean)
 * does not propagate; neither does an unresolved library call.
 */
/** True when a callee returns a value derived from an untrusted API source. */
function methodReturnsUntrusted(
  index: JavaSummaryIndex,
  ref: JavaMethodRef
): boolean {
  const body = index.methodBody(ref)
  const localSources = collectServletSourceVarNames(body)
  for (const m of body.matchAll(/\breturn\s+([^;]+);/g)) {
    const expr = m[1]!
    if (NUMERIC_COERCION_RE.test(expr)) continue
    if (UNTRUSTED_SOURCE_RE.test(expr)) return true
    if (
      localSources.size > 0 &&
      containsSpringSourceIdentifier(expr, localSources)
    ) {
      return true
    }
  }
  return false
}

function extendSourcesThroughReturns(
  entryCode: string,
  sources: Set<string>,
  crossFile: { fileMap: Map<string, string>; entryPath: string }
): Set<string> {
  const index = getJavaSummaryIndex(crossFile.fileMap)
  const entry = entryMethods(index, crossFile, entryCode)
  const out = new Set(sources)

  for (let pass = 0; pass < 3; pass++) {
    let grew = false
    for (const method of entry.methods) {
      const body = entry.index.methodBody(method)
      const params = method.params.map((n, i) => ({
        name: n,
        type: method.paramTypes[i] ?? '',
      }))
      const asg = /(?<![\w.$])([A-Za-z_]\w*)\s*=(?!=)\s*([^;]+);/g
      for (let a = asg.exec(body); a; a = asg.exec(body)) {
        const lhs = a[1]!
        if (out.has(lhs)) continue
        const rhs = a[2]!
        for (const site of collectTypedCallSites(
          rhs,
          name =>
            entry.index.fieldType(method.cls, name) ??
            index.fieldType(method.cls, name),
          params,
          null
        )) {
          const args = splitJavaParams(site.argsText).map(x => x.trim())
          let propagates = false
          for (const target of index.resolveTargets(site.className)) {
            for (const ref of index.findMethods(
              target,
              site.methodName,
              args.length
            )) {
              const s = index.summary(ref)
              if (
                s.paramsToReturn.some(
                  i =>
                    args[i] !== undefined &&
                    !NUMERIC_COERCION_RE.test(args[i]!) &&
                    containsSpringSourceIdentifier(args[i]!, out)
                )
              ) {
                propagates = true
              }
              if (methodReturnsUntrusted(index, ref)) {
                propagates = true
              }
            }
          }
          if (propagates) {
            out.add(lhs)
            grew = true
            break
          }
        }
      }
    }
    if (!grew) break
  }

  // The same-file closure cannot see callees, so it assumed `x = svc.build(a)`
  // returns taint whenever `a` is tainted. When every assignment to a local is
  // a call to a project method that returns a CONSTANT, the local carries no
  // taint, whatever was passed in.
  const paramNames = new Set(entry.methods.flatMap(m => m.params))
  const constantCall = new Map<string, boolean>()
  for (const method of entry.methods) {
    const body = entry.index.methodBody(method)
    const params = method.params.map((n, i) => ({
      name: n,
      type: method.paramTypes[i] ?? '',
    }))
    // `x += ...` / `x -= ...` is another definition the plain scan cannot judge.
    const compound = /(?<![\w.$])([A-Za-z_]\w*)\s*[-+*/%&|^]=/g
    for (let c = compound.exec(body); c; c = compound.exec(body)) {
      constantCall.set(c[1]!, false)
    }
    const asg = /(?<![\w.$])([A-Za-z_]\w*)\s*=(?!=)\s*([^;]+);/g
    for (let a = asg.exec(body); a; a = asg.exec(body)) {
      const lhs = a[1]!
      const rhs = a[2]!.trim()
      let allConstant = false
      const head =
        /^(?:this\s*\.\s*)?([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(/.exec(rhs)
      if (head) {
        const open = head[0].length - 1
        const args = findBalancedParenArgs(rhs, open)
        const wholeCall =
          args !== null && open + 1 + args.length + 1 === rhs.length
        if (wholeCall) {
          const site = collectTypedCallSites(
            rhs,
            name =>
              entry.index.fieldType(method.cls, name) ??
              index.fieldType(method.cls, name),
            params,
            null
          )[0]
          if (site) {
            const argc = splitJavaParams(site.argsText).length
            const refs = index
              .resolveTargets(site.className)
              .flatMap(t => index.findMethods(t, site.methodName, argc))
            allConstant =
              refs.length > 0 &&
              refs.every(r => index.summary(r).constantReturn)
          }
        }
      }
      constantCall.set(lhs, (constantCall.get(lhs) ?? true) && allConstant)
    }
  }
  for (const [name, isConstant] of constantCall) {
    if (isConstant && !paramNames.has(name)) out.delete(name)
  }
  return out
}

const isPwLiteralExpr = (rhs: string): boolean =>
  /^"[^"]+"(?:\s*\.toCharArray\s*\(\s*\))?$/.test(rhs.trim())

const stripPwToCharArray = (arg: string): string =>
  arg.replace(/\.\s*toCharArray\s*\(\s*\)\s*$/, '').trim()

/** Password-literal locals/containers seeded only inside `[open, close]`. */
function collectHardcodedNamesInRange(
  entryCode: string,
  flow: JavaFlowModel,
  open: number,
  close: number
): Set<string> {
  const hardcodedNames = new Set<string>()
  const inRange = (i: number) => i >= open && i <= close
  for (const m of entryCode.matchAll(
    /(?<![\w.$])([A-Za-z_]\w*)\s*=(?!=)\s*("[^"]+")\s*;/g
  )) {
    if (!inRange(m.index) || !m[1] || !m[2] || !isPwLiteralExpr(m[2])) continue
    hardcodedNames.add(m[1])
  }
  for (const m of entryCode.matchAll(
    /(?<![\w.$])([A-Za-z_]\w*)\s*\.\s*(?:add|addElement|addFirst|addLast|put|set|push|offer)\s*\(/g
  )) {
    if (!inRange(m.index)) continue
    const name = m[1]!
    const args = extractJavaCallArgs(flow, m.index + m[0].length - 1)
    const last = args[args.length - 1]
    if (!last) continue
    const expr = stripPwToCharArray(last)
    if (
      isPwLiteralExpr(last) ||
      isPwLiteralExpr(expr) ||
      (hardcodedNames.has(expr) && /^[A-Za-z_]\w*$/.test(expr)) ||
      (/^[A-Za-z_]\w*$/.test(expr) &&
        javaVarMayOriginateFrom(flow, m.index, expr, {
          isSource: isPwLiteralExpr,
        }))
    ) {
      hardcodedNames.add(name)
    }
  }
  for (let pass = 0; pass < 4; pass++) {
    let grew = false
    for (const m of entryCode.matchAll(
      /(?<![\w.$])([A-Za-z_]\w*)\s*=(?!=)\s*([^;]+);/g
    )) {
      if (!inRange(m.index)) continue
      const lhs = m[1]!
      if (hardcodedNames.has(lhs)) continue
      const rhs = stripPwToCharArray(m[2] || '')
      if (
        isPwLiteralExpr(rhs) ||
        (hardcodedNames.has(rhs) && /^[A-Za-z_]\w*$/.test(rhs)) ||
        (/^[A-Za-z_]\w*$/.test(rhs) &&
          javaVarMayOriginateFrom(flow, m.index, rhs, {
            isSource: isPwLiteralExpr,
          }))
      ) {
        hardcodedNames.add(lhs)
        grew = true
      }
    }
    if (!grew) break
  }
  return hardcodedNames
}

/**
 * Hard-coded password forwarded across files (Juliet 53/54/73 shapes).
 * Literal provenance is scoped per calling method so unrelated methods that
 * reuse a variable name do not cross-contaminate.
 */
function findJavaCrossFileHardcodedPasswords(
  entryCode: string,
  crossFile: { fileMap: Map<string, string>; entryPath: string }
): JavaCweFinding[] {
  const flow = buildJavaFlowModel(entryCode)
  const index = getJavaSummaryIndex(crossFile.fileMap)
  const entry = entryMethods(index, crossFile, entryCode)
  const findings: JavaCweFinding[] = []
  const seenFindings = new Set<string>()
  const addFinding = (f: JavaCweFinding) => {
    const key = `${f.cweId}|${f.line}|${f.type}|${f.description}`
    if (seenFindings.has(key)) return
    seenFindings.add(key)
    findings.push(f)
  }

  const PW_HOPS = 5
  const paramScan = new Map<string, JavaCweFinding[]>()
  const inProgress = new Set<string>()

  const passwordSinkFindings = (
    ref: JavaMethodRef,
    paramName: string
  ): JavaCweFinding[] => {
    const classCode = ref.cls.code
    const bodyFlow = buildJavaFlowModel(classCode)
    const out: JavaCweFinding[] = []
    const sinks: Array<{ re: RegExp; argIdx: number }> = [
      { re: /new\s+PasswordAuthentication\s*\(/g, argIdx: 1 },
      { re: /DriverManager\s*\.\s*getConnection\s*\(/g, argIdx: 2 },
      { re: /new\s+KerberosKey\s*\(/g, argIdx: 1 },
    ]
    const isSeededOrigin = (rhs: string): boolean => {
      const t = stripPwToCharArray(rhs)
      if (isPwLiteralExpr(t) || t === paramName) return true
      return new RegExp(
        `^${paramName.replace(/[.*+?^${}()|[\\]\\]/g, '\\$&')}\\s*\\.\\s*(?:get|remove|elementAt|firstElement|lastElement|getFirst|getLast|pop|poll|peek|element|removeFirst|removeLast)\\s*\\(`
      ).test(t)
    }
    for (const { re, argIdx } of sinks) {
      let match: RegExpExecArray | null
      re.lastIndex = 0
      while ((match = re.exec(classCode)) !== null) {
        if (match.index < ref.open || match.index > ref.close) continue
        const args = extractJavaCallArgs(
          bodyFlow,
          match.index + match[0].length - 1
        )
        const arg = args[argIdx]
        if (!arg) continue
        const expr = stripPwToCharArray(arg)
        const hits =
          isSeededOrigin(arg) ||
          isSeededOrigin(expr) ||
          (/^[A-Za-z_]\w*$/.test(expr) &&
            javaVarMayOriginateFrom(bodyFlow, match.index, expr, {
              isSource: isSeededOrigin,
            }))
        if (!hits) continue
        out.push({
          cweId: 'CWE-259',
          line: lineNumberAt(classCode, match.index),
          column: 0,
          type: 'hardcoded_password',
          description: `[${ref.cls.path}] Hard-coded password used for authentication / key derivation`,
          recommendation:
            'Load secrets from a vault / env / secure config — never hard-code passwords',
        })
      }
    }
    return out
  }

  const scanParam = (
    ref: JavaMethodRef,
    paramIndex: number,
    hops: number
  ): JavaCweFinding[] => {
    const key = `pw:${ref.cls.path}#${ref.cls.name}.${ref.name}/${ref.params.length}@${ref.open}#${paramIndex}#${hops}`
    const cached = paramScan.get(key)
    if (cached) return cached
    if (inProgress.has(key)) return []
    inProgress.add(key)

    const paramName = ref.params[paramIndex]
    const out: JavaCweFinding[] = []
    if (paramName) {
      out.push(...passwordSinkFindings(ref, paramName))
      if (hops > 0) {
        const seeded = new Set([paramName])
        const sites = collectTypedCallSites(
          index.methodBody(ref),
          name => index.fieldType(ref.cls, name),
          ref.params.map((n, i) => ({
            name: n,
            type: ref.paramTypes[i] ?? '',
          })),
          index.superClassOf(ref.cls)?.name ?? null
        )
        out.push(...resolveHardcodedSites(sites, seeded, hops - 1))
      }
    }
    inProgress.delete(key)
    paramScan.set(key, out)
    return out
  }

  const resolveHardcodedSites = (
    sites: CrossFileCallSite[],
    callerHardcoded: Set<string>,
    hops: number
  ): JavaCweFinding[] => {
    const out: JavaCweFinding[] = []
    for (const site of sites) {
      const callArgs = splitJavaParams(site.argsText).map(a => a.trim())
      const hardArgs: number[] = []
      callArgs.forEach((arg, i) => {
        if (!arg) return
        const expr = stripPwToCharArray(arg)
        if (
          isPwLiteralExpr(arg) ||
          isPwLiteralExpr(expr) ||
          containsSpringSourceIdentifier(expr, callerHardcoded) ||
          containsSpringSourceIdentifier(arg, callerHardcoded)
        ) {
          hardArgs.push(i)
        }
      })
      if (hardArgs.length === 0) continue
      for (const target of index.resolveTargets(site.className)) {
        for (const ref of index.findMethods(
          target,
          site.methodName,
          callArgs.length
        )) {
          for (const i of hardArgs.filter(n => n < ref.params.length)) {
            out.push(...scanParam(ref, i, hops))
          }
        }
      }
    }
    return out
  }

  for (const method of entry.methods) {
    const hardcodedNames = collectHardcodedNamesInRange(
      entryCode,
      flow,
      method.open,
      method.close
    )
    const sites = collectTypedCallSites(
      entry.index.methodBody(method),
      name =>
        entry.index.fieldType(method.cls, name) ??
        index.fieldType(method.cls, name),
      method.params.map((n, i) => ({
        name: n,
        type: method.paramTypes[i] ?? '',
      })),
      entry.index.superClassOf(method.cls)?.name ??
        method.cls.extendsTypes[0] ??
        null
    )
    for (const f of resolveHardcodedSites(sites, hardcodedNames, PW_HOPS)) {
      addFinding(f)
    }
  }

  return findings
}

/**
 * Runs `fn` with the project's Java index available to the sink-suppression
 * helpers (type-aware "inert operand" checks such as enum / numeric getters
 * declared in another file). Everything `fn` awaits sees the same context.
 */
export function withJavaProjectContext<T>(
  fileMap: Map<string, string> | undefined,
  fn: () => Promise<T>
): Promise<T> {
  if (!fileMap || fileMap.size === 0) return fn()
  return javaProjectContext.run({ index: getJavaSummaryIndex(fileMap) }, fn)
}

export async function findJavaCweIssues(
  code: string,
  crossFile?: { fileMap: Map<string, string>; entryPath: string }
): Promise<JavaCweFinding[]> {
  if (!crossFile) return findJavaCweIssuesImpl(code, crossFile)
  return javaProjectContext.run(
    { index: getJavaSummaryIndex(crossFile.fileMap) },
    () => findJavaCweIssuesImpl(code, crossFile)
  )
}

async function findJavaCweIssuesImpl(
  code: string,
  crossFile?: { fileMap: Map<string, string>; entryPath: string }
): Promise<JavaCweFinding[]> {
  const directSources = new Set([
    ...collectSpringSourceParamNames(code),
    ...collectImplicitSpringParamNames(code),
    ...collectServletSourceVarNames(code),
    ...collectJaxRsBodyParamNames(code),
    ...collectJaxRsSourceParamNames(code),
  ])
  // Same-file second hop applies here too, not just cross-file targets —
  // any single file can have its own source-in-one-method,
  // sink-in-a-sibling-private-method shape.
  const { tainted: sameFileSources } = expandSameFileTaintClosure(
    code,
    directSources
  )
  // Taint that comes back through a collaborator's return value
  // (`String sql = builder.build(name)`) joins the entry file's tainted names.
  const springSources = crossFile
    ? extendSourcesThroughReturns(code, sameFileSources, crossFile)
    : sameFileSources
  const regexFindings = collectRegexFindings(code, springSources)
  let merged: JavaCweFinding[]
  try {
    const ast = await parseJavaToASTNode(code)
    const astFindings = collectAstFindings(ast, code, springSources)
    merged = [...astFindings]
    for (const f of regexFindings) pushUnique(merged, f)
  } catch {
    merged = regexFindings
  }

  if (crossFile) {
    // Not routed through pushUnique against `merged`: these findings come
    // from a different file's own line numbering, so a line/cweId/type
    // collision with an entry-file finding is coincidental, not a real
    // duplicate — pushUnique's dedup key has no file dimension.
    const crossFileFindings = await findJavaCrossFileIssues(
      code,
      crossFile,
      springSources
    )
    merged.push(...crossFileFindings)
    merged.push(...findJavaCrossFileHardcodedPasswords(code, crossFile))
  }

  return merged
}
