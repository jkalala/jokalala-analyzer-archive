/**
 * Flow-sensitive Python taint pass.
 *
 * A small abstract interpreter over the block tree from python-syntax.ts.
 * Per function it keeps an environment of variable -> {taint level, cleared
 * sink kinds, known constant, per-key/per-index container taint} and:
 *
 *  1. emits findings for sinks the name-based TaintAnalyzer does not model
 *     (XPath, LDAP, open redirect, trust boundary, Flask reflected XSS,
 *     pathlib/os path access, `sh -c` argv lists), and
 *  2. records, per source line, how tainted the data consumed there is, so
 *     findings from the name-based engine / pattern rules can be *gated*
 *     (dropped when the sink only ever sees constants or sanitized values;
 *     see applyPythonFlowGate, hooked in enhanced-static-analyzer-v2.ts).
 *
 * Why not just extend TaintAnalyzer: that engine tracks variable *names*
 * flow-insensitively, so `bar = param; ...; bar = "safe"` stays tainted. Here a
 * strong update kills taint, constant conditions prune branches, and
 * validation guards (`if '../' in x: return`) clear the matching sink kind.
 *
 * Lattice: s = 0 clean · 1 unknown (maybe tainted) · 2 tainted (from a source).
 * Two cleared-kind masks, deliberately different:
 *   - `clr`  conservative (unknown contributes nothing). Drives GATING: a finding
 *            is dropped only when data is clean or its kind is cleared on every path.
 *   - `tclr` cleared kinds over the definitely-tainted paths only. Drives EMISSION:
 *            a new finding needs a path known to be tainted AND uncleared.
 * So unknown data is always kept by the gate, and never alone triggers a new finding.
 *
 * Deliberately intra-procedural and per-file: cross-file / helper-object flows
 * (`obj.method(tainted)` with `obj` from another module) resolve to "unknown".
 */

import {
  collectIds,
  identifiersOf,
  parseBlock,
  parseTokens,
  splitLogicalLines,
  tokenize,
  type Node,
  type Stmt,
  type Tok,
} from './python-syntax'
import type { PythonCweFinding } from './python-cwe-checks'
import { analyzeTemplate, type UnsafeOutput } from './python-template'

interface TemplateHit {
  name: string
  unsafe: Array<UnsafeOutput & { template: string }>
}

// ---------------------------------------------------------------------------
// Kinds, values
// ---------------------------------------------------------------------------

export const K = {
  HTML: 1,
  SQL: 2,
  SHELL: 4,
  PATH: 8,
  URL: 16,
  XPATH: 32,
  LDAP: 64,
  XML: 128,
  LOG: 256,
  TRUST: 512,
  CODE: 1024,
} as const
const ALL = 2047

export const CWE_KIND: Record<string, number> = {
  'CWE-79': K.HTML,
  'CWE-89': K.SQL,
  'CWE-78': K.SHELL,
  'CWE-22': K.PATH,
  'CWE-23': K.PATH,
  'CWE-601': K.URL,
  'CWE-918': K.URL,
  'CWE-643': K.XPATH,
  'CWE-90': K.LDAP,
  'CWE-611': K.XML,
  'CWE-117': K.LOG,
  'CWE-501': K.TRUST,
  'CWE-94': K.CODE,
  'CWE-95': K.CODE,
  'CWE-1336': K.CODE,
}

type Scalar = string | number | boolean | null

interface V {
  s: 0 | 1 | 2
  /** sink kinds already neutralised for this value (only meaningful if s>0) */
  clr: number
  c?: { v: Scalar }
  items?: V[]
  ents?: Map<string, V>
  /** object built from the request (wrapper): method results are tainted */
  req?: boolean
  /** aiohttp.ClientSession (or a call that returned one): request methods are SSRF sinks */
  http?: boolean
  /** derives from a parameter of the function being analysed (value unknown, caller may be anywhere) */
  par?: boolean
  /** a string built by %, .format(), f-string or + that includes a `par` part */
  pfmt?: boolean
  /** imported module / callable */
  mod?: boolean
  /** result of urlparse/urlsplit: the variables it was built from (for host allow-list guards) */
  parsedFrom?: string[]
  /** plain-literal validation progress: 1 starts with a quote, 2 ends with one, 4 no inner quote */
  lit?: number
  /** possible constants when branches assigned different literals (<= 4) */
  alts?: Scalar[]
  /**
   * Kinds cleared on the *definitely tainted* (s=2) contributions only. `clr` is the
   * conservative mask (unknown data contributes 0) and drives gating; `tclr` ignores
   * unknown/clean branches so a finding is only emitted when a path is known to be
   * tainted AND uncleared. Falls back to `clr` when absent.
   */
  tclr?: number
  /** instance of a project class: `cls` when known, else "some class defined in `file`" (factory/getattr) */
  inst?: ClassRef
  /** reference to a project class (or, with `any`, to "some class in `file`" via getattr) */
  cref?: ClassRef
  /** literal fragments of a partly unknown string/path ("\u0001" marks an unknown part) */
  skel?: string
  /** a file opened for writing: the (partly known) path it was opened with */
  fpath?: string
  /** instance state (`self.x = ...` from __init__ run with the call's real arguments) */
  attrs?: Map<string, V>
  /** attrs is shared and mutated in place (only while running `__init__`) */
  mut?: boolean
}

interface ClassRef {
  file: string
  cls?: string
  any?: boolean
}

const sameRef = (a?: ClassRef, b?: ClassRef): boolean =>
  !!a && !!b && a.file === b.file && a.cls === b.cls && !!a.any === !!b.any

/** Cleared-kinds mask to use when deciding whether to EMIT a finding. */
const eclr = (v: V): number => v.tclr ?? v.clr

/** Mark sink kinds neutralised on an existing value: updates BOTH masks (gating + emission). */
const addClr = (v: V, bits: number): V => ({
  ...v,
  clr: v.clr | bits,
  ...(v.tclr !== undefined ? { tclr: v.tclr | bits } : {}),
})

const clean = (c?: Scalar | undefined, has = false): V =>
  has ? { s: 0, clr: ALL, c: { v: c as Scalar } } : { s: 0, clr: ALL }
const unk = (): V => ({ s: 1, clr: 0 })
const taint = (): V => ({ s: 2, clr: 0 })

/** Known text of a string-ish value: the exact constant, or its literal fragments (unknown = \u0001). */
function skelOf(v: V | undefined): string | undefined {
  if (!v) return undefined
  if (v.c && typeof v.c.v === 'string') return v.c.v
  return v.skel
}

/** A path that points into a template directory (`.../templates/...`). */
const TEMPLATE_PATH = /(?:^|[/\\])templates?[/\\]/i

/** Every constant a value may take (exact const, or the alternatives from a branch join). */
function constSet(v: V): Scalar[] | null {
  if (v.c) return [v.c.v]
  return v.alts ?? null
}

function join(a: V, b: V): V {
  const s = Math.max(a.s, b.s) as 0 | 1 | 2
  const clr = s === 0 ? ALL : (a.s ? a.clr : ALL) & (b.s ? b.clr : ALL)
  const out: V = { s, clr }
  if (s === 2)
    out.tclr = (a.s === 2 ? eclr(a) : ALL) & (b.s === 2 ? eclr(b) : ALL)
  const ca = constSet(a)
  const cb = constSet(b)
  if (ca && cb) {
    const merged = [...new Set([...ca, ...cb])]
    if (merged.length === 1) out.c = { v: merged[0] }
    else if (merged.length <= 4) out.alts = merged
  }
  if (a.req || b.req) out.req = true
  if (a.http || b.http) out.http = true
  if (a.par || b.par) out.par = true
  if (a.pfmt || b.pfmt) out.pfmt = true
  // path facts survive a join only when both sides agree (a module-level `if` joins every
  // variable's value; without this BLOG_DIR lost its known "templates/" fragment)
  const skA = skelOf(a)
  if (!out.c && skA !== undefined && skA === skelOf(b)) out.skel = skA
  if (a.fpath !== undefined && a.fpath === b.fpath) out.fpath = a.fpath
  // Object identity survives a join only when both sides agree; two instances from the
  // same file widen to "some class in that file".
  for (const key of ['inst', 'cref'] as const) {
    const x = a[key]
    const y = b[key]
    if (x && y)
      out[key] = sameRef(x, y)
        ? x
        : x.file === y.file
          ? { file: x.file, any: true }
          : undefined
  }
  if (a.items && b.items && a.items.length === b.items.length) {
    out.items = a.items.map((x, i) => join(x, b.items![i]))
  }
  if (a.ents && b.ents) {
    const keys = new Set([...a.ents.keys(), ...b.ents.keys()])
    out.ents = new Map()
    for (const k of keys) {
      const x = a.ents.get(k)
      const y = b.ents.get(k)
      out.ents.set(k, x && y ? join(x, y) : (x ?? y)!)
    }
  }
  // instance state: an attribute only one side knows is unknown after the join
  if (a.attrs && b.attrs) {
    out.attrs = new Map()
    for (const k of new Set([...a.attrs.keys(), ...b.attrs.keys()])) {
      const x = a.attrs.get(k)
      const y = b.attrs.get(k)
      out.attrs.set(k, x && y ? join(x, y) : unk())
    }
  }
  return out
}

function joinAll(vs: V[]): V {
  return vs.length ? vs.reduce(join) : clean()
}

/** Collapse a container into a scalar-ish summary (drops per-element info). */
function flat(v: V): V {
  let s = v.s
  let clr = v.s ? v.clr : ALL
  let tclr = ALL
  let par = false
  let pfmt = false
  const walk = (x: V) => {
    if (x.par) par = true
    if (x.pfmt) pfmt = true
    if (x.s > s) s = x.s
    if (x.s) clr &= x.clr
    if (x.s === 2) tclr &= eclr(x)
    x.items?.forEach(walk)
    x.ents?.forEach(walk)
    x.attrs?.forEach(walk)
  }
  walk(v)
  const out: V = { s, clr: s ? clr : ALL, req: v.req }
  if (s === 2) out.tclr = tclr
  if (par) out.par = true
  if (pfmt) out.pfmt = true
  return out
}

function withClr(v: V, bits: number): V {
  const f = flat(v)
  if (f.s === 0) return f
  return {
    ...f,
    clr: f.clr | bits,
    ...(f.s === 2 ? { tclr: eclr(f) | bits } : {}),
  }
}

function truthy(v: V): boolean | undefined {
  if (v.c) {
    const x = v.c.v
    return x === null
      ? false
      : typeof x === 'string'
        ? x.length > 0
        : Boolean(x)
  }
  if (v.items) return v.items.length > 0
  if (v.ents) return v.ents.size > 0
  return undefined
}

// ---------------------------------------------------------------------------
// Tables
// ---------------------------------------------------------------------------

const REQUEST_BENIGN_ATTRS = new Set([
  'method',
  'remote_addr',
  'scheme',
  'endpoint',
  'blueprint',
  'is_json',
  'is_secure',
  'user',
  'session',
  'META_DEBUG',
])

/** Callee (last segment) -> kinds neutralised on the result (taint kept). */
const SANITIZER_BITS: Array<[RegExp, number]> = [
  [
    /^(?:escape|escape_for_html|escape_html|html_escape|conditional_escape|strip_tags|quoteattr|sanitize_html|sanitize|escape_filter_chars_html)$/,
    K.HTML,
  ],
  [
    /^(?:quote|quote_plus|urlencode|url_quote|quote_from_bytes)$/,
    K.URL | K.HTML,
  ],
  [/^(?:shlex_quote|quote)$/, K.SHELL],
  [/^(?:secure_filename|basename)$/, K.PATH],
  [
    /^(?:escape_filter_chars|escape_rdn|escape_dn_chars|filter_format)$/,
    K.LDAP,
  ],
]
/** Dotted callees that are sanitizers although their last segment is ambiguous. */
const SANITIZER_DOTTED: Array<[RegExp, number]> = [
  [/^(?:shlex|pipes)\.quote$/, K.SHELL],
  [
    /^(?:html|cgi|markupsafe|flask|jinja2|saxutils|xml\.sax\.saxutils|django\.utils\.html|werkzeug\.utils)\.escape$/,
    K.HTML,
  ],
  [/^bleach\.clean$/, K.HTML],
  [
    /^(?:urllib\.parse\.|parse\.)?(?:quote|quote_plus|urlencode)$/,
    K.URL | K.HTML,
  ],
  [/^(?:os\.path\.)?basename$/, K.PATH],
]
/** Calls whose result carries no injection taint regardless of arguments. */
const CLEAN_CALLS = new Set([
  'len',
  'int',
  'float',
  'bool',
  'ord',
  'abs',
  'round',
  'id',
  'hash',
  'isinstance',
  'issubclass',
  'callable',
  'type',
  'hexdigest',
  'digest',
  'url_for',
  'uuid4',
  'uuid1',
  'time',
  'now',
  'utcnow',
  'today',
  'random',
  'randint',
  'randrange',
  'getrandbits',
  'urandom',
  'token_hex',
  'token_urlsafe',
  'token_bytes',
  'randbelow',
  'isdigit',
  'isalnum',
  'isalpha',
  'isnumeric',
  'isdecimal',
  'isidentifier',
  'islower',
  'isupper',
  'isspace',
  'isascii',
  'startswith',
  'endswith',
  'exists',
  'isfile',
  'isdir',
  'is_file',
  'is_dir',
  'isabs',
  'render_template',
  'jsonify',
  'render',
  'render_to_string',
  'render_template_string',
  'redirect',
  'HttpResponseRedirect',
  'HttpResponsePermanentRedirect',
  'RedirectResponse',
  'make_response',
  'abort',
  'print',
  'count',
  'index',
  'cursor',
  'connect',
  'commit',
  'close',
  'fetchone',
  'fetchall',
  'execute',
])
const SOURCE_CALLS = new Set(['input', 'raw_input'])
/** pathlib.Path methods that touch the filesystem. */
const PATH_METHODS = new Set([
  'read_text',
  'write_text',
  'read_bytes',
  'write_bytes',
  'exists',
  'is_file',
  'is_dir',
  'unlink',
  'mkdir',
  'rmdir',
  'touch',
  'iterdir',
  'glob',
  'rglob',
  'stat',
  'open',
])

/** Methods that fold their arguments into the string/bytes they return. */
const STRING_BUILDERS = new Set([
  'format',
  'format_map',
  'join',
  'replace',
  'ljust',
  'rjust',
  'center',
  'zfill',
  'translate',
  'expandtabs',
  'encode',
  'decode',
  'strip',
  'lstrip',
  'rstrip',
  'lower',
  'upper',
  'title',
  'capitalize',
  'split',
  'rsplit',
  'splitlines',
  'partition',
  'rpartition',
  'removeprefix',
  'removesuffix',
  'get',
  'getlist',
  'pop',
  'items',
  'values',
])
/** Methods that return a new value and never store their arguments in the receiver. */
const NON_MUTATING = new Set([
  'get',
  'getlist',
  'getall',
  'get_all',
  'replace',
  'format',
  'join',
  'split',
  'rsplit',
  'strip',
  'lstrip',
  'rstrip',
  'lower',
  'upper',
  'title',
  'capitalize',
  'swapcase',
  'startswith',
  'endswith',
  'find',
  'rfind',
  'index',
  'rindex',
  'count',
  'encode',
  'decode',
  'ljust',
  'rjust',
  'center',
  'zfill',
  'partition',
  'rpartition',
  'translate',
  'splitlines',
  'expandtabs',
  'removeprefix',
  'removesuffix',
  'copy',
  'keys',
  'values',
  'items',
  'read',
  'readline',
  'readlines',
  'fetchone',
  'fetchall',
  'fetchmany',
  'execute',
  'executemany',
  'cursor',
  'search',
  'match',
  'fullmatch',
  'sub',
  'findall',
  'xpath',
  'isdigit',
  'isalnum',
  'isalpha',
  'hexdigest',
  'digest',
  'dumps',
  'loads',
  'load',
  // response / connection / logger configuration: arguments never become the object's data
  'set_cookie',
  'delete_cookie',
  'add_header',
  'set_header',
  'set_status',
  'close',
  'commit',
  'rollback',
  'connect',
  'bind',
  'seek',
  'flush',
  'acquire',
  'release',
  'setLevel',
  'setFormatter',
  'addHandler',
  'info',
  'debug',
  'warning',
  'warn',
  'error',
  'exception',
  'critical',
  'log',
])

const ROUTE_DECORATOR = /^[\w.]+\.(?:route|get|post|put|delete|patch)$/
const EXIT_CALLS = new Set(['abort', 'exit', 'quit', '_exit'])

const SUSPICIOUS_SUBSTR = new Set([
  '..',
  '../',
  '..\\',
  '/',
  '\\',
  '/..',
  '..\\\\',
])

/** Kinds neutralised once input is proven NOT to contain `sub` (early-exit guard). */
function guardBits(sub: string): number {
  if (SUSPICIOUS_SUBSTR.has(sub)) return K.PATH
  if (sub === "'" || sub === '"') return K.XPATH | K.SQL
  if (sub === ';' || sub === '|' || sub === '&' || sub === '$' || sub === '`')
    return K.SHELL
  if (sub === '<' || sub === '>' || sub === '</') return K.HTML
  if (sub === '\n' || sub === '\r') return K.LOG
  return 0
}

// ---------------------------------------------------------------------------
// Interpreter
// ---------------------------------------------------------------------------

type Env = Map<string, V>
type State = { env: Env }

export interface LineUse {
  s: 0 | 1 | 2
  clr: number
}

export interface PythonFlowResult {
  findings: PythonCweFinding[]
  lineUse: Map<number, LineUse>
  /** Lines proven unreachable (constant-false branch). */
  dead: Set<number>
}

interface Ctx {
  findings: PythonCweFinding[]
  seen: Set<string>
  lineUse: Map<number, LineUse>
  dead: Set<number>
  mods: Set<string>
  localFuncs: Set<string>
  isFlaskFile: boolean
  steps: number
  // per-scope
  isRoute: boolean
  curLine: number
  curEnd: number
  moduleEnv: Env
  /** envs captured at `break` for each enclosing loop (innermost last) */
  breakStack: Env[][]
  /** current def is a route with no URL variables: request.path is fixed by the route */
  routeStatic: boolean
  // ---- cross-file / interprocedural ----
  /** file this scope belongs to (key in the project's fileMap; '' for a bare single-file scan) */
  path: string
  imports: ImportTable
  project: Project | null
  /** module record for `path` (same-file function/class resolution) */
  module: ModInfo | null
  /** callee depth (0 = the file being analysed) */
  depth: number
  /** class whose method is currently executing, so self.helper() can be summarised */
  currentClass: string | null
  /** collects `return` values while a callee body is being summarised */
  returns: V[] | null
}

const MAX_STEPS = 60000

function cloneState(st: State): State {
  return { env: new Map(st.env) }
}

function joinStates(states: Array<State | null>): State | null {
  const live = states.filter((s): s is State => !!s)
  if (!live.length) return null
  if (live.length === 1) return live[0]
  const out: Env = new Map()
  const keys = new Set<string>()
  live.forEach(s => s.env.forEach((_v, k) => keys.add(k)))
  for (const k of keys) {
    const vs = live.map(s => s.env.get(k))
    // names missing in some branch: treat as unknown there
    out.set(
      k,
      vs.reduce<V | undefined>(
        (acc, v) => (acc === undefined ? (v ?? unk()) : join(acc, v ?? unk())),
        undefined
      )!
    )
  }
  return { env: out }
}

function dotted(n: Node): string {
  if (n.t === 'name') return n.n
  if (n.t === 'attr') {
    const o = dotted(n.o)
    return o ? `${o}.${n.a}` : ''
  }
  if (n.t === 'call') return dotted(n.f) ? `${dotted(n.f)}()` : ''
  return ''
}

function rootName(n: Node): string | null {
  if (n.t === 'name') return n.n
  if (n.t === 'attr' || n.t === 'sub') return rootName(n.o)
  if (n.t === 'call') return rootName(n.f)
  return null
}

function constOf(v: V): { v: Scalar } | undefined {
  return v.c
}

function record(ctx: Ctx, v: V): void {
  for (let l = ctx.curLine; l <= Math.max(ctx.curLine, ctx.curEnd); l++) {
    const prev = ctx.lineUse.get(l)
    const f = flat(v)
    if (!prev) ctx.lineUse.set(l, { s: f.s, clr: f.s ? f.clr : ALL })
    else {
      const s = Math.max(prev.s, f.s) as 0 | 1 | 2
      const clr = (prev.s ? prev.clr : ALL) & (f.s ? f.clr : ALL)
      ctx.lineUse.set(l, { s, clr: s ? clr : ALL })
    }
  }
}

function emit(ctx: Ctx, f: PythonCweFinding): void {
  const key = `${f.line}:${f.cweId}:${f.type}`
  if (ctx.seen.has(key)) return
  ctx.seen.add(key)
  ctx.findings.push({ ...f, flow: true })
}

// ---- expression evaluation -------------------------------------------------

function evalNode(n: Node, env: Env, ctx: Ctx): V {
  switch (n.t) {
    case 'num':
      return clean(n.v, true)
    case 'const':
      return clean(n.v, true)
    case 'str': {
      if (!n.hasFields) return clean(n.v, true)
      const parts = n.fields.map(f => evalNode(f, env, ctx))
      const j = joinAll(parts)
      if (parts.every(p => p.c)) {
        let i = 0
        const text = n.v.replace(/\u0001/g, () =>
          String(parts[i++]?.c?.v ?? '')
        )
        return { ...j, c: { v: text } }
      }
      // partly unknown: keep the literal fragments (a path like "templates/x/{id}.html")
      let k = 0
      const skel = n.v.replace(/\u0001/g, () => skelOf(parts[k++]) ?? '\u0001')
      const fj = flat(j)
      return { ...fj, skel, ...(fj.par ? { pfmt: true } : {}) }
    }
    case 'name':
      return lookup(n.n, env, ctx)
    case 'attr': {
      const o = evalNode(n.o, env, ctx)
      // a resolved object: known attributes are exact, anything else about it is unknown
      if (o.attrs) return o.attrs.get(n.a) ?? unk()
      if (o.inst) return unk()
      if (o.req) {
        // request.path (no query string, no Host): for a static route the route
        // pattern pins it, so it is not attacker-controlled. Dynamic routes keep
        // it tainted; outside any route we cannot tell.
        if (n.a === 'path')
          return ctx.routeStatic ? clean() : ctx.isRoute ? taint() : unk()
        return REQUEST_BENIGN_ATTRS.has(n.a) ? clean() : taint()
      }
      if (o.mod) {
        const full = dotted(n)
        if (/^os\.environ$|^sys\.(?:argv|stdin)$/.test(full)) return taint()
        return { ...clean(), mod: true }
      }
      if (o.ents && o.ents.has(n.a)) return o.ents.get(n.a)!
      return flat(o)
    }
    case 'sub': {
      const o = evalNode(n.o, env, ctx)
      if (n.slice) return flat(o)
      const idx = evalNode(n.i, env, ctx)
      if (o.ents && idx.c) {
        const e = o.ents.get(String(idx.c.v))
        if (e) return e
      }
      if (o.items && idx.c && typeof idx.c.v === 'number') {
        const at = idx.c.v < 0 ? o.items.length + idx.c.v : idx.c.v
        if (o.items[at]) return o.items[at]
      }
      if (
        o.c &&
        typeof o.c.v === 'string' &&
        idx.c &&
        typeof idx.c.v === 'number'
      ) {
        const ch = o.c.v[idx.c.v < 0 ? o.c.v.length + idx.c.v : idx.c.v]
        if (ch !== undefined) return clean(ch, true)
      }
      return o.req ? taint() : flat(o)
    }
    case 'bin':
      return evalBin(n, env, ctx)
    case 'un': {
      const x = evalNode(n.x, env, ctx)
      if (n.op === 'not') {
        const t = truthy(x)
        return t === undefined ? clean() : clean(!t, true)
      }
      if (n.op === '-' && x.c && typeof x.c.v === 'number')
        return clean(-x.c.v, true)
      return flat(x)
    }
    case 'cmp':
      return evalCmp(n, env, ctx)
    case 'bool': {
      const vs: V[] = []
      for (const x of n.xs) {
        const v = evalNode(x, env, ctx)
        const t = truthy(v)
        if (n.op === 'or' && t === true)
          return vs.length ? joinAll([...vs, v]) : v
        if (n.op === 'and' && t === false)
          return vs.length ? joinAll([...vs, v]) : v
        vs.push(v)
      }
      return joinAll(vs)
    }
    case 'tern': {
      const c = evalNode(n.c, env, ctx)
      const t = truthy(c)
      if (t === true) return evalNode(n.a, env, ctx)
      if (t === false) return evalNode(n.b, env, ctx)
      return join(evalNode(n.a, env, ctx), evalNode(n.b, env, ctx))
    }
    case 'seq': {
      const items = n.xs.map(x => evalNode(x, env, ctx))
      const f = flat(joinAll(items))
      return { ...f, items }
    }
    case 'dict': {
      const ents = new Map<string, V>()
      let collapsed = false
      const all: V[] = []
      n.ks.forEach((k, i) => {
        const v = evalNode(n.vs[i], env, ctx)
        all.push(v)
        if (!k) {
          collapsed = true
          return
        }
        const kv = evalNode(k, env, ctx)
        if (kv.c) ents.set(String(kv.c.v), v)
        else collapsed = true
      })
      const f = flat(joinAll(all))
      return collapsed ? f : { ...f, ents }
    }
    case 'call':
      return evalCall(n, env, ctx)
    case 'opaque': {
      const vs = n.ids.map(id => lookup(id, env, ctx))
      return flat(joinAll(vs.length ? vs : [clean()]))
    }
  }
}

function lookup(name: string, env: Env, ctx: Ctx): V {
  const v = env.get(name)
  if (v) return v
  if (name === 'request') return { s: 2, clr: 0, req: true }
  // module dunders (__file__, __name__, __doc__, ...) are interpreter-provided, never attacker data
  if (/^__\w+__$/.test(name)) return clean()
  if (ctx.mods.has(name)) return { ...clean(), mod: true }
  const m = ctx.moduleEnv.get(name)
  if (m) return m
  if (ctx.localFuncs.has(name)) return { ...clean(), mod: true }
  if (
    /^(?:str|bytes|bytearray|list|dict|set|frozenset|tuple|range|open|print|len|int|float|bool|type|enumerate|zip|map|filter|sorted|reversed|min|max|sum|any|all|repr|ascii|format|object|Exception|self|cls|eval|exec|compile|getattr|setattr|hasattr|chr|hex|oct|bin|divmod|pow|vars|dir|iter|next|slice|complex|memoryview|globals|locals|super|isinstance)$/.test(
      name
    )
  )
    return { ...clean(), mod: true }
  return unk()
}

function evalBin(n: Extract<Node, { t: 'bin' }>, env: Env, ctx: Ctx): V {
  const l = evalNode(n.l, env, ctx)
  const r = evalNode(n.r, env, ctx)
  const j = flat(join(l, r))
  // a string literal/skeleton combined with a parameter-derived part: `"... %s" % p`, `"..." + p`
  const isStr = (v: V) => typeof v.c?.v === 'string' || skelOf(v) !== undefined
  if (
    j.par &&
    ((n.op === '%' && isStr(l)) || (n.op === '+' && (isStr(l) || isStr(r))))
  )
    j.pfmt = true
  if (l.c && r.c) {
    const a = l.c.v
    const b = r.c.v
    if (typeof a === 'number' && typeof b === 'number') {
      switch (n.op) {
        case '+':
          return clean(a + b, true)
        case '-':
          return clean(a - b, true)
        case '*':
          return clean(a * b, true)
        case '/':
          return b !== 0 ? clean(a / b, true) : j
        case '//':
          return b !== 0 ? clean(Math.floor(a / b), true) : j
        case '%':
          return b !== 0 ? clean(a - b * Math.floor(a / b), true) : j
        case '**':
          return Math.abs(b) < 64 ? clean(a ** b, true) : j
      }
    }
    if (n.op === '+' && typeof a === 'string' && typeof b === 'string')
      return clean(a + b, true)
    if (n.op === '*' && typeof a === 'string' && typeof b === 'number')
      return clean(a.repeat(Math.max(0, b)), true)
  }
  // string/path concatenation with an unknown part: keep what is known
  if (n.op === '+' || n.op === '/') {
    const ls = skelOf(l)
    const rs = skelOf(r)
    if (ls !== undefined || rs !== undefined) {
      const sep = n.op === '/' ? '/' : ''
      return { ...j, skel: (ls ?? '\u0001') + sep + (rs ?? '\u0001') }
    }
  }
  return j
}

function evalCmp(n: Extract<Node, { t: 'cmp' }>, env: Env, ctx: Ctx): V {
  const vs = n.xs.map(x => evalNode(x, env, ctx))
  // comparisons yield booleans: no injection taint, but fold constants
  if (n.ops.length === 1 && vs[0].c && vs[1].c) {
    const a = vs[0].c.v
    const b = vs[1].c.v
    switch (n.ops[0]) {
      case '==':
        return clean(a === b, true)
      case '!=':
        return clean(a !== b, true)
      case 'is':
        return clean(a === b, true)
      case 'is not':
        return clean(a !== b, true)
      case '<':
        return clean((a as number) < (b as number), true)
      case '>':
        return clean((a as number) > (b as number), true)
      case '<=':
        return clean((a as number) <= (b as number), true)
      case '>=':
        return clean((a as number) >= (b as number), true)
      case 'in':
        if (typeof a === 'string' && typeof b === 'string')
          return clean(b.includes(a), true)
        break
      case 'not in':
        if (typeof a === 'string' && typeof b === 'string')
          return clean(!b.includes(a), true)
        break
    }
  }
  if (
    n.ops.length === 1 &&
    (n.ops[0] === 'in' || n.ops[0] === 'not in') &&
    vs[0].c &&
    vs[1].items
  ) {
    const hit = vs[1].items.some(it => it.c && it.c.v === vs[0].c!.v)
    const allConst = vs[1].items.every(it => it.c)
    if (hit || allConst) return clean(n.ops[0] === 'in' ? hit : !hit, true)
  }
  if (
    n.ops.length === 1 &&
    (n.ops[0] === 'in' || n.ops[0] === 'not in') &&
    vs[0].c &&
    vs[1].ents
  ) {
    return clean(
      n.ops[0] === 'in'
        ? vs[1].ents.has(String(vs[0].c.v))
        : !vs[1].ents.has(String(vs[0].c.v)),
      true
    )
  }
  return clean()
}

// ---- calls -----------------------------------------------------------------

interface SinkSpec {
  id: string
  test: (callee: string, last: string, recv: string | null) => boolean
  cwe: string
  type: string
  kind: number
  severity: PythonCweFinding['severity']
  desc: string
  rec: string
}

const SINKS: SinkSpec[] = [
  {
    id: 'xpath',
    test: (c, last) =>
      last === 'xpath' ||
      /(?:^|\.)XPath$/.test(c) ||
      /(?:^|\.)elementpath\.(?:select|iter_select)$/.test(c),
    cwe: 'CWE-643',
    type: 'xpath_injection',
    kind: K.XPATH,
    severity: 'high',
    desc: 'Request data is concatenated into an XPath expression, enabling XPath injection',
    rec: 'Pass user values as XPath variables (xpath(expr, name=value)) instead of formatting them into the expression',
  },
  {
    id: 'ldap',
    test: (_c, last, recv) =>
      /^search(?:_s|_st|_ext|_ext_s)?$/.test(last) &&
      !!recv &&
      /^(?:l|conn|connection|ldap\w*|\w*_conn\w*|server|directory)$/i.test(
        recv
      ),
    cwe: 'CWE-90',
    type: 'ldap_injection',
    kind: K.LDAP,
    severity: 'high',
    desc: 'Request data is concatenated into an LDAP search filter, enabling LDAP injection',
    rec: 'Escape values with ldap3.utils.conv.escape_filter_chars (or ldap.filter.filter_format) before building the filter',
  },
  {
    id: 'redirect',
    test: (_c, last) =>
      /^(?:redirect|HttpResponseRedirect|HttpResponsePermanentRedirect|RedirectResponse)$/.test(
        last
      ),
    cwe: 'CWE-601',
    type: 'open_redirect',
    kind: K.URL,
    severity: 'medium',
    desc: 'Request data controls the redirect target, enabling an open redirect',
    rec: 'Redirect only to relative paths or an allow-list of hosts (url_has_allowed_host_and_scheme / url_for)',
  },
  {
    id: 'path',
    test: c =>
      /^(?:open|codecs\.open|io\.open|os\.(?:listdir|remove|unlink|rmdir|mkdir|makedirs|rename|stat|walk|scandir|chmod|readlink)|os\.path\.(?:exists|isfile|isdir|getsize|getmtime|lexists)|shutil\.(?:copy|copyfile|copy2|move|rmtree|copytree)|(?:\w+\.)?send_file|(?:\w+\.)?send_from_directory|FileResponse)$/.test(
        c
      ),
    cwe: 'CWE-22',
    type: 'path_traversal',
    kind: K.PATH,
    severity: 'high',
    desc: 'Request data is used to build a filesystem path, enabling path traversal',
    rec: 'Resolve the path (os.path.realpath) and verify it stays inside the intended base directory, or use werkzeug.utils.secure_filename',
  },
  {
    id: 'xss-response',
    test: (_c, last) => /^(?:make_response|Markup|HTMLResponse)$/.test(last),
    cwe: 'CWE-79',
    type: 'xss',
    kind: K.HTML,
    severity: 'high',
    desc: 'Request data is written into an HTML response without escaping',
    rec: 'Escape with markupsafe.escape / html.escape, or render through a template with autoescape on',
  },
  {
    // Only the query text (first argument) is injectable; bound parameters travel in later args.
    id: 'sql',
    test: (c, last) =>
      /^(?:execute|executemany|executescript|read_sql|read_sql_query|read_sql_table)$/.test(
        last
      ) ||
      (last === 'raw' && /\.objects\.raw$|\.raw$/.test(c)) ||
      /^(?:(?:sqlalchemy|sa|db)\.)?text$/.test(c),
    cwe: 'CWE-89',
    type: 'sql_injection',
    kind: K.SQL,
    severity: 'critical',
    desc: 'Request data is formatted into a SQL statement, enabling SQL injection',
    rec: 'Use bound parameters (cursor.execute(sql, (value,)) / text(...).bindparams(...)) instead of formatting values into the query',
  },
  {
    // Template SOURCE built from request data (not template variables)
    id: 'ssti',
    test: (_c, last) =>
      last === 'render_template_string' ||
      last === 'from_string' ||
      last === 'Template',
    cwe: 'CWE-1336',
    type: 'ssti',
    kind: K.CODE,
    severity: 'critical',
    desc: 'Request data is built into template source before rendering, enabling server-side template injection',
    rec: 'Keep the template source constant and pass user data as template variables (render_template_string(TEMPLATE, name=value))',
  },
  {
    id: 'xss-mark-safe',
    test: (_c, last) => /^(?:mark_safe|SafeString|SafeText)$/.test(last),
    cwe: 'CWE-79',
    type: 'xss',
    kind: K.HTML,
    severity: 'high',
    desc: 'Request data is marked safe (autoescaping bypassed) before it is rendered',
    rec: 'Do not mark user data safe; escape it, or build markup with format_html / a template',
  },
]

function argsV(n: Extract<Node, { t: 'call' }>, env: Env, ctx: Ctx): V[] {
  return [
    ...n.args.map(a => evalNode(a, env, ctx)),
    ...n.kw.map(k => evalNode(k.v, env, ctx)),
  ]
}

const AIOHTTP_METHODS =
  /^(?:request|get|post|put|delete|head|options|patch)$/

/** `aiohttp.ClientSession()` or `from aiohttp import ClientSession`. */
function isAiohttpClientCtor(
  n: Extract<Node, { t: 'call' }>,
  ctx: Ctx
): boolean {
  const name = dotted(n.f)
  if (/(?:^|\.)ClientSession$/.test(name) && name.includes('aiohttp'))
    return true
  if (name !== 'ClientSession') return false
  const imp = ctx.imports.get('ClientSession')
  return !!imp && imp.module.split('.').includes('aiohttp')
}

/** URL passed to an aiohttp request method (`.request` takes it second). */
function aiohttpUrlArg(
  n: Extract<Node, { t: 'call' }>,
  args: V[],
  last: string
): V | null {
  const urlKw = n.kw.findIndex(k => k.n === 'url')
  if (urlKw >= 0) return args[n.args.length + urlKw] ?? clean()
  if (last === 'request') return args.length > 1 ? args[1] : null
  return args.length ? args[0] : null
}

function evalCall(n: Extract<Node, { t: 'call' }>, env: Env, ctx: Ctx): V {
  const res = evalCallCore(n, env, ctx)
  // `"... {}".format(param)`: a string literal formatted with a parameter-derived value
  if (
    res.par &&
    n.f.t === 'attr' &&
    n.f.a === 'format' &&
    n.f.o.t === 'str' &&
    !res.pfmt
  )
    return { ...res, pfmt: true }
  if (isAiohttpClientCtor(n, ctx)) return { ...res, http: true }
  return res
}

function evalCallCore(n: Extract<Node, { t: 'call' }>, env: Env, ctx: Ctx): V {
  const callee = dotted(n.f)
  const last = n.f.t === 'attr' ? n.f.a : n.f.t === 'name' ? n.f.n : ''
  const recvNode = n.f.t === 'attr' ? n.f.o : null
  const recvName = recvNode && recvNode.t === 'name' ? recvNode.n : null
  const recv = recvNode ? evalNode(recvNode, env, ctx) : null
  const args = argsV(n, env, ctx)
  const line = ctx.curLine

  // --- sinks -----------------------------------------------------------
  const argJoin = joinAll(args.length ? args : [clean()])
  // The line consumes what its calls consume: a call's *result* may be clean
  // (redirect(x) returns a response object) even though x reached a sink.
  // Receivers count too: `p.exists()` consumes `p` even with no arguments.
  if (args.length || recv)
    record(ctx, recv ? join(flat(recv), argJoin) : argJoin)
  for (const sk of SINKS) {
    if (!sk.test(callee, last, recvName)) continue
    // Response(..., mimetype='application/json'|'text/plain') is not HTML
    if (
      sk.id === 'xss-response' &&
      n.kw.some(
        k =>
          /mimetype|content_type/.test(k.n || '') &&
          /json|plain/.test(JSON.stringify(k.v))
      )
    )
      continue
    // Only the HTML *body* matters for XSS: make_response((body, headers)) /
    // Response(body, headers=...) must not fire on header values.
    let sinkV = argJoin
    // XPath: only the expression is injectable; `xpath(expr, name=value)` binds
    // variables safely, so keyword/extra positional values must not count.
    if (sk.id === 'xpath') {
      const exprIdx = /elementpath/.test(callee) ? 1 : 0
      sinkV = args[exprIdx] ?? clean()
    }
    if (sk.id === 'sql' || sk.id === 'ssti') sinkV = args[0] ?? clean()
    if (sk.id === 'xss-response') {
      const a0 = n.args[0]
      if (a0 && a0.t === 'seq' && a0.kind === 'tuple' && a0.xs.length)
        sinkV = evalNode(a0.xs[0], env, ctx)
      else if (args[0]) sinkV = args[0]
    }
    const f = flat(sinkV)
    // A function that formats its own parameter into a query string is injectable by whoever
    // calls it (library code, repository classes): report it at lower confidence than proven taint.
    if (
      (sk.id === 'sql' || sk.id === 'ssti' || sk.id === 'path') &&
      f.s === 1 &&
      f.pfmt &&
      (f.clr & sk.kind) === 0 &&
      (sk.id !== 'sql' || ctx.isRoute === false)
    ) {
      emit(ctx, {
        cweId: sk.cwe,
        line,
        column: 0,
        type: sk.type,
        description:
          sk.id === 'sql'
            ? 'A function parameter is formatted into a SQL statement, so callers can inject SQL through it'
            : sk.id === 'ssti'
              ? 'A function parameter is formatted into template source, so callers can inject template code through it'
              : 'A function parameter is formatted into a filesystem path, so callers can traverse outside the intended directory',
        recommendation: sk.rec,
        severity: 'high',
        confidence: 0.7,
      })
    }
    if (f.s === 2 && (eclr(f) & sk.kind) === 0) {
      emit(ctx, {
        cweId: sk.cwe,
        line,
        column: 0,
        type: sk.type,
        description: sk.desc,
        recommendation: sk.rec,
        severity: sk.severity,
        confidence: 0.8,
      })
    }
  }

  // aiohttp.ClientSession.get/post/put/delete/request: the URL is an SSRF sink
  // when it is request data or a function parameter. `async with session.post(...)`
  // is the normal way to use the client; the missing-await heuristic is separate.
  if (
    AIOHTTP_METHODS.test(last) &&
    (recv?.http || /(?:^|\.)ClientSession\(\)/.test(callee))
  ) {
    const urlV = aiohttpUrlArg(n, args, last)
    const f = urlV ? flat(urlV) : null
    const hot =
      !!f && (f.s === 2 || (f.s === 1 && !!(f.par || f.pfmt)))
    if (f && hot && (eclr(f) & K.URL) === 0) {
      emit(ctx, {
        cweId: 'CWE-918',
        line,
        column: 0,
        type: 'ssrf',
        description:
          'A caller-controlled URL is passed to an aiohttp client request, so the server can be made to call an internal or attacker-chosen host',
        recommendation:
          'Resolve the host and refuse loopback, link-local, and private addresses (including IPv6) before the request, and pin that address so DNS cannot change it',
        severity: 'high',
        confidence: f.s === 2 ? 0.8 : 0.74,
      })
    }
  }

  // --- container mutation on a named receiver ----------------------------
  if (recvName && recv && env.has(recvName)) {
    const cur = env.get(recvName)!
    if (last === 'append' && cur.items && args[0]) {
      env.set(recvName, {
        ...flat(join(cur, args[0])),
        items: [...cur.items, args[0]],
      })
    } else if (
      last === 'pop' &&
      cur.items &&
      args[0]?.c &&
      typeof args[0].c.v === 'number'
    ) {
      const items = cur.items.slice()
      const at = args[0].c.v < 0 ? items.length + args[0].c.v : args[0].c.v
      const [removed] = items.splice(at, 1)
      env.set(recvName, {
        ...flat(joinAll(items.length ? items : [clean()])),
        items,
      })
      return removed ?? unk()
    } else if (last === 'pop' && cur.items && !args.length) {
      const items = cur.items.slice()
      const removed = items.pop()
      env.set(recvName, {
        ...flat(joinAll(items.length ? items : [clean()])),
        items,
      })
      return removed ?? unk()
    } else if (
      [
        'extend',
        'insert',
        'remove',
        'clear',
        'sort',
        'reverse',
        'update',
        'setdefault',
        'add',
        'popitem',
        'pop',
      ].includes(last)
    ) {
      const f = flat(join(cur, joinAll(args.length ? args : [clean()])))
      env.set(recvName, f)
    }
  }
  // `subprocess.run(["sh", "-c", f"... {tainted}"])`: no shell=True, but the list *is* a shell
  // invocation, so the command string is parsed by a shell all the same.
  if (
    /^subprocess\.(?:run|call|Popen|check_output|check_call)$/.test(callee) ||
    (n.f.t === 'name' &&
      /^(?:run|call|Popen|check_output|check_call)$/.test(last))
  ) {
    const it = args[0]?.items
    const c0 = it && it.length >= 3 ? constSet(it[0]) : null
    const c1 = it && it.length >= 3 ? constSet(it[1]) : null
    if (
      it &&
      c0 &&
      c1 &&
      c0.every(v =>
        /^(?:sh|bash|zsh|dash|ksh|cmd|cmd\.exe|powershell|pwsh)$/i.test(
          String(v)
        )
      ) &&
      c1.every(v => /^(?:-c|\/c|\/k|-command)$/i.test(String(v)))
    ) {
      const rest = flat(joinAll(it.slice(2)))
      if (rest.s === 2 && (eclr(rest) & K.SHELL) === 0) {
        emit(ctx, {
          cweId: 'CWE-78',
          line,
          column: 0,
          type: 'command_injection',
          description:
            'Request data is placed in a shell command string (sh -c / cmd /c), enabling command injection',
          recommendation:
            'Pass the program and its arguments as separate list items without a shell, or quote values with shlex.quote',
          severity: 'critical',
          confidence: 0.85,
        })
      }
    } else {
      const argvLevel = argvInjection(args[0])
      if (argvLevel) {
        // shell=False does not help: `find`, `tar`, `git` and similar programs
        // read later arguments as options, so a tainted path can be `-exec`.
        emit(ctx, {
          cweId: 'CWE-78',
          line,
          column: 0,
          type: 'argument_injection',
          description:
            argvLevel === 'taint'
              ? 'Untrusted data is an argument to a command that treats leading dashes as options (argument injection, CWE-88), even though shell=True is not set'
              : 'A function parameter is passed to a command that treats leading dashes as options (argument injection, CWE-88), even though shell=True is not set',
          recommendation:
            'Place user data after `--` so it cannot be parsed as an option, or allow only values that cannot start with a dash',
          severity: 'high',
          confidence: argvLevel === 'taint' ? 0.8 : 0.7,
        })
        const pathArg = args[0]?.items?.some(
          (it, idx) =>
            idx > 0 &&
            argvLevelOf(it) !== null &&
            /[/\\]/.test(it.skel || String(it.c?.v ?? ''))
        )
        if (pathArg) {
          emit(ctx, {
            cweId: 'CWE-22',
            line,
            column: 0,
            type: 'path_traversal',
            description:
              'A path built from a function parameter is passed to a command, so callers can traverse outside the intended directory',
            recommendation:
              'Resolve the path and verify it stays inside the intended base directory before placing it in argv',
            severity: 'high',
            confidence: argvLevel === 'taint' ? 0.8 : 0.7,
          })
        }
      }
    }
  }

  // Writing request data into a file under a templates/ directory: the file is later rendered
  // as a template, so the data becomes template source (server-side template injection).
  if (
    (last === 'write' && recv?.fpath && TEMPLATE_PATH.test(recv.fpath)) ||
    (last === 'write_text' && recv && TEMPLATE_PATH.test(skelOf(recv) ?? ''))
  ) {
    const f = flat(argJoin)
    if (f.s === 2 && (eclr(f) & K.CODE) === 0) {
      emit(ctx, {
        cweId: 'CWE-1336',
        line,
        column: 0,
        type: 'ssti',
        description:
          'Request data is written into a file under a templates/ directory, which is later rendered as a template (server-side template injection)',
        recommendation:
          'Never build template source from user input: store it as data and render it through a fixed template with autoescape on',
        severity: 'critical',
        confidence: 0.85,
      })
    }
  }

  // pathlib: methods on a Path built from tainted data (`base / user_input`)
  if (
    recv &&
    !recv.req &&
    recv.s === 2 &&
    (eclr(recv) & K.PATH) === 0 &&
    PATH_METHODS.has(last)
  ) {
    emit(ctx, {
      cweId: 'CWE-22',
      line,
      column: 0,
      type: 'path_traversal',
      description:
        'A filesystem path built from request data is accessed, enabling path traversal',
      recommendation:
        'Resolve the path and verify it stays inside the intended base directory',
      severity: 'high',
      confidence: 0.8,
    })
  }

  // The glob pattern is a path too: `Path('/tmp').glob('prefix.' + user + '.*')` lets `../` or
  // wildcards in `user` reach other files. A library function that formats its own parameter
  // into the pattern, or into a Path it then creates/deletes, is reported at lower confidence.
  const isGlobCall =
    (/^(?:glob|rglob|iglob)$/.test(last) && n.f.t === 'attr') ||
    /^glob\.(?:glob|iglob)$/.test(callee)
  const patV = isGlobCall && args[0] ? flat(args[0]) : null
  const mutatesPath =
    !!recv &&
    !recv.req &&
    recv.s === 1 &&
    !!recv.pfmt &&
    (recv.clr & K.PATH) === 0 &&
    /^(?:touch|unlink|write_text|write_bytes|mkdir|rmdir|rename|replace)$/.test(
      last
    )
  const globTainted = !!patV && patV.s === 2 && (eclr(patV) & K.PATH) === 0
  const globParam =
    !!patV && patV.s === 1 && !!patV.pfmt && (patV.clr & K.PATH) === 0
  if (globTainted || globParam || mutatesPath) {
    emit(ctx, {
      cweId: 'CWE-22',
      line,
      column: 0,
      type: 'path_traversal',
      description: globTainted
        ? 'Request data is used in a glob pattern, enabling path traversal / wildcard injection'
        : 'A function parameter is formatted into a filesystem path or glob pattern, so callers can reach arbitrary files',
      recommendation:
        'Validate the value (allow-list or werkzeug.utils.secure_filename) before using it in a path or pattern',
      severity: 'high',
      confidence: globTainted ? 0.8 : 0.65,
    })
  }

  // Keyed stores: `conf.set(section, key, value)` / `d.set(key, value)` record the
  // value under its constant key path, so a later `get` of a *different* key stays clean.
  let keyedSet = false
  if (
    recvName &&
    recv &&
    env.has(recvName) &&
    !recv.mod &&
    last === 'set' &&
    n.args.length >= 2
  ) {
    const keyParts = n.args.slice(0, -1).map(a => evalNode(a, env, ctx))
    if (keyParts.every(k => k.c)) {
      const key = keyParts.map(k => String(k.c!.v)).join('\u0000')
      const cur = env.get(recvName)!
      const ents = new Map(cur.ents ?? [])
      ents.set(key, args[n.args.length - 1])
      env.set(recvName, { ...flat(joinAll([...ents.values()])), ents })
      keyedSet = true
    }
  }
  // Unknown method on a tracked local with tainted/unknown args may store them
  // (buf.write(x), obj.add(x), ...): weakly taint the receiver.
  if (
    !keyedSet &&
    recvName &&
    recv &&
    env.has(recvName) &&
    !recv.mod &&
    !recv.inst && // a resolved object is handled by its method summary, never flattened
    !NON_MUTATING.has(last) &&
    ![
      'append',
      'pop',
      'extend',
      'insert',
      'remove',
      'clear',
      'sort',
      'reverse',
      'update',
      'setdefault',
      'add',
      'popitem',
    ].includes(last)
  ) {
    const a = flat(argJoin)
    if (a.s > 0) env.set(recvName, flat(join(env.get(recvName)!, a)))
  }
  if (recv?.ents && last === 'get') {
    const consts = n.args.map(a => evalNode(a, env, ctx))
    // configparser-style get(section, option) first, then dict-style get(key[, default])
    if (consts.length && consts.every(k => k.c)) {
      const full = consts.map(k => String(k.c!.v)).join('\u0000')
      if (recv.ents.has(full)) return recv.ents.get(full)!
    }
    const dflt = args[1] ?? clean(null, true)
    if (consts[0]?.c && recv.ents.has(String(consts[0].c.v)))
      return join(recv.ents.get(String(consts[0].c.v))!, dflt)
    return flat(join(recv, dflt))
  }

  // --- partial paths: os.path.join keeps its known fragments; open(..., 'w') remembers its path ----
  if (/(?:^|\.)path\.join$/.test(callee) || callee === 'posixpath.join') {
    const skel = args.map(a => skelOf(a) ?? '\u0001').join('/')
    const joined = flat(argJoin)
    // An absolute user value makes os.path.join drop the base, so a parameter
    // in any slot is still a path the caller controls.
    const paramPath = args.some(a => a.s > 0 && (a.par || a.pfmt))
    return {
      ...joined,
      skel,
      ...(paramPath ? { par: true, pfmt: true } : {}),
    }
  }
  if (/^(?:open|io\.open|codecs\.open)$/.test(callee)) {
    const modeNode = n.args[1] ?? n.kw.find(k => k.n === 'mode')?.v
    const mode = modeNode ? evalNode(modeNode, env, ctx) : undefined
    const path = skelOf(args[0])
    if (
      path !== undefined &&
      typeof mode?.c?.v === 'string' &&
      /[wax+]/.test(mode.c.v)
    ) {
      return { ...flat(argJoin), fpath: path }
    }
  }

  // --- view -> template: context values rendered unescaped by the template ----
  checkTemplateRender(n, callee, last, args, env, ctx, line)

  // --- project-resolved callees (same-file defs, imported functions, classes, objects) ----
  const resolved = resolveCall(n, callee, recv, args, env, ctx)
  if (resolved) return applyResolved(resolved, args, n, line, ctx)

  // getattr(<project module>, name): "some class defined in that module" (registry/factory idiom)
  if (callee === 'getattr' && n.args.length >= 2) {
    const file = ctx.project ? moduleFileOfExpr(n.args[0], ctx) : null
    if (file) {
      const nm =
        n.args[1].t === 'str' && !n.args[1].hasFields ? n.args[1].v : null
      return {
        s: 0,
        clr: ALL,
        cref: nm ? { file, cls: nm } : { file, any: true },
      }
    }
  }

  // --- result ------------------------------------------------------------
  // Executing a query/command with tainted input is reported as its own finding; what
  // it *returns* (XML nodes from a file, command output, LDAP entries) is not
  // attacker-controlled content, so it must not seed second-order XSS/redirect findings.
  if (
    SINKS.some(
      sk =>
        (sk.id === 'xpath' || sk.id === 'ldap') &&
        sk.test(callee, last, recvName)
    ) ||
    /^subprocess\.(?:run|call|check_output|check_call|Popen)$/.test(callee) ||
    /^os\.popen$/.test(callee)
  ) {
    // Never above "unknown" (so no second-order taint), but constant inputs stay clean:
    // the gate reads the line's use, and a constant command must still look constant.
    return flat(argJoin).s === 0 ? clean() : { s: 1, clr: 0 }
  }
  if (SOURCE_CALLS.has(last) && n.f.t === 'name') return taint()
  if (/^os\.(?:getenv|environ\.get)$/.test(callee)) return taint()

  if (/^(?:urlparse|urlsplit)$/.test(last)) {
    return { ...flat(argJoin), parsedFrom: n.args.flatMap(a => collectIds(a)) }
  }
  for (const [re, bits] of SANITIZER_DOTTED) {
    if (re.test(callee)) return withClr(argJoin, bits)
  }
  if (n.f.t === 'name' || (recv && !recv.req && recv.mod)) {
    for (const [re, bits] of SANITIZER_BITS) {
      if (re.test(last) && !/^re\./.test(callee)) return withClr(argJoin, bits)
    }
  }
  if (CLEAN_CALLS.has(last) && !(recv && recv.req)) {
    // numeric coercions etc: constants propagate for len()/int() of a constant only loosely
    return clean()
  }

  // value.replace("'", "&apos;") / .replace('"', ...) neutralises quotes: the standard
  // XPath/SQL string-literal escape. Taint stays, but those kinds are cleared.
  if (last === 'replace' && recv && n.args[0]) {
    const target = evalNode(n.args[0], env, ctx)
    if (target.c && (target.c.v === "'" || target.c.v === '"')) {
      return withClr(join(recv, argJoin), K.XPATH | K.SQL)
    }
  }

  // method on a request-like receiver (flask.request.args.get, wrapper.get_*)
  if (recv?.req || (recv && recv.s === 2 && !recv.mod))
    return recv.req ? taint() : flat(join(recv, argJoin))

  // `X(request)` builds a request-like wrapper object
  const isRequestArg = n.args.some(a => a.t === 'name' && a.n === 'request')
  if (
    isRequestArg &&
    n.f.t !== 'name' &&
    !/^(?:render|render_template|jsonify)/.test(last)
  ) {
    return { s: 2, clr: 0, req: true }
  }
  if (isRequestArg && n.f.t === 'attr' && !CLEAN_CALLS.has(last))
    return { s: 2, clr: 0, req: true }

  // string/bytes methods propagate receiver taint
  if (recv && !recv.mod) {
    const f = flat(argJoin)
    // A clean object (built by an unresolved constructor / helper) handed tainted
    // data by a method we know nothing about: the result is unknown, not tainted.
    // Known string-building methods on a clean receiver do propagate.
    if (recv.s === 0 && f.s > 0 && !STRING_BUILDERS.has(last))
      return { s: 1, clr: f.clr }
    return flat(join(recv, argJoin))
  }

  // module function / builtin / imported callable: result = join(args)
  if (
    recv?.mod ||
    (n.f.t === 'name' &&
      lookup(n.f.n, env, ctx).mod &&
      !ctx.localFuncs.has(n.f.n))
  ) {
    return flat(argJoin)
  }

  // locally defined function: result is unknown (may sanitize or not)
  if (n.f.t === 'name' && ctx.localFuncs.has(n.f.n)) {
    const f = flat(argJoin)
    return { s: 1, clr: f.s ? f.clr : 0 }
  }

  const f = flat(argJoin)
  return {
    s: Math.max(1, f.s) === 2 ? 1 : (Math.max(1, f.s) as 0 | 1 | 2),
    clr: 0,
  }
}

// ---- narrowing -------------------------------------------------------------

function namesIn(n: Node): string[] {
  return collectIds(n)
}

function clearNames(n: Node, bits: number, env: Env): void {
  for (const name of new Set(namesIn(n))) {
    const v = env.get(name)
    if (!v || v.s === 0) continue
    env.set(name, addClr(v, bits))
  }
}

/** Record one of the three plain-literal checks; all three clear the code-execution kind. */
function markLit(n: Node, bit: number, env: Env): void {
  for (const name of new Set(namesIn(n))) {
    const v = env.get(name)
    if (!v || v.s === 0) continue
    const lit = (v.lit ?? 0) | bit
    env.set(name, { ...(lit === 7 ? addClr(v, K.CODE) : v), lit })
  }
}

function setClean(n: Node, env: Env): void {
  if (n.t === 'name') env.set(n.n, clean())
}

function constStr(n: Node): string | null {
  return n.t === 'str' && !n.hasFields ? n.v : null
}

function narrow(n: Node, truth: boolean, env: Env, ctx: Ctx): void {
  switch (n.t) {
    case 'un':
      if (n.op === 'not') narrow(n.x, !truth, env, ctx)
      return
    case 'bool':
      if (n.op === 'and' && truth) n.xs.forEach(x => narrow(x, true, env, ctx))
      if (n.op === 'or' && !truth) n.xs.forEach(x => narrow(x, false, env, ctx))
      return
    case 'cmp': {
      if (n.ops.length !== 1) return
      const [a, b] = n.xs
      const op = n.ops[0]
      const positive =
        op === '==' || op === 'in'
          ? truth
          : op === '!=' || op === 'not in'
            ? !truth
            : null
      if (positive === null) return
      // Host allow-list on a parsed URL: `urlparse(x).netloc in ALLOWED` proves x's host
      if (
        a.t === 'attr' &&
        /^(?:netloc|hostname)$/.test(a.a) &&
        a.o.t === 'name' &&
        positive
      ) {
        const parsed = env.get(a.o.n)
        for (const src of parsed?.parsedFrom ?? []) {
          const v = env.get(src)
          if (v && v.s) env.set(src, addClr(v, K.URL))
        }
        return
      }
      if (op === '==' || op === '!=') {
        const av = evalNode(a, env, ctx)
        const bv = evalNode(b, env, ctx)
        if (positive) {
          if (bv.c && av.s) setClean(a, env)
          if (av.c && bv.s) setClean(b, env)
        }
        return
      }
      // in / not in
      const left = constStr(a)
      const gbits = left !== null ? guardBits(left) : 0
      if (left !== null && gbits) {
        // `'../' in x` is false => x has no traversal sequence (likewise quotes, shell metachars)
        if (!positive) {
          clearNames(b, gbits, env)
          if (left === "'" || left === '"') markLit(b, 4, env)
        }
        return
      }
      if (positive) {
        const bv = evalNode(b, env, ctx)
        if (bv.items && bv.items.every(it => it.s === 0)) setClean(a, env)
        else if (bv.c && typeof bv.c.v === 'string' && a.t === 'name') {
          /* x in 'literal string' bounds x to substrings of a constant */
          setClean(a, env)
        }
      }
      return
    }
    case 'call': {
      const last = n.f.t === 'attr' ? n.f.a : n.f.t === 'name' ? n.f.n : ''
      const callee = dotted(n.f)
      if (
        /^(?:isdigit|isalnum|isalpha|isnumeric|isdecimal|isidentifier)$/.test(
          last
        ) &&
        n.f.t === 'attr'
      ) {
        if (truth) setClean(n.f.o, env)
        return
      }
      // eval/exec guard: value is a quoted literal with no inner quote => evaluates to a plain string
      if ((last === 'startswith' || last === 'endswith') && n.f.t === 'attr') {
        const q = n.args[0] ? constStr(n.args[0]) : null
        if (q === "'" || q === '"') {
          if (truth) markLit(n.f.o, last === 'startswith' ? 1 : 2, env)
          return
        }
      }
      if (last === 'startswith' && n.f.t === 'attr') {
        const arg = n.args[0] ? constStr(n.args[0]) : null
        if (arg !== null && SUSPICIOUS_SUBSTR.has(arg)) {
          if (!truth) clearNames(n.f.o, K.PATH, env)
        } else if (truth) clearNames(n.f.o, K.PATH | K.URL, env)
        return
      }
      if (/(?:^|\.)isabs$/.test(callee)) {
        if (!truth) clearNames(n, K.PATH, env)
        return
      }
      if (
        /^(?:re\.)?(?:fullmatch)$/.test(callee) ||
        /^re\.match$/.test(callee)
      ) {
        const pat = n.args[0] ? constStr(n.args[0]) : null
        if (
          truth &&
          n.args[1] &&
          (callee.endsWith('fullmatch') || (pat && /^\^.*\$$/.test(pat)))
        ) {
          clearNames(n.args[1], ALL, env)
        }
        return
      }
      if (
        /^(?:url_has_allowed_host_and_scheme|is_safe_url|is_safe_redirect_url|is_safe_redirect)$/.test(
          last
        )
      ) {
        if (truth && n.args[0]) clearNames(n.args[0], K.URL, env)
        return
      }
      return
    }
    default:
      return
  }
}

// ---- statements ------------------------------------------------------------

const AUG_OPS = new Set([
  '+=',
  '-=',
  '*=',
  '/=',
  '//=',
  '%=',
  '**=',
  '|=',
  '&=',
  '^=',
  '<<=',
  '>>=',
  '@=',
])

function topLevelIndex(
  toks: Tok[],
  pred: (t: Tok) => boolean,
  from = 0
): number {
  let depth = 0
  for (let i = from; i < toks.length; i++) {
    const t = toks[i]
    if (t.t === 'op') {
      if ('([{'.includes(t.v)) depth++
      else if (')]}'.includes(t.v)) depth--
    }
    if (depth === 0 && pred(t)) return i
  }
  return -1
}

function markDead(stmts: Stmt[], ctx: Ctx): void {
  const mark = (a: number, b: number) => {
    for (let l = a; l <= b; l++) ctx.dead.add(l)
  }
  for (const s of stmts) {
    switch (s.k) {
      case 'simple':
        mark(s.line, s.endLine)
        break
      case 'if':
        s.branches.forEach(b => {
          mark(b.line, b.endLine)
          markDead(b.body, ctx)
        })
        markDead(s.orelse, ctx)
        break
      case 'for':
      case 'while':
      case 'with':
        mark(s.line, s.endLine)
        markDead(s.body, ctx)
        break
      case 'try':
        markDead(s.body, ctx)
        s.handlers.forEach(h => markDead(h.body, ctx))
        markDead(s.orelse, ctx)
        markDead(s.final, ctx)
        break
      case 'def':
        mark(s.line, s.endLine)
        markDead(s.body, ctx)
        break
      case 'class':
        markDead(s.body, ctx)
        break
      case 'match':
        mark(s.line, s.endLine)
        s.cases.forEach(c => markDead(c.body, ctx))
        break
    }
  }
}

function assignTarget(t: Node, v: V, env: Env, ctx: Ctx): void {
  switch (t.t) {
    case 'name':
      env.set(t.n, v)
      return
    case 'seq': {
      t.xs.forEach((x, i) => {
        const part =
          v.items && v.items.length === t.xs.length ? v.items[i] : flat(v)
        assignTarget(x, part, env, ctx)
      })
      return
    }
    case 'sub': {
      const root = rootName(t.o)
      const keyV = evalNode(t.i, env, ctx)
      // trust boundary: unvalidated request data written into the session
      if (
        (t.o.t === 'name' && t.o.n === 'session') ||
        (t.o.t === 'attr' && t.o.a === 'session')
      ) {
        const fv = flat(v)
        const fk = flat(keyV)
        const hot =
          (fv.s === 2 && (eclr(fv) & K.TRUST) === 0) ||
          (fk.s === 2 && (eclr(fk) & K.TRUST) === 0)
        if (hot) {
          emit(ctx, {
            cweId: 'CWE-501',
            line: ctx.curLine,
            column: 0,
            type: 'trust_boundary_violation',
            description:
              'Unvalidated request data is stored in the session, mixing untrusted input into trusted state',
            recommendation:
              'Validate the value against an allow-list or convert it to a safe type before storing it in the session',
            severity: 'medium',
            confidence: 0.75,
          })
        }
      }
      if (root && t.o.t === 'name') {
        const cur = env.get(root)
        if (cur && cur.ents && keyV.c) {
          const ents = new Map(cur.ents)
          ents.set(String(keyV.c.v), v)
          env.set(root, { ...flat(joinAll([...ents.values()])), ents })
        } else if (
          cur &&
          cur.items &&
          keyV.c &&
          typeof keyV.c.v === 'number' &&
          cur.items[keyV.c.v]
        ) {
          const items = cur.items.slice()
          items[keyV.c.v] = v
          env.set(root, { ...flat(joinAll(items)), items })
        } else if (cur) env.set(root, flat(join(cur, v)))
        else if (!cur) {
          // first write to an untracked/new name: start a dict
          if (keyV.c)
            env.set(root, {
              ...flat(v),
              ents: new Map([[String(keyV.c.v), v]]),
            })
          else env.set(root, flat(v))
        }
      }
      return
    }
    case 'attr': {
      const root = rootName(t.o)
      if (root) {
        const cur = env.get(root) ?? unk()
        if (t.o.t === 'name' && cur.attrs) {
          // `self.x = v`: record the attribute (in place while __init__ runs, else copy-on-write)
          if (cur.mut) cur.attrs.set(t.a, v)
          else
            env.set(root, { ...cur, attrs: new Map([...cur.attrs, [t.a, v]]) })
        } else if (!cur.inst) env.set(root, flat(join(cur, v)))
      }
      return
    }
    default:
      return
  }
}

function execSimple(
  toks: Tok[],
  line: number,
  endLine: number,
  st: State,
  ctx: Ctx
): State | null {
  ctx.curLine = line
  ctx.curEnd = endLine
  const env = st.env
  const first = toks[0]
  if (!first) return st
  if (first.t === 'name') {
    switch (first.v) {
      case 'pass':
        return st
      case 'break':
        ctx.breakStack[ctx.breakStack.length - 1]?.push(new Map(env))
        return null
      case 'continue':
        return null
      case 'import':
      case 'from':
      case 'global':
      case 'nonlocal':
      case 'del':
        return st
      case 'raise': {
        record(
          ctx,
          flat(
            joinAll(identifiersOf(toks.slice(1)).map(i => lookup(i, env, ctx)))
          )
        )
        return null
      }
      case 'assert': {
        const node = parseTokens(toks.slice(1))
        narrow(node, true, env, ctx)
        return st
      }
      case 'return': {
        const node = parseTokens(toks.slice(1))
        const v = evalNode(node, env, ctx)
        record(ctx, v)
        ctx.returns?.push(v)
        if (ctx.isRoute && ctx.isFlaskFile) {
          const head =
            node.t === 'seq' && node.kind === 'tuple' && node.xs.length
              ? evalNode(node.xs[0], env, ctx)
              : v
          const f = flat(head)
          if (f.s === 2 && (eclr(f) & K.HTML) === 0 && node.t !== 'call') {
            emit(ctx, {
              cweId: 'CWE-79',
              line,
              column: 0,
              type: 'xss',
              description:
                'Request data is returned from a Flask view as a plain string (served as text/html) without escaping, enabling reflected XSS',
              recommendation:
                'Escape with markupsafe.escape, or return render_template(...) with autoescape enabled',
              severity: 'high',
              confidence: 0.8,
            })
          } else if (f.s === 2 && (f.clr & K.HTML) === 0 && node.t === 'call') {
            // direct `return some_call(tainted)` is handled by the sink table
          }
        }
        return null
      }
    }
  }

  // assignment forms
  const aug = toks.findIndex(
    (t, i) =>
      t.t === 'op' &&
      AUG_OPS.has(t.v) &&
      topLevelIndex(toks, x => x === t) === i
  )
  if (aug > 0) {
    const target = parseTokens(toks.slice(0, aug))
    const rhs = evalNode(parseTokens(toks.slice(aug + 1)), env, ctx)
    const op = toks[aug].v.slice(0, -1)
    const cur = evalNode(target, env, ctx)
    let res = flat(join(cur, rhs))
    if (cur.c && rhs.c) {
      const a = cur.c.v
      const b = rhs.c.v
      if (op === '+' && typeof a === 'string' && typeof b === 'string')
        res = clean(a + b, true)
      else if (op === '+' && typeof a === 'number' && typeof b === 'number')
        res = clean(a + b, true)
    }
    record(ctx, res)
    assignTarget(target, res, env, ctx)
    return st
  }
  const eqIdx = topLevelIndex(toks, t => t.t === 'op' && t.v === '=')
  if (eqIdx > 0) {
    // chain a = b = expr ; annotation x: T = expr
    const parts: Tok[][] = []
    let from = 0
    let idx = eqIdx
    while (idx >= 0) {
      parts.push(toks.slice(from, idx))
      from = idx + 1
      idx = topLevelIndex(toks, t => t.t === 'op' && t.v === '=', from)
    }
    const valueToks = toks.slice(from)
    const value = evalNode(parseTokens(valueToks), env, ctx)
    record(ctx, value)
    for (let p of parts) {
      const colon = topLevelIndex(p, t => t.t === 'op' && t.v === ':')
      if (colon > 0) p = p.slice(0, colon)
      assignTarget(parseTokens(p), value, env, ctx)
    }
    return st
  }
  if (
    toks.length > 1 &&
    toks[1].t === 'op' &&
    toks[1].v === ':' &&
    first.t === 'name'
  )
    return st // bare annotation

  // expression statement
  const node = parseTokens(toks)
  const v = evalNode(node, env, ctx)
  record(ctx, v)
  if (node.t === 'call') {
    const callee = dotted(node.f)
    const last =
      node.f.t === 'attr' ? node.f.a : node.f.t === 'name' ? node.f.n : ''
    if (
      EXIT_CALLS.has(last) ||
      /^sys\.exit$/.test(callee) ||
      /^os\._exit$/.test(callee)
    )
      return null
  }
  return st
}

function execBlock(
  stmts: Stmt[],
  st: State | null,
  ctx: Ctx,
  queue: DefJob[]
): State | null {
  let cur = st
  for (const s of stmts) {
    if (!cur) {
      markDead([s], ctx)
      continue
    }
    if (++ctx.steps > MAX_STEPS) return cur
    cur = execStmt(s, cur, ctx, queue)
  }
  return cur
}

interface DefJob {
  def: Extract<Stmt, { k: 'def' }>
  snapshot: Env
}

function execStmt(s: Stmt, st: State, ctx: Ctx, queue: DefJob[]): State | null {
  switch (s.k) {
    case 'simple':
      return execSimple(s.toks, s.line, s.endLine, st, ctx)
    case 'if': {
      let cur: State | null = cloneState(st)
      const outs: Array<State | null> = []
      for (const b of s.branches) {
        if (!cur) {
          markDead(b.body, ctx)
          continue
        }
        ctx.curLine = b.line
        ctx.curEnd = b.endLine
        const condNode = parseTokens(b.cond)
        const cv = evalNode(condNode, cur.env, ctx)
        record(ctx, cv)
        const t = truthy(cv)
        if (t === false) {
          markDead(b.body, ctx)
          continue
        }
        const thenSt = cloneState(cur)
        narrow(condNode, true, thenSt.env, ctx)
        outs.push(execBlock(b.body, thenSt, ctx, queue))
        if (t === true) {
          cur = null
          continue
        }
        narrow(condNode, false, cur.env, ctx)
      }
      if (cur) outs.push(execBlock(s.orelse, cur, ctx, queue))
      else markDead(s.orelse, ctx)
      return joinStates(outs)
    }
    case 'for': {
      ctx.curLine = s.line
      ctx.curEnd = s.endLine
      const it = evalNode(parseTokens(s.iter), st.env, ctx)
      record(ctx, it)
      const target = parseTokens(s.target)
      const elem = it.items
        ? flat(joinAll(it.items.length ? it.items : [clean()]))
        : flat(it)
      const breaks: Env[] = []
      ctx.breakStack.push(breaks)
      const first = cloneState(st)
      assignTarget(target, elem, first.env, ctx)
      const r1 = execBlock(s.body, first, ctx, queue)
      const second = joinStates([st, r1, ...breaks.map(env => ({ env }))]) ?? st
      const again = cloneState(second)
      assignTarget(target, elem, again.env, ctx)
      const r2 = execBlock(s.body, again, ctx, queue)
      ctx.breakStack.pop()
      return joinStates([st, r1, r2, ...breaks.map(env => ({ env }))])
    }
    case 'while': {
      ctx.curLine = s.line
      ctx.curEnd = s.endLine
      const condNode = parseTokens(s.cond)
      const cv = evalNode(condNode, st.env, ctx)
      record(ctx, cv)
      if (truthy(cv) === false) {
        markDead(s.body, ctx)
        return st
      }
      const breaks: Env[] = []
      ctx.breakStack.push(breaks)
      const body1 = cloneState(st)
      narrow(condNode, true, body1.env, ctx)
      const r1 = execBlock(s.body, body1, ctx, queue)
      const body2 = cloneState(
        joinStates([st, r1, ...breaks.map(env => ({ env }))]) ?? st
      )
      const r2 = execBlock(s.body, body2, ctx, queue)
      ctx.breakStack.pop()
      return joinStates([st, r1, r2, ...breaks.map(env => ({ env }))])
    }
    case 'try': {
      const r = execBlock(s.body, cloneState(st), ctx, queue)
      const start = joinStates([st, r]) ?? st
      const outs: Array<State | null> = [
        s.orelse.length ? execBlock(s.orelse, r, ctx, queue) : r,
      ]
      for (const h of s.handlers) {
        const hs = cloneState(start)
        if (h.name) hs.env.set(h.name, unk())
        outs.push(execBlock(h.body, hs, ctx, queue))
      }
      const joined = joinStates(outs)
      if (!s.final.length) return joined
      return execBlock(s.final, joined ?? cloneState(start), ctx, queue)
    }
    case 'with': {
      ctx.curLine = s.line
      ctx.curEnd = s.endLine
      const items: Tok[][] = []
      let from = 0
      for (;;) {
        const c = topLevelIndex(s.items, t => t.t === 'op' && t.v === ',', from)
        if (c < 0) {
          items.push(s.items.slice(from))
          break
        }
        items.push(s.items.slice(from, c))
        from = c + 1
      }
      const next = cloneState(st)
      for (const it of items) {
        const asIdx = topLevelIndex(it, t => t.t === 'name' && t.v === 'as')
        const exprToks = asIdx >= 0 ? it.slice(0, asIdx) : it
        const v = evalNode(parseTokens(exprToks), next.env, ctx)
        record(ctx, v)
        if (asIdx >= 0)
          assignTarget(parseTokens(it.slice(asIdx + 1)), v, next.env, ctx)
      }
      return execBlock(s.body, next, ctx, queue)
    }
    case 'def':
      queue.push({ def: s, snapshot: new Map(st.env) })
      return st
    case 'class': {
      const inner = execBlock(s.body, cloneState(st), ctx, queue)
      void inner
      return st
    }
    case 'match': {
      ctx.curLine = s.line
      ctx.curEnd = s.endLine
      const subj = evalNode(parseTokens(s.subject), st.env, ctx)
      record(ctx, subj)
      const outs: Array<State | null> = []
      let matched = false
      for (const c of s.cases) {
        const patTokens = c.pat
        const wildcard =
          patTokens.length === 1 &&
          patTokens[0].t === 'name' &&
          /^[a-z_]\w*$/.test(patTokens[0].v)
        // literal alternatives: 'A' | 'B'
        const lits: Scalar[] = []
        let literalOnly = !wildcard
        for (const t of patTokens) {
          if (t.t === 'op' && t.v === '|') continue
          if (t.t === 'str' && !t.f) lits.push(t.v)
          else if (t.t === 'num') lits.push(Number(t.v))
          else if (
            t.t === 'name' &&
            (t.v === 'None' || t.v === 'True' || t.v === 'False')
          )
            lits.push(t.v === 'None' ? null : t.v === 'True')
          else literalOnly = false
        }
        const known = subj.c !== undefined
        if (known && literalOnly) {
          const hit = lits.some(l => l === subj.c!.v)
          if (!hit) {
            markDead(c.body, ctx)
            continue
          }
          outs.push(execBlock(c.body, cloneState(st), ctx, queue))
          matched = true
          break
        }
        if (known && wildcard) {
          outs.push(execBlock(c.body, cloneState(st), ctx, queue))
          matched = true
          break
        }
        const cs = cloneState(st)
        if (wildcard && patTokens[0].v !== '_') cs.env.set(patTokens[0].v, subj)
        outs.push(execBlock(c.body, cs, ctx, queue))
      }
      if (!matched) outs.push(st)
      return joinStates(outs)
    }
  }
}

// ---- scopes ----------------------------------------------------------------

/** Programs that parse later argv elements as options, including ones that execute code. */
const ARG_INJECT_BIN =
  /^(?:find|tar|gtar|git|rsync|curl|wget|ssh|scp|sftp|python|python3|perl|ruby|php|node|npm|npx|pip|pip3|java|mysql|psql|sqlite3|openssl|unzip|zip|7z|7za|ffmpeg|busybox)$/i

/**
 * `subprocess.run(argv)` without a shell is still argument injection when the
 * vector is attacker-controlled, or when a fixed dangerous program (find -exec)
 * receives a tainted argument. A plain `['echo', user]` list is not.
 */
function argvLevelOf(v: V): 'taint' | 'param' | null {
  if (v.s === 2 && (eclr(v) & K.SHELL) === 0) return 'taint'
  if (v.s === 1 && (v.pfmt || v.par) && (v.clr & K.SHELL) === 0) return 'param'
  return null
}

function argvInjection(argv: V | undefined): 'taint' | 'param' | null {
  if (!argv) return null
  const items = argv.items
  if (!items || !items.length) return argvLevelOf(argv)
  const bins = constSet(items[0])
  if (!bins || !bins.length) return items[0].s === 2 ? 'taint' : null
  if (!bins.every(v => ARG_INJECT_BIN.test(String(v)))) return null
  let param = false
  for (const it of items.slice(1)) {
    const level = argvLevelOf(it)
    if (level === 'taint') return 'taint'
    if (level === 'param') param = true
  }
  return param ? 'param' : null
}

const AUTH_DECORATOR =
  /\b(?:login_required|fresh_login_required|jwt_required|auth_required|requires_auth|require_auth|token_required|permission_required|roles_required|admin_required|authorized|verify_jwt)\b/i
const AUTH_BODY =
  /\b(?:current_user|flask_login|g\.user|request\.authorization)\b|session\.get\(\s*['"](?:user|uid|username|user_id|logged_in|is_admin|auth)|abort\(\s*40[13]\s*\)/i

function routeShape(decorators: Tok[][]): { path: string; methods: string[] } {
  let path = ''
  const methods: string[] = []
  let saw = false
  for (const d of decorators) {
    const head: string[] = []
    for (const t of d) {
      if (t.t === 'op' && t.v === '(') break
      if (t.t === 'name') head.push(t.v)
    }
    if (!ROUTE_DECORATOR.test(head.join('.'))) continue
    saw = true
    const strs = d.filter(t => t.t === 'str').map(t => t.v)
    if (strs[0] && !path) path = strs[0]
    const mi = d.findIndex(t => t.t === 'name' && t.v === 'methods')
    if (mi >= 0) {
      for (const t of d.slice(mi + 1)) {
        if (t.t === 'str') methods.push(t.v.toUpperCase())
        if (t.t === 'op' && t.v === ']') break
      }
    } else {
      const verb = head[head.length - 1]?.toUpperCase()
      if (verb && verb !== 'ROUTE') methods.push(verb)
    }
  }
  return { path, methods: saw && methods.length === 0 ? ['GET'] : methods }
}

/** Decorator line through the end of that handler, not the rest of the file. */
function handlerSource(code: string, line: number): string {
  const lines = code.split('\n')
  const indentOf = (l: string) =>
    (l.match(/^\s*/)![0] || '').replace(/\t/g, '    ').length
  let d = Math.max(0, line - 1)
  while (
    d < lines.length &&
    !/^\s*(?:async\s+)?def\s+\w+\s*\(/.test(lines[d])
  ) {
    d++
  }
  if (d >= lines.length) return lines[Math.max(0, line - 1)] || ''
  const base = indentOf(lines[d])
  let end = d + 1
  for (; end < lines.length; end++) {
    if (lines[end].trim() && indentOf(lines[end]) <= base) break
  }
  return lines.slice(Math.max(0, line - 1), end).join('\n')
}

/** DELETE, or any state change under an /admin path, with no auth check at all. */
function unauthenticatedDestructiveRoute(def: DefStmt, code: string): boolean {
  const { path, methods } = routeShape(def.decorators)
  const adminWrite =
    /\/admin(?:\/|$)/i.test(path) &&
    methods.some(m => m !== 'GET' && m !== 'HEAD' && m !== 'OPTIONS')
  if (!methods.includes('DELETE') && !adminWrite) return false
  const names = def.decorators
    .flatMap(d => d.filter(t => t.t === 'name').map(t => t.v))
    .join(' ')
  if (AUTH_DECORATOR.test(names)) return false
  const body = handlerSource(code, def.line)
  if (AUTH_DECORATOR.test(body) || AUTH_BODY.test(body)) return false
  return true
}

function routeParams(decorators: Tok[][]): {
  isRoute: boolean
  tainted: Map<string, boolean>
} {
  const tainted = new Map<string, boolean>() // name -> fully tainted (string)
  let isRoute = false
  for (const d of decorators) {
    const nameParts: string[] = []
    for (const t of d) {
      if (t.t === 'op' && t.v === '(') break
      if (t.t === 'name') nameParts.push(t.v)
    }
    if (!ROUTE_DECORATOR.test(nameParts.join('.'))) continue
    isRoute = true
    const str = d.find(t => t.t === 'str')
    if (str) {
      for (const m of str.v.matchAll(/<(?:(\w+)(?:\([^)]*\))?:)?(\w+)>/g)) {
        tainted.set(m[2], !m[1] || m[1] === 'string' || m[1] === 'path')
      }
    }
  }
  return { isRoute, tainted }
}

function paramNames(params: Tok[]): string[] {
  const out: string[] = []
  let depth = 0
  let expectName = true
  for (const t of params) {
    if (t.t === 'op') {
      if ('([{'.includes(t.v)) depth++
      else if (')]}'.includes(t.v)) {
        if (depth === 0) break
        depth--
      } else if (depth === 0 && t.v === ',') expectName = true
      continue
    }
    if (depth === 0 && expectName && t.t === 'name') {
      out.push(t.v)
      expectName = false
    }
  }
  return out
}

function runDef(job: DefJob, ctx: Ctx, queue: DefJob[]): void {
  const { def } = job
  // The step cap guards one function body against runaway loops. It used to be shared across the
  // whole file, so in a large module (PyGoat's 1,256-line views.py) the functions near the end were
  // silently never analysed.
  ctx.steps = 0
  const env: Env = new Map(job.snapshot)
  const { isRoute, tainted } = routeParams(def.decorators)
  for (const p of paramNames(def.params)) {
    if (p === 'self' || p === 'cls') env.set(p, unk())
    else if (p === 'request') env.set(p, { s: 2, clr: 0, req: true })
    else if (tainted.has(p)) env.set(p, tainted.get(p) ? taint() : clean())
    else env.set(p, { ...unk(), par: true })
  }
  const saved = {
    isRoute: ctx.isRoute,
    routeStatic: ctx.routeStatic,
    currentClass: ctx.currentClass,
  }
  ctx.isRoute = isRoute
  ctx.routeStatic = isRoute && tainted.size === 0
  ctx.currentClass = classOfDef(ctx.module, def)
  if (isRoute && ctx.module && unauthenticatedDestructiveRoute(def, ctx.module.code)) {
    emit(ctx, {
      cweId: 'CWE-306',
      line: def.line,
      column: 0,
      type: 'missing_authentication',
      description:
        'Destructive route runs without an authentication check (missing access control for an admin or DELETE handler)',
      recommendation:
        'Require a verified identity before this handler (login_required, a checked session, or an auth dependency)',
      severity: 'high',
      confidence: 0.8,
    })
  }
  execBlock(def.body, { env }, ctx, queue)
  ctx.isRoute = saved.isRoute
  ctx.routeStatic = saved.routeStatic
  ctx.currentClass = saved.currentClass
}

function classOfDef(mod: ModInfo | null, def: DefStmt): string | null {
  if (!mod) return null
  for (const [name, methods] of mod.classes) {
    for (const method of methods.values()) if (method === def) return name
  }
  return null
}

// ---------------------------------------------------------------------------
// Project / interprocedural resolution
// ---------------------------------------------------------------------------
//
// The analysed file may import helper modules (same project). Given the CLI/cloud
// `fileMap` we resolve imports to those files and summarise the functions/methods
// they define by *running the callee* with symbolic parameters:
//   - all params clean      -> `base`: what the call returns regardless of its arguments
//   - param i tainted       -> `flows[i]`: does it reach the return value (and which kinds the
//                              callee cleared on the way), and `sinks[i]`: sinks it reaches inside
// Objects are resolved too: `Cls()` is an instance, a factory's return carries its instance, and
// `getattr(module, dyn)` means "some class defined in that module", so a method call joins the
// summaries of every candidate class that defines it. Same-file helpers use the same machinery.

/** Files the analysed file can import from, and the entry's key in that map. */
export interface PythonProject {
  fileMap: Map<string, string>
  entryPath: string
}

interface ImportEntry {
  /** dotted module ('' for `from . import x`); for plain `import a.b` this is the head `a` */
  module: string
  /** `from module import attr` */
  attr?: string
  /** leading dots of a relative import */
  level: number
  /** `import a.b as x` / `from m import n as x` */
  aliased: boolean
}
type ImportTable = Map<string, ImportEntry>
type DefStmt = Extract<Stmt, { k: 'def' }>

interface ModInfo {
  path: string
  code: string
  tree: Stmt[]
  imports: ImportTable
  mods: Set<string>
  localFuncs: Set<string>
  funcs: Map<string, DefStmt>
  classes: Map<string, Map<string, DefStmt>>
  /** module top-level environment (constants), computed lazily */
  env?: Env
}

interface SummarySink {
  cwe: string
  type: string
  kind: number
  severity: PythonCweFinding['severity']
  description: string
  recommendation: string
}

interface Summary {
  params: string[]
  base: V
  /** per parameter: kinds the callee cleared on the way to the return value, or null if it never returns it */
  flows: Array<{ clr: number } | null>
  sinks: SummarySink[][]
}

type Resolved =
  | { kind: 'func'; mod: ModInfo; def: DefStmt; skipFirst: boolean }
  | { kind: 'inst'; ref: ClassRef }
  | { kind: 'method'; cands: Array<{ mod: ModInfo; def: DefStmt }>; self: V }

const BS = String.fromCharCode(92)
const normPath = (p: string): string => p.split(BS).join('/')
const dirOf = (p: string): string => {
  const i = p.lastIndexOf('/')
  return i < 0 ? '' : p.slice(0, i)
}

const MAX_CALLEE_DEPTH = 3
const parsedModules = new Map<string, Omit<ModInfo, 'path' | 'env'>>()

function parseModule(code: string): Omit<ModInfo, 'path' | 'env'> {
  const hit = parsedModules.get(code)
  if (hit) return hit
  const imports: ImportTable = new Map()
  const mods = new Set<string>()
  const localFuncs = new Set<string>()
  const lines = splitLogicalLines(code)
  for (const l of lines) {
    const text = l.text.trim()
    let m = /^import\s+(.+)$/.exec(text)
    if (m) {
      for (const part of m[1].split(',')) {
        const [mod, alias] = part.trim().split(/\s+as\s+/)
        const local = (alias || mod.split('.')[0]).trim()
        mods.add(local)
        imports.set(local, {
          module: alias ? mod.trim() : mod.split('.')[0].trim(),
          level: 0,
          aliased: !!alias,
        })
      }
      continue
    }
    m = /^from\s+(\.*)([\w.]*)\s+import\s+(.+)$/.exec(text)
    if (m) {
      for (const part of m[3].replace(/[()]/g, '').split(',')) {
        const [name, alias] = part.trim().split(/\s+as\s+/)
        if (!name || name === '*') continue
        const local = (alias || name).trim()
        mods.add(local)
        imports.set(local, {
          module: m[2],
          attr: name.trim(),
          level: m[1].length,
          aliased: !!alias,
        })
      }
      continue
    }
    const d = /^(?:async\s+)?def\s+(\w+)/.exec(text)
    if (d) localFuncs.add(d[1])
  }
  const tree = parseBlock(lines)
  const funcs = new Map<string, DefStmt>()
  const classes = new Map<string, Map<string, DefStmt>>()
  for (const s of tree) {
    if (s.k === 'def') funcs.set(s.name, s)
    else if (s.k === 'class') {
      const methods = new Map<string, DefStmt>()
      for (const b of s.body) if (b.k === 'def') methods.set(b.name, b)
      classes.set(s.name, methods)
    }
  }
  const info = { code, tree, imports, mods, localFuncs, funcs, classes }
  if (parsedModules.size > 400) parsedModules.clear()
  parsedModules.set(code, info)
  return info
}

class Project {
  private files = new Map<string, string>()
  private modCache = new Map<string, ModInfo | null>()
  private sums = new Map<string, Summary | null>()
  private busy = new Set<string>()
  readonly entry: string

  constructor(
    fileMap: Map<string, string>,
    entryPath: string,
    entryCode: string
  ) {
    for (const [k, v] of fileMap) this.files.set(normPath(k), v)
    this.entry = normPath(entryPath)
    this.files.set(this.entry, entryCode)
  }

  private tplCache = new Map<string, TemplateHit | null>()

  /**
   * Unescaped outputs of template `name` (and of the templates it extends/includes, depth 2).
   * Templates are looked up under any `templates/` directory in the project's file map.
   */
  template(name: string): TemplateHit | null {
    if (this.tplCache.has(name)) return this.tplCache.get(name)!
    this.tplCache.set(name, null) // cycle guard
    const find = (n: string): string | null => {
      const suffix = `/templates/${n}`
      for (const k of this.files.keys())
        if (k.endsWith(suffix) || k === `templates/${n}`) return k
      return null
    }
    const hit: TemplateHit = { name, unsafe: [] }
    const seen = new Set<string>()
    const walk = (n: string, depth: number): void => {
      const key = find(n)
      if (!key || seen.has(key) || depth > 2) return
      seen.add(key)
      const info = analyzeTemplate(this.files.get(key)!)
      for (const u of info.unsafe) hit.unsafe.push({ ...u, template: n })
      for (const r of info.refs) walk(r, depth + 1)
    }
    walk(name, 0)
    const out = seen.size ? hit : null
    this.tplCache.set(name, out)
    return out
  }

  moduleAt(path: string): ModInfo | null {
    if (this.modCache.has(path)) return this.modCache.get(path)!
    const code = this.files.get(path)
    const info = code === undefined ? null : { path, ...parseModule(code) }
    this.modCache.set(path, info)
    return info
  }

  /** `import dotted` as seen from `from`; level>0 is a relative import. */
  resolve(from: string, dotted: string, level: number): string | null {
    const rel = dotted ? dotted.split('.').join('/') : ''
    const roots: string[] = []
    let d = dirOf(from)
    if (level > 0) {
      for (let i = 1; i < level; i++) d = dirOf(d)
      roots.push(d)
    } else {
      for (let i = 0; i < 8; i++) {
        roots.push(d)
        if (!d) break
        d = dirOf(d)
      }
    }
    for (const root of roots) {
      const base = root ? (rel ? `${root}/${rel}` : root) : rel
      const cands = rel
        ? [`${base}.py`, `${base}/__init__.py`]
        : [`${base ? base + '/' : ''}__init__.py`]
      for (const c of cands) if (this.files.has(c)) return c
    }
    return null
  }

  /** Run `def` with the given parameter values; returns its joined return value and findings. */
  private run(
    mod: ModInfo,
    def: DefStmt,
    skipFirst: boolean,
    paramVals: V[],
    depth: number,
    selfV?: V
  ): { ret: V; findings: PythonCweFinding[] } {
    const sub = makeCtx(mod.code, this, mod, depth)
    sub.moduleEnv = this.moduleEnv(mod, depth)
    sub.returns = []
    const env: Env = new Map()
    const names = paramNames(def.params)
    if (skipFirst && names.length) env.set(names[0], selfV ?? unk())
    const params = skipFirst ? names.slice(1) : names
    params.forEach((p, i) => env.set(p, paramVals[i] ?? clean()))
    try {
      execBlock(def.body, { env }, sub, [])
    } catch {
      return { ret: unk(), findings: [] }
    }
    return {
      ret: sub.returns.length ? joinAll(sub.returns) : clean(null, true),
      findings: sub.findings,
    }
  }

  private moduleEnv(mod: ModInfo, depth: number): Env {
    if (mod.env) return mod.env
    mod.env = new Map()
    const sub = makeCtx(mod.code, this, mod, depth)
    try {
      const top = execBlock(mod.tree, { env: new Map() }, sub, [])
      if (top) mod.env = top.env
    } catch {
      /* constants only: fail open */
    }
    return mod.env
  }

  /**
   * `Cls(args)`: run `__init__` with the call's real arguments and keep the `self.x = ...`
   * assignments as the instance's state (so `self.request` is tainted when `request` was passed).
   */
  construct(ref: ClassRef, argVs: V[], depth: number): V {
    const base: V = { s: 0, clr: ALL, inst: ref }
    const mod = this.moduleAt(ref.file)
    const init =
      mod && ref.cls && !ref.any
        ? mod.classes.get(ref.cls)?.get('__init__')
        : undefined
    if (!mod || !init || depth >= MAX_CALLEE_DEPTH) return base
    const state = new Map<string, V>()
    const selfV: V = { ...base, attrs: state, mut: true }
    this.run(mod, init, true, argVs, depth + 1, selfV)
    return { ...base, attrs: state }
  }

  summary(
    mod: ModInfo,
    def: DefStmt,
    skipFirst: boolean,
    depth: number,
    selfV?: V
  ): Summary | null {
    // the instance's state changes what a method returns, so it is part of the cache key
    const sig = selfV?.attrs
      ? [...selfV.attrs]
          .map(([k, v]) => `${k}:${v.s}:${v.clr}:${v.req ? 1 : 0}`)
          .join(',')
      : ''
    const key = `${mod.path}::${def.line}::${skipFirst}::${sig}`
    if (this.sums.has(key)) return this.sums.get(key)!
    if (depth > MAX_CALLEE_DEPTH || this.busy.has(key)) return null // recursion / too deep: unknown
    this.busy.add(key)
    try {
      const names = paramNames(def.params)
      const params = skipFirst ? names.slice(1) : names
      const n = params.length
      const baseRun = this.run(
        mod,
        def,
        skipFirst,
        params.map(() => clean()),
        depth + 1,
        selfV
      )
      const baseKeys = new Set(
        baseRun.findings.map(f => `${f.cweId}:${f.type}`)
      )
      const flows: Summary['flows'] = []
      const sinks: Summary['sinks'] = []
      for (let i = 0; i < n; i++) {
        const vals = params.map((_p, j) => (j === i ? taint() : clean()))
        const r = this.run(mod, def, skipFirst, vals, depth + 1, selfV)
        const fl = flat(r.ret)
        flows.push(fl.s === 2 ? { clr: eclr(fl) } : null)
        const seen = new Set<string>()
        sinks.push(
          r.findings
            .filter(
              f =>
                !baseKeys.has(`${f.cweId}:${f.type}`) &&
                CWE_KIND[f.cweId] !== undefined
            )
            .filter(f =>
              seen.has(`${f.cweId}:${f.type}`)
                ? false
                : (seen.add(`${f.cweId}:${f.type}`), true)
            )
            .map(f => ({
              cwe: f.cweId,
              type: f.type,
              kind: CWE_KIND[f.cweId],
              severity: f.severity,
              description: f.description,
              recommendation: f.recommendation,
            }))
        )
      }
      const sum: Summary = { params, base: baseRun.ret, flows, sinks }
      this.sums.set(key, sum)
      return sum
    } finally {
      this.busy.delete(key)
    }
  }
}

function makeCtx(
  code: string,
  project: Project | null,
  mod: ModInfo | null,
  depth: number
): Ctx {
  return {
    findings: [],
    seen: new Set(),
    lineUse: new Map(),
    dead: new Set(),
    mods: mod?.mods ?? new Set(),
    localFuncs: mod?.localFuncs ?? new Set(),
    isFlaskFile: /\b(?:from\s+flask\b|import\s+flask\b)/.test(code),
    steps: 0,
    isRoute: false,
    curLine: 1,
    curEnd: 1,
    moduleEnv: new Map(),
    breakStack: [],
    routeStatic: false,
    path: mod?.path ?? '',
    imports: mod?.imports ?? new Map(),
    project,
    module: mod,
    depth,
    returns: null,
    currentClass: null,
  }
}

/** Longest import prefix of the dotted `parts` that resolves to a project file. */
function resolveDottedModule(
  parts: string[],
  ctx: Ctx
): { file: string; rest: string[] } | null {
  const proj = ctx.project
  const imp = ctx.imports.get(parts[0])
  if (!proj || !imp) return null
  if (!imp.attr) {
    const base = imp.aliased ? imp.module.split('.') : [parts[0]]
    const full = [...base, ...parts.slice(1)]
    for (let k = full.length; k >= base.length; k--) {
      const f = proj.resolve(ctx.path, full.slice(0, k).join('.'), imp.level)
      if (f) return { file: f, rest: full.slice(k) }
    }
    return null
  }
  // from m import attr: attr is either a submodule or a symbol of m
  const prefix = imp.module ? imp.module.split('.') : []
  const full = [...prefix, imp.attr, ...parts.slice(1)]
  for (let k = full.length; k >= prefix.length + 1; k--) {
    const f = proj.resolve(ctx.path, full.slice(0, k).join('.'), imp.level)
    if (f) return { file: f, rest: full.slice(k) }
  }
  const f = proj.resolve(ctx.path, imp.module, imp.level)
  return f ? { file: f, rest: [imp.attr, ...parts.slice(1)] } : null
}

function moduleFileOfExpr(node: Node, ctx: Ctx): string | null {
  const d = dotted(node)
  if (!d || d.includes('(')) return null
  const r = resolveDottedModule(d.split('.'), ctx)
  return r && r.rest.length === 0 ? r.file : null
}

function methodCands(
  ref: ClassRef,
  method: string,
  ctx: Ctx
): Array<{ mod: ModInfo; def: DefStmt }> {
  const mod = ctx.project?.moduleAt(ref.file) ?? null
  if (!mod) return []
  const out: Array<{ mod: ModInfo; def: DefStmt }> = []
  if (ref.any || !ref.cls) {
    for (const methods of mod.classes.values()) {
      const d = methods.get(method)
      if (d) out.push({ mod, def: d })
    }
  } else {
    const d = mod.classes.get(ref.cls)?.get(method)
    if (d) out.push({ mod, def: d })
  }
  return out
}

function symbolIn(mod: ModInfo, rest: string[]): Resolved | null {
  if (rest.length === 1) {
    const f = mod.funcs.get(rest[0])
    if (f) return { kind: 'func', mod, def: f, skipFirst: false }
    if (mod.classes.has(rest[0]))
      return { kind: 'inst', ref: { file: mod.path, cls: rest[0] } }
  } else if (rest.length === 2) {
    const m = mod.classes.get(rest[0])?.get(rest[1])
    if (m)
      return {
        kind: 'func',
        mod,
        def: m,
        skipFirst: paramNames(m.params)[0] === 'cls',
      }
  }
  return null
}

function resolveCall(
  n: Extract<Node, { t: 'call' }>,
  callee: string,
  recv: V | null,
  _args: V[],
  env: Env,
  ctx: Ctx
): Resolved | null {
  const proj = ctx.project
  if (!proj || !ctx.module || ctx.depth > MAX_CALLEE_DEPTH) return null

  // obj.method(...) where obj is a resolved instance
  if (n.f.t === 'attr' && recv?.inst) {
    const cands = methodCands(recv.inst, n.f.a, ctx)
    return cands.length ? { kind: 'method', cands, self: recv } : null
  }

  // self.helper() while the method is analysed on its own: self is not an instance yet,
  // but the enclosing class still names the callee.
  if (
    n.f.t === 'attr' &&
    n.f.o.t === 'name' &&
    n.f.o.n === 'self' &&
    ctx.currentClass &&
    ctx.module
  ) {
    const d = ctx.module.classes.get(ctx.currentClass)?.get(n.f.a)
    if (d)
      return {
        kind: 'method',
        cands: [{ mod: ctx.module, def: d }],
        self: recv ?? unk(),
      }
  }

  if (n.f.t === 'name') {
    const name = n.f.n
    const v = env.get(name)
    if (v?.cref) return { kind: 'inst', ref: v.cref }
    if (v) return null // a local value shadows any def/import of that name
    const here = ctx.module
    const f = here.funcs.get(name)
    if (f) return { kind: 'func', mod: here, def: f, skipFirst: false }
    if (here.classes.has(name))
      return { kind: 'inst', ref: { file: here.path, cls: name } }
    if (ctx.imports.get(name)?.attr) {
      const r = resolveDottedModule([name], ctx)
      const m = r ? proj.moduleAt(r.file) : null
      return r && m ? symbolIn(m, r.rest) : null
    }
    return null
  }

  if (n.f.t === 'attr' && callee && !callee.includes('(')) {
    const parts = callee.split('.')
    if (env.has(parts[0])) return null
    const r = resolveDottedModule(parts, ctx)
    const m = r ? proj.moduleAt(r.file) : null
    return r && m && r.rest.length ? symbolIn(m, r.rest) : null
  }
  return null
}

function applySummary(
  sum: Summary,
  argVs: Array<V | undefined>,
  line: number,
  ctx: Ctx,
  via: string
): V {
  let res: V = sum.base
  // A project helper *named* like a sanitizer (escape_for_html, secure_filename, ...) keeps the
  // trust the name heuristic gave it before the callee was resolved: hand-rolled escapers work by
  // character class, which a flow summary can only see as "the argument flows to the return value".
  const fnName = via.replace(/\(\)$/, '')
  let nameBits = 0
  for (const [re, bits] of SANITIZER_BITS) if (re.test(fnName)) nameBits |= bits
  for (let i = 0; i < sum.params.length; i++) {
    const a = argVs[i]
    if (!a || a.s === 0) continue
    const af = flat(a)
    const fl = sum.flows[i]
    if (fl) {
      const cleared = fl.clr | nameBits
      const through: V = {
        ...af,
        clr: af.clr | cleared,
        ...(af.s === 2 ? { tclr: eclr(af) | cleared } : {}),
      }
      res = join(res, through)
    }
    const paramShaped = af.s === 1 && !!(af.pfmt || af.par)
    if (af.s === 2 || paramShaped) {
      for (const sk of sum.sinks[i]) {
        if (af.s === 2 && (eclr(af) & sk.kind) !== 0) continue
        if (paramShaped && (af.clr & sk.kind) !== 0) continue
        emit(ctx, {
          cweId: sk.cwe,
          line,
          column: 0,
          type: sk.type,
          description: `${sk.description} (reached through ${via})`,
          recommendation: sk.recommendation,
          severity: sk.severity,
          confidence: af.s === 2 ? 0.75 : 0.7,
        })
      }
    }
  }
  if (sum.base.inst && !res.inst) res = { ...res, inst: sum.base.inst }
  return res
}

/** Position of the template-name argument for the common render entry points, else -1. */
function templateNameIndex(
  n: Extract<Node, { t: 'call' }>,
  last: string
): number {
  const first = n.args[0]
  const requestFirst =
    !!first &&
    ((first.t === 'name' && /^(?:request|req|self\.request)$/.test(first.n)) ||
      (first.t === 'attr' && first.a === 'request'))
  if ((last === 'render' || last === 'TemplateResponse') && requestFirst)
    return 1
  if (last === 'render_to_string' || last === 'render_template') return 0
  return -1
}

/**
 * `render(request, 'page.html', {'q': q})` / `render_template('page.html', q=q)`: if the template
 * outputs a context variable unescaped (`|safe`, `autoescape off`, bare in `<script>`) and the
 * view put request data under that key, the XSS lives across the view/template boundary.
 */
function checkTemplateRender(
  n: Extract<Node, { t: 'call' }>,
  callee: string,
  last: string,
  args: V[],
  env: Env,
  ctx: Ctx,
  line: number
): void {
  void callee
  void env
  const proj = ctx.project
  if (!proj) return
  const idx = templateNameIndex(n, last)
  if (idx < 0 || !args[idx]?.c || typeof args[idx].c!.v !== 'string') return
  const name = args[idx].c!.v as string
  const hit = proj.template(name)
  if (!hit || !hit.unsafe.length) return

  // context values: the dict argument after the template name, plus keyword arguments
  const vals = new Map<string, V>()
  const dictArg = idx + 1 < n.args.length ? args[idx + 1] : undefined
  dictArg?.ents?.forEach((v, k) => vals.set(k, v))
  n.kw.forEach((k, j) => {
    const v = args[n.args.length + j]
    if (!v) return
    if (k.n) vals.set(k.n, v)
    else v.ents?.forEach((x, key) => vals.set(key, x))
  })

  for (const u of hit.unsafe) {
    const v = vals.get(u.name)
    if (!v) continue
    const f = flat(v)
    if (f.s !== 2 || (eclr(f) & K.HTML) !== 0) continue
    const why =
      u.why === 'safe-filter'
        ? '|safe'
        : u.why === 'autoescape-off'
          ? 'inside {% autoescape off %}'
          : 'as bare JavaScript inside <script> (autoescaping does not apply)'
    emit(ctx, {
      cweId: 'CWE-79',
      line,
      column: 0,
      type: 'xss',
      description: `Request data in context key '${u.name}' is rendered unescaped by template '${u.template}' (line ${u.line}, ${why})`,
      recommendation:
        'Remove |safe / autoescape off, escape the value in the view, or pass it through json_script / escapejs for JavaScript contexts',
      severity: 'high',
      confidence: 0.85,
    })
    return // one finding per render call
  }
}

function applyResolved(
  r: Resolved,
  args: V[],
  n: Extract<Node, { t: 'call' }>,
  line: number,
  ctx: Ctx
): V {
  const proj = ctx.project!
  if (r.kind === 'inst')
    return proj.construct(r.ref, args.slice(0, n.args.length), ctx.depth)
  const cands =
    r.kind === 'func'
      ? [{ mod: r.mod, def: r.def, skipFirst: r.skipFirst }]
      : r.cands.map(c => ({ ...c, skipFirst: true }))
  const results: V[] = []
  for (const c of cands) {
    const sum = proj.summary(
      c.mod,
      c.def,
      c.skipFirst,
      ctx.depth,
      r.kind === 'method' ? r.self : undefined
    )
    if (!sum) {
      const f = flat(joinAll(args.length ? args : [clean()]))
      results.push({ s: Math.max(1, f.s) === 2 ? 1 : 1, clr: f.s ? f.clr : 0 })
      continue
    }
    // positional args, then keywords by parameter name
    const byIdx: Array<V | undefined> = args.slice(0, n.args.length)
    n.kw.forEach((k, j) => {
      const idx = k.n ? sum.params.indexOf(k.n) : -1
      if (idx >= 0) byIdx[idx] = args[n.args.length + j]
    })
    results.push(applySummary(sum, byIdx, line, ctx, `${c.def.name}()`))
  }
  return results.length ? results.reduce(join) : unk()
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

export function analyzePythonFlow(
  code: string,
  projectIn?: PythonProject | null
): PythonFlowResult {
  const project = new Project(
    projectIn?.fileMap ?? new Map(),
    projectIn?.entryPath ?? '',
    code
  )
  const mod = project.moduleAt(project.entry)!
  const ctx = makeCtx(code, project, mod, 0)
  // A failure in one scope must not discard what the others found (it used to blank the whole
  // file): the module top level and every function run independently, and an erroring scope simply
  // contributes nothing. Set JOKALALA_DEBUG_FLOW=1 to see what failed.
  const fail = (where: string, err: unknown) => {
    if (process.env.JOKALALA_DEBUG_FLOW)
      console.warn(`[python-flow] ${where} failed:`, err)
  }
  const queue: DefJob[] = []
  try {
    const top = execBlock(mod.tree, { env: new Map() }, ctx, queue)
    if (top) ctx.moduleEnv = top.env
  } catch (err) {
    fail('module top level', err)
  }
  let guard = 0
  while (queue.length && guard++ < 500) {
    const job = queue.shift()!
    try {
      runDef(job, ctx, queue)
    } catch (err) {
      fail(`def ${job.def.name}`, err)
    }
  }
  return { findings: ctx.findings, lineUse: ctx.lineUse, dead: ctx.dead }
}

let lastCode: string | null = null
let lastFileMap: Map<string, string> | undefined
let lastEntry: string | undefined
let lastResult: PythonFlowResult | null = null

/** analyzePythonFlow with a one-entry cache (findings pass + gate pass share it). */
export function getPythonFlow(
  code: string,
  project?: PythonProject | null
): PythonFlowResult {
  if (
    lastCode === code &&
    lastFileMap === project?.fileMap &&
    lastEntry === project?.entryPath &&
    lastResult
  ) {
    return lastResult
  }
  const r = analyzePythonFlow(code, project)
  lastCode = code
  lastFileMap = project?.fileMap
  lastEntry = project?.entryPath
  lastResult = r
  return r
}

/**
 * Should a finding on `line` for `cweId` be dropped? Only when the flow pass
 * saw the line and proved it consumes nothing tainted for that sink kind.
 */
export function flowGateDrops(
  flow: PythonFlowResult,
  line: number,
  cweId: string
): boolean {
  if (flow.dead.has(line) && !flow.lineUse.has(line)) return true
  const use = flow.lineUse.get(line)
  if (!use) return false
  if (use.s === 0) return true
  const kind = CWE_KIND[cweId]
  if (kind !== undefined && (use.clr & kind) === kind) return true
  return false
}

// ---------------------------------------------------------------------------
// Gate
// ---------------------------------------------------------------------------

/** Pattern-rule ids whose finding only matters when attacker data reaches the call. */
const GATED_RULE_IDS = new Set([
  'py-pickle-load',
  'py-yaml-unsafe-load',
  'py-subprocess-shell-true',
  'py-os-system-call',
  'py-eval-call',
  'py-exec-call',
  'py-sql-fstring',
  'py-sql-format-concat',
  'py-django-raw-fstring',
  'py-sql-request-taint',
  'py-command-request-taint',
])

/**
 * CWEs the taint engine reports (without a ruleId) that only matter when attacker
 * data reaches the sink. `type` holds a display title there, so key on the CWE.
 */
const GATED_CWES = new Set([
  'CWE-22',
  'CWE-23',
  'CWE-78',
  'CWE-89',
  'CWE-79',
  'CWE-502',
  'CWE-918',
  'CWE-601',
  'CWE-90',
  'CWE-643',
  'CWE-94',
  'CWE-95',
  'CWE-117',
  'CWE-611',
  'CWE-1336',
  'CWE-20',
])

/** Text of the innermost `def` containing 1-based `line` (whole file if none). */
function enclosingDefText(code: string, line: number): string {
  const lines = code.split('\n')
  const indentOf = (l: string) =>
    l.match(/^\s*/)![0].replace(/\t/g, '    ').length
  const at = Math.min(Math.max(line - 1, 0), lines.length - 1)
  const here = indentOf(lines[at] || '')
  let start = -1
  for (let i = at; i >= 0; i--) {
    if (
      /^\s*(?:async\s+)?def\s+\w+\s*\(/.test(lines[i]) &&
      indentOf(lines[i]) < Math.max(here, 1)
    ) {
      start = i
      break
    }
  }
  if (start < 0) return code
  const base = indentOf(lines[start])
  let end = start + 1
  for (; end < lines.length; end++) {
    if (lines[end].trim() && indentOf(lines[end]) <= base) break
  }
  return lines.slice(start, end).join('\n')
}

/**
 * Is the XML parser used near `line` configured so external entities resolve?
 * Python's stdlib parsers (xml.sax, minidom, ElementTree, pulldom) do NOT
 * resolve external entities by default (3.7.1+), so they only count when the
 * feature is switched on; lxml historically does, unless told otherwise.
 */
export function xxeParserUnsafe(code: string, line: number): boolean {
  const scope = enclosingDefText(code, line)
  if (
    /defusedxml/.test(scope) ||
    /\bresolve_entities\s*=\s*False\b/.test(scope)
  )
    return false
  if (
    /setFeature\s*\([^)]*feature_external_(?:ges|pes)[^)]*,\s*(?:True|1)\s*\)/.test(
      scope
    )
  )
    return true
  if (
    /\bresolve_entities\s*=\s*True\b|\bload_dtd\s*=\s*True\b|\bno_network\s*=\s*False\b/.test(
      scope
    )
  )
    return true
  if (/\blxml\b/.test(scope) || /\bfrom\s+lxml\b/.test(code)) return true
  return false
}

/** Handler text for a route decorator line (next `def`), else the enclosing def. */
function routeHandlerText(code: string, line: number): string {
  const lines = code.split('\n')
  const at = Math.min(Math.max(line - 1, 0), lines.length - 1)
  if (/^\s*@/.test(lines[at] || '')) {
    let d = at
    while (
      d < lines.length &&
      !/^\s*(?:async\s+)?def\s+\w+\s*\(/.test(lines[d])
    )
      d++
    if (d < lines.length) {
      const base = lines[d].match(/^\s*/)![0].replace(/\t/g, '    ').length
      let end = d + 1
      for (; end < lines.length; end++) {
        if (
          lines[end].trim() &&
          lines[end].match(/^\s*/)![0].replace(/\t/g, '    ').length <= base
        )
          break
      }
      return lines.slice(at, end).join('\n')
    }
  }
  return enclosingDefText(code, line)
}

const CSRF_PROTECTION =
  /\b(?:CSRFProtect|CsrfProtect|flask_wtf|csrf_token|csrf\.protect|WTF_CSRF|SeaSurf|flask_seasurf|CsrfViewMiddleware|csrf_protect|verify_csrf)\b/i
const COOKIE_AUTH =
  /\bcurrent_user\b|login_required|flask_login|\bsession\.get\(\s*['"](?:user|uid|username|user_id|logged_in|is_admin|auth)|\bsession\[\s*['"](?:user|uid|username|user_id|logged_in|is_admin|auth)\w*['"]\s*\]|request\.cookies\.get\(\s*['"](?:session|auth|token|sid|remember)/i
const STATE_CHANGE =
  /\.(?:commit|save|add|delete|remove|update|insert|execute|executemany|create)\s*\(|\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b|\bos\.(?:remove|rename|unlink)\s*\(|\bopen\s*\([^)]*['"][wa]b?['"]/i

/**
 * CSRF is only a real finding for a state-changing, cookie-authenticated handler
 * in an app with no CSRF protection. A bare `methods=['POST']` route is not.
 * Explicit Django `@csrf_exempt` is a deliberate opt-out, so it is kept.
 */
export function pythonCsrfActionable(code: string, line: number): boolean {
  const text = code.split('\n')[Math.max(line - 1, 0)] || ''
  if (/@csrf_exempt\b/.test(text)) return true
  if (CSRF_PROTECTION.test(code)) return false
  const handler = routeHandlerText(code, line)
  return COOKIE_AUTH.test(handler) && STATE_CHANGE.test(handler)
}

interface GateIssue {
  line?: number
  cweId?: string
  ruleId?: string
  type?: string
}

/**
 * Drop flow-dependent Python findings the flow pass proves harmless: the sink
 * line only consumes constants / values already neutralised for that sink kind,
 * or sits on a constant-false branch. Unknown data is always kept.
 */
export function applyPythonFlowGate<T extends GateIssue>(
  issues: T[],
  code: string,
  project?: PythonProject | null
): { kept: T[]; dropped: T[] } {
  if (!issues.length) return { kept: issues, dropped: [] }
  const flow = getPythonFlow(code, project)
  const kept: T[] = []
  const dropped: T[] = []
  for (const i of issues) {
    const gateable =
      (i.ruleId && GATED_RULE_IDS.has(i.ruleId)) ||
      (!i.ruleId && !!i.cweId && GATED_CWES.has(String(i.cweId)))
    if (
      gateable &&
      typeof i.line === 'number' &&
      flowGateDrops(flow, i.line, String(i.cweId || ''))
    ) {
      dropped.push(i)
    } else if (
      i.cweId === 'CWE-352' &&
      typeof i.line === 'number' &&
      !pythonCsrfActionable(code, i.line)
    ) {
      dropped.push(i)
    } else if (
      !i.ruleId &&
      i.cweId === 'CWE-611' &&
      typeof i.line === 'number' &&
      !xxeParserUnsafe(code, i.line)
    ) {
      dropped.push(i)
    } else kept.push(i)
  }
  return { kept, dropped }
}
