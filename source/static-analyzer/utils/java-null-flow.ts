/**
 * Java null-state analysis (CWE-476 / CWE-690), built on the shared flow model
 * in java-value-flow.ts.
 *
 * A small abstract interpreter over the statement structure of each method:
 *
 *   - every tracked name carries an abstract value: may it be `null` (and where
 *     did the null come from — a literal, or a call return), may it be non-null,
 *     is it unknown, and which constants (booleans/ints) can it hold;
 *   - branches are followed only when feasible: `if (x == null)`, `x != null`,
 *     `instanceof`, literal/constant conditions (`5 == 5`, `STATIC_FINAL_TRUE`,
 *     fields initialised to a constant and never reassigned, user methods that
 *     return constants, constant `switch`) refine or prune the state;
 *   - calls to methods of the same analysis unit are analysed in the caller's
 *     context (argument values + field values flow in, the joined return value
 *     flows out), so a null passed down several hops is still seen at the sink;
 *   - a dereference (`v.m()`, `v.f`, `v[i]`) of a value that may be null is a
 *     finding, unless a null guard in the same expression protects it.
 *
 * Name-free by construction: nothing here looks at method or class names
 * (`bad*`, `good*`, `*Sink`). The only constant-knowledge about library code is
 * the small API table below (which JDK/servlet calls may return null, and the
 * test-support constant predicates `IO.STATIC_FINAL_*` / `IO.staticReturns*`,
 * which are documented as Juliet-specific in docs/sast/EVEN_FIELD_*).
 *
 * Reported:
 *   CWE-476  dereference of a value that is null on some path (null literal),
 *            or a null check on a value that was already dereferenced
 *   CWE-690  dereference of a value that came from a call that may return null
 *            (`getParameter`, `getProperty`, `readLine`, user method, ...)
 *
 * Known gaps (documented, they surface as missed detections, never as noise):
 * values stored in arrays/collections/wrapper objects, serialization
 * round-trips, reflection, lambdas, exceptions as control flow.
 */

import {
  buildJavaFlowModel,
  makeResolver,
  matchBrace,
  type JavaFlowModel,
  type JavaMethodInfo,
} from './java-value-flow'

export interface JavaNullFinding {
  cweId:
    | 'CWE-476'
    | 'CWE-690'
    | 'CWE-563'
    | 'CWE-570'
    | 'CWE-571'
    | 'CWE-369'
    | 'CWE-470'
    | 'CWE-606'
    | 'CWE-789'
    | 'CWE-190'
    | 'CWE-191'
    | 'CWE-15'
    | 'CWE-113'
    | 'CWE-129'
    | 'CWE-134'
    | 'CWE-400'
  line: number
  column: number
  type: string
  description: string
  recommendation: string
}

// ---------------------------------------------------------------------------
// Abstract values
// ---------------------------------------------------------------------------

type Origin = 'lit' | 'call'
interface Val {
  /** May be null; and whether the null came from a literal or a call return. */
  nul: Origin | null
  /** May be a known non-null value. */
  nn: boolean
  /** May be a value we know nothing about. */
  unk: boolean
  /** Possible constant values (booleans, ints) — null = not a known constant. */
  consts: string[] | null
  /** Definitely dereferenced on every path since the last assignment. */
  deref: boolean
  /** Local written here (source index) and not yet read on any path. */
  w?: number[]
  /** The pending write is a trivial initialiser (null/0/false/""/...). */
  wt?: boolean
  /** May come from an untrusted source (console, request, file, env, random...). */
  tnt?: boolean
  /** A condition on this path established the value is non-zero. */
  nz?: boolean
  /** A condition on this path bounded the value above (numbers) or matched it
   *  against a constant / whitelist (strings). */
  bnd?: boolean
  /** A condition on this path bounded the value below (>= 0 and the like). */
  lo?: boolean
  /** Known interval of the value (integers), narrowed by conditions. */
  iv?: [bigint, bigint]
}
type State = Map<string, Val>

const UNKNOWN: Val = {
  nul: null,
  nn: false,
  unk: true,
  consts: null,
  deref: false,
}
const NONNULL: Val = {
  nul: null,
  nn: true,
  unk: false,
  consts: null,
  deref: false,
}
const constVal = (...k: string[]): Val => ({
  nul: null,
  nn: true,
  unk: false,
  consts: k,
  deref: false,
})
const NULLV = (o: Origin): Val => ({
  nul: o,
  nn: false,
  unk: false,
  consts: ['null'],
  deref: false,
})

function joinVal(a: Val, b: Val): Val {
  let consts: string[] | null = null
  if (a.consts && b.consts) {
    const u = [...new Set([...a.consts, ...b.consts])]
    consts = u.length <= 8 ? u : null
  }
  return {
    nul: a.nul === 'call' || b.nul === 'call' ? 'call' : (a.nul ?? b.nul),
    nn: a.nn || b.nn,
    unk: a.unk || b.unk,
    consts,
    deref: a.deref && b.deref,
    // Pending on ANY path (a write is only dead if it is read on none).
    w:
      a.w !== undefined || b.w !== undefined
        ? [...new Set([...(a.w ?? []), ...(b.w ?? [])])]
        : undefined,
    wt: (a.w === undefined || !!a.wt) && (b.w === undefined || !!b.wt),
    // Tainted on ANY path; a guard only holds if it held on EVERY path.
    tnt: a.tnt || b.tnt || undefined,
    nz: (a.nz && b.nz) || undefined,
    bnd: (a.bnd && b.bnd) || undefined,
    lo: (a.lo && b.lo) || undefined,
    iv:
      a.iv && b.iv
        ? [
            a.iv[0] < b.iv[0] ? a.iv[0] : b.iv[0],
            a.iv[1] > b.iv[1] ? a.iv[1] : b.iv[1],
          ]
        : undefined,
  }
}

function joinMaps(a: State | null, b: State | null): State | null {
  if (!a) return b
  if (!b) return a
  const out: State = new Map()
  for (const k of new Set([...a.keys(), ...b.keys()])) {
    // An array's length / allocation size known on only one path (the array was
    // allocated there) stays known after the join instead of being diluted.
    if ((k.endsWith('#sz') || k.endsWith('#len')) && (!a.has(k) || !b.has(k))) {
      out.set(k, (a.get(k) ?? b.get(k))!)
      continue
    }
    out.set(k, joinVal(a.get(k) ?? UNKNOWN, b.get(k) ?? UNKNOWN))
  }
  return out
}
const joinAll = (xs: Array<State | null>): State | null =>
  xs.reduce<State | null>((acc, x) => joinMaps(acc, x), null)
const cl = (m: State | null): State | null => (m ? new Map(m) : null)

const valKey = (v: Val): string =>
  `${v.nul ?? '-'}${v.nn ? 'n' : ''}${v.unk ? 'u' : ''}${v.deref ? 'd' : ''}${v.tnt ? 't' : ''}${v.nz ? 'z' : ''}${v.bnd ? 'b' : ''}${v.lo ? 'l' : ''}${v.iv ? `${v.iv[0]}..${v.iv[1]}` : ''}:${v.consts?.join(',') ?? '*'}`

// ---------------------------------------------------------------------------
// Library knowledge (kept deliberately tiny)
// ---------------------------------------------------------------------------

/** JDK / servlet calls documented to return null (1-arg forms where noted). */
const MAY_NULL_CALLS: Record<string, number | null> = {
  getParameter: null,
  getHeader: null,
  getQueryString: null,
  getRemoteUser: null,
  readLine: null,
  getenv: 1,
  getProperty: 1,
}
const MAP_TYPE_RE =
  '(?:Map|HashMap|LinkedHashMap|TreeMap|SortedMap|NavigableMap|ConcurrentMap|ConcurrentHashMap|Hashtable|WeakHashMap|IdentityHashMap|EnumMap)'
const NON_MAP_TYPE_RE =
  '(?:List|ArrayList|LinkedList|Vector|Stack|Deque|ArrayDeque|Queue|Set|HashSet|TreeSet|Collection|Iterable|String|StringBuilder|JSONArray)'

/**
 * Is `recvText` (`m.`) a plain variable declared with a Map type in this unit
 * (and never also declared with a non-Map type)? Anything else is not assumed
 * to be a Map, so `list.get(i)` and `a.b().get(k)` are never reported.
 */
function isMapReceiver(nb: string, recvText: string): boolean {
  const recv = recvText.replace(/\s*\.\s*$/, '').trim()
  if (!/^[A-Za-z_]\w*$/.test(recv)) return false
  const decl = (types: string) =>
    new RegExp(
      String.raw`(?<![\w.$])${types}(?:\s*<[^;=()]*>)?(?:\s*\[\s*\])*\s+${recv}\s*(?=[=;,:)])`
    )
  return decl(MAP_TYPE_RE).test(nb) && !decl(NON_MAP_TYPE_RE).test(nb)
}

/** Calls that never return null. */
const NONNULL_CALLS = new Set([
  'valueOf',
  'toString',
  'trim',
  'strip',
  'substring',
  'toLowerCase',
  'toUpperCase',
  'concat',
  'replace',
  'replaceAll',
  'format',
  'join',
  'repeat',
  'getName',
  'getSimpleName',
  'intern',
  'size',
  'length',
  // Servlet / Spring / AOP framework accessors that never return null
  // (mall Round-2 CWE-476 FPs: getRequest, getBindingResult, getSignature, …).
  'getRequest',
  'getResponse',
  'getSession',
  'getServletContext',
  'getBindingResult',
  'getSignature',
  'getDeclaringType',
  'getDeclaringTypeName',
  'getMethod',
  'getParameters',
  'getParameterTypes',
  'getAnnotations',
  'getAuthentication',
  'getAuthorities',
  'getPrincipal',
  'getWriter',
  'getOutputStream',
  'getReader',
  'getInputStream',
  'getParameterMap',
  'getParameterNames',
  'getHeaderNames',
  'getClassLoader',
  'getRuntime',
  'getLogger',
])
/**
 * Test-support constants of the Juliet harness (testcasesupport/IO.java). They
 * are library semantics, not naming conventions — listed in the docs as a
 * Juliet-specific accommodation.
 */
const SUPPORT_CONSTS: Record<string, string[]> = {
  STATIC_FINAL_TRUE: ['true'],
  STATIC_FINAL_FALSE: ['false'],
  STATIC_FINAL_FIVE: ['5'],
}
/** Non-final statics of the same support class, only trusted when qualified. */
const SUPPORT_QUALIFIED_CONSTS: Record<string, string[]> = {
  'IO.staticTrue': ['true'],
  'IO.staticFalse': ['false'],
  'IO.staticFive': ['5'],
  'Integer.MAX_VALUE': ['2147483647'],
  'Integer.MIN_VALUE': ['-2147483648'],
  'Byte.MAX_VALUE': ['127'],
  'Byte.MIN_VALUE': ['-128'],
  'Short.MAX_VALUE': ['32767'],
  'Short.MIN_VALUE': ['-32768'],
  'Long.MAX_VALUE': ['9223372036854775807'],
  'Long.MIN_VALUE': ['-9223372036854775808'],
}
const SUPPORT_PREDICATES: Record<string, string[]> = {
  staticReturnsTrue: ['true'],
  staticReturnsFalse: ['false'],
  staticReturnsTrueOrFalse: ['true', 'false'],
}

// ---------------------------------------------------------------------------
// Text helpers
// ---------------------------------------------------------------------------

/** Blank comments only (string literals kept); length-preserving. */
function stripComments(src: string): string {
  let out = ''
  let i = 0
  while (i < src.length) {
    const c = src[i]!
    const n = src[i + 1]
    if (c === '/' && n === '/') {
      while (i < src.length && src[i] !== '\n') {
        out += ' '
        i++
      }
    } else if (c === '/' && n === '*') {
      out += '  '
      i += 2
      while (i < src.length && !(src[i] === '*' && src[i + 1] === '/')) {
        out += src[i] === '\n' ? '\n' : src[i] === '\r' ? '\r' : ' '
        i++
      }
      if (i < src.length) {
        out += '  '
        i += 2
      }
    } else if (c === '"' || c === "'") {
      out += c
      i++
      while (i < src.length && src[i] !== c && src[i] !== '\n') {
        if (src[i] === '\\' && i + 1 < src.length) {
          out += src[i]! + src[i + 1]!
          i += 2
        } else {
          out += src[i]
          i++
        }
      }
      if (i < src.length && src[i] === c) {
        out += c
        i++
      }
    } else {
      out += c
      i++
    }
  }
  return out
}

const own = <T>(rec: Record<string, T>, key: string): T | undefined =>
  Object.prototype.hasOwnProperty.call(rec, key) ? rec[key] : undefined

const esc = (s: string): string => s.replace(/[$.*+?^${}()|[\]\\]/g, '\\$&')

/** Expression: normalised text `t`, blanked structure `b`, absolute start. */
interface Ex {
  t: string
  b: string
  at: number
}
const sub = (x: Ex, i: number, j: number): Ex => ({
  t: x.t.slice(i, j),
  b: x.b.slice(i, j),
  at: x.at + i,
})
function trimEx(x: Ex): Ex {
  let i = 0
  let j = x.t.length
  while (i < j && /\s/.test(x.t[i]!)) i++
  while (j > i && /\s/.test(x.t[j - 1]!)) j--
  return sub(x, i, j)
}
/** Index of the `)` matching the `(` at `open` in blank text, or -1. */
function parenEnd(b: string, open: number): number {
  let d = 0
  for (let i = open; i < b.length; i++) {
    if (b[i] === '(') d++
    else if (b[i] === ')') {
      d--
      if (d === 0) return i
    }
  }
  return -1
}
function stripParens(x0: Ex): Ex {
  let x = trimEx(x0)
  while (x.b.startsWith('(') && parenEnd(x.b, 0) === x.b.length - 1) {
    x = trimEx(sub(x, 1, x.b.length - 1))
  }
  return x
}
const CAST_RE =
  /^\(\s*(?:(?:int|long|short|byte|char|boolean|double|float|[A-Z][\w.]*(?:<[^()]*>)?)(?:\s*\[\s*\])*)\s*\)\s*(?=[\w("'!~-])/
function stripCast(x0: Ex): Ex {
  let x = stripParens(x0)
  for (let k = 0; k < 3; k++) {
    const m = CAST_RE.exec(x.b)
    if (!m || m[0].length >= x.b.length) break
    // `(a) - b` style: a lowercase non-primitive "type" is not a cast.
    x = stripParens(sub(x, m[0].length, x.b.length))
  }
  return x
}

/** First index of top-level `sep` (`&&`/`||`) in blank text, or -1. */
function findTopSep(b: string, sep: string): number {
  let d = 0
  for (let i = 0; i < b.length; i++) {
    const c = b[i]!
    if (c === '(' || c === '[' || c === '{') d++
    else if (c === ')' || c === ']' || c === '}') d--
    else if (d === 0 && b.startsWith(sep, i)) return i
  }
  return -1
}
/** First top-level comparison operator. */
function findCmp(b: string): { i: number; op: string } | null {
  let d = 0
  for (let i = 0; i < b.length; i++) {
    const c = b[i]!
    if (c === '(' || c === '[' || c === '{') d++
    else if (c === ')' || c === ']' || c === '}') d--
    else if (d === 0) {
      const two = b.slice(i, i + 2)
      if (two === '==' || two === '!=' || two === '<=' || two === '>=') {
        return { i, op: two }
      }
      if (
        (c === '<' || c === '>') &&
        b[i + 1] !== c &&
        b[i - 1] !== c &&
        b[i - 1] !== '-' &&
        b[i - 1] !== '='
      ) {
        return { i, op: c }
      }
    }
  }
  return null
}
/** First top-level `?` and its matching `:`. */
function findTernary(b: string): { q: number; c: number } | null {
  let d = 0
  let q = -1
  let nest = 0
  for (let i = 0; i < b.length; i++) {
    const ch = b[i]!
    if (ch === '(' || ch === '[' || ch === '{') d++
    else if (ch === ')' || ch === ']' || ch === '}') d--
    else if (d === 0 && ch === '?') {
      if (q < 0) q = i
      else nest++
    } else if (d === 0 && ch === ':' && q >= 0) {
      if (nest === 0) return { q, c: i }
      nest--
    }
  }
  return null
}
/** Constant-fold a binary int expression (`a - 1`, `2 * n`) when its operands are known. */
function foldBinary(c: Ctx, x: Ex, st: State, fr: Frame): Val | null {
  let d = 0
  let addSub = -1
  let mulDiv = -1
  for (let i = 1; i < x.b.length; i++) {
    const ch = x.b[i]!
    if (ch === '(' || ch === '[' || ch === '{') d++
    else if (ch === ')' || ch === ']' || ch === '}') d--
    else if (d === 0) {
      const prev = x.b.slice(0, i).trimEnd().slice(-1)
      if (!/[\w)\]]/.test(prev)) continue
      if (
        (ch === '+' || ch === '-') &&
        x.b[i + 1] !== ch &&
        x.b[i + 1] !== '='
      ) {
        addSub = i
      } else if (
        (ch === '*' || ch === '/' || ch === '%') &&
        x.b[i + 1] !== '='
      ) {
        mulDiv = i
      }
    }
  }
  const at = addSub >= 0 ? addSub : mulDiv
  if (at < 0) return null
  const op = x.b[at]!
  const lv = evalExpr(c, sub(x, 0, at), st, fr)
  const rv = evalExpr(c, sub(x, at + 1, x.b.length), st, fr)
  const num = (v: Val): bigint | null =>
    v.consts?.length === 1 && !v.unk && /^-?\d+$/.test(v.consts[0]!)
      ? BigInt(v.consts[0]!)
      : null
  const a = num(lv)
  const b = num(rv)
  if (a === null || b === null) return null
  const zero = BigInt(0)
  const r: bigint | null =
    op === '+'
      ? a + b
      : op === '-'
        ? a - b
        : op === '*'
          ? a * b
          : b === zero
            ? null
            : op === '/'
              ? a / b
              : a % b
  return r === null ? null : constVal(String(r))
}

function hasTopBinary(b: string): boolean {
  let d = 0
  for (let i = 0; i < b.length; i++) {
    const c = b[i]!
    if (c === '(' || c === '[' || c === '{') d++
    else if (c === ')' || c === ']' || c === '}') d--
    else if (d === 0 && i > 0) {
      if (c === '+' && b[i + 1] !== '+' && b[i - 1] !== '+') return true
      if ((c === '*' || c === '/' || c === '%') && b[i + 1] !== '=') return true
      if (c === '-' && b[i + 1] !== '-' && b[i + 1] !== '>' && b[i - 1] !== '-')
        return /\S/.test(b.slice(0, i))
    }
  }
  return false
}

// ---------------------------------------------------------------------------
// Statement parser (on blanked text)
// ---------------------------------------------------------------------------

interface Rng {
  s: number
  e: number
}
interface Seg {
  labels: Rng[]
  isDefault: boolean
  stmts: Stmt[]
}
type Stmt =
  | { k: 'simple'; s: number; e: number }
  | { k: 'block'; body: Stmt[] }
  | { k: 'if'; c: Rng; then: Stmt[]; els: Stmt[] | null }
  | { k: 'while'; c: Rng; body: Stmt[] }
  | { k: 'do'; c: Rng; body: Stmt[] }
  | { k: 'for'; h: Rng; body: Stmt[] }
  | { k: 'sync'; c: Rng; body: Stmt[] }
  | {
      k: 'try'
      res: Rng | null
      body: Stmt[]
      catches: Array<{ p: Rng; body: Stmt[] }>
      fin: Stmt[] | null
    }
  | { k: 'switch'; c: Rng; segs: Seg[] }

const skipWs = (b: string, i: number, limit: number): number => {
  while (i < limit && /\s/.test(b[i]!)) i++
  return i
}
const isWord = (ch: string | undefined): boolean => !!ch && /[\w$]/.test(ch)
const atKw = (b: string, i: number, kw: string): boolean =>
  b.startsWith(kw, i) && !isWord(b[i + kw.length]) && !isWord(b[i - 1])

function parseOne(
  b: string,
  i0: number,
  limit: number
): { body: Stmt[]; next: number } {
  const i = skipWs(b, i0, limit)
  if (i >= limit) return { body: [], next: limit }
  if (b[i] === '{') {
    const c = matchBrace(b, i)
    if (c < 0 || c >= limit) return { body: [], next: limit }
    return { body: parseStmts(b, i + 1, c), next: c + 1 }
  }
  const r = parseStmt(b, i, limit)
  return { body: r.stmt ? [r.stmt] : [], next: r.next }
}

function parseStmts(b: string, from: number, to: number): Stmt[] {
  const out: Stmt[] = []
  let i = from
  for (;;) {
    i = skipWs(b, i, to)
    if (i >= to) break
    const r = parseStmt(b, i, to)
    if (r.stmt) out.push(r.stmt)
    i = r.next > i ? r.next : i + 1
  }
  return out
}

function parseSwitchBody(b: string, from: number, to: number): Seg[] {
  const segs: Seg[] = []
  let cur: Seg | null = null
  let i = from
  for (;;) {
    i = skipWs(b, i, to)
    if (i >= to) break
    const lab = /^(?:case\b([^:;{}]*?)|default\b)\s*:(?!:)/.exec(
      b.slice(i, i + 200)
    )
    if (lab) {
      const isDef = lab[0].startsWith('default')
      const labels: Rng[] = []
      if (!isDef) {
        const s = i + 4
        labels.push({ s, e: s + (lab[1]?.length ?? 0) })
      }
      if (cur && cur.stmts.length === 0) {
        cur.labels.push(...labels)
        cur.isDefault ||= isDef
      } else {
        cur = { labels, isDefault: isDef, stmts: [] }
        segs.push(cur)
      }
      i += lab[0].length
      continue
    }
    if (!cur) {
      cur = { labels: [], isDefault: false, stmts: [] }
      segs.push(cur)
    }
    const r = parseStmt(b, i, to)
    if (r.stmt) cur.stmts.push(r.stmt)
    i = r.next > i ? r.next : i + 1
  }
  return segs
}

function parseStmt(
  b: string,
  i: number,
  limit: number
): { stmt: Stmt | null; next: number } {
  const c = b[i]!
  if (c === ';') return { stmt: null, next: i + 1 }
  if (c === '{') {
    const cl2 = matchBrace(b, i)
    if (cl2 < 0 || cl2 >= limit) return { stmt: null, next: limit }
    return {
      stmt: { k: 'block', body: parseStmts(b, i + 1, cl2) },
      next: cl2 + 1,
    }
  }
  const paren = (kwLen: number): { r: Rng; after: number } | null => {
    const p = skipWs(b, i + kwLen, limit)
    if (b[p] !== '(') return null
    const e = parenEnd(b, p)
    if (e < 0 || e >= limit) return null
    return { r: { s: p + 1, e }, after: e + 1 }
  }
  if (atKw(b, i, 'if')) {
    const p = paren(2)
    if (p) {
      const th = parseOne(b, p.after, limit)
      let next = th.next
      let els: Stmt[] | null = null
      const j = skipWs(b, next, limit)
      if (atKw(b, j, 'else')) {
        const el = parseOne(b, j + 4, limit)
        els = el.body
        next = el.next
      }
      return { stmt: { k: 'if', c: p.r, then: th.body, els }, next }
    }
  } else if (atKw(b, i, 'while')) {
    const p = paren(5)
    if (p) {
      const bd = parseOne(b, p.after, limit)
      return { stmt: { k: 'while', c: p.r, body: bd.body }, next: bd.next }
    }
  } else if (atKw(b, i, 'for')) {
    const p = paren(3)
    if (p) {
      const bd = parseOne(b, p.after, limit)
      return { stmt: { k: 'for', h: p.r, body: bd.body }, next: bd.next }
    }
  } else if (atKw(b, i, 'synchronized')) {
    const p = paren(12)
    if (p) {
      const bd = parseOne(b, p.after, limit)
      return { stmt: { k: 'sync', c: p.r, body: bd.body }, next: bd.next }
    }
  } else if (atKw(b, i, 'do')) {
    const bd = parseOne(b, i + 2, limit)
    let j = skipWs(b, bd.next, limit)
    if (atKw(b, j, 'while')) {
      const p = skipWs(b, j + 5, limit)
      if (b[p] === '(') {
        const e = parenEnd(b, p)
        if (e > 0 && e < limit) {
          j = skipWs(b, e + 1, limit)
          return {
            stmt: { k: 'do', c: { s: p + 1, e }, body: bd.body },
            next: b[j] === ';' ? j + 1 : j,
          }
        }
      }
    }
  } else if (atKw(b, i, 'try')) {
    let j = skipWs(b, i + 3, limit)
    let res: Rng | null = null
    if (b[j] === '(') {
      const e = parenEnd(b, j)
      if (e > 0 && e < limit) {
        res = { s: j + 1, e }
        j = e + 1
      }
    }
    const body = parseOne(b, j, limit)
    let next = body.next
    const catches: Array<{ p: Rng; body: Stmt[] }> = []
    let fin: Stmt[] | null = null
    for (;;) {
      const k = skipWs(b, next, limit)
      if (atKw(b, k, 'catch')) {
        const pp = skipWs(b, k + 5, limit)
        const e = b[pp] === '(' ? parenEnd(b, pp) : -1
        if (e < 0 || e >= limit) break
        const cb = parseOne(b, e + 1, limit)
        catches.push({ p: { s: pp + 1, e }, body: cb.body })
        next = cb.next
      } else if (atKw(b, k, 'finally')) {
        const fb = parseOne(b, k + 7, limit)
        fin = fb.body
        next = fb.next
        break
      } else break
    }
    return { stmt: { k: 'try', res, body: body.body, catches, fin }, next }
  } else if (atKw(b, i, 'switch')) {
    const p = paren(6)
    if (p) {
      const j = skipWs(b, p.after, limit)
      if (b[j] === '{') {
        const e = matchBrace(b, j)
        if (e > 0 && e < limit) {
          return {
            stmt: { k: 'switch', c: p.r, segs: parseSwitchBody(b, j + 1, e) },
            next: e + 1,
          }
        }
      }
    }
  } else if (atKw(b, i, 'else')) {
    return { stmt: null, next: i + 4 }
  }
  // Simple statement: up to the next top-level `;`.
  let d = 0
  let e = i
  for (; e < limit; e++) {
    const ch = b[e]!
    if (ch === '(' || ch === '[' || ch === '{') d++
    else if (ch === ')' || ch === ']' || ch === '}') d--
    else if (ch === ';' && d <= 0) break
    if (d < 0) break
  }
  return { stmt: { k: 'simple', s: i, e }, next: e + 1 }
}

// ---------------------------------------------------------------------------
// Interpreter
// ---------------------------------------------------------------------------

interface Ctx {
  model: JavaFlowModel
  nt: string
  nb: string
  rs: ReturnType<typeof makeResolver>
  methodNames: Set<string>
  fieldNames: Set<string>
  /** Fields other code (outside this unit) could reassign: not private/final. */
  unsafeFields: Set<string>
  /** Untrusted-source bookkeeping; null when the unit has no source at all. */
  taint: TaintInfo | null
  /** Methods that may be overridden outside the unit: not private/static. */
  overridable: Set<string>
  /** Private fields (name + source index of the declaration). */
  privateFields: Array<{
    name: string
    index: number
    open: number
    close: number
    /** The class is annotated (Lombok, JPA, Jackson...): members may be used by generated code. */
    classAnnotated: boolean
  }>
  /** Which classes declare a field name, and whether it is static. */
  fieldOwners: Map<string, { classes: Set<string>; isStatic: boolean }>
  initFields: Map<string, Val>
  findings: Map<number, JavaNullFinding & { index: number }>
  memo: Map<string, Val>
  active: Set<string>
  parsed: Map<number, Stmt[]>
  budget: { n: number }
}
interface Frame {
  me: JavaMethodInfo
  rets: Val[]
  breaks: Array<Array<State | null>>
  depth: number
  /** Root analysis (unknown args, no caller): the only one that reports
   *  condition/unused-variable findings. */
  root: boolean
  /** Names declared as locals in this method, with the declaration index. */
  locals: Set<string>
  localDecl: Map<string, number>
  /** Parameter names (root analysis): their incoming value is a pending write. */
  params: Set<string>
  /** Pending writes overwritten on some path (write id -> overwrite site). */
  killed: Map<number, { at: number; trivial: boolean; name: string }>
  /** Pending writes that were read on some path. */
  readW: Set<number>
  /** Identifiers read inside each enclosing loop (innermost last). */
  loopReads: Array<Set<string>>
  /** Names assigned inside each enclosing loop / try body (innermost last). */
  assigned: Array<Set<string>>
}

const mk = (c: Ctx, s: number, e: number): Ex => ({
  t: c.nt.slice(s, e),
  b: c.nb.slice(s, e),
  at: s,
})
const mkR = (c: Ctx, r: Rng): Ex => mk(c, r.s, r.e)

const lineOf = (code: string, index: number): number => {
  let n = 1
  for (let i = 0; i < index && i < code.length; i++) if (code[i] === '\n') n++
  return n
}

function report(
  c: Ctx,
  index: number,
  cweId: 'CWE-476' | 'CWE-690',
  v: string,
  kind: 'deref' | 'redundant'
): void {
  if (c.findings.has(index)) return
  const line = lineOf(c.model.code, index)
  let col = 1
  for (let i = index - 1; i >= 0 && c.model.code[i] !== '\n'; i--) col++
  const redundant = kind === 'redundant'
  c.findings.set(index, {
    index,
    cweId,
    line,
    column: col,
    type: redundant
      ? 'Redundant Null Check After Dereference'
      : cweId === 'CWE-690'
        ? 'NULL Dereference From Return Value'
        : 'NULL Pointer Dereference',
    description: redundant
      ? `'${v}' is null-checked after it was already dereferenced; the check is dead or the dereference is unsafe.`
      : cweId === 'CWE-690'
        ? `'${v}' holds the result of a call that may return null and is dereferenced without a null check.`
        : `'${v}' may be null here and is dereferenced.`,
    recommendation:
      "Check the value for null before dereferencing it (or guarantee it is non-null at its source); in the 'check after dereference' case, move the null check before the first use.",
  })
}

/** Condition / unused-variable findings (reliability, not security). */
function reportQuality(
  c: Ctx,
  index: number,
  cweId:
    | 'CWE-563'
    | 'CWE-570'
    | 'CWE-571'
    | 'CWE-369'
    | 'CWE-470'
    | 'CWE-606'
    | 'CWE-789'
    | 'CWE-190'
    | 'CWE-191'
    | 'CWE-15'
    | 'CWE-113'
    | 'CWE-129'
    | 'CWE-134'
    | 'CWE-400',
  type: string,
  description: string,
  recommendation: string
): void {
  if (c.findings.has(index)) return
  let col = 1
  for (let i = index - 1; i >= 0 && c.model.code[i] !== '\n'; i--) col++
  c.findings.set(index, {
    index,
    cweId,
    line: lineOf(c.model.code, index),
    column: col,
    type,
    description,
    recommendation,
  })
}

const callArgsEx = (c: Ctx, openAbs: number): Ex[] => {
  const b = c.nb
  let d = 0
  const parts: Ex[] = []
  let start = openAbs + 1
  for (let i = openAbs; i < b.length; i++) {
    const ch = b[i]!
    if (ch === '(' || ch === '[' || ch === '{') d++
    else if (ch === ')' || ch === ']' || ch === '}') {
      d--
      if (d === 0) {
        if (i > start || parts.length) parts.push(mk(c, start, i))
        return parts.filter(p => p.t.trim().length > 0)
      }
    } else if (ch === ',' && d === 1) {
      parts.push(mk(c, start, i))
      start = i + 1
    }
  }
  return []
}

function lookup(c: Ctx, st: State, name: string): Val {
  return st.get(name) ?? c.initFields.get(name) ?? UNKNOWN
}

function evalExprBase(c: Ctx, x0: Ex, st: State, fr: Frame): Val {
  if (c.budget.n-- <= 0) return UNKNOWN
  const x = stripCast(x0)
  const t = x.t.trim()
  if (!t) return UNKNOWN

  const tern = findTernary(x.b)
  if (tern) {
    const cond = sub(x, 0, tern.q)
    const ts = refine(c, cond, st, true, fr)
    const es = refine(c, cond, st, false, fr)
    const parts: Val[] = []
    if (ts) parts.push(evalExpr(c, sub(x, tern.q + 1, tern.c), ts, fr))
    if (es) parts.push(evalExpr(c, sub(x, tern.c + 1, x.b.length), es, fr))
    return parts.length ? parts.reduce(joinVal) : UNKNOWN
  }
  if (t === 'null') return NULLV('lit')
  if (t === 'true' || t === 'false') return constVal(t)
  if (/^-?\d[\w.]*$/.test(t)) return constVal(t.replace(/[lLfFdD]$/, ''))
  if (/^"(?:[^"\\]|\\.)*"$/.test(t) || /^'(?:[^'\\]|\\.)+'$/.test(t)) {
    return { ...NONNULL, consts: [t] }
  }
  if (
    /^new\b/.test(t) &&
    !/^new\s+[\w.<>\[\]]+\s*\([^]*\)\s*\.\s*\w+\s*\(/.test(t)
  ) {
    return NONNULL
  }
  if (t.startsWith('{')) return NONNULL

  // Boolean-valued compound expressions: decide through refine().
  if (
    findTopSep(x.b, '&&') >= 0 ||
    findTopSep(x.b, '||') >= 0 ||
    findCmp(x.b) ||
    (t.startsWith('!') && !t.startsWith('!=')) ||
    /\binstanceof\b/.test(x.b)
  ) {
    const can: string[] = []
    if (refine(c, x, st, true, fr)) can.push('true')
    if (refine(c, x, st, false, fr)) can.push('false')
    return constVal(...(can.length ? can : ['true', 'false']))
  }
  if (hasTopBinary(x.b)) return foldBinary(c, x, st, fr) ?? NONNULL

  // Container / object slots written earlier (`a[i] = e`, `l.add(e)`, `o.f = e`).
  const idx = /^([A-Za-z_]\w*)\s*\[[^\]]*\]$/.exec(x.b)
  if (idx) return st.get(`${idx[1]}[]`) ?? UNKNOWN
  const getc =
    /^([A-Za-z_]\w*)\s*\.\s*(?:get|remove|getFirst|getLast|peek|poll|pop|element|elementAt|firstElement|lastElement|removeFirst|removeLast|pollFirst|pollLast|peekFirst|peekLast)\s*\(/.exec(
      x.b
    )
  if (getc && parenEnd(x.b, getc[0].length - 1) === x.b.length - 1) {
    const sv = st.get(`${getc[1]}[]`)
    if (sv) return sv
  }
  const fld = /^([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)$/.exec(x.b)
  if (fld) {
    const sv = st.get(`${fld[1]}.${fld[2]}`)
    if (sv) return sv
  }

  if (/^[A-Za-z_]\w*$/.test(t)) {
    const v = st.get(t) ?? c.initFields.get(t)
    if (v) return v
    const sk = own(SUPPORT_CONSTS, t)
    return sk ? constVal(...sk) : UNKNOWN
  }
  const dotted = /^[A-Za-z_][\w.]*\.([A-Za-z_]\w*)$/.exec(t)
  if (dotted) {
    const k =
      own(SUPPORT_QUALIFIED_CONSTS, t) ?? own(SUPPORT_CONSTS, dotted[1]!)
    return k ? constVal(...k) : UNKNOWN
  }

  // A single call expression: [recv.]name(args)
  const cm =
    /^((?:\(\s*new\s+[A-Za-z_][\w.]*\s*\([^()]*\)\s*\)|[A-Za-z_][\w.]*)\s*\.\s*)?([A-Za-z_]\w*)\s*\(/.exec(
      x.b
    )
  if (cm) {
    const open = cm[0].length - 1
    if (parenEnd(x.b, open) === x.b.length - 1) {
      const name = cm[2]!
      const known = st.get(`#${t.replace(/\s+/g, '')}`)
      if (known && !known.nul && !known.unk) return known
      if (name === 'equals' && cm[1]) {
        // `a.equals(b)` on two known constants is decided.
        const recvLen = cm[1].replace(/\s*\.\s*$/, '').length
        const args = callArgsEx(c, x.at + open)
        if (args.length === 1) {
          const rv = evalExpr(c, sub(x, 0, recvLen), st, fr)
          const av = evalExpr(c, args[0]!, st, fr)
          if (
            rv.consts?.length === 1 &&
            av.consts?.length === 1 &&
            !rv.unk &&
            !av.unk &&
            rv.consts[0] !== 'null' &&
            av.consts[0] !== 'null'
          ) {
            return constVal(String(rv.consts[0] === av.consts[0]))
          }
        }
      }
      const pred = own(SUPPORT_PREDICATES, name)
      if (pred) return constVal(...pred)
      const cands = c.rs.calleesOf(fr.me, t)
      if (cands.length && fr.depth < 12) {
        const argEx = callArgsEx(c, x.at + open)
        const args = argEx.map(a => evalExpr(c, a, st, fr))
        const slots = argEx.map(a => slotsOfArg(st, a))
        const rets = cands.map(cd =>
          analyze(c, cd, args, st, fr.depth + 1, slots)
        )
        const r = rets.reduce(joinVal)
        return r.nul ? { ...r, nul: 'call' } : r
      }
      const argEx2 = callArgsEx(c, x.at + open)
      const argc = argEx2.length
      // `Map.get(k)` is null for a missing key (not `List.get(i)`, which throws
      // instead, so the receiver must be declared as a Map); `Optional.orElse(null)`
      // and `Map.getOrDefault(k, null)` return the null they were handed.
      const mayNullLib =
        (name === 'get' &&
          argc === 1 &&
          cm[1] !== undefined &&
          // Map.get returns null for a missing key even when the map is a
          // parameter: the caller is not required to have inserted that key.
          isMapReceiver(c.nb, cm[1])) ||
        (name === 'orElse' && argc === 1 && argEx2[0]!.t.trim() === 'null') ||
        (name === 'getOrDefault' &&
          argc === 2 &&
          argEx2[1]!.t.trim() === 'null')
      if (mayNullLib) {
        return {
          nul: 'call',
          nn: true,
          unk: false,
          consts: null,
          deref: false,
        }
      }
      if (Object.prototype.hasOwnProperty.call(MAY_NULL_CALLS, name)) {
        const need = MAY_NULL_CALLS[name]
        if (need == null || need === argc) {
          return {
            nul: 'call',
            nn: true,
            unk: false,
            consts: null,
            deref: false,
          }
        }
      }
      if (NONNULL_CALLS.has(name)) return NONNULL
    }
  }
  return UNKNOWN
}

function refineNull(
  c: Ctx,
  other: Ex,
  st: State,
  mustBeNull: boolean,
  fr: Frame
): State | null {
  const o = stripParens(other)
  const t = o.t.trim()
  // `v`, or the assignment-in-condition idiom `(v = expr)`: the check applies
  // to the variable that was just assigned.
  const asg = /^([A-Za-z_]\w*)\s*=(?!=)/.exec(o.b)
  const name = /^[A-Za-z_]\w*$/.test(t) ? t : (asg?.[1] ?? null)
  const val = name ? lookup(c, st, name) : evalExpr(c, o, st, fr)
  // A repeated call expression (`h.getHeader("x") == null ? .. : h.getHeader("x")`)
  // is treated as returning the same value: remember what the check proved.
  const callKey = !name && /\)$/.test(t) ? `#${t.replace(/\s+/g, '')}` : null
  if (mustBeNull) {
    if (!val.nul && !val.unk) return null
    if (!name) return st
    const out = new Map(st)
    out.set(name, { ...NULLV(val.nul ?? 'lit'), deref: false })
    return out
  }
  if (!val.nn && !val.unk) return null
  if (!name) {
    if (!callKey) return st
    const out = new Map(st)
    out.set(callKey, NONNULL)
    return out
  }
  const out = new Map(st)
  out.set(name, {
    nul: null,
    nn: true,
    unk: false,
    consts: val.consts,
    deref: val.deref,
    tnt: val.tnt,
    nz: val.nz,
    bnd: val.bnd,
    lo: val.lo,
    iv: val.iv,
  })
  return out
}

/** Conditions use the same embedded-assignment handling as statements. */
const applyCondAssignments = applyEmbeddedAssignments

/** State on which `x` evaluates to `out`, or null when that is infeasible. */
function refineBase(
  c: Ctx,
  x0: Ex,
  st: State,
  out: boolean,
  fr: Frame
): State | null {
  if (c.budget.n-- <= 0) return st
  const x = stripParens(x0)
  const t = x.t.trim()
  if (!t) return st
  if (t === 'true') return out ? st : null
  if (t === 'false') return out ? null : st
  if (t.startsWith('!') && !t.startsWith('!=')) {
    return refine(c, sub(x, 1, x.b.length), st, !out, fr)
  }
  let k = findTopSep(x.b, '||')
  if (k >= 0) {
    const L = sub(x, 0, k)
    const R = sub(x, k + 2, x.b.length)
    const sf = refine(c, L, st, false, fr)
    if (out) {
      const a = refine(c, L, st, true, fr)
      return joinMaps(a, sf ? refine(c, R, sf, true, fr) : null)
    }
    return sf ? refine(c, R, sf, false, fr) : null
  }
  k = findTopSep(x.b, '&&')
  if (k >= 0) {
    const L = sub(x, 0, k)
    const R = sub(x, k + 2, x.b.length)
    const stt = refine(c, L, st, true, fr)
    if (out) return stt ? refine(c, R, stt, true, fr) : null
    const a = refine(c, L, st, false, fr)
    return joinMaps(a, stt ? refine(c, R, stt, false, fr) : null)
  }
  const inst = /^([A-Za-z_]\w*)\s+instanceof\b/.exec(t)
  if (inst) {
    return out ? refineNull(c, sub(x, 0, inst[1]!.length), st, false, fr) : st
  }
  // CollectionUtils.isEmpty(v) / StrUtil.isNotEmpty(v) / v.isEmpty():
  // on the branch where the collection/string is known non-empty, mark `v`
  // non-null so a later `v.get(0)` is not CWE-476 (mall Round-2 F010/F055).
  const emptyCall =
    /^(?:(?:CollectionUtils|CollUtil|StrUtil|StringUtils)\s*\.\s*)?is(?:Not)?Empty\s*\(\s*([A-Za-z_]\w*)\s*\)/.exec(
      t
    ) || /^(?:([A-Za-z_]\w*)\s*\.\s*isEmpty\s*\(\s*\))/.exec(t)
  if (emptyCall) {
    const name = emptyCall[1]!
    const isNotEmpty = /\bisNotEmpty\b/.test(t)
    // isEmpty(v)==false or isNotEmpty(v)==true ⇒ v is present / non-null.
    const provesNonNull = isNotEmpty ? out : !out
    if (provesNonNull) {
      return refineNull(c, { t: name, b: name, at: x.at } as Ex, st, false, fr)
    }
    return st
  }
  const cmp = findCmp(x.b)
  if (cmp) {
    const L = sub(x, 0, cmp.i)
    const R = sub(x, cmp.i + cmp.op.length, x.b.length)
    if (cmp.op === '==' || cmp.op === '!=') {
      const wantEq = (cmp.op === '==') === out
      const ln = L.t.trim() === 'null'
      const rn = R.t.trim() === 'null'
      if (ln || rn) return refineNull(c, ln ? R : L, st, wantEq, fr)
      const lv = evalExpr(c, L, st, fr)
      const rv = evalExpr(c, R, st, fr)
      if (lv.consts && rv.consts && !lv.unk && !rv.unk) {
        const inter = lv.consts.some(a => rv.consts!.includes(a))
        const canDiffer = lv.consts.length > 1 || rv.consts.length > 1 || !inter
        return (wantEq ? inter : canDiffer) ? st : null
      }
      return st
    }
    const lv = evalExpr(c, L, st, fr)
    const rv = evalExpr(c, R, st, fr)
    const nums = (v: Val) =>
      v.consts && !v.unk && v.consts.every(s => /^-?\d+$/.test(s))
        ? v.consts.map(Number)
        : null
    const ln = nums(lv)
    const rn = nums(rv)
    if (ln && rn) {
      const holds = (a: number, b: number) =>
        cmp.op === '<'
          ? a < b
          : cmp.op === '>'
            ? a > b
            : cmp.op === '<='
              ? a <= b
              : a >= b
      let any = false
      for (const a of ln)
        for (const b of rn) if (holds(a, b) === out) any = true
      return any ? st : null
    }
    return st
  }
  const v = evalExpr(c, x, st, fr)
  if (
    v.consts &&
    !v.unk &&
    v.consts.every(s => s === 'true' || s === 'false')
  ) {
    return v.consts.includes(out ? 'true' : 'false') ? st : null
  }
  return st
}

// ---------------------------------------------------------------------------
// Taint + guard domain (CWE-369 divide by zero, CWE-470 unsafe reflection,
// CWE-606 unchecked loop condition, CWE-789 uncontrolled allocation)
//
// A value is TAINTED when it may come from an untrusted source (console /
// socket / file reads, request parameters, headers, cookies, environment and
// property reads, database results, random numbers). Branch refinement then
// records, per path, whether a condition proved the value non-zero (`nz`) or
// bounded it (`bnd`: an upper-bound comparison against a constant, or a
// match against a constant / whitelist). A sink reports a tainted value that
// no condition on its path has checked.
//
// Library knowledge below is a deliberately small, documented table.
// ---------------------------------------------------------------------------

interface TaintInfo {
  cookieVars: Set<string>
  resultSetVars: Set<string>
  randomVars: Set<string>
  scannerVars: Set<string>
}

/** Calls whose result is untrusted input, whatever the receiver. */
const SOURCE_CALL_RE =
  /\b(?:readLine|getParameter|getQueryString|getHeader|getenv|getProperty|getRemoteUser|getPathInfo|getRequestURI)\s*\(/
const RANDOM_CALLS = '(?:nextInt|nextLong|nextDouble|nextFloat)'
const TAINT_QUICK_RE =
  /\b(?:readLine|getParameter|getQueryString|getHeader|getenv|getProperty|getRemoteUser|getPathInfo|getRequestURI|getValue|nextInt|nextLong|nextDouble|nextFloat|nextLine|next|random|getString|getInt|getLong|getDouble|getFloat|getShort)\s*\(/

function taintInfoOf(nb: string): TaintInfo | null {
  if (!TAINT_QUICK_RE.test(nb)) return null
  const names = (re: RegExp): Set<string> => {
    const out = new Set<string>()
    let m: RegExpExecArray | null
    while ((m = re.exec(nb)) !== null) out.add(m[1]!)
    return out
  }
  return {
    cookieVars: names(/\bCookie\s*(?:\[\s*\]\s*)?\s+([A-Za-z_]\w*)/g),
    resultSetVars: names(/\bResultSet\s+([A-Za-z_]\w*)/g),
    randomVars: names(/\b(?:Secure)?Random\s+([A-Za-z_]\w*)/g),
    scannerVars: names(/\bScanner\s+([A-Za-z_]\w*)/g),
  }
}

function isSourceExpr(c: Ctx, b: string): boolean {
  const t = c.taint
  if (!t) return false
  if (SOURCE_CALL_RE.test(b)) return true
  if (/\bMath\s*\.\s*random\s*\(/.test(b)) return true
  if (
    /\bnew\s+(?:[A-Za-z_]\w*\s*\.\s*)*(?:Secure)?Random\s*\([^()]*\)\s*\)?\s*\.\s*nextInt\s*\([^()]*(?:MAX_VALUE|MIN_VALUE)[^()]*\)/.test(
      b
    )
  ) {
    return true
  }
  if (
    new RegExp(
      `\\bnew\\s+(?:[A-Za-z_]\\w*\\s*\\.\\s*)*(?:Secure)?Random\\s*\\([^()]*\\)\\s*\\)?\\s*\\.\\s*${RANDOM_CALLS}\\s*\\(\\s*\\)`
    ).test(b)
  ) {
    return true
  }
  const recvCall = (re: RegExp, set: Set<string>): boolean => {
    if (!set.size) return false
    let m: RegExpExecArray | null
    re.lastIndex = 0
    while ((m = re.exec(b)) !== null) if (set.has(m[1]!)) return true
    return false
  }
  return (
    recvCall(
      new RegExp(
        `([A-Za-z_]\\w*)\\s*\\.\\s*${RANDOM_CALLS}\\s*\\(\\s*\\)`,
        'g'
      ),
      t.randomVars
    ) ||
    recvCall(
      /([A-Za-z_]\w*)\s*\.\s*next(?:Int|Long|Double|Float|Line)?\s*\(\s*\)/g,
      t.scannerVars
    ) ||
    recvCall(
      /([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)?\.\s*getValue\s*\(/g,
      t.cookieVars
    ) ||
    recvCall(
      /([A-Za-z_]\w*)\s*\.\s*get(?:String|Int|Long|Double|Float|Short)\s*\(/g,
      t.resultSetVars
    )
  )
}

// ---------------------------------------------------------------------------
// Integer range (CWE-190 overflow / CWE-191 underflow)
//
// A value has a known interval when it is a constant, was narrowed by a
// comparison, or is untrusted (then: the range of its declared type). A `+`,
// `-`, `*`, `++`, `--` whose result interval leaves the range of the target
// type (the cast type, or the operands' promoted type) can wrap around.
// Values with no known interval are never reported.
// ---------------------------------------------------------------------------

type Iv = [bigint, bigint]
const TYPE_RANGE: Record<string, Iv> = {
  byte: [BigInt(-128), BigInt(127)],
  short: [BigInt(-32768), BigInt(32767)],
  char: [BigInt(0), BigInt(65535)],
  int: [BigInt(-2147483648), BigInt(2147483647)],
  long: [BigInt('-9223372036854775808'), BigInt('9223372036854775807')],
}
const BOXED: Record<string, string> = {
  Byte: 'byte',
  Short: 'short',
  Character: 'char',
  Integer: 'int',
  Long: 'long',
}

/** Declared numeric type of a local / parameter / field, or null (not a number, or unknown). */
function declType(c: Ctx, fr: Frame, name: string): string | null {
  const re = new RegExp(
    '(?<![\\w.$])(byte|short|char|int|long|Byte|Short|Character|Integer|Long)\\s+' +
      esc(name) +
      '\\b'
  )
  const body = c.nb.slice(Math.max(0, fr.me.open - 300), fr.me.close)
  const hit = re.exec(body) ?? re.exec(c.nb)
  if (!hit) return null
  return BOXED[hit[1]!] ?? hit[1]!
}

/** The interval a value is known to lie in, or null. */
function ivOf(c: Ctx, fr: Frame, name: string, v: Val): Iv | null {
  if (v.iv) return v.iv
  if (v.consts && !v.unk && v.consts.length > 0) {
    if (v.consts.every(s => /^-?\d+$/.test(s))) {
      const ns = v.consts.map(s => BigInt(s))
      return [
        ns.reduce((a, b) => (a < b ? a : b)),
        ns.reduce((a, b) => (a > b ? a : b)),
      ]
    }
    return null
  }
  if (v.tnt) {
    const t = declType(c, fr, name)
    return t ? (TYPE_RANGE[t] ?? null) : null
  }
  return null
}

/** BigInt value of a constant expression (exact, unlike Number for long limits), or null. */
function bigConstOf(c: Ctx, e: Ex, st: State, fr: Frame): bigint | null {
  const v = evalExpr(c, e, st, fr)
  if (!v.consts || v.unk || v.consts.length !== 1) return null
  return /^-?\d+$/.test(v.consts[0]!) ? BigInt(v.consts[0]!) : null
}

/** Narrow `name`'s interval by `name <eff> k`. */
function refineInterval(
  c: Ctx,
  fr: Frame,
  st: State,
  name: string,
  eff: string,
  k: bigint | null
): State {
  if (k === null) return st
  const cur = lookup(c, st, name)
  const base = ivOf(c, fr, name, cur)
  if (!base) return st
  let [lo, hi] = base
  const one = BigInt(1)
  if (eff === '<') hi = hi < k - one ? hi : k - one
  else if (eff === '<=') hi = hi < k ? hi : k
  else if (eff === '>') lo = lo > k + one ? lo : k + one
  else if (eff === '>=') lo = lo > k ? lo : k
  else if (eff === '==') {
    lo = lo > k ? lo : k
    hi = hi < k ? hi : k
  } else return st
  const o = new Map(st)
  o.set(name, { ...cur, iv: [lo, hi] })
  return o
}

/** Width order of the integral types, for cast-narrowing checks. */
const TYPE_RANK: Record<string, number> = {
  byte: 1,
  short: 2,
  char: 2,
  int: 3,
  long: 4,
}

function scanIntRange(
  c: Ctx,
  x: Ex,
  st: State,
  fr: Frame,
  onlyInc = false
): void {
  withFreeBudget(c, () => scanIntRangeImpl(c, x, st, fr, onlyInc))
}
function scanIntRangeImpl(
  c: Ctx,
  x: Ex,
  st: State,
  fr: Frame,
  onlyInc: boolean
): void {
  const b = x.b
  if (!/\+\+|--|[-+*]/.test(b)) return
  const ZERO = BigInt(0)
  const tokenIv = (tok: string): Iv | null => {
    if (/^\d+[lL]?$/.test(tok)) {
      const k = BigInt(tok.replace(/[lL]$/, ''))
      return [k, k]
    }
    const v = ivOf(c, fr, tok, lookup(c, st, tok))
    // an empty interval means the branch is unreachable: nothing to report
    return v && v[0] > v[1] ? null : v
  }
  const fits = (r: Iv, t: string): { over: boolean; under: boolean } => {
    const range = TYPE_RANGE[t]!
    return { over: r[1] > range[1], under: r[0] < range[0] }
  }
  const report = (at: number, r: Iv, t: string, what: string) => {
    if (r[0] > r[1]) return // empty interval: the branch is unreachable
    const f = fits(r, t)
    if (f.over) {
      reportQuality(
        c,
        at,
        'CWE-190',
        'Integer Overflow',
        `${what} can exceed the maximum of ${t} (result up to ${r[1]}) and wrap around.`,
        'Check the operands against the limits of the type (or use Math.addExact / multiplyExact) before the operation.'
      )
    }
    if (f.under) {
      reportQuality(
        c,
        at + (f.over ? 1 : 0),
        'CWE-191',
        'Integer Underflow',
        `${what} can go below the minimum of ${t} (result down to ${r[0]}) and wrap around.`,
        'Check the operands against the limits of the type (or use Math.subtractExact / multiplyExact) before the operation.'
      )
    }
  }
  let m: RegExpExecArray | null

  // ++ / --
  const incRe =
    /(?<![\w.$+-])(\+\+|--)\s*([A-Za-z_]\w*)\b|(?<![\w.$])([A-Za-z_]\w*)\s*(\+\+|--)(?![\w$])/g
  while ((m = incRe.exec(b)) !== null) {
    const id = m[2] ?? m[3]!
    const op = m[1] ?? m[4]!
    const t = declType(c, fr, id)
    const iv = tokenIv(id)
    if (!t || !iv || !TYPE_RANGE[t]) continue
    const d = BigInt(op === '++' ? 1 : -1)
    report(
      x.at + m.index,
      [iv[0] + d, iv[1] + d],
      t,
      `${op === '++' ? 'Incrementing' : 'Decrementing'} '${id}'`
    )
  }

  // `data--` is modelled as "data becomes unknown" before the sink scan runs, so
  // statements are scanned for ++ / -- (above) and x += y / x -= y / x *= y
  // (here) on the state BEFORE the statement. The assignment path only scans
  // the right-hand side, so a compound assignment would otherwise never be
  // seen whole, and the value of x before the statement is what overflows.
  const cmpRe =
    /(?<![\w.$])([A-Za-z_]\w*)\s*([-+*])=\s*([A-Za-z_]\w*|\d+[lL]?)\s*(?=[;,)]|$)/g
  while ((m = cmpRe.exec(b)) !== null) {
    const t = declType(c, fr, m[1]!)
    const a = tokenIv(m[1]!)
    const y = tokenIv(m[3]!)
    if (!t || !a || !y || !TYPE_RANGE[t]) continue
    report(
      x.at + m.index,
      combine(m[2]!, a, y),
      t,
      `'${m[1]} ${m[2]}= ${m[3]}'`
    )
  }

  // The binary-operator scan below runs only on the full expression pass.
  if (onlyInc) return

  // a + b / a - b / a * b (two simple operands)
  const binRe =
    /(?<![\w.$])(?<![*\/%]\s*)([A-Za-z_]\w*|\d+[lL]?)\s*([-+*])(?![=+-])\s*([A-Za-z_]\w*|\d+[lL]?)(?![\w.$(\[])(?!\s*[*\/%])/g
  while ((m = binRe.exec(b)) !== null) {
    const a = tokenIv(m[1]!)
    const y = tokenIv(m[3]!)
    if (!a || !y) continue
    const before = b.slice(0, m.index)
    const after = b.slice(m.index + m[0].length)
    // Java evaluates the operation in the PROMOTED type of its operands (int,
    // or long when an operand is long) and only then applies an enclosing cast.
    // So `(long)(d + 1)` still wraps as an int; only a cast on an
    // operand itself (`(long)d + 1`) widens the arithmetic.
    const isLong = (tok: string): boolean =>
      /[lL]$/.test(tok) ||
      (/^[A-Za-z_]/.test(tok) && declType(c, fr, tok) === 'long')
    const leftWidened = /\(\s*long\s*\)\s*$/.test(before)
    const t: string =
      leftWidened || isLong(m[1]!) || isLong(m[3]!) ? 'long' : 'int'
    // A cast to a NARROWER type than the promoted one truncates the result:
    // that wrap is reported against the cast type (once per position).
    const cast = /\(\s*(byte|short|char|int|long)\s*\)\s*\(\s*$/.exec(before)
    const narrowedTo =
      cast && /^\s*\)/.test(after) && TYPE_RANK[cast[1]!]! < TYPE_RANK[t]!
        ? cast[1]!
        : null
    // an untyped / non-numeric operand (a String being concatenated) is not arithmetic
    const typed = (tok: string): boolean =>
      /^\d/.test(tok) || declType(c, fr, tok) !== null
    if (!typed(m[1]!) || !typed(m[3]!)) continue
    // v * v is a square: never negative, whatever the interval of v
    const sq0 = a[0] * a[0]
    const sq1 = a[1] * a[1]
    const result: Iv =
      m[2] === '*' && m[1] === m[3]
        ? [
            a[0] <= ZERO && a[1] >= ZERO ? ZERO : sq0 < sq1 ? sq0 : sq1,
            sq0 > sq1 ? sq0 : sq1,
          ]
        : combine(m[2]!, a, y)
    const what = `'${m[1]} ${m[2]} ${m[3]}'`
    report(x.at + m.index, result, t, what)
    if (narrowedTo) report(x.at + m.index, result, narrowedTo, what)
  }
  void ZERO
}

function combine(op: string, a: Iv, y: Iv): Iv {
  if (op === '+') return [a[0] + y[0], a[1] + y[1]]
  if (op === '-') return [a[0] - y[1], a[1] - y[0]]
  const ps = [a[0] * y[0], a[0] * y[1], a[1] * y[0], a[1] * y[1]]
  return [
    ps.reduce((p, q) => (p < q ? p : q)),
    ps.reduce((p, q) => (p > q ? p : q)),
  ]
}

/** Calls that neutralise an untrusted value (encoding / escaping). */
const SANITIZER_RE =
  /\b(?:URLEncoder\s*\.\s*encode|StringEscapeUtils\s*\.\s*escape\w*|HtmlUtils\s*\.\s*htmlEscape|encodeFor\w+|Encode\s*\.\s*for\w+)\s*\(/g

function stripSanitized(b: string): string {
  let out = b
  let m: RegExpExecArray | null
  SANITIZER_RE.lastIndex = 0
  while ((m = SANITIZER_RE.exec(out)) !== null) {
    const end = parenEnd(out, m.index + m[0].length - 1)
    if (end < 0) break
    out =
      out.slice(0, m.index) + ' '.repeat(end + 1 - m.index) + out.slice(end + 1)
    SANITIZER_RE.lastIndex = m.index
  }
  return out
}

/** Adds taint to an expression's value: a source call, or a tainted operand. */
function addTaint(c: Ctx, x0: Ex, st: State, fr: Frame, v: Val): Val {
  if (v.tnt) return v
  // A known constant (or boolean) is never untrusted, whatever fed the test.
  if (v.consts && !v.unk && !v.nul) return v
  const b = stripSanitized(x0.b)
  if (!/[A-Za-z_]/.test(b)) return v
  // The size / position of a string or collection is bounded by that object, not
  // an attacker-chosen number (so `s.indexOf('=') + 1` cannot overflow).
  if (
    /^(?:[\w.$]+(?:\([^()]*\))?\s*\.\s*)+(?:length|size|indexOf|lastIndexOf)\s*\([^()]*\)$/.test(
      b.trim()
    )
  ) {
    return v
  }
  // A call into code of this unit: the callee's own return value decides.
  if (
    /^\s*(?:[A-Za-z_][\w.]*\s*\.\s*)?[A-Za-z_]\w*\s*\(/.test(b) &&
    /\)\s*$/.test(b) &&
    c.rs.calleesOf(fr.me, x0.t.trim()).length
  ) {
    return v
  }
  if (isSourceExpr(c, b)) return { ...v, tnt: true }
  const re = /(?<![\w.$])([A-Za-z_]\w*)(?!\s*\()/g
  let m: RegExpExecArray | null
  while ((m = re.exec(b)) !== null) {
    const sv = st.get(m[1]!) ?? c.initFields.get(m[1]!)
    if (sv?.tnt) return { ...v, tnt: true }
  }
  return v
}

function evalExpr(c: Ctx, x0: Ex, st: State, fr: Frame): Val {
  const v = evalExprBase(c, x0, st, fr)
  return c.taint ? addTaint(c, x0, st, fr, v) : v
}

const BIG_ALLOC = 10_000_000
const isZeroConst = (s: string): boolean => /^-?0+(?:\.0*)?$/.test(s)
const numConst = (v: Val): number | null => {
  if (!v.consts || v.unk || v.consts.length !== 1) return null
  const n = Number(v.consts[0])
  return Number.isFinite(n) ? n : null
}
const FLIP: Record<string, string> = {
  '<': '>',
  '>': '<',
  '<=': '>=',
  '>=': '<=',
  '==': '==',
  '!=': '!=',
}
const NEGATE: Record<string, string> = {
  '<': '>=',
  '>': '<=',
  '<=': '>',
  '>=': '<',
  '==': '!=',
  '!=': '==',
}

/**
 * A regex (Java-unescaped) that accepts arbitrary text: empty, or an unbounded
 * wildcard such as `.*`, `.+`, `\S*`, `[\s\S]*`, `[^x]+`.
 */
function permissiveRegex(re: string): boolean {
  if (re.trim() === '') return true
  return /(?<!\\)\.[*+]|\\[sSWD][*+]|\[\^[^\]]*\][*+]|\[(?:\\s\\S|\\S\\s|\\w\\W|\\W\\w|\\d\\D|\\D\\d)\][*+]/.test(
    re
  )
}

/** After a condition is known to be `out`, record what it proved about a tainted value. */
function markGuards(
  c: Ctx,
  x0: Ex,
  res: State,
  out: boolean,
  fr: Frame
): State {
  const x = stripParens(x0)
  const t = x.t.trim()
  if (!t || (t.startsWith('!') && !t.startsWith('!='))) return res
  if (findTopSep(x.b, '||') >= 0 || findTopSep(x.b, '&&') >= 0) return res

  const setFlags = (
    id: string,
    nz: boolean,
    bnd: boolean,
    lo = false
  ): State => {
    const cur = lookup(c, res, id)
    if ((!nz || cur.nz) && (!bnd || cur.bnd) && (!lo || cur.lo)) return res
    const o = new Map(res)
    o.set(id, {
      ...cur,
      nz: cur.nz || nz || undefined,
      bnd: cur.bnd || bnd || undefined,
      lo: cur.lo || lo || undefined,
    })
    return o
  }

  // String validation: `v.equals(..)`, `"lit".equals(v)`, `v.matches(..)`,
  // `v.startsWith(..)`, `allowed.contains(v)` — true branch only.
  if (out) {
    // `v.equals(arg)` etc. validates `v` only when the comparison target is
    // fixed: a string literal or a constant. `n.equals(otherUntrusted)` and
    // `n.matches(".*")` prove nothing.
    const own1 =
      /^([A-Za-z_]\w*)\s*\.\s*(equals|equalsIgnoreCase|startsWith|matches)\s*\(/.exec(
        x.b
      )
    if (own1) {
      const open = own1[0].length - 1
      let depth = 0
      let close = -1
      for (let i = open; i < x.b.length; i++) {
        if (x.b[i] === '(') depth++
        else if (x.b[i] === ')' && --depth === 0) {
          close = i
          break
        }
      }
      if (close >= 0 && x.b.slice(close + 1).trim() === '') {
        const arg = x.t.slice(open + 1, close).trim()
        const lit = /^"((?:[^"\\]|\\.)*)"$/.exec(arg)
        const fixed = lit
          ? true
          : /^(?:[A-Z_][A-Z0-9_]*\.)*[A-Z][A-Z0-9_]*$/.test(arg) ||
            (/^[A-Za-z_]\w*$/.test(arg) &&
              !lookup(c, res, arg).tnt &&
              !!lookup(c, res, arg).consts?.length)
        const permissive =
          own1[2] === 'matches' &&
          (!lit || permissiveRegex(lit[1]!.replace(/\\\\/g, '\\')))
        if (fixed && !permissive) return setFlags(own1[1]!, true, true)
      }
    }
    const own2 =
      /^"(?:[^"\\]|\\.)*"\s*\.\s*equals(?:IgnoreCase)?\s*\(\s*([A-Za-z_]\w*)\s*\)$/.exec(
        x.t.trim()
      )
    if (own2) return setFlags(own2[1]!, true, true)
    const own3 =
      /^([A-Za-z_][\w.]*)\s*\.\s*contains\s*\(\s*([A-Za-z_]\w*)\s*\)$/.exec(x.b)
    if (own3) {
      const recv = own3[1]!
      // The collection must not itself be untrusted.
      if (recv.includes('.') || !lookup(c, res, recv).tnt)
        return setFlags(own3[2]!, true, true)
    }
  }

  const cmp = findCmp(x.b)
  if (!cmp) return res
  const L = sub(x, 0, cmp.i)
  const R = sub(x, cmp.i + cmp.op.length, x.b.length)
  const side = (e: Ex): { id: string; abs: boolean } | null => {
    const tt = e.t.trim()
    const abs =
      /^Math\s*\.\s*abs\s*\(\s*(?:\(\s*\w+\s*\)\s*)?([A-Za-z_]\w*)\s*\)$/.exec(
        e.b.trim()
      )
    if (abs) return { id: abs[1]!, abs: true }
    const id = /^(?:\(\s*\w+\s*\)\s*)?([A-Za-z_]\w*)$/.exec(tt)
    return id ? { id: id[1]!, abs: false } : null
  }
  let id: { id: string; abs: boolean } | null = null
  let k: number | null = null
  let op = cmp.op
  const ls = side(L)
  const rs = side(R)
  if (ls) {
    k = numConst(evalExpr(c, R, res, fr))
    if (k !== null) id = ls
  }
  if (!id && rs) {
    k = numConst(evalExpr(c, L, res, fr))
    if (k !== null) {
      id = rs
      op = FLIP[op] ?? op
    }
  }
  if (!id || k === null) {
    // `v < a.length` / `a.length > v` / `v < l.size()`: an upper bound against the container.
    const lenSide = (e: Ex): boolean =>
      /^[A-Za-z_][\w.]*\s*\.\s*(?:length\b(?!\s*\()|size\s*\(\s*\)|length\s*\(\s*\))$/.test(
        e.b.trim()
      )
    if (ls && lenSide(R)) {
      const e2 = out ? cmp.op : (NEGATE[cmp.op] ?? cmp.op)
      if (e2 === '<') return setFlags(ls.id, false, true)
    } else if (rs && lenSide(L)) {
      const f2 = FLIP[cmp.op] ?? cmp.op
      const e2 = out ? f2 : (NEGATE[f2] ?? f2)
      if (e2 === '<') return setFlags(rs.id, false, true)
    }
    // `Math.abs(v) <= Math.sqrt(LIMIT)`: v lies in [-s, s] with s = floor(sqrt(LIMIT)),
    // so v * v cannot exceed LIMIT.
    if (ls?.abs) {
      const sq =
        /Math\s*\.\s*sqrt\s*\(\s*(?:\(\s*\w+\s*\)\s*)?([\w.]+)\s*\)/.exec(R.t)
      const e2 = out ? cmp.op : (NEGATE[cmp.op] ?? cmp.op)
      if (sq && (e2 === '<=' || e2 === '<')) {
        const start = R.t.indexOf(sq[1]!, sq.index)
        const limit = bigConstOf(
          c,
          mk(c, R.at + start, R.at + start + sq[1]!.length),
          res,
          fr
        )
        if (limit !== null && limit >= BigInt(0)) {
          let s = BigInt(Math.floor(Math.sqrt(Number(limit))))
          if (e2 === '<') s = s - BigInt(1)
          let o = refineInterval(c, fr, res, ls.id, '>=', -s)
          o = refineInterval(c, fr, o, ls.id, '<=', s)
          return o
        }
      }
    }
    return res
  }
  const eff = out ? op : (NEGATE[op] ?? op)
  let nz = false
  let bnd = false
  let lo = false
  if (id.abs) {
    nz = (eff === '>' && k >= 0) || (eff === '>=' && k > 0)
    bnd = (eff === '<' || eff === '<=') && k <= BIG_ALLOC
  } else {
    nz =
      eff === '!='
        ? k === 0
        : eff === '=='
          ? k !== 0
          : eff === '>'
            ? k >= 0
            : eff === '>='
              ? k > 0
              : eff === '<'
                ? k <= 0
                : eff === '<='
                  ? k < 0
                  : false
    bnd = (eff === '<' || eff === '<=' || eff === '==') && k <= BIG_ALLOC
    lo =
      (eff === '>=' && k >= 0) ||
      (eff === '>' && k >= -1) ||
      (eff === '==' && k >= 0)
  }
  let narrowed = nz || bnd || lo ? setFlags(id.id, nz, bnd, lo) : res
  if (!id.abs) {
    narrowed = refineInterval(
      c,
      fr,
      narrowed,
      id.id,
      eff,
      bigConstOf(c, id === ls ? R : L, res, fr)
    )
  }
  return narrowed
}

/** State on which `x` evaluates to `out`, or null when that is infeasible. */
function refine(
  c: Ctx,
  x0: Ex,
  st: State,
  out: boolean,
  fr: Frame
): State | null {
  const r = refineBase(c, x0, st, out, fr)
  return r ? markGuards(c, x0, r, out, fr) : r
}

const isIntVar = (c: Ctx, id: string): boolean =>
  new RegExp(
    `\\b(?:int|long|short|byte|Integer|Long|Short|float|double)\\s+${esc(id)}\\b`
  ).test(c.nb)

/** Does this argument look like a number (a size) rather than a collection / string? */
function looksNumeric(c: Ctx, e: Ex): boolean {
  const t = e.b.trim()
  // (the blanked copy has no quotes; the text copy tells us about literals)
  if (!t || e.t.includes('"')) return false
  if (/^[A-Za-z_]\w*$/.test(t)) return isIntVar(c, t)
  if (/^(?:[A-Za-z_]\w*\s*\.\s*)*(?:MAX_VALUE|MIN_VALUE)$/.test(t)) return true
  return (
    /\b(?:parseInt|parseLong|intValue|longValue|nextInt|nextLong|length|size)\s*\(/.test(
      t
    ) ||
    /^\(\s*(?:int|long)\s*\)/.test(t) ||
    /^\d/.test(t) ||
    /[-+*/%]/.test(t)
  )
}

/** Extent of the primary expression (identifier chain, call, index, group) at `j`. */
function readOperand(b: string, j0: number): { s: number; e: number } | null {
  let j = j0
  while (j < b.length && /\s/.test(b[j]!)) j++
  const castM = /^\(\s*(?:int|long|float|double|short|byte|char)\s*\)\s*/.exec(
    b.slice(j)
  )
  if (castM) j += castM[0].length
  const s = j
  if (b[j] === '(') {
    const e = parenEnd(b, j)
    return e < 0 ? null : { s, e: e + 1 }
  }
  const idM = /^[A-Za-z_$][\w$.]*/.exec(b.slice(j))
  if (!idM) {
    const nm = /^\d[\w.]*/.exec(b.slice(j))
    return nm ? { s, e: j + nm[0].length } : null
  }
  j += idM[0].length
  for (;;) {
    let k = j
    while (k < b.length && /\s/.test(b[k]!)) k++
    if (b[k] === '(') {
      const e = parenEnd(b, k)
      if (e < 0) break
      j = e + 1
    } else if (b[k] === '[') {
      const e = b.indexOf(']', k)
      if (e < 0) break
      j = e + 1
    } else break
  }
  return { s, e: j }
}

/** Divisions, allocation sizes and reflection targets fed by unchecked tainted values. */
/**
 * The sink scans evaluate expressions (and may analyse callees), but they are
 * observers: they must not consume the walker's analysis budget, or a big file
 * runs out of it, constant-condition pruning stops, and good variants look bad.
 */
function withFreeBudget(c: Ctx, fn: () => void): void {
  const saved = c.budget.n
  try {
    fn()
  } finally {
    c.budget.n = saved
  }
}

function scanTaintSinks(c: Ctx, x: Ex, st: State, fr: Frame): void {
  withFreeBudget(c, () => scanTaintSinksImpl(c, x, st, fr))
}
function scanTaintSinksImpl(c: Ctx, x: Ex, st: State, fr: Frame): void {
  // Without an untrusted source only constant facts can matter (a constant
  // zero divisor, a huge constant allocation), but the scan is cheap anyway.
  if (
    !/[/%]|\bnew\b|\bforName\b|\bloadClass\b|\bget(?:Declared)?(?:Method|Field)\b/.test(
      x.b
    )
  )
    return
  const b = x.b

  // ---- CWE-369: divisor that may be zero ------------------------------------
  for (let i = 1; i < b.length; i++) {
    const ch = b[i]
    if (ch !== '/' && ch !== '%') continue
    const prev = b.slice(0, i).trimEnd().slice(-1)
    if (!/[\w)\]]/.test(prev)) continue
    const op = readOperand(b, b[i + 1] === '=' ? i + 2 : i + 1)
    if (!op) continue
    const opEx = mk(c, x.at + op.s, x.at + op.e)
    if (/^\s*-?\d/.test(opEx.b)) continue // a literal divisor is a deliberate choice
    const v = evalExpr(c, opEx, st, fr)
    const zero = !!v.consts?.some(isZeroConst)
    if (!v.nz && (v.tnt || zero)) {
      reportQuality(
        c,
        x.at + i,
        'CWE-369',
        'Divide By Zero',
        `The divisor '${opEx.t.trim()}' ${zero ? 'is zero' : 'comes from an untrusted source and may be zero'} on some path and is used without a zero check.`,
        'Check the divisor against zero before dividing (and handle that case).'
      )
    }
  }

  // ---- CWE-789: allocation sized by an unchecked value --------------------------
  const ctor =
    /\bnew\s+(?:[A-Za-z_]\w*\s*\.\s*)*(ArrayList|LinkedList|Vector|HashMap|LinkedHashMap|HashSet|LinkedHashSet|Hashtable|ConcurrentHashMap|PriorityQueue|ArrayDeque|StringBuilder|StringBuffer)\s*(?:<[^()]*>)?\s*\(/g
  let m: RegExpExecArray | null
  while ((m = ctor.exec(b)) !== null) {
    const args = callArgsEx(c, x.at + m.index + m[0].length - 1)
    if (!args.length || !looksNumeric(c, args[0]!)) continue
    const v = evalExpr(c, args[0]!, st, fr)
    const huge = !!v.consts?.some(s => Number(s) >= BIG_ALLOC)
    if ((v.tnt && !v.bnd) || huge) {
      reportQuality(
        c,
        x.at + m.index,
        'CWE-789',
        'Uncontrolled Memory Allocation',
        `new ${m[1]}(${args[0]!.t.trim()}) is sized by ${huge ? 'a very large constant' : 'an untrusted value with no upper bound'}.`,
        'Bound the size (and reject negative values) before allocating.'
      )
    }
  }
  const arr = /\bnew\s+[A-Za-z_][\w.]*\s*(?:<[^()]*>)?\s*\[/g
  while ((m = arr.exec(b)) !== null) {
    const open = m.index + m[0].length - 1
    const close = b.indexOf(']', open)
    if (close < 0 || close === open + 1) continue
    const szEx = mk(c, x.at + open + 1, x.at + close)
    const v = evalExpr(c, szEx, st, fr)
    if (v.tnt && !v.bnd) {
      reportQuality(
        c,
        x.at + m.index,
        'CWE-789',
        'Uncontrolled Memory Allocation',
        `An array is sized by '${szEx.t.trim()}', an untrusted value with no upper bound.`,
        'Bound the size (and reject negative values) before allocating.'
      )
    }
  }

  // ---- CWE-470: reflection target chosen by an untrusted value --------------------
  const refl =
    /\bClass\s*\.\s*forName\s*\(|\.\s*loadClass\s*\(|\.\s*(?:getMethod|getDeclaredMethod|getField|getDeclaredField)\s*\(/g
  while ((m = refl.exec(b)) !== null) {
    const args = callArgsEx(c, x.at + m.index + m[0].length - 1)
    if (!args.length) continue
    const v = evalExpr(c, args[0]!, st, fr)
    if (v.tnt && !v.bnd) {
      reportQuality(
        c,
        x.at + m.index,
        'CWE-470',
        'Unsafe Reflection',
        `The class / member name '${args[0]!.t.trim()}' comes from an untrusted source and selects what is loaded or invoked.`,
        'Select the target from a fixed whitelist instead of using the input directly.'
      )
    }
  }
}

/** Number of top-level, non-empty comma-separated items in `inner`. */
function countTopLevel(inner: string): number {
  let depth = 0
  let n = 0
  let any = false
  let quote = ''
  let esc = false
  for (const ch of inner) {
    // string / char literals: commas and braces inside them are not structure
    if (quote) {
      any = true
      if (esc) esc = false
      else if (ch === '\\') esc = true
      else if (ch === quote) quote = ''
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      any = true
      continue
    }
    if (ch === '(' || ch === '[' || ch === '{') depth++
    else if (ch === ')' || ch === ']' || ch === '}') depth--
    else if (ch === ',' && depth === 0) {
      if (any) n++
      any = false
      continue
    }
    if (!/\s/.test(ch)) any = true
  }
  return any ? n + 1 : n
}

/** Length of an array created by `{..}`, `new T[]{..}` or `new T[N]`, else null. */
function arrayLength(rhs: string): number | null {
  const t = rhs.trim()
  const lit = /^\{([^]*)\}$/.exec(t)
  if (lit) return countTopLevel(lit[1]!)
  const init = /^new\s+[\w.<>?]+\s*\[\s*\]\s*\{([^]*)\}$/.exec(t)
  if (init) return countTopLevel(init[1]!)
  const sized = /^new\s+[\w.<>?]+\s*\[\s*(\d+)\s*\]$/.exec(t)
  return sized ? Number(sized[1]) : null
}

/**
 * Wave C batch 3 sinks: CWE-134 (format string), CWE-15 (configuration),
 * CWE-113 (HTTP response splitting), CWE-129 (array index).
 */
function scanTaintSinks2(c: Ctx, x: Ex, st: State, fr: Frame): void {
  withFreeBudget(c, () => scanTaintSinks2Impl(c, x, st, fr))
}
function scanTaintSinks2Impl(c: Ctx, x: Ex, st: State, fr: Frame): void {
  const b = x.b
  if (
    !/\[|printf|format|setCatalog|setProperty|setHeader|addHeader|addCookie|sleep/.test(
      b
    )
  ) {
    return
  }
  let m: RegExpExecArray | null

  // ---- CWE-134: the format string itself comes from an untrusted source -----------
  const fmt =
    /\b(?:String|MessageFormat|Formatter)\s*\.\s*format\s*\(|\bSystem\s*\.\s*(?:out|err)\s*\.\s*(?:printf|format)\s*\(|\.\s*printf\s*\(/g
  while ((m = fmt.exec(b)) !== null) {
    const args = callArgsEx(c, x.at + m.index + m[0].length - 1)
    if (!args.length) continue
    let a = args[0]!
    if (/^(?:new\s+)?Locale\b/.test(a.t.trim()) && args[1]) a = args[1]
    if (evalExpr(c, a, st, fr).tnt) {
      reportQuality(
        c,
        x.at + m.index,
        'CWE-134',
        'Uncontrolled Format String',
        `The format string '${a.t.trim()}' comes from an untrusted source; format specifiers in it can crash the call or leak data.`,
        'Use a constant format string and pass the untrusted value as an argument (format("%s", value)).'
      )
    }
  }

  // ---- CWE-15: an untrusted value selects a system / connection setting -------------
  const cfg = /\.\s*setCatalog\s*\(|\bSystem\s*\.\s*setProperty\s*\(/g
  while ((m = cfg.exec(b)) !== null) {
    const args = callArgsEx(c, x.at + m.index + m[0].length - 1)
    const bad = args.slice(0, 2).find(a => {
      const v = evalExpr(c, a, st, fr)
      return v.tnt && !v.bnd
    })
    if (bad) {
      reportQuality(
        c,
        x.at + m.index,
        'CWE-15',
        'External Control of System or Configuration Setting',
        `The setting is chosen by '${bad.t.trim()}', a value from an untrusted source.`,
        'Select the setting from a fixed whitelist instead of using the input directly.'
      )
    }
  }

  // ---- CWE-113: untrusted value in an HTTP header / cookie (CR/LF injection) -------
  const hdr = /\.\s*(?:setHeader|addHeader)\s*\(|\.\s*addCookie\s*\(/g
  while ((m = hdr.exec(b)) !== null) {
    const args = callArgsEx(c, x.at + m.index + m[0].length - 1)
    // A number (`String.valueOf(count)`) cannot carry CR/LF: only text can split.
    const numericOnly = (a: Ex): boolean => {
      const ids = a.b.match(/(?<![\w.$])[A-Za-z_]\w*(?!\s*\()/g) ?? []
      const calls = a.b.match(/[A-Za-z_]\w*(?=\s*\()/g) ?? []
      return (
        ids.length > 0 &&
        ids.every(
          id =>
            isIntVar(c, id) ||
            id === 'String' ||
            id === 'Integer' ||
            id === 'Long'
        ) &&
        calls.every(n => n === 'valueOf' || n === 'toString')
      )
    }
    const bad = args.find(a => !numericOnly(a) && evalExpr(c, a, st, fr).tnt)
    if (bad) {
      reportQuality(
        c,
        x.at + m.index,
        'CWE-113',
        'HTTP Response Splitting',
        `'${bad.t.trim()}' comes from an untrusted source and is written to a response header or cookie without encoding CR/LF.`,
        'URL-encode the value (or strip CR/LF) before it reaches a header or cookie.'
      )
    }
  }

  // ---- CWE-400: a sleep whose length an attacker picks (or that is effectively forever) --
  const slp = /\b(?:Thread|TimeUnit\s*\.\s*\w+)\s*\.\s*sleep\s*\(/g
  while ((m = slp.exec(b)) !== null) {
    const args = callArgsEx(c, x.at + m.index + m[0].length - 1)
    if (!args.length) continue
    const v = evalExpr(c, args[0]!, st, fr)
    if ((v.tnt && !v.bnd) || isHugeConst(v)) {
      reportQuality(
        c,
        x.at + m.index,
        'CWE-400',
        'Uncontrolled Resource Consumption',
        `The sleep length '${args[0]!.t.trim()}' is ${v.tnt ? 'chosen by an untrusted source' : 'effectively unbounded'}, which can tie up the thread indefinitely.`,
        'Cap the delay (and reject values above a sensible maximum).'
      )
    }
  }

  // ---- CWE-129: array index that may be out of range ------------------------------------
  const idxRe = /([A-Za-z_]\w*)\s*\[\s*([^\][]+?)\s*\]/g
  while ((m = idxRe.exec(b)) !== null) {
    if (/\bnew\s+$/.test(b.slice(0, m.index))) continue // an allocation, not an index
    const open = m.index + m[0].indexOf('[')
    const idxEx = mk(c, x.at + open + 1, x.at + m.index + m[0].lastIndexOf(']'))
    const v = evalExpr(c, idxEx, st, fr)
    const lenV = st.get(`${m[1]}#len`)
    const len = lenV ? numConst(lenV) : null
    const nums =
      v.consts && !v.unk
        ? v.consts.map(Number).filter(n => Number.isFinite(n))
        : []
    const negative = nums.some(n => n < 0) && !v.lo
    const tooHigh = len !== null && nums.some(n => n >= len) && !v.bnd
    const unchecked = !!v.tnt && !(v.bnd && v.lo)
    // A constant index into an array whose size came from an untrusted value
    // that no condition proved positive: the array may be empty.
    const szV = st.get(`${m[1]}#sz`)
    const maybeEmpty =
      !!szV?.tnt && !szV.nz && nums.length > 0 && nums.every(n => n >= 0)
    if (maybeEmpty && !unchecked) {
      reportQuality(
        c,
        x.at + m.index,
        'CWE-129',
        'Improper Validation of Array Index',
        `The array's size comes from an untrusted source and was not checked to be positive, so index ${idxEx.t.trim()} may not exist.`,
        'Require size > 0 (or check the length) before indexing.'
      )
    }
    if (negative || tooHigh || unchecked) {
      reportQuality(
        c,
        x.at + m.index,
        'CWE-129',
        'Improper Validation of Array Index',
        `The index '${idxEx.t.trim()}' ${unchecked ? 'comes from an untrusted source and is not checked against both bounds' : 'can be outside the array'}.`,
        'Check 0 <= index < array.length before indexing.'
      )
    }
  }
}

/**
 * CWE-789: a loop that never ends (its condition is constant true) whose body
 * allocates arrays and stores them in a collection, with no `break`, `return`
 * or `throw` that could stop it — memory grows until the heap is exhausted.
 */
function scanInfiniteAlloc(c: Ctx, condR: Rng, cond: Ex): void {
  const open = c.nb.indexOf('{', condR.e)
  if (open < 0 || !/^\)\s*$/.test(c.nb.slice(condR.e, open))) return
  const close = matchBrace(c.nb, open)
  if (close < 0) return
  const body = c.nb.slice(open, close + 1)
  if (/\b(?:break|return|throw)\b|\bSystem\s*\.\s*exit\b/.test(body)) return
  // The allocated array must be RETAINED: stored into a collection that lives
  // outside the loop (an array that is only used and dropped each iteration,
  // like a datagram buffer in a server loop, is garbage collected).
  let retained = false
  const allocRe = /([A-Za-z_]\w*)\s*=\s*new\s+[A-Za-z_][\w.]*\s*\[[^\]]+\]/g
  let am: RegExpExecArray | null
  while (!retained && (am = allocRe.exec(body)) !== null) {
    const addRe = new RegExp(
      `([A-Za-z_]\\w*)\\s*\\.\\s*(?:add|addElement|put|offer|push)\\s*\\([^;]*\\b${esc(am[1]!)}\\b`,
      'g'
    )
    let cm: RegExpExecArray | null
    while ((cm = addRe.exec(body)) !== null) {
      const recv = cm[1]!
      const declaredInside = new RegExp(`[\\w>\\]]\\s+${esc(recv)}\\s*=`).test(
        body
      )
      if (!declaredInside) {
        retained = true
        break
      }
    }
  }
  if (retained) {
    reportQuality(
      c,
      cond.at,
      'CWE-789',
      'Uncontrolled Memory Allocation',
      'This loop never ends and keeps allocating arrays into a collection, so memory use grows without bound.',
      'Bound the loop, or stop allocating when a size / memory limit is reached.'
    )
  }
}

/** CWE-606: a loop bounded by an unchecked untrusted number. */
function scanLoopBound(c: Ctx, cond: Ex, st: State, fr: Frame): void {
  withFreeBudget(c, () => scanLoopBoundImpl(c, cond, st, fr))
}
function scanLoopBoundImpl(c: Ctx, cond: Ex, st: State, fr: Frame): void {
  const parts: Ex[] = []
  const split = (e: Ex): void => {
    const k = findTopSep(e.b, '&&')
    if (k >= 0) {
      split(sub(e, 0, k))
      split(sub(e, k + 2, e.b.length))
    } else parts.push(stripParens(e))
  }
  split(cond)
  for (const p of parts) {
    const cmp = findCmp(p.b)
    if (!cmp || !['<', '<=', '>', '>='].includes(cmp.op)) continue
    const bound =
      cmp.op[0] === '<'
        ? sub(p, cmp.i + cmp.op.length, p.b.length)
        : sub(p, 0, cmp.i)
    // Looping over the length of the input is bounded by the input itself.
    if (/\.\s*(?:length|size)\b/.test(bound.b)) continue
    const v = evalExpr(c, bound, st, fr)
    if (v.tnt && !v.bnd) {
      reportQuality(
        c,
        cond.at,
        'CWE-606',
        'Unchecked Loop Condition',
        `The loop is bounded by '${bound.t.trim()}', an untrusted value with no upper limit.`,
        'Validate the bound (range check) before using it to control the loop.'
      )
    } else if (isHugeConst(v)) {
      reportQuality(
        c,
        cond.at + 1,
        'CWE-400',
        'Uncontrolled Resource Consumption',
        `The loop is bounded by '${bound.t.trim()}', a constant so large (>= 10^9) that the loop effectively never ends.`,
        'Use a realistic bound.'
      )
    }
  }
}

/** A constant of at least 10^9 (an effectively unbounded count / delay). */
function isHugeConst(v: Val): boolean {
  return (
    !!v.consts &&
    !v.unk &&
    !v.bnd &&
    v.consts.some(s => /^\d+$/.test(s) && BigInt(s) >= BigInt(1000000000))
  )
}

/** Null-deref / redundant-check scan of one expression, then its calls. */
function scanExpr(c: Ctx, x: Ex, st: State, fr: Frame): void {
  scanTaintSinks(c, x, st, fr)
  scanTaintSinks2(c, x, st, fr)
  scanIntRange(c, x, st, fr)
  // A null check is only redundant when the dereference came BEFORE this
  // expression, not from the expression itself.
  const derefBefore = new Set<string>()
  for (const [k, val] of st) if (val.deref) derefBefore.add(k)
  for (const [v, val] of [...st]) {
    if (!val.nul) continue
    const re = new RegExp(`(?<![\\w.$])${esc(v)}\\s*(?:\\.|\\[)`, 'g')
    let m: RegExpExecArray | null
    while ((m = re.exec(x.b)) !== null) {
      if (guardedBefore(x.b.slice(0, m.index), v)) continue
      report(
        c,
        x.at + m.index,
        val.nul === 'call' ? 'CWE-690' : 'CWE-476',
        v,
        'deref'
      )
      st.set(v, {
        nul: null,
        nn: true,
        unk: false,
        consts: null,
        deref: true,
        tnt: val.tnt,
        nz: val.nz,
        bnd: val.bnd,
        lo: val.lo,
        iv: val.iv,
      })
      break
    }
  }
  for (const v of derefBefore) {
    const ev = esc(v)
    const re = new RegExp(
      `(?<![\\w.$])${ev}\\s*[!=]=\\s*null(?![\\w])|(?<![\\w.$])null\\s*[!=]=\\s*${ev}(?![\\w.$])`
    )
    const m = re.exec(x.b)
    if (m) report(c, x.at + m.index, 'CWE-476', v, 'redundant')
  }
  // Remember which non-null values have now been dereferenced, so a later
  // null check on them can be recognised as redundant.
  // Only an UNGUARDED use counts: `v == null ? x : v.f` proves nothing about
  // whether a later `v != null` is redundant.
  for (const [v, val] of [...st]) {
    if (val.deref || val.nul) continue
    const re = new RegExp(
      `(?<![\\w.$])${esc(v)}\\s*(?:\\.\\s*[A-Za-z_]|\\[)`,
      'g'
    )
    let m: RegExpExecArray | null
    while ((m = re.exec(x.b)) !== null) {
      if (!guardedBefore(x.b.slice(0, m.index), v)) {
        st.set(v, { ...val, deref: true })
        break
      }
    }
  }
  // Reads: any mention of a local clears its pending (unused) write.
  const idents = x.b.match(/[A-Za-z_$][\w$]*/g)
  if (idents) {
    for (const name of idents) for (const s of fr.loopReads) s.add(name)
    for (const [v, val] of st) {
      if (val.w !== undefined && idents.includes(v)) {
        for (const id of val.w) fr.readW.add(id)
        st.set(v, { ...val, w: undefined })
      }
    }
  }
  processCalls(c, x, st, fr)
}

/**
 * Is a dereference of `v` that follows `prefix` (the earlier text of the same
 * expression) protected by a null test of `v` — `v != null && ..`,
 * `v == null ? .. : ..`, the Yoda forms, `requireNonNull(v)`, or common
 * emptiness helpers (`CollectionUtils.isEmpty(v)`, `StrUtil.isNotEmpty(v)`,
 * `v.size() > 0`) used in Spring/Hutool codebases?
 */
function guardedBefore(prefix: string, v: string): boolean {
  const ev = esc(v)
  return (
    new RegExp(`(?<![\\w.$])${ev}\\s*!=\\s*null\\s*\\)*\\s*(?:&&|\\?)`).test(
      prefix
    ) ||
    new RegExp(`null\\s*!=\\s*${ev}\\s*\\)*\\s*(?:&&|\\?)`).test(prefix) ||
    new RegExp(
      `(?<![\\w.$])${ev}\\s*==\\s*null\\s*\\)*\\s*(?:\\|\\||\\?)`
    ).test(prefix) ||
    new RegExp(`null\\s*==\\s*${ev}\\s*\\)*\\s*(?:\\|\\||\\?)`).test(prefix) ||
    new RegExp(`requireNonNull\\s*\\(\\s*${ev}\\b`).test(prefix) ||
    new RegExp(
      `(?:CollectionUtils|CollUtil|StrUtil|StringUtils)\\.is(?:Not)?Empty\\s*\\(\\s*${ev}\\b`
    ).test(prefix) ||
    new RegExp(`Objects\\.nonNull\\s*\\(\\s*${ev}\\b`).test(prefix) ||
    new RegExp(
      `(?<![\\w.$])${ev}\\.size\\s*\\(\\s*\\)\\s*(?:>\\s*0|!=\\s*0|>=\\s*1)`
    ).test(prefix)
  )
}

/**
 * Assignments embedded in an expression — `while ((line = r.readLine()) !=
 * null)`, `map.put(k, v = new X())` — applied to the state before it is
 * evaluated: the right-hand side runs to the next top-level `,` or the
 * closing `)`.
 */
function applyEmbeddedAssignments(c: Ctx, x: Ex, st: State, fr: Frame): void {
  // `i++` / `--n`: a write (and read) of the variable — its value is unknown.
  const inc =
    /(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:\+\+|--)|(?:\+\+|--)\s*([A-Za-z_$][\w$]*)/g
  let im: RegExpExecArray | null
  while ((im = inc.exec(x.b)) !== null) {
    const name = im[1] ?? im[2]!
    for (const set of fr.assigned) set.add(name)
    const pv = st.get(name)
    if (pv) {
      if (pv.w !== undefined) for (const id of pv.w) fr.readW.add(id)
      st.set(name, { ...UNKNOWN })
    }
  }
  const re = /(?<=[(,])\s*([A-Za-z_]\w*)\s*=(?!=)/g
  let m: RegExpExecArray | null
  while ((m = re.exec(x.b)) !== null) {
    const start = m.index + m[0].length
    let d = 0
    let end = x.b.length
    for (let i = start; i < x.b.length; i++) {
      const ch = x.b[i]!
      if (ch === '(' || ch === '[' || ch === '{') d++
      else if (ch === ')' || ch === ']' || ch === '}') {
        if (d === 0) {
          end = i
          break
        }
        d--
      } else if (ch === ',' && d === 0) {
        end = i
        break
      }
    }
    for (const set of fr.assigned) set.add(m[1]!)
    st.set(m[1]!, { ...evalExpr(c, sub(x, start, end), st, fr), deref: false })
  }
}

const CONTROL = new Set([
  'if',
  'for',
  'while',
  'switch',
  'catch',
  'synchronized',
  'return',
  'new',
  'else',
  'try',
  'throw',
  'do',
  'case',
  'assert',
])

function processCalls(c: Ctx, x: Ex, st: State, fr: Frame): void {
  if (fr.depth >= 12) return
  const re = /([A-Za-z_]\w*)\s*\(/g
  let m: RegExpExecArray | null
  while ((m = re.exec(x.b)) !== null) {
    const name = m[1]!
    if (!c.methodNames.has(name) || CONTROL.has(name)) continue
    const before = x.b.slice(0, m.index)
    if (/\bnew\s+(?:[\w.]+\s*\.\s*)?$/.test(before)) continue
    const rm =
      /((?:\(\s*new\s+[A-Za-z_][\w.]*\s*\([^()]*\)\s*\)|[A-Za-z_]\w*)\s*\.\s*)$/.exec(
        before
      )
    const prefixLen = rm ? rm[1]!.length : 0
    const open = m.index + m[0].length - 1
    const args = callArgsEx(c, x.at + open)
    const callText = `${x.t.slice(m.index - prefixLen, m.index)}${name}(${args
      .map(a => a.t.trim())
      .join(', ')})`
    const cands = c.rs.calleesOf(fr.me, callText)
    if (!cands.length) continue
    const vals = args.map(a => evalExpr(c, a, st, fr))
    const slots = args.map(a => slotsOfArg(st, a))
    for (const cd of cands) analyze(c, cd, vals, st, fr.depth + 1, slots)
  }
}

/** Weak update of a container's joined element slot. */
function weakSet(st: State, key: string, v: Val): void {
  const prev = st.get(key)
  st.set(key, { ...(prev ? joinVal(prev, v) : v), deref: false })
}

const ASSIGN_RE =
  /^\s*(?:final\s+)?(?:[A-Za-z_][\w.]*(?:\s*<[^;=()]*>)?(?:\s*\[\s*\])*\s+)?([A-Za-z_]\w*)\s*((?:[-+*/%&|^]|<<|>>>?)?=)(?!=)/
const DECL_ONLY_RE =
  /^\s*(?:final\s+)?[A-Za-z_][\w.]*(?:\s*<[^;=()]*>)?(?:\s*\[\s*\])*\s+([A-Za-z_]\w*)\s*$/

function execSimple(
  c: Ctx,
  s: number,
  e: number,
  st: State,
  fr: Frame
): State | null {
  let x = mk(c, s, e)
  for (;;) {
    const lab = /^\s*(?:case\b[^:;]*:(?!:)|default\s*:(?!:))/.exec(x.b)
    if (!lab) break
    x = sub(x, lab[0].length, x.b.length)
  }
  const t = x.t.trim()
  if (!t) return st
  scanIntRange(c, x, st, fr, true)
  applyEmbeddedAssignments(c, x, st, fr)
  const kw = /^(return|throw|break|continue|assert)\b/.exec(t)?.[1]
  if (kw === 'break') {
    const top = fr.breaks[fr.breaks.length - 1]
    if (top) top.push(cl(st))
    return null
  }
  if (kw === 'continue') return null
  if (kw === 'assert') return st
  if (kw === 'return' || kw === 'throw') {
    const rest = sub(x, x.b.search(/\S/) + kw.length, x.b.length)
    scanExpr(c, rest, st, fr)
    if (kw === 'return') {
      fr.rets.push(rest.t.trim() ? evalExpr(c, rest, st, fr) : UNKNOWN)
    }
    return null
  }
  // Slot writes: `a[i] = e`, `o.f = e`, `coll.add(.., e)` / `put` / `set` ...
  const aw = /^\s*([A-Za-z_]\w*)\s*\[[^\]]*\]\s*=(?!=)/.exec(x.b)
  const fw = /^\s*([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*=(?!=)/.exec(x.b)
  const cw =
    /^\s*([A-Za-z_]\w*)\s*\.\s*(?:add|addElement|addFirst|addLast|put|set|push|offer|offerFirst|offerLast)\s*\(/.exec(
      x.b
    )
  if (aw || fw) {
    const lead = (aw ?? fw)![0]
    const rhs = sub(x, lead.length, x.b.length)
    scanExpr(c, x, st, fr)
    const rv = evalExpr(c, rhs, st, fr)
    if (aw) weakSet(st, `${aw[1]}[]`, rv)
    else st.set(`${fw![1]}.${fw![2]}`, { ...rv, deref: false })
    return st
  }
  if (cw) {
    scanExpr(c, x, st, fr)
    const args = callArgsEx(c, x.at + cw[0].length - 1)
    const last = args[args.length - 1]
    if (last) weakSet(st, `${cw[1]}[]`, evalExpr(c, last, st, fr))
    return st
  }
  // C-style array declaration with an initialiser: `int array[] = { 0, 1, 2 };`
  const cArr =
    /^\s*(?:final\s+)?[A-Za-z_][\w.]*(?:\s*<[^;=()]*>)?\s+([A-Za-z_]\w*)\s*\[\s*\]\s*=\s*(\{[^]*\})\s*$/.exec(
      x.b
    )
  if (cArr) {
    scanExpr(c, x, st, fr)
    st.set(cArr[1]!, NONNULL)
    const initAt = x.b.indexOf(cArr[2]!)
    const initText = x.t.slice(initAt, initAt + cArr[2]!.length)
    st.set(`${cArr[1]}#len`, constVal(String(arrayLength(initText) ?? 0)))
    return st
  }
  const m = ASSIGN_RE.exec(x.b)
  if (m) {
    const name = m[1]!
    const op = m[2]!
    const rhs = sub(x, m[0].length, x.b.length)
    scanExpr(c, rhs, st, fr)
    const rv = op === '=' ? evalExpr(c, rhs, st, fr) : NONNULL
    // Unused-variable tracking (root analysis only): a declaration marks the
    // name as a local; an assignment while the previous write is still unread
    // is a dead store, unless that write was a trivial initialiser.
    // `this.p = p` / `Cls.f = ..`: the qualifier was blanked for field
    // tracking, but it is a FIELD write, not a write of a local or parameter.
    // (Statements are parsed on the blanked text, so the qualifier sits just
    // BEFORE the statement start in the original source.)
    const qualified = /[A-Za-z_]\w*\s*\.\s*$/.test(
      c.model.code.slice(
        Math.max(0, x.at - 40),
        x.at + (x.b.length - x.b.trimStart().length)
      )
    )
    const head = m[0].replace(/\s*(?:[-+*/%&|^]|<<|>>>?)?=$/, '').trim()
    if (
      fr.root &&
      !qualified &&
      head.split(/\s+/).filter(w => w !== 'final').length > 1
    ) {
      fr.locals.add(name)
      fr.localDecl.set(name, x.at + Math.max(0, x.b.search(/\S/)))
    }
    const compound = op !== '='
    if (compound) {
      const pv = st.get(name)
      if (pv?.w !== undefined) {
        for (const id of pv.w) fr.readW.add(id)
        st.set(name, { ...pv, w: undefined })
      }
    }
    const prior = st.get(name)
    // A write is dead only if it is overwritten on some path and read on NO
    // path; record the kill now, decide when the whole method has been seen.
    if (
      fr.root &&
      !qualified &&
      prior?.w !== undefined &&
      (fr.params.has(name) || fr.locals.has(name))
    ) {
      for (const id of prior.w) {
        if (fr.killed.has(id)) continue
        fr.killed.set(id, {
          at: x.at + Math.max(0, x.b.search(/\S/)),
          trivial: !!prior.wt,
          name,
        })
      }
    }
    const writeIdx = x.at + Math.max(0, x.b.search(/\S/))
    const trivial =
      /^(?:null|-?[01][lLfFdD]?|-?1|false|true|""|new\s+[\w.]+(?:<[^>]*>)?\s*\(\s*\)|\{\s*\})$/.test(
        rhs.t.trim()
      )
    // Re-binding a name drops its container/field slots, unless it aliases
    // another name (`b = a` carries a's slots over).
    const alias = /^[A-Za-z_]\w*$/.test(rhs.t.trim()) ? rhs.t.trim() : null
    const carried = alias ? slotsOfArg(st, rhs) : undefined
    for (const k of [...st.keys()]) {
      if (k.startsWith(`${name}[]`) || k.startsWith(`${name}.`)) st.delete(k)
    }
    for (const set of fr.assigned) set.add(name)
    const tracked =
      fr.root &&
      !qualified &&
      fr.locals.has(name) &&
      !fr.params.has(name) &&
      !compound
    st.set(name, {
      ...rv,
      deref: false,
      w: tracked ? [writeIdx] : undefined,
      wt: tracked ? trivial : undefined,
    })
    for (const [suffix, v] of carried ?? []) st.set(`${name}${suffix}`, v)
    st.delete(`${name}#len`)
    st.delete(`${name}#sz`)
    const alen = arrayLength(rhs.t) // text, not blanked: literals are elements too
    if (alen !== null) st.set(`${name}#len`, constVal(String(alen)))
    // `a = new T[n]` with a non-literal size: remember what is known about `n`.
    const szm = /^new\s+[\w.<>?]+\s*\[\s*([^\][]+?)\s*\]$/.exec(rhs.b.trim())
    if (szm && !/^\d+$/.test(szm[1]!)) {
      const open = rhs.b.indexOf('[')
      const savedBudget = c.budget.n
      st.set(
        `${name}#sz`,
        evalExpr(
          c,
          mk(c, rhs.at + open + 1, rhs.at + rhs.b.lastIndexOf(']')),
          st,
          fr
        )
      )
      c.budget.n = savedBudget
    }
    return st
  }
  const d = DECL_ONLY_RE.exec(x.b)
  if (d && !CONTROL.has(d[1]!)) {
    st.delete(d[1]!)
    if (fr.root) {
      fr.locals.add(d[1]!)
      fr.localDecl.set(d[1]!, x.at + Math.max(0, x.b.search(/\S/)))
    }
    return st
  }
  scanExpr(c, x, st, fr)
  const rn = /\brequireNonNull\s*\(\s*([A-Za-z_]\w*)/.exec(x.b)
  if (rn && st.has(rn[1]!)) {
    st.set(rn[1]!, {
      nul: null,
      nn: true,
      unk: false,
      consts: null,
      deref: false,
    })
  }
  return st
}

function execBlock(
  c: Ctx,
  body: Stmt[],
  st0: State | null,
  fr: Frame
): State | null {
  let st = st0
  for (const s of body) {
    if (!st) return null
    st = execStmt(c, s, st, fr)
  }
  return st
}

function topSemis(b: string): number[] {
  const out: number[] = []
  let d = 0
  for (let i = 0; i < b.length; i++) {
    const ch = b[i]!
    if (ch === '(' || ch === '[' || ch === '{') d++
    else if (ch === ')' || ch === ']' || ch === '}') d--
    else if (ch === ';' && d === 0) out.push(i)
  }
  return out
}

/** Forget what is known about `names` (their value after code we only simulated once). */
function havoc(st: State | null, names: Set<string> | undefined): State | null {
  if (!st || !names) return st
  for (const n of names) {
    const v = st.get(n)
    if (v) st.set(n, { ...UNKNOWN, w: v.w, wt: v.wt })
  }
  return st
}

/**
 * Leave a loop: a variable read anywhere in the loop (condition, body or
 * update) may be read on the next iteration, so its pending write is not dead.
 */
function endLoop(
  fr: Frame,
  exit: State | null,
  brk: Array<State | null>,
  bodyOut: State | null
): State | null {
  const reads = fr.loopReads.pop()
  const assigned = fr.assigned.pop()
  // Only one iteration is simulated: whatever the loop assigns is unknown once
  // it is left through its condition (states at `break` are exact).
  const exitState = havoc(joinMaps(cl(exit), cl(bodyOut)), assigned)
  const st = joinAll([exitState, ...brk])
  if (st && reads) {
    for (const v of reads) {
      const val = st.get(v)
      if (val?.w !== undefined) {
        for (const id of val.w) fr.readW.add(id)
        st.set(v, { ...val, w: undefined })
      }
    }
  }
  return st
}

/**
 * CWE-570 / CWE-571: an `if` condition whose value is decided by constants
 * (literals, never-reassigned fields, locals holding one constant, methods
 * returning one). Only in the root analysis, outside loops (a loop variable is
 * not constant across iterations), and never for conditions that mention null
 * checks or the test-support library.
 */
function reportConstantCondition(c: Ctx, cond: Ex, st: State, fr: Frame): void {
  if (!fr.root || fr.loopReads.length > 0) return
  if (/\bnull\b|\binstanceof\b|\bIO\s*\./.test(cond.b)) return
  // Not provably constant when it depends on something code outside this
  // unit can change: an overridable method, or a non-private non-final field.
  for (const id of cond.b.match(/[A-Za-z_$][\w$]*/g) ?? []) {
    if (
      c.overridable.has(id) &&
      new RegExp(`\\b${esc(id)}\\s*\\(`).test(cond.b)
    ) {
      return
    }
    if (c.unsafeFields.has(id) && !fr.locals.has(id) && !fr.params.has(id)) {
      return
    }
  }
  const v = evalExpr(c, cond, st, fr)
  if (v.unk || !v.consts || v.consts.length !== 1) return
  const k = v.consts[0]
  if (k !== 'true' && k !== 'false') return
  const at = cond.at + Math.max(0, cond.b.search(/\S/))
  if (k === 'true') {
    reportQuality(
      c,
      at,
      'CWE-571',
      'Expression Is Always True',
      'This condition always evaluates to true.',
      'Remove the redundant condition (and its dead else-branch) or fix the logic.'
    )
  } else {
    reportQuality(
      c,
      at,
      'CWE-570',
      'Expression Is Always False',
      'This condition always evaluates to false; the guarded code never runs.',
      'Remove the dead branch or fix the condition.'
    )
  }
}

function execStmt(c: Ctx, s: Stmt, st: State, fr: Frame): State | null {
  if (c.budget.n-- <= 0) return null
  switch (s.k) {
    case 'simple':
      return execSimple(c, s.s, s.e, st, fr)
    case 'block':
      return execBlock(c, s.body, st, fr)
    case 'sync':
      scanExpr(c, mkR(c, s.c), st, fr)
      return execBlock(c, s.body, st, fr)
    case 'if': {
      const cond = mkR(c, s.c)
      applyCondAssignments(c, cond, st, fr)
      scanExpr(c, cond, st, fr)
      reportConstantCondition(c, cond, st, fr)
      const ti = cl(refine(c, cond, st, true, fr))
      const ei = cl(refine(c, cond, st, false, fr))
      const to = ti ? execBlock(c, s.then, ti, fr) : null
      const eo = ei ? (s.els ? execBlock(c, s.els, ei, fr) : ei) : null
      return joinMaps(to, eo)
    }
    case 'while': {
      const cond = mkR(c, s.c)
      fr.loopReads.push(new Set())
      fr.assigned.push(new Set())
      applyCondAssignments(c, cond, st, fr)
      scanExpr(c, cond, st, fr)
      scanLoopBound(c, cond, st, fr)
      const bi = cl(refine(c, cond, st, true, fr))
      fr.breaks.push([])
      const bo = bi ? execBlock(c, s.body, bi, fr) : null
      const brk = fr.breaks.pop()!
      let exit = refine(c, cond, st, false, fr)
      if (!exit && bi) scanInfiniteAlloc(c, s.c, cond)
      if (!exit && cond.t.trim() !== 'true') exit = st
      return endLoop(fr, exit, brk, bo)
    }
    case 'do': {
      fr.loopReads.push(new Set())
      fr.assigned.push(new Set())
      fr.breaks.push([])
      const out = execBlock(c, s.body, cl(st), fr)
      const brk = fr.breaks.pop()!
      const cond = mkR(c, s.c)
      let exit: State | null = null
      if (out) {
        applyCondAssignments(c, cond, out, fr)
        scanExpr(c, cond, out, fr)
        exit = refine(c, cond, out, false, fr)
        if (!exit && cond.t.trim() !== 'true') exit = out
      }
      return endLoop(fr, exit, brk, out)
    }
    case 'for': {
      const h = mkR(c, s.h)
      const semis = topSemis(h.b)
      let condEx: Ex | null = null
      let cur: State = st
      if (semis.length >= 2) {
        const initR = { s: h.at, e: h.at + semis[0]! }
        if (/\S/.test(c.nb.slice(initR.s, initR.e))) {
          const r = execSimple(c, initR.s, initR.e, cur, fr)
          if (r) cur = r
        }
        condEx = sub(h, semis[0]! + 1, semis[1]!)
      } else {
        // for-each: `Type v : iterable`
        const fe = /([A-Za-z_]\w*)\s*:\s*([^]*)$/.exec(h.b)
        if (fe) {
          cur.set(fe[1]!, UNKNOWN)
          scanExpr(c, sub(h, h.b.length - fe[2]!.length, h.b.length), cur, fr)
        }
      }
      const cond = condEx && condEx.t.trim() ? condEx : null
      fr.loopReads.push(new Set())
      fr.assigned.push(new Set())
      if (semis.length >= 2) {
        // The update clause (`i++`) reads its variables on every iteration.
        const upd = c.nb.slice(h.at + semis[1]! + 1, h.at + h.b.length)
        for (const name of upd.match(/[A-Za-z_$][\w$]*/g) ?? []) {
          for (const set of fr.loopReads) set.add(name)
        }
      }
      if (cond) {
        applyCondAssignments(c, cond, cur, fr)
        scanExpr(c, cond, cur, fr)
        scanLoopBound(c, cond, cur, fr)
      }
      const bi = cl(cond ? refine(c, cond, cur, true, fr) : cur)
      fr.breaks.push([])
      const bo = bi ? execBlock(c, s.body, bi, fr) : null
      const brk = fr.breaks.pop()!
      let exit: State | null = cur
      if (!cond) exit = null
      return endLoop(fr, exit, brk, bo)
    }
    case 'try': {
      const entry = cl(st)!
      const declBefore = new Set(fr.localDecl.keys())
      if (s.res) {
        const r = mkR(c, s.res)
        let from = 0
        for (const sm of [...topSemis(r.b), r.b.length]) {
          if (/\S/.test(r.b.slice(from, sm))) {
            execSimple(c, r.at + from, r.at + sm, st, fr)
          }
          from = sm + 1
        }
      }
      fr.assigned.push(new Set())
      const out = execBlock(c, s.body, cl(st), fr)
      // An exception can leave the body at any point: whatever it assigned is
      // unknown on entry to the handlers and to `finally`.
      const catchIn = havoc(joinMaps(entry, out), fr.assigned.pop())
      const catchOuts = s.catches.map(ct => {
        const pin = cl(catchIn)!
        const pn = /([A-Za-z_]\w*)\s*$/.exec(mkR(c, ct.p).b)?.[1]
        if (pn) pin.set(pn, NONNULL)
        return execBlock(c, ct.body, pin, fr)
      })
      const after = joinAll([out, ...catchOuts])
      if (s.fin) {
        const fo = execBlock(c, s.fin, cl(joinMaps(after, catchIn)), fr)
        return after ? (fo ?? after) : null
      }
      return after
    }
    case 'switch': {
      const cond = mkR(c, s.c)
      scanExpr(c, cond, st, fr)
      const cv = evalExpr(c, cond, st, fr)
      const segs = s.segs
      fr.breaks.push([])
      const runFrom = (idx: number): State | null => {
        let cur: State | null = cl(st)
        for (let j = idx; j < segs.length && cur; j++) {
          cur = execBlock(c, segs[j]!.stmts, cur, fr)
        }
        return cur
      }
      const hasDefault = segs.some(sg => sg.isDefault)
      let starts: number[]
      let fallsPast = false
      if (cv.consts && !cv.unk && !cv.nul) {
        const set = new Set<number>()
        for (const k of cv.consts) {
          const i = segs.findIndex(sg =>
            sg.labels.some(l => {
              const lv = evalExpr(c, mkR(c, l), new Map(), fr)
              return lv.consts?.length === 1 && lv.consts[0] === k
            })
          )
          if (i >= 0) set.add(i)
          else {
            const di = segs.findIndex(sg => sg.isDefault)
            if (di >= 0) set.add(di)
            else fallsPast = true
          }
        }
        starts = [...set]
      } else {
        starts = segs.map((_, i) => i)
        fallsPast = !hasDefault
      }
      const results = starts.map(runFrom)
      const brk = fr.breaks.pop()!
      return joinAll([...results, ...brk, fallsPast ? cl(st) : null])
    }
  }
}

/**
 * Slots of the container/object an argument expression names: `x[]` (joined
 * element value of an array or collection) and `x.f` (field of an object),
 * keyed by suffix so the callee can re-bind them to its own parameter name.
 */
function slotsOfArg(st: State, a: Ex): Map<string, Val> | undefined {
  const t = a.t.trim()
  if (!/^[A-Za-z_]\w*$/.test(t)) return undefined
  let out: Map<string, Val> | undefined
  for (const [k, v] of st) {
    if (k.startsWith(`${t}[]`) || k.startsWith(`${t}.`)) {
      ;(out ??= new Map()).set(k.slice(t.length), v)
    }
  }
  return out
}

function analyze(
  c: Ctx,
  me: JavaMethodInfo,
  args: Val[],
  callerSt: State | null,
  depth: number,
  slots?: Array<Map<string, Val> | undefined>
): Val {
  if (depth > 12 || c.budget.n <= 0) return UNKNOWN
  const env: State = new Map(c.initFields)
  if (callerSt) {
    for (const n of c.fieldNames) {
      // Instance fields travel only between methods of the declaring class;
      // statics are visible everywhere.
      const owner = c.fieldOwners.get(n)
      if (owner && !owner.isStatic && !owner.classes.has(me.cls)) continue
      const v = callerSt.get(n)
      if (v) env.set(n, { ...v, deref: false })
    }
  }
  me.params.forEach((p, i) => {
    if (!p) return
    env.set(p, { ...(args[i] ?? UNKNOWN), deref: false })
    for (const [suffix, v] of slots?.[i] ?? []) {
      env.set(`${p}${suffix}`, { ...v, deref: false })
    }
  })
  const slotKey = me.params
    .map(p =>
      p
        ? [...env]
            .filter(([k]) => k.startsWith(`${p}[]`) || k.startsWith(`${p}.`))
            .map(([k, v]) => `${k}=${valKey(v)}`)
            .join(',')
        : ''
    )
    .join(';')
  const key = `${callerSt === null ? 'R' : ''}${me.open}|${me.params.map(p => (p ? valKey(env.get(p)!) : '')).join(';')}|${slotKey}|${[
    ...c.fieldNames,
  ]
    .map(n => (env.has(n) ? `${n}=${valKey(env.get(n)!)}` : ''))
    .join(';')}`
  const hit = c.memo.get(key)
  if (hit) return hit
  if (c.active.has(key)) return UNKNOWN
  c.active.add(key)
  let body = c.parsed.get(me.open)
  if (!body) {
    body = parseStmts(c.nb, me.open + 1, me.close)
    c.parsed.set(me.open, body)
  }
  const fr: Frame = {
    me,
    rets: [],
    breaks: [],
    depth,
    root: callerSt === null,
    locals: new Set(),
    localDecl: new Map(),
    params: new Set(),
    killed: new Map(),
    readW: new Set(),
    loopReads: [],
    assigned: [],
  }
  if (fr.root) {
    me.params.forEach((p, i) => {
      if (!p) return
      fr.params.add(p)
      env.set(p, { ...UNKNOWN, w: [-1 - i], wt: false })
    })
  }
  const end = execBlock(c, body, env, fr)
  if (fr.root) {
    const bodyText = c.nb.slice(me.open + 1, me.close)
    for (const [v, at] of fr.localDecl) {
      if (v.startsWith('_')) continue
      const n = bodyText.match(
        new RegExp(`(?<![\\w$.])${esc(v)}(?![\\w$])`, 'g')
      )
      if ((n?.length ?? 0) <= 1) {
        reportQuality(
          c,
          at,
          'CWE-563',
          'Unused Variable',
          `Local variable '${v}' is declared but never used.`,
          `Remove the unused variable '${v}'.`
        )
      }
    }
  }
  if (fr.root) {
    for (const [w, k] of fr.killed) {
      if (fr.readW.has(w) || k.trivial) continue
      if (w < 0) {
        reportQuality(
          c,
          k.at,
          'CWE-563',
          'Unused Parameter Value',
          `The incoming value of parameter '${k.name}' is overwritten before it is used.`,
          'Use the parameter value, or remove the parameter.'
        )
      } else {
        reportQuality(
          c,
          w,
          'CWE-563',
          'Unused Variable',
          `The value assigned to '${k.name}' is overwritten before it is ever used.`,
          'Remove the dead assignment or use the value before reassigning.'
        )
      }
    }
  }
  if (fr.root && end) {
    for (const [v, val] of end) {
      if (
        val.w === undefined ||
        val.wt ||
        v.startsWith('_') ||
        !fr.locals.has(v)
      )
        continue
      for (const id of val.w) {
        if (id < 0 || fr.readW.has(id)) continue
        reportQuality(
          c,
          id,
          'CWE-563',
          'Unused Variable',
          `The value assigned to '${v}' is never used.`,
          `Remove the unused variable '${v}' or use its value.`
        )
      }
    }
  }
  c.active.delete(key)
  const ret = fr.rets.length ? fr.rets.reduce(joinVal) : UNKNOWN
  c.memo.set(key, ret)
  return ret
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

function qualifierBlanked(
  t: string,
  b: string,
  names: string[]
): { t: string; b: string } {
  const alt = ['this', ...names.map(esc)].join('|')
  const re = new RegExp(
    `\\b(?:${alt})\\s*\\.\\s*(?=[A-Za-z_]\\w*\\b(?!\\s*\\())`,
    'g'
  )
  const tc = t.split('')
  const bc = b.split('')
  let m: RegExpExecArray | null
  while ((m = re.exec(b)) !== null) {
    for (let i = m.index; i < m.index + m[0].length; i++) {
      if (tc[i] !== '\n' && tc[i] !== '\r') tc[i] = ' '
      if (bc[i] !== '\n' && bc[i] !== '\r') bc[i] = ' '
    }
  }
  return { t: tc.join(''), b: bc.join('') }
}

function collectFields(c: Ctx): void {
  const { model } = c
  const blank = c.nb
  const hideIn = (arr: string[], s: number, e: number) => {
    for (let i = s; i <= e && i < arr.length; i++) {
      if (arr[i] !== '\n' && arr[i] !== '\r') arr[i] = ' '
    }
  }
  // Class-level text = the class body minus method bodies and nested classes.
  const base = blank.split('')
  for (const me of model.methods) hideIn(base, me.open, me.close)
  const methodBodies = model.methods
    .map(me => blank.slice(me.open, me.close))
    .join('\n')
  const declRe =
    /(?<=^|[;{}])\s*((?:(?:public|private|protected|static|final|volatile|transient)\s+)*)([A-Za-z_][\w.]*(?:<[^;=(){}]*>)?(?:\s*\[\s*\])*)\s+([A-Za-z_]\w*)\s*(?:=([^;]*?))?;/g
  for (const k of model.classes) {
    const arr = base.slice()
    for (const inner of model.classes) {
      if (inner !== k && inner.open > k.open && inner.close < k.close) {
        hideIn(arr, inner.open, inner.close)
      }
    }
    const region = arr.slice(k.open + 1, k.close).join('')
    let m: RegExpExecArray | null
    declRe.lastIndex = 0
    while ((m = declRe.exec(region)) !== null) {
      const name = m[3]!
      if (/^(?:return|throw|new|else|package|import)$/.test(m[2]!)) continue
      c.fieldNames.add(name)
      if (!/\bprivate\b/.test(m[1]!) && !/\bfinal\b/.test(m[1]!)) {
        c.unsafeFields.add(name)
      }
      if (/\bprivate\b/.test(m[1]!)) {
        const nameAt = m[0].indexOf(name, m[0].indexOf(m[2]!) + m[2]!.length)
        const head = c.nb.slice(
          Math.max(
            0,
            Math.max(
              c.nb.lastIndexOf(';', k.open),
              c.nb.lastIndexOf('}', k.open),
              c.nb.lastIndexOf('{', k.open - 1)
            )
          ),
          k.open
        )
        const outer = model.classes
          .filter(o => o.open <= k.open && o.close >= k.close)
          .sort((a, b) => a.open - b.open)[0]!
        c.privateFields.push({
          name,
          index: k.open + 1 + m.index + nameAt,
          open: outer.open,
          close: outer.close,
          classAnnotated: /@\w/.test(head),
        })
      }
      const owner = c.fieldOwners.get(name) ?? {
        classes: new Set<string>(),
        isStatic: false,
      }
      owner.classes.add(k.name)
      owner.isStatic ||= /\bstatic\b/.test(m[1]!)
      c.fieldOwners.set(name, owner)
      const isFinal = /\bfinal\b/.test(m[1]!)
      const rhsLen = m[4]?.length ?? 0
      if (m[4] == null) continue
      const assigned = new RegExp(
        `(?<![\\w.])${esc(name)}\\s*(?:[-+*/%&|^]|<<|>>>?)?=(?!=)|(?<![\\w.])${esc(name)}\\s*(?:\\+\\+|--)|(?:\\+\\+|--)\\s*${esc(name)}\\b`
      ).test(methodBodies)
      if (!isFinal && assigned) continue
      const startAbs = k.open + 1 + m.index + m[0].length - 1 - rhsLen
      const ex: Ex = {
        t: c.nt.slice(startAbs, startAbs + rhsLen),
        b: c.nb.slice(startAbs, startAbs + rhsLen),
        at: startAbs,
      }
      const dummy: Frame = {
        me: { cls: k.name, name: '', params: [], open: 0, close: 0 },
        rets: [],
        breaks: [],
        depth: 0,
        root: false,
        locals: new Set<string>(),
        localDecl: new Map<string, number>(),
        params: new Set<string>(),
        killed: new Map(),
        readW: new Set<number>(),
        loopReads: [],
        assigned: [],
      }
      const v = evalExpr(c, ex, new Map(), dummy)
      // A field initialised to a constant or a fresh object and never
      // reassigned keeps that value: it is never null.
      if (!v.unk && !v.nul && (v.consts || v.nn)) {
        c.initFields.set(name, { ...v, deref: false })
      }
    }
  }
}

/**
 * CWE-563 on members: parameters of private methods that the body never
 * mentions, and private fields mentioned nowhere but their declaration.
 */
function unusedMembers(c: Ctx): void {
  const nb = c.nb
  for (const me of c.model.methods) {
    const boundary = Math.max(
      nb.lastIndexOf(';', me.open),
      nb.lastIndexOf('}', me.open),
      nb.lastIndexOf('{', me.open - 1)
    )
    const sig = nb.slice(boundary + 1, me.open)
    if (!/\bprivate\b/.test(sig) || /@Override/.test(sig)) continue
    if (me.name === me.cls) continue // constructors: a flag arg may only pick the overload
    const body = nb.slice(me.open + 1, me.close)
    for (const p of me.params) {
      if (!p || p.startsWith('_')) continue
      const used = new RegExp(`(?<![\\w$.])${esc(p)}(?![\\w$])`).test(body)
      if (used) continue
      const at = boundary + 1 + sig.lastIndexOf(p)
      reportQuality(
        c,
        at > boundary ? at : me.open,
        'CWE-563',
        'Unused Parameter',
        `Parameter '${p}' of a private method is never used.`,
        'Remove the unused parameter.'
      )
    }
  }
  for (const f of c.privateFields) {
    if (f.name === 'serialVersionUID' || f.classAnnotated) continue
    if (/@\w+[^;{}]*$/.test(nb.slice(Math.max(0, f.index - 80), f.index)))
      continue
    const refs = nb
      .slice(f.open, f.close)
      .match(new RegExp(`(?<![\\w$])${esc(f.name)}(?![\\w$])`, 'g'))
    if ((refs?.length ?? 0) > 1) continue
    reportQuality(
      c,
      f.index,
      'CWE-563',
      'Unused Private Field',
      `Private field '${f.name}' is never used.`,
      'Remove the unused field.'
    )
  }
}

export function findJavaNullIssues(code: string): JavaNullFinding[] {
  if (code.length > 400_000) return []
  const model = buildJavaFlowModel(code)
  if (!model.methods.length) return []
  const q = qualifierBlanked(
    stripComments(code),
    model.blank,
    model.classes.map(k => k.name)
  )
  const c: Ctx = {
    model,
    nt: q.t,
    nb: q.b,
    rs: makeResolver(model),
    methodNames: new Set(model.methods.map(m => m.name)),
    fieldNames: new Set(),
    privateFields: [],
    unsafeFields: new Set(),
    taint: taintInfoOf(q.b),
    overridable: new Set(),
    fieldOwners: new Map(),
    initFields: new Map(),
    findings: new Map(),
    memo: new Map(),
    active: new Set(),
    parsed: new Map(),
    budget: { n: 200_000 },
  }
  try {
    collectFields(c)
    for (const me of model.methods) {
      const boundary = Math.max(
        c.nb.lastIndexOf(';', me.open),
        c.nb.lastIndexOf('}', me.open),
        c.nb.lastIndexOf('{', me.open - 1)
      )
      const sig = c.nb.slice(boundary + 1, me.open)
      if (!/\b(?:private|static)\b/.test(sig)) c.overridable.add(me.name)
    }
    unusedMembers(c)
    for (const me of model.methods) {
      analyze(
        c,
        me,
        me.params.map(() => UNKNOWN),
        null,
        0
      )
    }
  } catch (err) {
    // Analysis is best-effort: never let it break a scan.
    if (process.env.JK_NULLFLOW_DEBUG) console.error('[java-null-flow]', err)
  }
  return [...c.findings.values()]
    .sort((a, b) => a.index - b.index)
    .map(({ index: _i, ...f }) => f)
}
