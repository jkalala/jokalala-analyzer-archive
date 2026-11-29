/**
 * Java value-origin analysis (flow-insensitive, interprocedural, text-based).
 *
 * Answers: "may the variable `v` at this point hold a value that came from an
 * expression matching `isSource`?" — following, across methods AND classes of
 * one analysis unit:
 *   - local assignments and copies          (`a = "x"; b = a;`)
 *   - method parameters → every call site    (`sink(data)` ← `caller: data = "x"`)
 *   - callee return values                   (`data = (new B()).source()`)
 *   - fields written by other methods        (`dataBad = data; sink();`)
 *
 * This is the Java counterpart of the JS/TS `paramReachesSink` summaries. It
 * deliberately uses NO naming conventions (no `bad*` / `good*` / `*Sink`): a
 * method is whatever the parser says it is, so it works the same on real code
 * as on Juliet. Not handled (documented gaps): values smuggled through
 * containers/arrays/wrapper objects, reflection, lambdas, and ambiguous
 * virtual dispatch with several candidate implementations.
 */

/** Blank comments and string/char literal *contents* (length-preserving). */
export function blankNonCode(src: string): string {
  let out = ''
  let i = 0
  while (i < src.length) {
    const c = src[i]
    if (c === '/' && src[i + 1] === '/') {
      while (i < src.length && src[i] !== '\n') {
        out += ' '
        i++
      }
      continue
    }
    if (c === '/' && src[i + 1] === '*') {
      out += '  '
      i += 2
      while (i < src.length && !(src[i] === '*' && src[i + 1] === '/')) {
        out += src[i] === '\n' ? '\n' : ' '
        i++
      }
      out += '  '
      i += 2
      continue
    }
    if (c === '"' || c === "'") {
      const quote = c
      out += ' '
      i++
      while (i < src.length && src[i] !== quote) {
        if (src[i] === '\\') {
          out += '  '
          i += 2
          continue
        }
        out += src[i] === '\n' ? '\n' : ' '
        i++
      }
      out += ' '
      i++
      continue
    }
    out += c
    i++
  }
  return out.length === src.length ? out : out.slice(0, src.length)
}

interface ClassInfo {
  name: string
  open: number
  close: number
}

export interface JavaMethodInfo {
  cls: string
  name: string
  params: string[]
  /** Index of the method's opening `{` and matching `}` in the source. */
  open: number
  close: number
}

interface CallSite {
  caller: JavaMethodInfo
  args: string[]
}

export interface JavaFlowModel {
  code: string
  blank: string
  classes: ClassInfo[]
  methods: JavaMethodInfo[]
}

const NOT_METHOD_NAMES = new Set([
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
  'super',
  'this',
])
const NOT_TYPE_TOKENS = new Set([
  'new',
  'return',
  'else',
  'throw',
  'case',
  'do',
])
const NOT_VARS = new Set(['null', 'true', 'false', 'this', 'super'])

export function matchBrace(blank: string, openIdx: number): number {
  let depth = 0
  for (let i = openIdx; i < blank.length; i++) {
    const c = blank[i]
    if (c === '{') depth++
    else if (c === '}') {
      depth--
      if (depth === 0) return i
    }
  }
  return -1
}

/**
 * Indices of top-level commas in `structure` (ignores commas inside (), [], {}
 * and generic `<...>` after a type name, e.g. `Map<String, String> m`).
 */
function topLevelCommas(structure: string): number[] {
  const out: number[] = []
  let depth = 0
  let angle = 0
  // A comma inside a string or char literal is not an argument separator
  // (`"a,b".replace(",", "=?,")` has two arguments, not four). Blanked text has no
  // literal contents left, so tracking quotes is harmless there.
  let quote: string | null = null
  for (let i = 0; i < structure.length; i++) {
    const c = structure[i]!
    if (quote) {
      if (c === '\\') i++
      else if (c === quote) quote = null
      continue
    }
    if (c === '"' || c === "'") {
      quote = c
      continue
    }
    if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') depth--
    else if (c === '<') {
      // A generic opener follows a Capitalised type identifier: `Map<`, `List<`.
      const prior = /([A-Za-z_]\w*)$/.exec(structure.slice(0, i))?.[1]
      if (prior && /^[A-Z]/.test(prior)) angle++
    } else if (c === '>' && angle > 0) angle--
    else if (c === ',' && depth === 0 && angle === 0) out.push(i)
  }
  return out
}

/** Split `s` on top-level commas (structure and text are the same string). */
export function splitTopLevel(s: string): string[] {
  const parts: string[] = []
  let start = 0
  for (const i of topLevelCommas(s)) {
    parts.push(s.slice(start, i))
    start = i + 1
  }
  if (s.slice(start).trim() || parts.length) parts.push(s.slice(start))
  return parts.map(x => x.trim())
}

/** Arguments of the call whose `(` is at `openParenIdx` (original text). */
export function extractJavaCallArgs(
  model: JavaFlowModel,
  openParenIdx: number
): string[] {
  const { blank, code } = model
  let depth = 0
  for (let i = openParenIdx; i < blank.length; i++) {
    if (blank[i] === '(') depth++
    else if (blank[i] === ')') {
      depth--
      if (depth === 0) {
        const inner = code.slice(openParenIdx + 1, i)
        const blankInner = blank.slice(openParenIdx + 1, i)
        // Split using the blanked text for structure, slice the original.
        const parts: string[] = []
        let start = 0
        for (const k of topLevelCommas(blankInner)) {
          parts.push(inner.slice(start, k).trim())
          start = k + 1
        }
        const last = inner.slice(start).trim()
        if (last || parts.length) parts.push(last)
        return parts
      }
    }
  }
  return []
}

function parseParams(raw: string): string[] {
  if (!raw.trim()) return []
  return splitTopLevel(raw).map(p => {
    const cleaned = p
      .replace(/@\w+(?:\([^)]*\))?\s*/g, '')
      .replace(/\bfinal\s+/g, '')
      .replace(/\[\s*\]/g, '')
      .replace(/\.\.\./g, ' ')
      .trim()
    const m = /([A-Za-z_]\w*)\s*$/.exec(cleaned)
    return m ? m[1]! : ''
  })
}

export function buildJavaFlowModel(code: string): JavaFlowModel {
  const blank = blankNonCode(code)

  const classes: ClassInfo[] = []
  const classRe = /\b(?:class|interface|enum)\s+([A-Za-z_]\w*)\b[^{;]*\{/g
  let m: RegExpExecArray | null
  while ((m = classRe.exec(blank)) !== null) {
    const open = m.index + m[0].length - 1
    const close = matchBrace(blank, open)
    if (close === -1) continue
    classes.push({ name: m[1]!, open, close })
  }

  const innermostClass = (idx: number): string => {
    let best: ClassInfo | null = null
    for (const c of classes) {
      if (idx > c.open && idx < c.close && (!best || c.open > best.open)) {
        best = c
      }
    }
    return best?.name ?? ''
  }

  const methods: JavaMethodInfo[] = []
  const sigRe =
    /\b([A-Za-z_]\w*)\s*\(([^()]*)\)\s*(?:throws\s+[\w.,\s]+?)?\s*\{/g
  let skipUntil = -1
  while ((m = sigRe.exec(blank)) !== null) {
    if (m.index < skipUntil) continue
    const name = m[1]!
    if (NOT_METHOD_NAMES.has(name)) continue
    // Must be preceded by a return-type token (excludes `new Foo() {`,
    // `else if (...) {`, and constructor-less statements).
    const before = blank.slice(Math.max(0, m.index - 80), m.index).trimEnd()
    const prev = /([A-Za-z_][\w]*|[>\]])$/.exec(before)
    if (!prev || NOT_TYPE_TOKENS.has(prev[1]!)) continue
    const open = m.index + m[0].length - 1
    const close = matchBrace(blank, open)
    if (close === -1) continue
    const cls = innermostClass(m.index)
    if (!cls) continue
    methods.push({ cls, name, params: parseParams(m[2]!), open, close })
    skipUntil = close
  }

  return { code, blank, classes, methods }
}

export function javaMethodAtIndex(
  model: JavaFlowModel,
  idx: number
): JavaMethodInfo | null {
  let best: JavaMethodInfo | null = null
  for (const me of model.methods) {
    if (idx > me.open && idx < me.close && (!best || me.open > best.open)) {
      best = me
    }
  }
  return best
}

/**
 * Scope for an expression that sits directly in a class body (a field initializer such as
 * `static final String SQL = "select " + FIELDS + " from t"`), where no method encloses it.
 *
 * Class-level initializers are resolved through `fieldConst`, so a synthetic zero-width
 * "method" is enough to evaluate them. A static/instance initializer BLOCK (`static { ... }`)
 * or a lambda body is nested in braces and runs arbitrary statements, so it is deliberately
 * not treated as class level and stays "unknown".
 */
function classLevelScopeAt(
  model: JavaFlowModel,
  idx: number
): JavaMethodInfo | null {
  let best: ClassInfo | null = null
  for (const c of model.classes) {
    if (idx > c.open && idx < c.close && (!best || c.open > best.open)) best = c
  }
  if (!best) return null
  let depth = 0
  for (let i = best.open + 1; i < idx; i++) {
    const ch = model.blank[i]
    if (ch === '{') depth++
    else if (ch === '}') depth--
  }
  if (depth !== 0) return null
  return {
    cls: best.name,
    name: '<class-init>',
    params: [],
    open: idx,
    close: idx,
  }
}

/** Original-text expression starting at `start` up to the next top-level `;`. */
function exprUntilSemicolon(
  model: JavaFlowModel,
  start: number,
  limit: number
): string {
  let depth = 0
  let end = start
  for (; end < limit; end++) {
    const c = model.blank[end]
    if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') depth--
    else if (c === ';' && depth <= 0) break
  }
  return model.code.slice(start, end).trim()
}

/** RHS expressions (original text) of every `v = ...;` inside `[from, to)`. */
function assignmentsIn(
  model: JavaFlowModel,
  v: string,
  from: number,
  to: number
): string[] {
  const out: string[] = []
  const region = model.blank.slice(from, to)
  // `v = x`, `v[i] = x` (array element), `v.f = x` (field of object v). The
  // model is element/field-insensitive: a write to any part taints the whole.
  // NB: no trailing `\s*` — in the blanked text a string literal is all
  // spaces, so it would swallow the entire literal RHS.
  // Compound assignments (`v += x`, `v |= x`, `v <<= n`) are writes too: the
  // operand `x` flows into v. Treating them as non-writes would let
  // `String s = "safe"; s += request.getParameter(..)` look constant.
  const re = new RegExp(
    `(?<![\\w.])${v}(?:\\s*\\[[^\\]]*\\]|\\s*\\.\\s*[A-Za-z_]\\w*)?\\s*(?:[-+*/%&|^]|<<|>>>?)?=(?!=)`,
    'g'
  )
  let m: RegExpExecArray | null
  while ((m = re.exec(region)) !== null) {
    out.push(exprUntilSemicolon(model, from + m.index + m[0].length, to))
  }
  // Collection writes: the stored value is the last argument.
  const wre = new RegExp(
    `(?<![\\w.])${v}\\s*\\.\\s*(?:add|addElement|addFirst|addLast|put|set|push|offer|offerFirst|offerLast)\\s*\\(`,
    'g'
  )
  while ((m = wre.exec(region)) !== null) {
    const args = extractJavaCallArgs(model, from + m.index + m[0].length - 1)
    const last = args[args.length - 1]
    if (last) out.push(last)
  }
  // Builder writes: `sb.append(x)` / `sb.insert(i, x).append(y)...`. Every
  // appended value flows into the builder, including along a call chain.
  const bre = new RegExp(
    `(?<![\\w.])${v}\\s*\\.\\s*(?:append|insert)\\s*\\(`,
    'g'
  )
  while ((m = bre.exec(region)) !== null) {
    let open = from + m.index + m[0].length - 1
    for (let hops = 0; hops < 64; hops++) {
      const args = extractJavaCallArgs(model, open)
      const last = args[args.length - 1]
      if (last) out.push(last)
      // Find this call's closing paren, then continue along the chain.
      let depth = 0
      let close = -1
      for (let i = open; i < to; i++) {
        const c = model.blank[i]
        if (c === '(') depth++
        else if (c === ')' && --depth === 0) {
          close = i
          break
        }
      }
      if (close < 0) break
      const next = /^\s*\.\s*(?:append|insert)\s*\(/.exec(
        model.blank.slice(close + 1, close + 1 + 40)
      )
      if (!next) break
      open = close + 1 + next[0].length - 1
    }
  }
  return out
}

function returnExprs(model: JavaFlowModel, me: JavaMethodInfo): string[] {
  const out: string[] = []
  const body = model.blank.slice(me.open, me.close)
  const re = /\breturn\b/g
  let m: RegExpExecArray | null
  while ((m = re.exec(body)) !== null) {
    const expr = exprUntilSemicolon(
      model,
      me.open + m.index + m[0].length,
      me.close
    )
    if (expr) out.push(expr)
  }
  return out
}

function declaresLocally(model: JavaFlowModel, me: JavaMethodInfo, v: string) {
  const body = model.blank.slice(me.open, me.close)
  // `Type v = ..` / `Type v;` — but not `return v;` / `throw v;` / `new v`.
  return new RegExp(
    `\\b(?!(?:return|throw|else|case|new)\\b)[A-Za-z_][\\w.]*(?:<[^>;]*>)?(?:\\[\\s*\\])*\\s+${v}\\s*(?:=|;|,|:|\\))`
  ).test(body)
}

export interface OriginQuery {
  /** True when this RHS expression is itself an origin (e.g. a string literal). */
  isSource: (rhs: string) => boolean
  /** True when this RHS neutralises the value (hash/encrypt) — suppresses. */
  isSanitized?: (rhs: string) => boolean
}

const MAX_VISITS = 600

/** Call-site / callee resolution shared by the origin queries. */
export function makeResolver(model: JavaFlowModel) {
  const callSitesOf = (target: JavaMethodInfo): CallSite[] => {
    const sites: CallSite[] = []
    const re = new RegExp(`(?<![\\w])${target.name}\\s*\\(`, 'g')
    for (const caller of model.methods) {
      const body = model.blank.slice(caller.open, caller.close)
      let m: RegExpExecArray | null
      re.lastIndex = 0
      while ((m = re.exec(body)) !== null) {
        const absIdx = caller.open + m.index
        const args = extractJavaCallArgs(model, absIdx + m[0].length - 1)
        if (args.length !== target.params.length) continue
        const before = model.blank.slice(Math.max(0, absIdx - 120), absIdx)
        if (!resolves(caller, before, target)) continue
        sites.push({ caller, args })
      }
    }
    return sites
  }

  /** Does a call to target.name, preceded by `before`, reach `target`? */
  const resolves = (
    caller: JavaMethodInfo,
    before: string,
    target: JavaMethodInfo
  ): boolean => {
    const recv = /\.\s*$/.test(before)
    if (!recv) return caller.cls === target.cls
    const newCls = /new\s+([A-Za-z_]\w*)\s*\([^()]*\)\s*\)?\s*\.\s*$/.exec(
      before
    )?.[1]
    if (newCls) return target.cls === newCls
    const ident = /([A-Za-z_]\w*)\s*\.\s*$/.exec(before)?.[1]
    if (!ident) return false
    if (ident === 'this') return caller.cls === target.cls
    const body = model.code.slice(caller.open, caller.close)
    const impl = new RegExp(
      `\\b[A-Za-z_]\\w*(?:<[^>]*>)?\\s+${ident}\\s*=\\s*new\\s+([A-Za-z_]\\w*)\\s*\\(`
    ).exec(body)?.[1]
    if (impl) return target.cls === impl
    const declType = new RegExp(`\\b([A-Za-z_]\\w*)\\s+${ident}\\b`).exec(
      body
    )?.[1]
    if (declType) return target.cls === declType
    // Unknown receiver: accept only if the target is unambiguous.
    return (
      model.methods.filter(
        x => x.name === target.name && x.params.length === target.params.length
      ).length === 1
    )
  }

  /** Callees that a `recv.name(args)` / `name(args)` RHS expression may invoke. */
  const calleesOf = (me: JavaMethodInfo, expr: string): JavaMethodInfo[] => {
    const e = expr.replace(/^\(\s*[\w.<>\[\]]+\s*\)\s*/, '').trim()
    const m =
      /^(?:\(?\s*new\s+([A-Za-z_]\w*)\s*\([^()]*\)\s*\)?\s*\.\s*|([A-Za-z_]\w*)\s*\.\s*)?([A-Za-z_]\w*)\s*\(/.exec(
        e
      )
    if (!m || !e.endsWith(')')) return []
    const newCls = m[1]
    const recvIdent = m[2]
    const name = m[3]!
    const argc = splitTopLevel(e.slice(m[0].length, -1)).filter(Boolean).length
    const cands = model.methods.filter(
      x => x.name === name && x.params.length === argc
    )
    if (newCls) return cands.filter(x => x.cls === newCls)
    if (recvIdent && recvIdent !== 'this') {
      const body = model.code.slice(me.open, me.close)
      const impl = new RegExp(
        `\\b[A-Za-z_]\\w*(?:<[^>]*>)?\\s+${recvIdent}\\s*=\\s*new\\s+([A-Za-z_]\\w*)\\s*\\(`
      ).exec(body)?.[1]
      if (impl) return cands.filter(x => x.cls === impl)
      return cands.length === 1 ? cands : []
    }
    return cands.filter(x => x.cls === me.cls)
  }

  /** Methods (by `open` index) that can transitively call `target`, incl. itself. */
  const transitiveCallers = (target: JavaMethodInfo): Set<number> => {
    const out = new Set<number>([target.open])
    const queue = [target]
    while (queue.length && out.size < 64) {
      const t = queue.pop()!
      for (const s of callSitesOf(t)) {
        if (!out.has(s.caller.open)) {
          out.add(s.caller.open)
          queue.push(s.caller)
        }
      }
    }
    return out
  }

  return { callSitesOf, calleesOf, transitiveCallers }
}

export function javaVarMayOriginateFrom(
  model: JavaFlowModel,
  atIndex: number,
  varName: string,
  q: OriginQuery,
  maxDepth = 32
): boolean {
  const here = javaMethodAtIndex(model, atIndex)
  const seen = new Set<string>()
  let visits = 0

  const keyOf = (me: JavaMethodInfo, v: string) => `${me.open}:${v}`

  const { callSitesOf, calleesOf, transitiveCallers } = makeResolver(model)

  const evalExpr = (
    me: JavaMethodInfo,
    expr: string,
    depth: number
  ): boolean => {
    if (visits++ > MAX_VISITS || depth > maxDepth) return false
    const e = expr.trim()
    if (q.isSource(e)) return true
    // Cast: `(String) x` — evaluate the operand (never an empty remainder).
    const uncast = e.replace(/^\(\s*[\w.<>\[\]]+\s*\)\s*(?=\S)/, '')
    if (uncast !== e) return evalExpr(me, uncast, depth + 1)
    const ident = /^\(?\s*([A-Za-z_]\w*)\s*\)?$/.exec(e)?.[1]
    if (ident && !NOT_VARS.has(ident)) return visit(me, ident, depth + 1)
    // Array element read: `arr[i]`.
    const arr = /^([A-Za-z_]\w*)\s*\[[^\]]*\]$/.exec(e)?.[1]
    if (arr) return visit(me, arr, depth + 1)
    // Member read: `Cls.field` (static) or `obj.field` (object, field-insensitive).
    const mem = /^([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)$/.exec(e)
    if (mem) {
      if (model.classes.some(c => c.name === mem[1])) {
        return visitClassField(mem[1]!, mem[2]!, depth + 1, me)
      }
      return visit(me, mem[1]!, depth + 1)
    }
    // Collection read: `list.get(i)` / `v.remove(i)` / `stack.pop()` ...
    const coll =
      /^([A-Za-z_]\w*)\s*\.\s*(?:get|remove|elementAt|firstElement|lastElement|getFirst|getLast|pop|poll|peek|element|removeFirst|removeLast)\s*\(/.exec(
        e
      )?.[1]
    if (coll) return visit(me, coll, depth + 1)
    for (const callee of calleesOf(me, e)) {
      for (const r of returnExprs(model, callee)) {
        if (evalExpr(callee, r, depth + 1)) return true
      }
    }
    return false
  }

  const visit = (me: JavaMethodInfo, v: string, depth: number): boolean => {
    const key = keyOf(me, v)
    if (seen.has(key) || depth > maxDepth) return false
    seen.add(key)

    const local = assignmentsIn(model, v, me.open, me.close)
    if (q.isSanitized && local.some(q.isSanitized)) return false
    for (const rhs of local) if (evalExpr(me, rhs, depth)) return true

    const pIdx = me.params.indexOf(v)
    if (pIdx >= 0) {
      for (const site of callSitesOf(me)) {
        if (evalExpr(site.caller, site.args[pIdx]!, depth + 1)) return true
      }
      return false
    }

    // Field: no local declaration → written by other methods of the class,
    // or initialised at class level.
    if (!declaresLocally(model, me, v)) {
      return visitClassField(me.cls, v, depth, me)
    }
    return false
  }

  /**
   * May field `v` of class `clsName` hold an origin value when read in
   * `reader`? Flow-insensitive, but precision-ordered: writers that can
   * transitively call the reader win (they run on its path); only when no
   * writer does (e.g. `init(); use();` from a third method) do all writers in
   * the class count. This stops a sibling path's write from reaching a reader
   * it can never feed (a literal set on one path vs `readLine()` on another).
   */
  const visitClassField = (
    clsName: string,
    v: string,
    depth: number,
    reader?: JavaMethodInfo
  ): boolean => {
    const key = `F:${clsName}:${v}:${reader?.open ?? ''}`
    if (seen.has(key) || depth > maxDepth) return false
    seen.add(key)
    const cls = model.classes.find(c => c.name === clsName)
    if (!cls) return false
    let writers = model.methods.filter(
      other =>
        other.cls === clsName &&
        !declaresLocally(model, other, v) &&
        !other.params.includes(v) &&
        assignmentsIn(model, v, other.open, other.close).length > 0
    )
    if (reader) {
      const reach = transitiveCallers(reader)
      const onPath = writers.filter(w => reach.has(w.open))
      if (onPath.length > 0) writers = onPath
    }
    for (const other of writers) {
      for (const rhs of assignmentsIn(model, v, other.open, other.close)) {
        if (q.isSanitized?.(rhs)) return false
        if (evalExpr(other, rhs, depth + 1)) return true
      }
    }
    // Class-level initialiser (outside any method body).
    let masked = model.blank.slice(cls.open + 1, cls.close)
    for (const other of model.methods) {
      if (other.cls !== clsName) continue
      const a = other.open - (cls.open + 1)
      const b = other.close - (cls.open + 1)
      masked =
        masked.slice(0, Math.max(0, a)) +
        ' '.repeat(Math.max(0, b - a + 1)) +
        masked.slice(b + 1)
    }
    const initRe = new RegExp(`(?<![\\w.])${v}\\s*=(?!=)`)
    const im = initRe.exec(masked)
    if (im) {
      const abs = cls.open + 1 + im.index + im[0].length
      if (q.isSource(exprUntilSemicolon(model, abs, cls.close))) return true
    }
    return false
  }

  if (!here) {
    // Snippet with no recognisable method: scan the whole unit flat.
    return assignmentsIn(model, varName, 0, model.code.length).some(rhs =>
      q.isSource(rhs)
    )
  }
  // A call expression (`getSecret()`), not a variable name: evaluate it as an
  // expression so the callee's return values are traced.
  if (!/^[A-Za-z_]\w*$/.test(varName.trim())) {
    return evalExpr(here, varName, 0)
  }
  return visit(here, varName, 0)
}

/** String/char/number/boolean/null literal. */
export const JAVA_CONST_LITERAL_RE =
  /^(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|-?\d[\d_]*(?:\.\d+)?[lLfFdD]?|0[xX][0-9a-fA-F]+|true|false|null)$/

/** Split an expression on top-level `+` (string concatenation), skipping literals. */
export function javaConcatOperands(expr: string): string[] {
  const parts: string[] = []
  let depth = 0
  let start = 0
  let i = 0
  while (i < expr.length) {
    const c = expr[i]!
    if (c === '"' || c === "'") {
      i++
      while (i < expr.length && expr[i] !== c) {
        if (expr[i] === '\\') i++
        i++
      }
      i++
      continue
    }
    if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') depth--
    else if (
      c === '+' &&
      depth === 0 &&
      expr[i + 1] !== '+' &&
      expr[i - 1] !== '+' &&
      expr[i + 1] !== '='
    ) {
      parts.push(expr.slice(start, i).trim())
      start = i + 1
    }
    i++
  }
  parts.push(expr.slice(start).trim())
  return parts.filter(p => p.length > 0)
}

/** `conn.prepareStatement(sql)` / `conn.prepareCall(sql)`: the SQL is the only injectable part. */
const JDBC_PREPARE_METHODS = new Set(['prepareStatement', 'prepareCall'])

/** JDK containers whose empty construction carries no value. */
const CONTAINER_TYPES = new Set([
  'ArrayList',
  'LinkedList',
  'Vector',
  'Stack',
  'HashMap',
  'LinkedHashMap',
  'TreeMap',
  'Hashtable',
  'HashSet',
  'LinkedHashSet',
  'TreeSet',
  'ArrayDeque',
  'PriorityQueue',
])

/** Reads from an ObjectInputStream / DataInputStream (see `roundTripConst`). */
const SERIAL_READ_METHODS = new Set([
  'readObject',
  'readUnshared',
  'readUTF',
  'readInt',
  'readLong',
  'readBoolean',
  'readDouble',
  'readFloat',
  'readShort',
  'readByte',
  'readChar',
])

/** Side-effect-free, deterministic String/wrapper instance methods. */
const PURE_VALUE_METHODS = new Set([
  'split',
  'trim',
  'strip',
  'toLowerCase',
  'toUpperCase',
  'substring',
  'replace',
  'replaceAll',
  'replaceFirst',
  'concat',
  'toString',
  'charAt',
  'length',
  'intern',
  'getBytes',
  'toCharArray',
  'indexOf',
  'lastIndexOf',
  'startsWith',
  'endsWith',
  'contains',
  'isEmpty',
  'equals',
  'equalsIgnoreCase',
  'hashCode',
  'intValue',
  'longValue',
  'booleanValue',
])

/** Side-effect-free, deterministic static helpers (`Class.method`). */
const PURE_STATIC_CALLS = new Set([
  'String.valueOf',
  'String.format',
  'String.join',
  'Integer.toString',
  'Integer.parseInt',
  'Integer.valueOf',
  'Long.toString',
  'Long.parseLong',
  'Long.valueOf',
  'Boolean.toString',
  'Boolean.parseBoolean',
  'Boolean.valueOf',
  'Double.toString',
  'Double.parseDouble',
  'Double.valueOf',
])

/**
 * Split a whole-expression call `recv.name(args)` / `name(args)` into its
 * receiver (text before the final top-level `.name`, or null when
 * unqualified), method name, and arguments. Null if `e` is not a single call.
 */
function splitMethodCall(
  e: string
): { recv: string | null; name: string; args: string[] } | null {
  if (!e.endsWith(')')) return null
  let depth = 0
  let open = -1
  for (let i = e.length - 1; i >= 0; i--) {
    const c = e[i]!
    if (c === ')') depth++
    else if (c === '(') {
      depth--
      if (depth === 0) {
        open = i
        break
      }
    }
  }
  if (open <= 0) return null
  const head = e.slice(0, open).trimEnd()
  const m = /([A-Za-z_]\w*)$/.exec(head)
  if (!m) return null
  const name = m[1]!
  const before = head.slice(0, head.length - name.length).trimEnd()
  const args = splitTopLevel(e.slice(open + 1, -1)).filter(a => a.length > 0)
  if (before === '') return { recv: null, name, args }
  if (!before.endsWith('.')) return null
  return { recv: before.slice(0, -1).trim(), name, args }
}

/**
 * Arguments of a whole-expression constructor call `new T(a, b)`, or null when
 * `e` is anything else (including `new T(a).m()` and anonymous classes).
 */
function ctorArgs(e: string): string[] | null {
  const m = /^new\s+[A-Za-z_][\w.<>\[\], ?]*?\s*\(/.exec(e)
  if (!m) return null
  const open = m[0].length - 1
  let depth = 0
  for (let i = open; i < e.length; i++) {
    if (e[i] === '"' || e[i] === "'") {
      const q = e[i]
      i++
      while (i < e.length && e[i] !== q) {
        if (e[i] === '\\') i++
        i++
      }
      continue
    }
    if (e[i] === '(') depth++
    else if (e[i] === ')') {
      depth--
      if (depth === 0) {
        if (i !== e.length - 1) return null
        const inner = e.slice(open + 1, i)
        return splitTopLevel(inner).filter(a => a.length > 0)
      }
    }
  }
  return null
}

/** True when `e` is wrapped in one pair of parentheses: `(a + b)`. */
function fullyParenthesised(e: string): boolean {
  if (!e.startsWith('(')) return false
  let depth = 0
  for (let i = 0; i < e.length; i++) {
    if (e[i] === '(') depth++
    else if (e[i] === ')') {
      depth--
      if (depth === 0) return i === e.length - 1
    }
  }
  return false
}

/**
 * Must-analysis (the dual of `javaVarMayOriginateFrom`): is `expr`, evaluated
 * in the method containing `atIndex`, a CONSTANT on every path — built only
 * from literals, constants, and variables whose every reaching definition
 * (locals, call-site arguments, callee returns, fields) is itself constant?
 *
 * Unknown is non-constant: a parameter with no visible caller, an unresolved
 * call, an uninitialised variable, or a field with no visible writer all make
 * the answer false. `null` assignments are ignored (they are dead-code
 * initialisers that can only reach a sink as null, never as injected data).
 * Flow-insensitive: one non-constant definition anywhere on the value's
 * history makes the whole expression non-constant.
 *
 * This replaces the old Juliet `goodG2B*`-by-name suppression with the actual
 * property those methods have: their input is a hard-coded constant.
 */
export function javaExprIsConstant(
  model: JavaFlowModel,
  atIndex: number,
  expr: string,
  maxDepth = 32,
  /**
   * Optional hook for operands that are not literally constant but cannot carry
   * an injection payload (numbers, enum names, trusted configuration). Judged
   * per operand, after concatenation is split.
   */
  isInert?: (expr: string, me: JavaMethodInfo) => boolean
): boolean {
  const here =
    javaMethodAtIndex(model, atIndex) ?? classLevelScopeAt(model, atIndex)
  if (!here) return false
  const { callSitesOf, calleesOf, transitiveCallers } = makeResolver(model)
  const seen = new Set<string>()
  let visits = 0

  const exprConst = (
    me: JavaMethodInfo,
    raw: string,
    depth: number
  ): boolean => {
    if (visits++ > MAX_VISITS || depth > maxDepth) return false
    let e = raw.trim()
    if (!e) return false
    if (JAVA_CONST_LITERAL_RE.test(e)) return true
    while (fullyParenthesised(e)) e = e.slice(1, -1).trim()
    // Cast: `(String) x`.
    const uncast = e.replace(/^\(\s*[\w.<>\[\]]+\s*\)\s*(?=\S)/, '')
    if (uncast !== e) return exprConst(me, uncast, depth + 1)
    // Concatenation: every operand must be constant.
    const ops = javaConcatOperands(e)
    if (ops.length > 1) return ops.every(o => exprConst(me, o, depth + 1))
    if (isInert?.(e, me)) return true

    // Fresh empty container / array / plain object: carries no value of its
    // own — its contents are tracked through the writes assignmentsIn
    // collects (`a[i] = x`, `o.f = x`, `list.add(x)`), so creation is neutral.
    if (/^new\s+[\w.<>?, ]+?\s*\[[^\]]*\](?:\s*\[[^\]]*\])*$/.test(e))
      return true
    const arrInit = /^new\s+[\w.<>?, ]+?\s*\[\s*\]\s*\{([\s\S]*)\}$/.exec(e)
    if (arrInit) {
      return splitTopLevel(arrInit[1]!)
        .filter(a => a.length > 0)
        .every(a => exprConst(me, a, depth + 1))
    }
    // Bare array initialiser `{ 0x00, 0x01 }` (the `new T[]` is implied by the
    // declaration): constant iff every element is.
    const bareInit = /^\{([\s\S]*)\}$/.exec(e)
    if (bareInit) {
      return splitTopLevel(bareInit[1]!)
        .filter(a => a.length > 0)
        .every(a => exprConst(me, a, depth + 1))
    }
    const emptyNew = /^new\s+([A-Za-z_][\w.]*)\s*(?:<[^>]*>)?\s*\(\s*\)$/.exec(
      e
    )
    if (emptyNew) {
      const simple = emptyNew[1]!.split('.').pop()!
      if (CONTAINER_TYPES.has(simple)) return true
      // A class declared in this unit is only a neutral empty object if its
      // constructors/field initialisers cannot introduce a non-constant value.
      if (model.classes.some(c => c.name === simple)) {
        return userClassInitConst(simple, depth + 1)
      }
    }

    // Object construction `new T(a, b)`: a deterministic function of its
    // arguments, so constant iff it HAS arguments and every one is constant.
    // (`new Random()` / `new Date()` take none and are not constants.)
    const ctor = ctorArgs(e)
    if (ctor) {
      const cls = /^new\s+([A-Za-z_][\w.]*)/.exec(e)?.[1]?.split('.').pop()
      // A user-defined class's constructor can read untrusted data itself.
      if (
        cls &&
        model.classes.some(c => c.name === cls) &&
        !userClassInitConst(cls, depth + 1)
      ) {
        return false
      }
      return ctor.length > 0 && ctor.every(a => exprConst(me, a, depth + 1))
    }

    // Deterministic call on constants: `"a||b".split("||")`, `s.trim()`,
    // `String.valueOf(1)`, `Integer.parseInt("7")`.
    const call = splitMethodCall(e)
    if (call) {
      const argsConst = call.args.every(a => exprConst(me, a, depth + 1))
      // JDBC: a statement prepared from constant SQL cannot be injected —
      // later setX(...) calls bind parameters, they never alter the SQL text.
      if (call.recv !== null && JDBC_PREPARE_METHODS.has(call.name)) {
        return call.args.length > 0 && argsConst
      }
      if (call.recv === null) {
        // fall through to user-defined callee resolution below
      } else if (
        /^[A-Z]\w*$/.test(call.recv) &&
        !model.classes.some(c => c.name === call.recv)
      ) {
        if (PURE_STATIC_CALLS.has(`${call.recv}.${call.name}`)) return argsConst
      } else if (PURE_VALUE_METHODS.has(call.name)) {
        return argsConst && exprConst(me, call.recv, depth + 1)
      }
    }

    // Serialization round trip: a value read back from an ObjectInputStream /
    // DataInputStream is constant iff every stream that could have produced
    // those bytes was fed only constants.
    if (
      call &&
      call.recv !== null &&
      call.args.length === 0 &&
      SERIAL_READ_METHODS.has(call.name) &&
      /^[A-Za-z_]\w*$/.test(call.recv)
    ) {
      return roundTripConst(me, call.recv, depth + 1)
    }

    const ident = /^([A-Za-z_]\w*)$/.exec(e)?.[1]
    if (ident) return varConst(me, ident, depth + 1)
    const arr = /^([A-Za-z_]\w*)\s*\[[^\]]*\]$/.exec(e)?.[1]
    if (arr) return varConst(me, arr, depth + 1)
    const mem = /^([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)$/.exec(e)
    if (mem) {
      if (model.classes.some(c => c.name === mem[1])) {
        return fieldConst(mem[1]!, mem[2]!, depth + 1, me)
      }
      // `Integer.MAX_VALUE` / `Statement.RETURN_GENERATED_KEYS`: external constant.
      if (/^[A-Z][A-Z0-9_]*$/.test(mem[2]!)) return true
      return varConst(me, mem[1]!, depth + 1)
    }
    const coll =
      /^([A-Za-z_]\w*)\s*\.\s*(?:get|remove|elementAt|firstElement|lastElement|getFirst|getLast|pop|poll|peek|element|removeFirst|removeLast)\s*\(/.exec(
        e
      )?.[1]
    if (coll) return varConst(me, coll, depth + 1)

    const callees = calleesOf(me, e)
    if (callees.length === 0) return false
    return callees.every(callee => {
      const rets = returnExprs(model, callee)
      return rets.length > 0 && rets.every(r => exprConst(callee, r, depth + 1))
    })
  }

  // ── Serialization round trip ───────────────────────────────────────────
  // writer:  ObjectOutputStream(ByteArrayOutputStream W).writeObject(x)
  //          byte[] b = W.toByteArray();  callee(b)
  // reader:  ObjectInputStream(ByteArrayInputStream(b)).readObject()
  // The read value is constant when every x written to W is constant. Anything
  // the model cannot see (the byte array or a stream passed to other code,
  // a parameter with no visible caller, a non-ByteArray stream) is unknown.

  /** Byte-array expressions that feed an InputStream expression, or null. */
  const inputStreamBytes = (
    me: JavaMethodInfo,
    streamExpr: string,
    depth: number
  ): Array<{ me: JavaMethodInfo; expr: string }> | null => {
    if (depth > maxDepth) return null
    const e = streamExpr.trim()
    const wrapper =
      /^new\s+(?:Buffered|Object|Data)?InputStream\b/.test(e) ||
      /^new\s+ByteArrayInputStream\b/.test(e)
    if (wrapper) {
      const args = ctorArgs(e)
      if (!args || args.length < 1) return null
      if (/^new\s+ByteArrayInputStream\b/.test(e)) {
        return [{ me, expr: args[0]! }]
      }
      return inputStreamBytes(me, args[0]!, depth + 1)
    }
    if (!/^[A-Za-z_]\w*$/.test(e)) return null
    const defs = assignmentsIn(model, e, me.open, me.close).filter(
      r => r !== 'null'
    )
    if (defs.length === 0) return null
    const out: Array<{ me: JavaMethodInfo; expr: string }> = []
    for (const d of defs) {
      const sub = inputStreamBytes(me, d, depth + 1)
      if (!sub) return null
      out.push(...sub)
    }
    return out
  }

  /** ByteArrayOutputStream variables whose toByteArray() yields `bytesExpr`. */
  const byteArrayWriters = (
    me: JavaMethodInfo,
    bytesExpr: string,
    depth: number
  ): Array<{ m: JavaMethodInfo; writer: string }> | null => {
    if (depth > maxDepth) return null
    const e = bytesExpr.trim()
    const toBytes = splitMethodCall(e)
    if (
      toBytes &&
      toBytes.recv !== null &&
      toBytes.name === 'toByteArray' &&
      toBytes.args.length === 0 &&
      /^[A-Za-z_]\w*$/.test(toBytes.recv)
    ) {
      return [{ m: me, writer: toBytes.recv }]
    }
    if (!/^[A-Za-z_]\w*$/.test(e)) return null
    const out: Array<{ m: JavaMethodInfo; writer: string }> = []
    const defs = assignmentsIn(model, e, me.open, me.close).filter(
      r => r !== 'null'
    )
    for (const d of defs) {
      const sub = byteArrayWriters(me, d, depth + 1)
      if (!sub) return null
      out.push(...sub)
    }
    const pIdx = me.params.indexOf(e)
    if (pIdx >= 0) {
      const sites = callSitesOf(me)
      if (sites.length === 0) return null // entry point: caller unknown
      for (const s of sites) {
        const sub = byteArrayWriters(s.caller, s.args[pIdx]!, depth + 1)
        if (!sub) return null
        out.push(...sub)
      }
    }
    return out.length > 0 ? out : null
  }

  const OUT_WRAPPER = String.raw`(?:ObjectOutputStream|DataOutputStream|BufferedOutputStream)`

  /** Is every value written through `writer` (a ByteArrayOutputStream) constant? */
  const writerValuesConst = (
    m: JavaMethodInfo,
    writer: string,
    depth: number
  ): boolean => {
    const body = model.blank.slice(m.open, m.close)
    const defs = assignmentsIn(model, writer, m.open, m.close).filter(
      r => r !== 'null'
    )
    if (
      defs.length === 0 ||
      !defs.every(d => /^new\s+ByteArrayOutputStream\b/.test(d))
    ) {
      return false
    }

    // Variables wrapping the writer: `o = new ObjectOutputStream(W)`.
    const wrappers: string[] = []
    const wrapRe = new RegExp(
      String.raw`(?<![\w.])([A-Za-z_]\w*)\s*=\s*new\s+${OUT_WRAPPER}\s*\(\s*${writer}\s*\)`,
      'g'
    )
    for (let w = wrapRe.exec(body); w; w = wrapRe.exec(body)) {
      wrappers.push(w[1]!)
    }

    // The stream or its wrappers handed to other code could be written there.
    const escapes = (name: string): boolean => {
      const passed = new RegExp(String.raw`[(,]\s*${name}\s*[,)]`, 'g')
      for (let p = passed.exec(body); p; p = passed.exec(body)) {
        const before = body.slice(0, p.index + 1)
        if (
          new RegExp(String.raw`new\s+${OUT_WRAPPER}\s*\($`).test(
            before.trimEnd()
          )
        ) {
          continue
        }
        return true
      }
      return new RegExp(String.raw`\breturn\s+${name}\b`).test(body)
    }
    if (escapes(writer) || wrappers.some(escapes)) return false

    const WRITE_METHODS =
      'writeObject|writeUnshared|writeUTF|writeInt|writeLong|writeBoolean|writeDouble|writeFloat|writeShort|writeByte|writeChar|writeChars|writeBytes|write'
    let writes = 0
    for (const recv of [writer, ...wrappers]) {
      const callRe = new RegExp(
        String.raw`(?<![\w.])${recv}\s*\.\s*(${WRITE_METHODS})\s*\(`,
        'g'
      )
      for (let c = callRe.exec(body); c; c = callRe.exec(body)) {
        const open = m.open + c.index + c[0].length - 1
        const args = extractJavaCallArgs(model, open)
        if (args.length === 0) return false
        // write(byte[], off, len): only the data argument carries content.
        const data =
          c[1] === 'write' || c[1] === 'writeBytes' ? args.slice(0, 1) : args
        if (!data.every(a => exprConst(m, a, depth + 1))) return false
        writes++
      }
    }
    return writes > 0
  }

  const roundTripConst = (
    me: JavaMethodInfo,
    reader: string,
    depth: number
  ): boolean => {
    const key = `S:${me.open}:${reader}`
    if (seen.has(key)) return true // cycle: the other paths decide
    seen.add(key)
    const defs = assignmentsIn(model, reader, me.open, me.close).filter(
      r => r !== 'null'
    )
    if (defs.length === 0) return false
    for (const d of defs) {
      if (!/^new\s+(?:Object|Data)InputStream\b/.test(d)) return false
      const args = ctorArgs(d)
      if (!args || args.length !== 1) return false
      const bytes = inputStreamBytes(me, args[0]!, depth + 1)
      if (!bytes) return false
      for (const b of bytes) {
        const writers = byteArrayWriters(b.me, b.expr, depth + 1)
        if (!writers) return false
        for (const w of writers) {
          if (!writerValuesConst(w.m, w.writer, depth + 1)) return false
        }
      }
    }
    return true
  }

  /**
   * Can constructing user class `clsName` ever introduce a non-constant value?
   * Every assignment inside its constructors (any arity) and every class-level
   * field initialiser must itself be constant. Constructor parameters count as
   * unknown (their call sites are `new C(...)`, which are not resolved), so a
   * class that stores constructor arguments is conservatively non-constant.
   */
  const userClassInitConst = (clsName: string, depth: number): boolean => {
    const key = `C:${clsName}`
    if (seen.has(key)) return true
    seen.add(key)
    const cls = model.classes.find(c => c.name === clsName)
    if (!cls) return false
    for (const ctorMethod of model.methods) {
      if (ctorMethod.cls !== clsName || ctorMethod.name !== clsName) continue
      const body = model.blank.slice(ctorMethod.open, ctorMethod.close)
      const asg = /(?<![\w.])([A-Za-z_]\w*)\s*(?:[-+*/%&|^]|<<|>>>?)?=(?!=)/g
      let am: RegExpExecArray | null
      while ((am = asg.exec(body)) !== null) {
        const rhs = exprUntilSemicolon(
          model,
          ctorMethod.open + am.index + am[0].length,
          ctorMethod.close
        )
        if (rhs !== 'null' && !exprConst(ctorMethod, rhs, depth + 1))
          return false
      }
    }
    // Class-level initialisers (outside any method body).
    let masked = model.blank.slice(cls.open + 1, cls.close)
    for (const other of model.methods) {
      if (other.cls !== clsName) continue
      const a = other.open - (cls.open + 1)
      const b = other.close - (cls.open + 1)
      masked =
        masked.slice(0, Math.max(0, a)) +
        ' '.repeat(Math.max(0, b - a + 1)) +
        masked.slice(b + 1)
    }
    const initRe = /(?<![\w.])[A-Za-z_]\w*\s*=(?!=)/g
    let im: RegExpExecArray | null
    while ((im = initRe.exec(masked)) !== null) {
      const abs = cls.open + 1 + im.index + im[0].length
      const init = exprUntilSemicolon(model, abs, cls.close)
      if (init !== 'null' && !exprConst(here, init, depth + 1)) return false
    }
    return true
  }

  const varConst = (me: JavaMethodInfo, v: string, depth: number): boolean => {
    const key = `${me.open}:${v}`
    if (seen.has(key)) return true // cycle: the other paths decide
    seen.add(key)
    const all = assignmentsIn(model, v, me.open, me.close)
    for (const rhs of all) {
      if (rhs === 'null') continue
      if (!exprConst(me, rhs, depth + 1)) return false
    }
    const pIdx = me.params.indexOf(v)
    if (pIdx >= 0) {
      const sites = callSitesOf(me)
      if (sites.length === 0) return false // entry point: caller unknown
      return sites.every(s => exprConst(s.caller, s.args[pIdx]!, depth + 1))
    }
    if (declaresLocally(model, me, v)) return all.length > 0
    return fieldConst(me.cls, v, depth + 1, me)
  }

  const fieldConst = (
    clsName: string,
    v: string,
    depth: number,
    reader?: JavaMethodInfo
  ): boolean => {
    const key = `F:${clsName}:${v}:${reader?.open ?? ''}`
    if (seen.has(key)) return true
    seen.add(key)
    const cls = model.classes.find(c => c.name === clsName)
    if (!cls) return false
    let writers = model.methods.filter(
      other =>
        other.cls === clsName &&
        !declaresLocally(model, other, v) &&
        !other.params.includes(v) &&
        assignmentsIn(model, v, other.open, other.close).length > 0
    )
    if (reader) {
      const reach = transitiveCallers(reader)
      const onPath = writers.filter(w => reach.has(w.open))
      if (onPath.length > 0) writers = onPath
    }
    let defined = writers.length > 0
    for (const other of writers) {
      for (const rhs of assignmentsIn(model, v, other.open, other.close)) {
        if (rhs === 'null') continue
        if (!exprConst(other, rhs, depth + 1)) return false
      }
    }
    // Class-level initialiser (outside any method body).
    let masked = model.blank.slice(cls.open + 1, cls.close)
    for (const other of model.methods) {
      if (other.cls !== clsName) continue
      const a = other.open - (cls.open + 1)
      const b = other.close - (cls.open + 1)
      masked =
        masked.slice(0, Math.max(0, a)) +
        ' '.repeat(Math.max(0, b - a + 1)) +
        masked.slice(b + 1)
    }
    const im = new RegExp(`(?<![\\w.])${v}\\s*=(?!=)`).exec(masked)
    if (im) {
      defined = true
      const abs = cls.open + 1 + im.index + im[0].length
      const init = exprUntilSemicolon(model, abs, cls.close)
      if (init !== 'null' && !exprConst(here, init, depth + 1)) return false
    }
    return defined
  }

  return exprConst(here, expr, 0)
}
