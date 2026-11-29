/**
 * Precise guard recognition for Java sinks.
 *
 * Two idioms are common in real Spring code and were reported as findings:
 *
 *   1. Allowlist guards on a tainted value
 *        String col = ALLOWED.contains(sort) ? sort : "name";
 *        if (!ALLOWED.contains(sort)) throw ...;   // then use `sort`
 *      The value can only be a member of a constant collection or a constant.
 *
 *   2. NIO path-traversal guards
 *        Path target = base.resolve(name).normalize();
 *        if (!target.startsWith(base)) throw ...;  // then read `target`
 *
 * Both are only safe when the check is on THE SAME variable, happens BEFORE the
 * use on every path to it (it dominates the use), and the failing branch really
 * leaves (throws / returns / rebinds to a constant) instead of just logging.
 * A `startsWith` somewhere in a window is not a guard, so none of this looks at
 * windows: it follows the variable through the enclosing method.
 *
 * Everything here answers "is this provably guarded?"; anything it cannot
 * prove is reported as before.
 */

import {
  buildJavaFlowModel,
  JAVA_CONST_LITERAL_RE,
  javaExprIsConstant,
  javaMethodAtIndex,
  matchBrace,
  splitTopLevel,
  type JavaFlowModel,
} from './java-value-flow'

let modelCache: { code: string; model: JavaFlowModel } | null = null
function modelFor(code: string): JavaFlowModel {
  if (modelCache?.code !== code) {
    modelCache = { code, model: buildJavaFlowModel(code) }
  }
  return modelCache.model
}

const IDENT = /^[A-Za-z_]\w*$/

// ---------------------------------------------------------------------------
// Small scanners over the blanked source (strings/comments already masked)
// ---------------------------------------------------------------------------

/** Index of the `)` matching the `(` at `open`, or -1. */
function matchParen(s: string, open: number): number {
  let depth = 0
  for (let i = open; i < s.length; i++) {
    if (s[i] === '(') depth++
    else if (s[i] === ')') {
      depth--
      if (depth === 0) return i
    }
  }
  return -1
}

/** True when `s` is wholly wrapped in one pair of parentheses. */
function wrapped(s: string): boolean {
  return s.startsWith('(') && matchParen(s, 0) === s.length - 1
}

function stripParens(s: string): string {
  let t = s.trim()
  while (wrapped(t)) t = t.slice(1, -1).trim()
  return t
}

/**
 * Split `cond ? a : b` at the top level (outside parens/brackets/strings).
 * Returns null when `expr` is not a single ternary.
 */
export function splitTernary(
  expr: string
): { cond: string; a: string; b: string } | null {
  const e = expr.trim()
  let depth = 0
  let q = -1
  let nested = 0
  for (let i = 0; i < e.length; i++) {
    const c = e[i]!
    if (c === '"' || c === "'") {
      i++
      while (i < e.length && e[i] !== c) {
        if (e[i] === '\\') i++
        i++
      }
      continue
    }
    if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') depth--
    else if (depth === 0 && c === '?') {
      if (q === -1) q = i
      else nested++
    } else if (depth === 0 && c === ':' && q !== -1) {
      if (nested > 0) nested--
      else
        return {
          cond: e.slice(0, q).trim(),
          a: e.slice(q + 1, i).trim(),
          b: e.slice(i + 1).trim(),
        }
    }
  }
  return null
}

// ---------------------------------------------------------------------------
// Constant collections and allowlist conditions
// ---------------------------------------------------------------------------

const CONST_COLLECTION_CALL =
  /^(?:List\.of|Set\.of|Arrays\.asList|Collections\.unmodifiable(?:Set|List)|Stream\.of)\s*\(([\s\S]*)\)$/

function allLiteralArgs(argText: string): boolean {
  const args = splitTopLevel(argText).filter(a => a.trim().length > 0)
  return (
    args.length > 0 && args.every(a => JAVA_CONST_LITERAL_RE.test(a.trim()))
  )
}

/** An inline constant collection: `List.of("a", "b")`, `Arrays.asList(1, 2)`. */
function isInlineConstCollection(text: string): boolean {
  const t = text.trim()
  const m = CONST_COLLECTION_CALL.exec(t)
  if (!m) return false
  const inner = m[1]!.trim()
  // unmodifiableX(Set.of(..)) nests one more collection constructor.
  if (
    /^(?:List|Set)\.of\s*\(|^Arrays\.asList\s*\(|^new\s+\w+<?[^()]*>?\s*\(/.test(
      inner
    )
  ) {
    return isInlineConstCollection(inner) || /^new\s+/.test(inner)
  }
  return allLiteralArgs(inner)
}

/**
 * The original-source text of the LAST capture group of a match made on
 * `model.blank` (the group sits right before the closing `;`, so its offset is
 * known from the match end). `blank` has the same length as the source.
 */
function originalGroup(
  model: JavaFlowModel,
  m: RegExpExecArray,
  group: string
): string {
  const end = m.index + m[0].length - 1 // index of the ';'
  return model.code.slice(end - group.length, end)
}

/**
 * Names of `final` fields / locals initialised with a constant collection.
 * A non-final collection (or one passed in as a parameter) can change, so it
 * is never an allowlist.
 */
function constantCollections(model: JavaFlowModel): Set<string> {
  const out = new Set<string>()
  const re =
    /(?<![\w.$])((?:(?:private|public|protected|static)\s+)*)final\s+(?:(?:private|public|protected|static)\s+)*(?:Set|List|Collection|Iterable)\s*(?:<[^;=()]*>)?\s+([A-Za-z_]\w*)\s*=\s*([^;]+);/g
  for (let m = re.exec(model.blank); m; m = re.exec(model.blank)) {
    const rhs = originalGroup(model, m, m[3]!).trim()
    if (isInlineConstCollection(rhs) || isHashSetOfConst(rhs)) out.add(m[2]!)
  }
  // `static final` written as `final static`, and modifier-free `final` locals
  const re2 =
    /(?<![\w.$])final\s+(?:Set|List|Collection)\s*(?:<[^;=()]*>)?\s+([A-Za-z_]\w*)\s*=\s*([^;]+);/g
  for (let m = re2.exec(model.blank); m; m = re2.exec(model.blank)) {
    const rhs = originalGroup(model, m, m[2]!).trim()
    if (isInlineConstCollection(rhs) || isHashSetOfConst(rhs)) out.add(m[1]!)
  }
  return out
}

/** `new HashSet<>(Arrays.asList("a", "b"))` and friends. */
function isHashSetOfConst(rhs: string): boolean {
  const m =
    /^new\s+(?:Hash|LinkedHash|Tree)Set\s*(?:<[^()]*>)?\s*\(([\s\S]*)\)$/.exec(
      rhs.trim()
    )
  return m ? isInlineConstCollection(m[1]!) : false
}

/**
 * `S.contains(x)` / `!S.contains(x)` where S is a constant collection (a
 * known final field or an inline literal collection). Returns the checked
 * variable and whether the condition is negated.
 */
function allowCondition(
  cond: string,
  sets: Set<string>
): { variable: string; negated: boolean } | null {
  let c = stripParens(cond)
  let negated = false
  if (c.startsWith('!')) {
    negated = true
    c = stripParens(c.slice(1))
  }
  const m = /^([\s\S]+?)\.contains\s*\(\s*([A-Za-z_]\w*)\s*\)$/.exec(c)
  if (!m) return null
  const receiver = m[1]!.trim()
  const isConstReceiver =
    (IDENT.test(receiver) && sets.has(receiver)) ||
    (/^(?:this|[A-Za-z_]\w*)\s*\.\s*[A-Za-z_]\w*$/.test(receiver) &&
      sets.has(receiver.split('.').pop()!)) ||
    isInlineConstCollection(receiver)
  return isConstReceiver ? { variable: m[2]!, negated } : null
}

/** Top-level `&&` conjuncts. */
function conjuncts(cond: string): string[] {
  const out: string[] = []
  let depth = 0
  let start = 0
  for (let i = 0; i < cond.length; i++) {
    const c = cond[i]!
    if (c === '(') depth++
    else if (c === ')') depth--
    else if (depth === 0 && c === '&' && cond[i + 1] === '&') {
      out.push(cond.slice(start, i))
      start = i + 2
      i++
    }
  }
  out.push(cond.slice(start))
  return out.map(s => s.trim())
}

// ---------------------------------------------------------------------------
// Method-level helpers
// ---------------------------------------------------------------------------

interface MethodView {
  /** Original source: expression text is read from here. */
  code: string
  /** Same length as `code`, strings/comments masked: structure only. */
  blank: string
  /** Absolute index of the body's opening `{`. */
  open: number
  close: number
}

function methodAt(code: string, index: number): MethodView | null {
  const model = modelFor(code)
  const m = javaMethodAtIndex(model, index)
  return m ? { code, blank: model.blank, open: m.open, close: m.close } : null
}

function lineStartIndex(code: string, line: number): number {
  let at = 0
  for (let i = 1; i < line; i++) {
    const nl = code.indexOf('\n', at)
    if (nl === -1) break
    at = nl + 1
  }
  return at
}

interface IfStatement {
  /** Absolute index of the `if` keyword. */
  at: number
  cond: string
  /** Absolute span of the controlled statement(s), braces excluded. */
  bodyStart: number
  bodyEnd: number
  /** Absolute index just past the whole `if` statement (the `}` / `;`). */
  end: number
}

function ifStatements(view: MethodView): IfStatement[] {
  const out: IfStatement[] = []
  const re = /\bif\s*\(/g
  const body = view.blank.slice(view.open, view.close)
  for (let m = re.exec(body); m; m = re.exec(body)) {
    const open = view.open + m.index + m[0].length - 1
    const close = matchParen(view.blank, open)
    if (close === -1 || close > view.close) continue
    const cond = view.code.slice(open + 1, close)
    let i = close + 1
    while (i < view.close && /\s/.test(view.blank[i]!)) i++
    let bodyStart: number
    let bodyEnd: number
    let end: number
    if (view.blank[i] === '{') {
      const bc = matchBrace(view.blank, i)
      if (bc === -1) continue
      bodyStart = i + 1
      bodyEnd = bc
      end = bc + 1
    } else {
      const semi = view.blank.indexOf(';', i)
      if (semi === -1) continue
      bodyStart = i
      bodyEnd = semi + 1
      end = semi + 1
    }
    out.push({ at: view.open + m.index, cond, bodyStart, bodyEnd, end })
  }
  return out
}

/** Innermost `{ }` block that contains `index`, as absolute indices. */
function enclosingBlockEnd(view: MethodView, index: number): number {
  let best = view.close
  let bestOpen = view.open
  for (let i = view.open; i < index; i++) {
    if (view.blank[i] === '{') {
      const c = matchBrace(view.blank, i)
      if (c > index && i >= bestOpen) {
        best = c
        bestOpen = i
      }
    }
  }
  return best
}

const LEAVES =
  /(?:^|[;{}]\s*)(?:throw\b[^;]*|return\b[^;]*|continue|break\b[^;]*);\s*$/

/** Does a guard's failing branch leave, or rebind `variable` to a constant? */
function leavesOrRebinds(
  view: MethodView,
  guard: IfStatement,
  variable: string,
  code: string
): boolean {
  const text = view.code.slice(guard.bodyStart, guard.bodyEnd).trim()
  if (LEAVES.test(text) || /^(?:throw|return|continue|break)\b/.test(text)) {
    return true
  }
  const rebind = new RegExp(
    String.raw`(?<![\w.$])${variable}\s*=\s*([^;]+);\s*$`
  ).exec(text)
  if (rebind) {
    const model = modelFor(code)
    const rhs = rebind[1]!.trim()
    return (
      JAVA_CONST_LITERAL_RE.test(rhs) ||
      javaExprIsConstant(model, guard.bodyStart, rhs)
    )
  }
  return false
}

const reassigns = (variable: string) =>
  new RegExp(
    String.raw`(?<![\w.$])${variable}\s*(?:[-+*/%&|^]|<<|>>>?)?=(?!=)|(?:\+\+|--)\s*${variable}\b|\b${variable}\s*(?:\+\+|--)`
  )

// ---------------------------------------------------------------------------
// (1) Allowlist guards
// ---------------------------------------------------------------------------

function ternaryIsAllowlistSafe(
  expr: string,
  sets: Set<string>,
  code: string,
  at: number
): boolean {
  const t = splitTernary(stripParens(expr))
  if (!t) return false
  const cond = allowCondition(t.cond, sets)
  if (!cond) return false
  const whenMember = cond.negated ? t.b : t.a
  const whenNot = cond.negated ? t.a : t.b
  const model = modelFor(code)
  const isConst = (e: string) =>
    JAVA_CONST_LITERAL_RE.test(e.trim()) ||
    javaExprIsConstant(model, at, e.trim())
  // A member of the allowlist stays itself; everything else is a constant.
  return (
    (whenMember.trim() === cond.variable || isConst(whenMember)) &&
    isConst(whenNot)
  )
}

/**
 * Is `variable`, used at `useIndex`, provably a member of a constant
 * allowlist (or a constant)? Proof is by either
 *   - every assignment to it before the use being an allowlist ternary or a
 *     constant, or
 *   - a dominating `if (!ALLOWED.contains(v)) <leave or rebind>` guard, or
 *   - the use sitting inside `if (ALLOWED.contains(v)) { ... }`,
 * with no reassignment between the guard and the use.
 */
export function isJavaAllowlistSanitized(
  code: string,
  useIndex: number,
  variable: string
): boolean {
  if (!IDENT.test(variable)) return false
  const view = methodAt(code, useIndex)
  if (!view) return false
  const model = modelFor(code)
  const sets = constantCollections(model)
  if (
    sets.size === 0 &&
    !/\b(?:List|Set)\.of\s*\(|Arrays\.asList\s*\(/.test(
      view.blank.slice(view.open, view.close)
    )
  ) {
    return false
  }

  // (a) every assignment before the use is safe
  const asg = new RegExp(
    String.raw`(?<![\w.$])${variable}\s*(?:[-+*/%&|^]|<<|>>>?)?=(?!=)\s*([^;]+);`,
    'g'
  )
  const assigns: Array<{ at: number; rhs: string; compound: boolean }> = []
  const body = view.blank.slice(view.open, view.close)
  for (let m = asg.exec(body); m; m = asg.exec(body)) {
    const compound = !/^\s*=/.test(m[0].slice(variable.length))
    const end = view.open + m.index + m[0].length - 1
    assigns.push({
      at: view.open + m.index,
      rhs: view.code.slice(end - m[1]!.length, end),
      compound,
    })
  }
  const before = assigns.filter(a => a.at < useIndex)
  if (
    before.length > 0 &&
    assigns.every(a => a.at >= useIndex || !a.compound) &&
    before.every(
      a =>
        ternaryIsAllowlistSafe(a.rhs, sets, code, a.at) ||
        JAVA_CONST_LITERAL_RE.test(a.rhs.trim()) ||
        javaExprIsConstant(model, a.at, a.rhs.trim())
    )
  ) {
    return true
  }

  // (b)/(c) if-guards on the variable itself
  for (const guard of ifStatements(view)) {
    const conj = conjuncts(guard.cond)
    for (const c of conj) {
      const ac = allowCondition(c, sets)
      if (!ac || ac.variable !== variable) continue

      // Positive guard around the use: if (S.contains(v)) { ... use ... }
      if (
        !ac.negated &&
        useIndex >= guard.bodyStart &&
        useIndex < guard.bodyEnd
      ) {
        const between = view.blank.slice(guard.bodyStart, useIndex)
        if (!reassigns(variable).test(between)) return true
      }

      // Negative guard that leaves: if (!S.contains(v)) throw ...; then use v
      if (
        ac.negated &&
        conj.length === 1 &&
        guard.end <= useIndex &&
        enclosingBlockEnd(view, guard.at) > useIndex &&
        leavesOrRebinds(view, guard, variable, code)
      ) {
        const between = view.blank.slice(guard.end, useIndex)
        if (!reassigns(variable).test(between)) return true
      }
    }
  }
  return false
}

// ---------------------------------------------------------------------------
// (2) NIO path-traversal guards
// ---------------------------------------------------------------------------

/** A path that has been canonicalised, so `..` cannot hide in it. */
const CANONICAL_RHS =
  /\.\s*normalize\s*\(\s*\)\s*$|\.\s*toRealPath\s*\([^)]*\)\s*$|\.\s*getCanonicalFile\s*\(\s*\)\s*$|\.\s*getCanonicalPath\s*\(\s*\)\s*$/

/**
 * Is the path variable used at \`useIndex\` canonicalised and then checked with
 * \`p.startsWith(base)\` (a Path comparison, not a String prefix) by a guard
 * that dominates the use and leaves on failure?
 */
function pathVariableGuarded(
  code: string,
  view: MethodView,
  variable: string,
  useIndex: number,
  declEnd: number
): boolean {
  const body = view.blank.slice(view.open, view.close)

  // Every definition must be canonical: startsWith on `base/../x` is true.
  const asg = new RegExp(
    String.raw`(?<![\w.$])${variable}\s*=(?!=)\s*([^;]+);`,
    'g'
  )
  let defs = 0
  for (let m = asg.exec(body); m; m = asg.exec(body)) {
    defs++
    const end = view.open + m.index + m[0].length - 1
    const rhs = view.code.slice(end - m[1]!.length, end)
    if (!CANONICAL_RHS.test(rhs.trim())) return false
  }
  if (defs === 0) return false

  const startsWith = new RegExp(
    String.raw`^!?\s*\(?\s*${variable}(?:\s*\.\s*toPath\s*\(\s*\))?\s*\.\s*startsWith\s*\(\s*([^)]+?)\s*\)\s*\)?$`
  )
  for (const guard of ifStatements(view)) {
    const cond = stripParens(guard.cond)
    const negated = cond.startsWith('!')
    const m = startsWith.exec(cond.replace(/\s+/g, ' ').trim())
    if (!m) continue
    // The base must be a path, never a string literal prefix.
    if (/^["']/.test(m[1]!)) continue

    if (!negated && useIndex >= guard.bodyStart && useIndex < guard.bodyEnd) {
      if (
        !reassigns(variable).test(view.blank.slice(guard.bodyStart, useIndex))
      ) {
        return true
      }
    }
    if (
      negated &&
      guard.at >= declEnd &&
      guard.end <= useIndex &&
      enclosingBlockEnd(view, guard.at) > useIndex &&
      leavesOrRebinds(view, guard, variable, code)
    ) {
      if (!reassigns(variable).test(view.blank.slice(guard.end, useIndex))) {
        return true
      }
    }
  }
  return false
}

/**
 * NIO path guard for the statement on \`line\`: every \`Path\` / \`File\` variable
 * it uses must be canonicalised (normalize / toRealPath / getCanonicalFile) and
 * checked with \`startsWith(base)\` on a dominating guard that leaves on failure.
 * If the line is the declaration of such a variable, the guard must precede its
 * first later use.
 */
export function isJavaNioPathGuarded(code: string, line: number): boolean {
  const startIdx = lineStartIndex(code, line)
  const view = methodAt(code, startIdx)
  if (!view) return false
  const lineEnd = view.blank.indexOf(';', startIdx)
  const statement = view.blank.slice(
    startIdx,
    lineEnd === -1 ? undefined : lineEnd
  )

  const declared = new Set(
    [
      ...view.blank
        .slice(view.open - 400, view.close)
        .matchAll(/\b(?:Path|File)\s+([A-Za-z_]\w*)\b/g),
    ].map(m => m[1]!)
  )
  const used = [...declared].filter(v =>
    new RegExp(String.raw`(?<![\w.$])${v}\b`).test(statement)
  )
  if (used.length === 0) return false

  for (const variable of used) {
    const declMatch = new RegExp(
      String.raw`(?:Path|File)\s+${variable}\s*=[^;]*;`
    ).exec(view.blank.slice(startIdx))
    const isDeclLine =
      declMatch !== null &&
      startIdx + declMatch.index < startIdx + statement.length + 2
    let useIndex = startIdx
    let declEnd = view.open
    if (isDeclLine) {
      declEnd = startIdx + declMatch!.index + declMatch![0].length
      // First later use that is not itself part of a guard condition.
      const guardConds = ifStatements(view).map(g => [g.at, g.bodyStart])
      const useRe = new RegExp(String.raw`(?<![\w.$])${variable}\b`, 'g')
      useRe.lastIndex = declEnd
      let found = -1
      for (let m = useRe.exec(view.blank); m; m = useRe.exec(view.blank)) {
        if (m.index >= view.close) break
        if (guardConds.some(([a, b]) => m!.index >= a! && m!.index < b!))
          continue
        found = m.index
        break
      }
      if (found === -1) return false
      useIndex = found
    }
    if (!pathVariableGuarded(code, view, variable, useIndex, declEnd))
      return false
  }
  return true
}

/** Exposed for the SQL/SSRF/SpEL detectors: is `text` an allowlist ternary? */
export function isAllowlistTernary(
  code: string,
  at: number,
  text: string
): boolean {
  return ternaryIsAllowlistSafe(
    text,
    constantCollections(modelFor(code)),
    code,
    at
  )
}
