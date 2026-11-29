/**
 * Semgrep-lite metavariable-comparison helpers (P5k).
 *
 * Restricted numeric comparisons on named captures — no arbitrary eval.
 * Supports: $VAR OP number| $VAR, chained with `and` / `or`.
 * Ops: == != < <= > >=. Optional strip/base for the primary metavar.
 */

import { normalizeMetavarName } from './metavariable-pattern'

export type ComparisonOp = '==' | '!=' | '<' | '<=' | '>' | '>='

export type ComparisonOperand =
  | { kind: 'metavar'; name: string }
  | { kind: 'number'; value: number }

export type ComparisonExpr =
  | {
      kind: 'cmp'
      left: ComparisonOperand
      op: ComparisonOp
      right: ComparisonOperand
    }
  | { kind: 'and'; left: ComparisonExpr; right: ComparisonExpr }
  | { kind: 'or'; left: ComparisonExpr; right: ComparisonExpr }

export interface MetavariableComparisonConstraint {
  /** Primary metavar (strip/base apply to this capture). */
  metavariable: string
  expression: ComparisonExpr
  strip?: boolean
  /** Integer radix 2–36 when parsing the primary metavar capture. */
  base?: number
}

type Token =
  | { t: 'metavar'; name: string }
  | { t: 'number'; value: number }
  | { t: 'op'; op: ComparisonOp }
  | { t: 'and' }
  | { t: 'or' }

const OP_RE = /^(==|!=|<=|>=|<|>)/
const META_RE = /^\$([A-Z_][A-Z0-9_]*)/
const NUM_RE =
  /^(0[xX][0-9a-fA-F]+|0[oO][0-7]+|0[bB][01]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/
const AND_OR_RE = /^(and|or)\b/i

function parseNumberLiteral(raw: string): number {
  if (/^0[xX]/.test(raw)) return parseInt(raw.slice(2), 16)
  if (/^0[oO]/.test(raw)) return parseInt(raw.slice(2), 8)
  if (/^0[bB]/.test(raw)) return parseInt(raw.slice(2), 2)
  const n = Number(raw)
  if (!Number.isFinite(n)) {
    throw new Error(`Invalid number literal: ${raw}`)
  }
  return n
}

function tokenize(comparison: string): Token[] {
  const tokens: Token[] = []
  let i = 0
  const s = comparison.trim()
  while (i < s.length) {
    while (i < s.length && /\s/.test(s[i])) i++
    if (i >= s.length) break

    const rest = s.slice(i)
    const andOr = AND_OR_RE.exec(rest)
    if (andOr) {
      tokens.push({ t: andOr[1].toLowerCase() === 'and' ? 'and' : 'or' })
      i += andOr[0].length
      continue
    }
    const op = OP_RE.exec(rest)
    if (op) {
      tokens.push({ t: 'op', op: op[1] as ComparisonOp })
      i += op[0].length
      continue
    }
    const meta = META_RE.exec(rest)
    if (meta) {
      tokens.push({ t: 'metavar', name: meta[1] })
      i += meta[0].length
      continue
    }
    const num = NUM_RE.exec(rest)
    if (num) {
      tokens.push({ t: 'number', value: parseNumberLiteral(num[1]) })
      i += num[0].length
      continue
    }
    throw new Error(
      `Unsupported metavariable-comparison token near: ${rest.slice(0, 24)}`
    )
  }
  return tokens
}

function parseOperand(tok: Token | undefined): ComparisonOperand {
  if (!tok) throw new Error('Expected operand in comparison')
  if (tok.t === 'metavar') return { kind: 'metavar', name: tok.name }
  if (tok.t === 'number') return { kind: 'number', value: tok.value }
  throw new Error('Expected metavar or number operand')
}

function parseComparisonAtom(
  tokens: Token[],
  i: number
): {
  expr: ComparisonExpr
  next: number
} {
  const left = parseOperand(tokens[i])
  const opTok = tokens[i + 1]
  if (!opTok || opTok.t !== 'op') {
    throw new Error('Expected comparison operator')
  }
  const right = parseOperand(tokens[i + 2])
  return {
    expr: { kind: 'cmp', left, op: opTok.op, right },
    next: i + 3,
  }
}

/**
 * Parse a Semgrep-like comparison string into a safe AST.
 * Example: `$BITS < 2048 and $BITS > 0`
 */
export function parseComparisonExpression(comparison: string): ComparisonExpr {
  const tokens = tokenize(comparison)
  if (!tokens.length) {
    throw new Error('comparison expression is empty')
  }
  let { expr, next } = parseComparisonAtom(tokens, 0)
  while (next < tokens.length) {
    const conj = tokens[next]
    if (conj.t !== 'and' && conj.t !== 'or') {
      throw new Error('Expected and/or between comparisons')
    }
    const rhs = parseComparisonAtom(tokens, next + 1)
    expr = { kind: conj.t, left: expr, right: rhs.expr }
    next = rhs.next
  }
  return expr
}

export function parseCaptureNumber(
  raw: string,
  opts?: { strip?: boolean; base?: number }
): number | null {
  let s = String(raw ?? '').trim()
  if (opts?.strip) {
    s = s.replace(/^['"`]/, '').replace(/['"`]$/, '')
  }
  if (!s) return null
  if (opts?.base !== undefined) {
    if (opts.base < 2 || opts.base > 36) return null
    const n = parseInt(s, opts.base)
    return Number.isFinite(n) ? n : null
  }
  try {
    return parseNumberLiteral(s)
  } catch {
    const n = Number(s)
    return Number.isFinite(n) ? n : null
  }
}

function resolveOperand(
  op: ComparisonOperand,
  groups: Record<string, string>,
  primary: string,
  opts: { strip?: boolean; base?: number }
): number | null {
  if (op.kind === 'number') return op.value
  const raw = groups[op.name]
  if (raw === undefined) return null
  const useOpts = op.name === primary ? opts : undefined
  return parseCaptureNumber(raw, useOpts)
}

function evalCmp(a: number, op: ComparisonOp, b: number): boolean {
  switch (op) {
    case '==':
      return a === b
    case '!=':
      return a !== b
    case '<':
      return a < b
    case '<=':
      return a <= b
    case '>':
      return a > b
    case '>=':
      return a >= b
  }
}

function evalExpr(
  expr: ComparisonExpr,
  groups: Record<string, string>,
  primary: string,
  opts: { strip?: boolean; base?: number }
): boolean {
  if (expr.kind === 'and') {
    return (
      evalExpr(expr.left, groups, primary, opts) &&
      evalExpr(expr.right, groups, primary, opts)
    )
  }
  if (expr.kind === 'or') {
    return (
      evalExpr(expr.left, groups, primary, opts) ||
      evalExpr(expr.right, groups, primary, opts)
    )
  }
  // kind === 'cmp'
  const left = resolveOperand(expr.left, groups, primary, opts)
  const right = resolveOperand(expr.right, groups, primary, opts)
  if (left === null || right === null) return false
  return evalCmp(left, expr.op, right)
}

/**
 * True when every comparison constraint passes.
 * Empty constraints → true.
 */
export function passesMetavariableComparisons(
  match: RegExpExecArray | RegExpMatchArray,
  constraints: MetavariableComparisonConstraint[] | undefined
): boolean {
  if (!constraints?.length) return true
  const groups = match.groups
  if (!groups) return false
  for (const c of constraints) {
    const name = normalizeMetavarName(c.metavariable)
    if (groups[name] === undefined) return false
    if (
      !evalExpr(c.expression, groups, name, {
        strip: c.strip,
        base: c.base,
      })
    ) {
      return false
    }
  }
  return true
}

/** Compile pack fields into a runtime constraint (throws on bad comparison). */
export function compileMetavariableComparison(input: {
  metavariable: string
  comparison: string
  strip?: boolean
  base?: number
}): MetavariableComparisonConstraint {
  const metavariable = normalizeMetavarName(input.metavariable)
  if (!metavariable) {
    throw new Error('metavariable-comparison requires a metavariable name')
  }
  if (typeof input.comparison !== 'string' || !input.comparison.trim()) {
    throw new Error('metavariable-comparison requires a comparison string')
  }
  if (input.base !== undefined) {
    if (
      typeof input.base !== 'number' ||
      !Number.isInteger(input.base) ||
      input.base < 2 ||
      input.base > 36
    ) {
      throw new Error('metavariable-comparison base must be an integer 2–36')
    }
  }
  return {
    metavariable,
    expression: parseComparisonExpression(input.comparison),
    strip: input.strip === true ? true : undefined,
    base: input.base,
  }
}
