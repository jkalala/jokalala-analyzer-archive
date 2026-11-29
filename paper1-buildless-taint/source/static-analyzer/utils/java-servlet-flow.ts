/**
 * Flow-sensitive taint analysis for Java servlet entry points.
 *
 * The regex/value-origin checks in java-cwe-checks.ts answer "is this sink
 * built from a concatenation?". They cannot tell a real injection from the
 * safe twin that concatenates too but first forces the value to a constant:
 *
 *     int num = 106;
 *     bar = (7 * 18) + num > 200 ? "This_should_always_happen" : param;   // constant
 *     valuesList.add("safe"); valuesList.add(param); bar = valuesList.get(0); // constant
 *     switch ("ABC".charAt(1)) { case 'A': bar = param; break; case 'B': bar = "bob"; ... }
 *
 * This pass abstractly executes each servlet entry method (doGet/doPost/...),
 * statement by statement, over a small value lattice:
 *   - a bit mask of the sink classes the value is still dangerous for
 *     (a sanitizer clears its class, a literal is 0, a request source is ALL),
 *   - an optional compile-time constant (so conditions, switch selectors and
 *     map keys fold, which is what makes the dead branch dead),
 *   - list / map / array element tracking with literal indexes and keys,
 *   - calls into helper methods of the same file, bound to their real args.
 * Unknown calls propagate the taint of their receiver and arguments.
 *
 * It reports the sinks whose argument is still dangerous, and records which
 * sink lines it proved harmless so the pattern rules (which flag the
 * concatenation line, not the proof) can be gated by it.
 */
import type { JavaCweFinding } from './java-cwe-checks'
import { blankNonCode, matchBrace } from './java-value-flow'

// ---------------------------------------------------------------- masks
const XSS = 1
const SQL = 2
const CMD = 4
const PATH = 8
const LDAP = 16
const XPATH = 32
const TB = 64
const ALL = 127

type Const = string | number | boolean | undefined

interface Val {
  m: number
  c?: Const
  list?: Val[]
  map?: Map<string, Val>
  /** 'writer' | 'session' | 'cookie' | 'file' ... for receiver typing. */
  kind?: string
  secure?: boolean
}

const clean = (): Val => ({ m: 0 })
const mk = (m: number, c?: Const): Val => ({ m, c })

function cloneVal(v: Val, memo: Map<Val, Val>): Val {
  const hit = memo.get(v)
  if (hit) return hit
  const out: Val = { ...v }
  memo.set(v, out)
  if (v.list) out.list = v.list.map(x => cloneVal(x, memo))
  if (v.map) {
    out.map = new Map()
    for (const [k, x] of v.map) out.map.set(k, cloneVal(x, memo))
  }
  return out
}

function flat(v: Val): number {
  let m = v.m
  if (v.list) for (const x of v.list) m |= flat(x)
  if (v.map) for (const x of v.map.values()) m |= flat(x)
  return m
}

function join(a: Val, b: Val): Val {
  const out: Val = { m: a.m | b.m, c: a.c === b.c ? a.c : undefined }
  out.kind = a.kind ?? b.kind
  if (a.kind === 'cookie' || b.kind === 'cookie') {
    out.secure = a.secure === true && b.secure === true
  }
  if (a.list || b.list) {
    const la = a.list ?? []
    const lb = b.list ?? []
    if (la.length === lb.length) out.list = la.map((x, i) => join(x, lb[i]!))
    else out.list = [mk(flat(a) | flat(b))]
  }
  if (a.map || b.map) {
    out.map = new Map()
    for (const src of [a.map, b.map]) {
      if (!src) continue
      for (const [k, x] of src) {
        const prev = out.map.get(k)
        out.map.set(k, prev ? join(prev, x) : x)
      }
    }
  }
  return out
}

class Env {
  vars = new Map<string, Val>()
  clone(): Env {
    const e = new Env()
    const memo = new Map<Val, Val>()
    for (const [k, v] of this.vars) e.vars.set(k, cloneVal(v, memo))
    return e
  }
  static merge(envs: Env[]): Env {
    const out = envs[0]!.clone()
    for (const e of envs.slice(1)) {
      for (const [k, v] of e.vars) {
        const prev = out.vars.get(k)
        out.vars.set(k, prev ? join(prev, v) : v)
      }
    }
    return out
  }
}

// ---------------------------------------------------------------- tokens
type Tok = {
  t: 'id' | 'num' | 'str' | 'chr' | 'op' | 'eof'
  v: string
  pos: number
  end: number
}

const OPS = [
  '>>>=',
  '<<=',
  '>>=',
  '>>>',
  '&&',
  '||',
  '==',
  '!=',
  '<=',
  '>=',
  '++',
  '--',
  '+=',
  '-=',
  '*=',
  '/=',
  '%=',
  '&=',
  '|=',
  '^=',
  '->',
  '::',
  '<<',
  '>>',
]

function tokenize(src: string, base: number): Tok[] {
  const out: Tok[] = []
  let i = 0
  while (i < src.length) {
    const c = src[i]!
    if (/\s/.test(c)) {
      i++
      continue
    }
    const start = i
    if (c === '"' || c === "'") {
      i++
      while (i < src.length && src[i] !== c) {
        if (src[i] === '\\') i++
        i++
      }
      i++
      out.push({
        t: c === '"' ? 'str' : 'chr',
        v: src.slice(start + 1, i - 1),
        pos: base + start,
        end: base + i,
      })
    } else if (/[A-Za-z_$]/.test(c)) {
      while (i < src.length && /[\w$]/.test(src[i]!)) i++
      out.push({
        t: 'id',
        v: src.slice(start, i),
        pos: base + start,
        end: base + i,
      })
    } else if (
      /[0-9]/.test(c) ||
      (c === '.' && /[0-9]/.test(src[i + 1] ?? ''))
    ) {
      while (i < src.length && /[0-9a-zA-Z_.]/.test(src[i]!)) i++
      out.push({
        t: 'num',
        v: src.slice(start, i),
        pos: base + start,
        end: base + i,
      })
    } else {
      const op = OPS.find(o => src.startsWith(o, i)) ?? c
      i += op.length
      out.push({ t: 'op', v: op, pos: base + start, end: base + i })
    }
  }
  out.push({ t: 'eof', v: '', pos: base + src.length, end: base + src.length })
  return out
}

function unescapeJava(s: string): string {
  return s.replace(/\\(u[0-9a-fA-F]{4}|.)/g, (_m, g: string) => {
    if (g.length === 5) return String.fromCharCode(parseInt(g.slice(1), 16))
    return g === 'n' ? '\n' : g === 't' ? '\t' : g
  })
}

// ---------------------------------------------------------------- expr AST
type Node =
  | { k: 'lit'; v: Const; pos: number }
  | { k: 'id'; name: string; pos: number }
  | { k: 'member'; obj: Node; name: string; pos: number }
  | { k: 'call'; recv: Node | null; name: string; args: Node[]; pos: number }
  | { k: 'new'; type: string; args: Node[]; pos: number; init?: Node[] }
  | { k: 'arr'; items: Node[]; pos: number }
  | { k: 'bin'; op: string; l: Node; r: Node; pos: number }
  | { k: 'un'; op: string; e: Node; pos: number }
  | { k: 'cond'; c: Node; a: Node; b: Node; pos: number }
  | { k: 'index'; a: Node; i: Node; pos: number }
  | { k: 'assign'; op: string; target: Node; e: Node; pos: number }
  | { k: 'unknown'; pos: number }

class Parser {
  p = 0
  constructor(
    private toks: Tok[],
    private src: string
  ) {}
  peek(o = 0): Tok {
    return this.toks[Math.min(this.p + o, this.toks.length - 1)]!
  }
  next(): Tok {
    return this.toks[this.p++]!
  }
  isOp(v: string, o = 0): boolean {
    const t = this.peek(o)
    return t.t === 'op' && t.v === v
  }
  eat(v: string): boolean {
    if (this.isOp(v)) {
      this.p++
      return true
    }
    return false
  }

  expr(): Node {
    const left = this.ternary()
    const t = this.peek()
    if (
      t.t === 'op' &&
      ['=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^='].includes(t.v)
    ) {
      this.p++
      return { k: 'assign', op: t.v, target: left, e: this.expr(), pos: t.pos }
    }
    return left
  }

  ternary(): Node {
    const c = this.binary(0)
    if (this.isOp('?')) {
      const pos = this.next().pos
      const a = this.expr()
      this.eat(':')
      const b = this.expr()
      return { k: 'cond', c, a, b, pos }
    }
    return c
  }

  private static LEVELS: string[][] = [
    ['||'],
    ['&&'],
    ['|'],
    ['^'],
    ['&'],
    ['==', '!='],
    ['<', '>', '<=', '>=', 'instanceof'],
    ['<<', '>>', '>>>'],
    ['+', '-'],
    ['*', '/', '%'],
  ]

  binary(level: number): Node {
    if (level >= Parser.LEVELS.length) return this.unary()
    let left = this.binary(level + 1)
    for (;;) {
      const t = this.peek()
      const ops = Parser.LEVELS[level]!
      if (!ops.includes(t.v) || (t.t !== 'op' && t.v !== 'instanceof')) break
      if (t.t === 'id' && t.v !== 'instanceof') break
      this.p++
      if (t.v === 'instanceof') {
        // consume the type (and an optional binding name)
        while (this.peek().t === 'id' || this.isOp('.') || this.isOp('<')) {
          if (this.isOp('<')) this.skipAngles()
          else this.p++
        }
        left = { k: 'lit', v: undefined, pos: t.pos }
        continue
      }
      const right = this.binary(level + 1)
      left = { k: 'bin', op: t.v, l: left, r: right, pos: t.pos }
    }
    return left
  }

  skipAngles(): void {
    let depth = 0
    do {
      if (this.isOp('<')) depth++
      else if (this.isOp('>')) depth--
      else if (this.isOp('>>')) depth -= 2
      else if (this.isOp('>>>')) depth -= 3
      else if (this.peek().t === 'eof') return
      this.p++
    } while (depth > 0)
  }

  /** `( Type )` followed by an operand start: a cast, not a parenthesised expression. */
  private castAhead(): boolean {
    if (!this.isOp('(')) return false
    let i = 1
    if (this.peek(i).t !== 'id') return false
    for (;;) {
      if (this.peek(i).t !== 'id') return false
      i++
      if (this.peek(i).t === 'op' && this.peek(i).v === '.') {
        i++
        continue
      }
      break
    }
    if (this.peek(i).t === 'op' && this.peek(i).v === '<') {
      let depth = 0
      do {
        const t = this.peek(i)
        if (t.t === 'op' && t.v === '<') depth++
        else if (t.t === 'op' && t.v === '>') depth--
        else if (t.t === 'eof') return false
        i++
      } while (depth > 0)
    }
    while (this.isOp('[', i) && this.isOp(']', i + 1)) i += 2
    if (!this.isOp(')', i)) return false
    const n = this.peek(i + 1)
    return (
      n.t === 'id' ||
      n.t === 'str' ||
      n.t === 'num' ||
      n.t === 'chr' ||
      (n.t === 'op' && (n.v === '(' || n.v === '!' || n.v === '~'))
    )
  }

  unary(): Node {
    const t = this.peek()
    if (t.t === 'op' && ['!', '-', '+', '~'].includes(t.v)) {
      this.p++
      return { k: 'un', op: t.v, e: this.unary(), pos: t.pos }
    }
    if (t.t === 'op' && (t.v === '++' || t.v === '--')) {
      this.p++
      return this.unary()
    }
    if (this.castAhead()) {
      while (!this.isOp(')')) this.p++
      this.p++
      return this.unary()
    }
    return this.postfix()
  }

  args(): Node[] {
    const out: Node[] = []
    if (this.eat(')')) return out
    for (;;) {
      out.push(this.expr())
      if (this.eat(',')) continue
      this.eat(')')
      break
    }
    return out
  }

  postfix(): Node {
    let n = this.primary()
    for (;;) {
      const t = this.peek()
      if (t.t === 'op' && t.v === '.') {
        this.p++
        if (this.isOp('<')) this.skipAngles()
        const id = this.next()
        if (this.isOp('(')) {
          this.p++
          n = { k: 'call', recv: n, name: id.v, args: this.args(), pos: id.pos }
        } else n = { k: 'member', obj: n, name: id.v, pos: id.pos }
      } else if (t.t === 'op' && t.v === '[') {
        this.p++
        const i = this.expr()
        this.eat(']')
        n = { k: 'index', a: n, i, pos: t.pos }
      } else if (t.t === 'op' && (t.v === '++' || t.v === '--')) {
        this.p++
      } else break
    }
    return n
  }

  primary(): Node {
    const t = this.next()
    if (t.t === 'num') {
      const raw = t.v.replace(/[lLfFdD]$/, '')
      const v = Number(raw)
      return { k: 'lit', v: Number.isNaN(v) ? undefined : v, pos: t.pos }
    }
    if (t.t === 'str') return { k: 'lit', v: unescapeJava(t.v), pos: t.pos }
    if (t.t === 'chr') return { k: 'lit', v: unescapeJava(t.v), pos: t.pos }
    if (t.t === 'op' && t.v === '(') {
      const e = this.expr()
      this.eat(')')
      return e
    }
    if (t.t === 'op' && t.v === '{') {
      const items: Node[] = []
      while (!this.isOp('}') && this.peek().t !== 'eof') {
        items.push(this.expr())
        if (!this.eat(',')) break
      }
      this.eat('}')
      return { k: 'arr', items, pos: t.pos }
    }
    if (t.t === 'id') {
      if (t.v === 'true' || t.v === 'false') {
        return { k: 'lit', v: t.v === 'true', pos: t.pos }
      }
      if (t.v === 'null') return { k: 'lit', v: undefined, pos: t.pos }
      if (t.v === 'new') return this.newExpr(t.pos)
      if (this.isOp('(')) {
        this.p++
        return {
          k: 'call',
          recv: null,
          name: t.v,
          args: this.args(),
          pos: t.pos,
        }
      }
      return { k: 'id', name: t.v, pos: t.pos }
    }
    return { k: 'unknown', pos: t.pos }
  }

  newExpr(pos: number): Node {
    let type = ''
    while (this.peek().t === 'id' || this.isOp('.')) type += this.next().v
    if (this.isOp('<')) this.skipAngles()
    if (this.isOp('[')) {
      // new T[n] or new T[]{...}
      while (this.isOp('[')) {
        this.p++
        if (!this.isOp(']')) this.expr()
        this.eat(']')
      }
      if (this.isOp('{')) {
        const arr = this.primary()
        if (arr.k === 'arr') return arr
      }
      return { k: 'new', type: type + '[]', args: [], pos }
    }
    let args: Node[] = []
    if (this.eat('(')) args = this.args()
    if (this.isOp('{')) {
      // anonymous class body: skip balanced braces
      let depth = 0
      do {
        if (this.isOp('{')) depth++
        else if (this.isOp('}')) depth--
        else if (this.peek().t === 'eof') break
        this.p++
      } while (depth > 0)
    }
    return { k: 'new', type, args, pos }
  }
}

function parseExpr(src: string, base: number): Node {
  const p = new Parser(tokenize(src, base), src)
  return p.expr()
}

// ---------------------------------------------------------------- statements
type Stmt =
  | { k: 'expr'; e: Node }
  | { k: 'decl'; name: string; type: string; init: Node | null; pos: number }
  | { k: 'if'; c: Node; a: Stmt; b: Stmt | null }
  | { k: 'block'; body: Stmt[] }
  | { k: 'loop'; v: string | null; iter: Node | null; body: Stmt }
  | {
      k: 'switch'
      sel: Node
      cases: Array<{ labels: Node[] | 'default'; body: Stmt[] }>
    }
  | { k: 'try'; res: Stmt[]; body: Stmt; catches: Stmt[]; fin: Stmt | null }
  | { k: 'return'; e: Node | null }
  | { k: 'break' }
  | { k: 'skip' }

interface Src {
  code: string
  blank: string
}

const DECL_RE =
  /^(?:final\s+)?((?:[A-Za-z_$][\w$]*\s*\.\s*)*[A-Za-z_$][\w$]*)\s*(<[^;=(){}]*>)?\s*((?:\[\s*\]\s*)*)\s+([A-Za-z_$][\w$]*)\s*((?:\[\s*\]\s*)*)\s*(=|$)/
const NOT_TYPES = new Set([
  'return',
  'throw',
  'new',
  'else',
  'case',
  'break',
  'continue',
  'goto',
  'assert',
  'yield',
])

function skipWs(blank: string, i: number, end: number): number {
  while (i < end && /\s/.test(blank[i]!)) i++
  return i
}

function matchParen(blank: string, open: number): number {
  let depth = 0
  for (let i = open; i < blank.length; i++) {
    if (blank[i] === '(') depth++
    else if (blank[i] === ')') {
      depth--
      if (depth === 0) return i
    }
  }
  return -1
}

/** End (exclusive of `;`) of a simple statement starting at i, at depth 0. */
function stmtEnd(blank: string, i: number, end: number): number {
  let depth = 0
  for (let k = i; k < end; k++) {
    const c = blank[k]
    if (c === '(' || c === '{' || c === '[') depth++
    else if (c === ')' || c === '}' || c === ']') depth--
    else if (c === ';' && depth <= 0) return k
  }
  return end
}

function parseBlock(s: Src, i: number, end: number): Stmt[] {
  const out: Stmt[] = []
  while (i < end) {
    i = skipWs(s.blank, i, end)
    if (i >= end) break
    const [st, next] = parseStmt(s, i, end)
    if (st) out.push(st)
    i = Math.max(next, i + 1)
  }
  return out
}

function kw(blank: string, i: number, word: string): boolean {
  return (
    blank.startsWith(word, i) && !/[\w$]/.test(blank[i + word.length] ?? ' ')
  )
}

function parseStmt(s: Src, i: number, end: number): [Stmt | null, number] {
  const { blank, code } = s
  i = skipWs(blank, i, end)
  if (i >= end) return [null, end]
  if (blank[i] === ';') return [null, i + 1]
  if (blank[i] === '{') {
    const close = matchBrace(blank, i)
    const stop = close < 0 ? end : close
    return [{ k: 'block', body: parseBlock(s, i + 1, stop) }, stop + 1]
  }
  if (kw(blank, i, 'if')) {
    const open = blank.indexOf('(', i)
    const close = matchParen(blank, open)
    const c = parseExpr(code.slice(open + 1, close), open + 1)
    const [a, n1] = parseStmt(s, close + 1, end)
    let b: Stmt | null = null
    let next = n1
    const j = skipWs(blank, n1, end)
    if (kw(blank, j, 'else')) {
      ;[b, next] = parseStmt(s, j + 4, end)
    }
    return [{ k: 'if', c, a: a ?? { k: 'skip' }, b }, next]
  }
  if (kw(blank, i, 'for') || kw(blank, i, 'while')) {
    const isFor = kw(blank, i, 'for')
    const open = blank.indexOf('(', i)
    const close = matchParen(blank, open)
    const head = code.slice(open + 1, close)
    const [body, next] = parseStmt(s, close + 1, end)
    let v: string | null = null
    let iter: Node | null = null
    if (isFor) {
      const m =
        /^\s*(?:final\s+)?[\w$.<>,\s\[\]?]+?\s+([A-Za-z_$][\w$]*)\s*:\s*([\s\S]+)$/.exec(
          blankNonCode(head)
        )
      if (m) {
        v = m[1]!
        const off = head.length - m[2]!.length
        iter = parseExpr(head.slice(off), open + 1 + off)
      }
    }
    return [{ k: 'loop', v, iter, body: body ?? { k: 'skip' } }, next]
  }
  if (kw(blank, i, 'do')) {
    const [body, n1] = parseStmt(s, i + 2, end)
    let j = skipWs(blank, n1, end)
    if (kw(blank, j, 'while')) {
      j = blank.indexOf(';', j) + 1
    }
    return [{ k: 'loop', v: null, iter: null, body: body ?? { k: 'skip' } }, j]
  }
  if (kw(blank, i, 'switch')) {
    const open = blank.indexOf('(', i)
    const close = matchParen(blank, open)
    const sel = parseExpr(code.slice(open + 1, close), open + 1)
    const bo = blank.indexOf('{', close)
    const bc = matchBrace(blank, bo)
    const stop = bc < 0 ? end : bc
    const cases: Array<{ labels: Node[] | 'default'; body: Stmt[] }> = []
    let k = bo + 1
    // Split the switch body into `case X:` / `default:` groups.
    const labelRe = /\b(case\b|default\b)/g
    const marks: Array<{ at: number; isDefault: boolean; colon: number }> = []
    let depth = 0
    for (let q = bo + 1; q < stop; q++) {
      const ch = blank[q]
      if (ch === '{' || ch === '(') depth++
      else if (ch === '}' || ch === ')') depth--
      else if (depth === 0 && /[cd]/.test(ch!)) {
        labelRe.lastIndex = q
        const m = labelRe.exec(blank)
        if (m && m.index === q && !/[\w$]/.test(blank[q - 1] ?? ' ')) {
          const isDefault = m[1] === 'default'
          // Case label ends at the first `:` that is not part of `?:` / `::`.
          let colon = q + m[1]!.length
          let tern = 0
          while (colon < stop) {
            if (blank[colon] === '?') tern++
            else if (blank[colon] === ':' && blank[colon + 1] === ':') colon++
            else if (blank[colon] === ':') {
              if (tern === 0) break
              tern--
            }
            colon++
          }
          marks.push({ at: q, isDefault, colon })
          q = colon
        }
      }
    }
    for (let g = 0; g < marks.length; g++) {
      const m = marks[g]!
      const bodyEnd = g + 1 < marks.length ? marks[g + 1]!.at : stop
      const labels: Node[] | 'default' = m.isDefault
        ? 'default'
        : [parseExpr(code.slice(m.at + 4, m.colon), m.at + 4)]
      cases.push({ labels, body: parseBlock(s, m.colon + 1, bodyEnd) })
    }
    k = stop + 1
    return [{ k: 'switch', sel, cases }, k]
  }
  if (kw(blank, i, 'try')) {
    let j = skipWs(blank, i + 3, end)
    const res: Stmt[] = []
    if (blank[j] === '(') {
      const close = matchParen(blank, j)
      const inner = code.slice(j + 1, close)
      let off = 0
      for (const part of inner.split(';')) {
        if (part.trim()) {
          const st = parseSimple(s, j + 1 + off, j + 1 + off + part.length)
          if (st) res.push(st)
        }
        off += part.length + 1
      }
      j = close + 1
    }
    const [body, n1] = parseStmt(s, j, end)
    const catches: Stmt[] = []
    let fin: Stmt | null = null
    let next = n1
    for (;;) {
      const q = skipWs(blank, next, end)
      if (kw(blank, q, 'catch')) {
        const open = blank.indexOf('(', q)
        const close = matchParen(blank, open)
        const [cb, n2] = parseStmt(s, close + 1, end)
        if (cb) catches.push(cb)
        next = n2
      } else if (kw(blank, q, 'finally')) {
        const [fb, n2] = parseStmt(s, q + 7, end)
        fin = fb
        next = n2
      } else break
    }
    return [{ k: 'try', res, body: body ?? { k: 'skip' }, catches, fin }, next]
  }
  if (kw(blank, i, 'synchronized')) {
    const open = blank.indexOf('(', i)
    const close = matchParen(blank, open)
    return parseStmt(s, close + 1, end)
  }
  const stop = stmtEnd(blank, i, end)
  const st = parseSimple(s, i, stop)
  return [st, stop + 1]
}

function parseSimple(s: Src, i: number, stop: number): Stmt | null {
  const { blank, code } = s
  const textBlank = blank.slice(i, stop)
  const text = code.slice(i, stop)
  if (!textBlank.trim()) return null
  if (kw(blank, skipWs(blank, i, stop), 'return')) {
    const at = blank.indexOf('return', i) + 6
    const e = code.slice(at, stop)
    return { k: 'return', e: e.trim() ? parseExpr(e, at) : null }
  }
  if (kw(blank, skipWs(blank, i, stop), 'break')) return { k: 'break' }
  if (
    kw(blank, skipWs(blank, i, stop), 'continue') ||
    kw(blank, skipWs(blank, i, stop), 'throw')
  ) {
    return { k: 'skip' }
  }
  const lead = textBlank.length - textBlank.trimStart().length
  const m = DECL_RE.exec(textBlank.slice(lead))
  if (m && !NOT_TYPES.has(m[1]!)) {
    const eq = m[6] === '='
    const name = m[4]!
    const afterEq = lead + m[0].length
    const initText = eq ? text.slice(afterEq) : ''
    return {
      k: 'decl',
      name,
      type: m[1]!,
      init: eq && initText.trim() ? parseExpr(initText, i + afterEq) : null,
      pos: i + lead,
    }
  }
  return { k: 'expr', e: parseExpr(text, i) }
}

// ---------------------------------------------------------------- interpreter
interface Sink {
  line: number
  cwe: JavaCweFinding['cweId']
  type: string
  description: string
  recommendation: string
  danger: boolean
  pos: number
}

interface MethodDef {
  name: string
  cls: string
  params: string[]
  body: Stmt[] | null
  open: number
  close: number
}

type Flow = 'normal' | 'break' | 'return'

const SOURCE_METHODS = new Set([
  'getParameter',
  'getHeader',
  'getHeaders',
  'getQueryString',
  'getCookies',
  'getParameterMap',
  'getParameterValues',
  'getParameterNames',
  'getHeaderNames',
  'getInputStream',
  'getReader',
  'getTheParameter',
  'getTheCookie',
  'getTheHeader',
  'getPathInfo',
  'getRequestURI',
  'getRequestURL',
  'getPart',
])

const CLEAN_RESULT = new Set([
  'length',
  'size',
  'equals',
  'equalsIgnoreCase',
  'isEmpty',
  'hashCode',
  'indexOf',
  'lastIndexOf',
  'contains',
  'containsKey',
  'startsWith',
  'endsWith',
  'matches',
  'compareTo',
  'parseInt',
  'parseLong',
  'parseDouble',
  'parseBoolean',
  'intValue',
  'longValue',
  'getName',
  'hasMoreElements',
  'hasNext',
  'nextInt',
  'nextLong',
  'nextBoolean',
  'nextFloat',
  'nextDouble',
  'nextGaussian',
  'getProperty',
  'getSession',
  'getWriter',
  'getOutputStream',
  'getRealPath',
  'getContextPath',
  'getAttribute',
  'getId',
])

/** `Context.SECURITY_PRINCIPAL`, a bare static import, or the property string. */
function isLdapPrincipalKey(node: Node | undefined): boolean {
  if (!node) return false
  if (node.k === 'member') return node.name === 'SECURITY_PRINCIPAL'
  if (node.k === 'id') return node.name === 'SECURITY_PRINCIPAL'
  if (node.k === 'lit') return node.v === 'java.naming.security.principal'
  return false
}

// Sanitizer-by-name → the classes it neutralises.
const SANITIZERS: Array<[RegExp, number]> = [
  [
    /^(?:encodeForHTML(?:Attribute)?|encodeForCSS|encodeForJavaScript|encodeForURL|escapeHtml[345]?|escapeHTML|htmlEscape|escapeJavaScript|escapeEcmaScript|escapeJson|forHtml\w*|forXml\w*|forJavaScript|sanitize)$/,
    XSS,
  ],
  [/^(?:escapeXml(?:10|11)?|encodeForXML(?:Attribute)?)$/, XSS | XPATH],
  [/^encodeForSQL$/, SQL],
  [
    /^(?:encodeForLDAP|encodeForDN|escapeLDAPSearchFilter|escapeDN|escapeValue|nameEncode|filterEncode)$/,
    LDAP,
  ],
  [/^encodeForXPath$/, XPATH],
  [/^encodeForOS$/, CMD],
]

const DECL_KINDS: Record<string, string> = {
  DirContext: 'ldap',
  InitialDirContext: 'ldap',
  LdapContext: 'ldap',
  InitialLdapContext: 'ldap',
  LdapTemplate: 'ldap',
  XPath: 'xpath',
  HttpSession: 'session',
  PrintWriter: 'writer',
  JdbcTemplate: 'jdbc',
  SeparateClassRequest: 'req',
}

const WRITE_METHODS = new Set([
  'print',
  'println',
  'write',
  'printf',
  'format',
  'append',
])

export interface ServletFlowResult {
  findings: JavaCweFinding[]
  /** [startLine, endLine] of each entry method that was fully analysed with a recognised source. */
  analysed: Array<[number, number]>
  /** Sink lines proven harmless, by CWE. */
  safe: Map<string, Set<number>>
}

const ENTRY_NAMES = /^(?:doGet|doPost|doPut|doDelete|doHead|doOptions|service)$/

class Interp {
  sinks = new Map<string, Sink>()
  sawSource = false
  depth = 0
  returns: Val[][] = []
  /** Environments captured at `break`, per enclosing loop/switch. */
  breaks: Env[][] = []
  steps = 0

  constructor(
    private s: Src,
    private methods: MethodDef[],
    private lineOf: (pos: number) => number
  ) {}

  private record(
    pos: number,
    cwe: Sink['cwe'],
    type: string,
    description: string,
    recommendation: string,
    danger: boolean
  ): void {
    const line = this.lineOf(pos)
    const key = `${cwe}:${line}`
    const prev = this.sinks.get(key)
    if (prev) {
      prev.danger = prev.danger || danger
      return
    }
    this.sinks.set(key, {
      line,
      cwe,
      type,
      description,
      recommendation,
      danger,
      pos,
    })
  }

  // ---- expressions
  text(n: Node | null): string {
    if (!n) return ''
    switch (n.k) {
      case 'id':
        return n.name
      case 'member':
        return `${this.text(n.obj)}.${n.name}`
      case 'call':
        return `${this.text(n.recv)}${n.recv ? '.' : ''}${n.name}()`
      case 'new':
        return `new ${n.type}`
      default:
        return ''
    }
  }

  evalList(args: Node[], env: Env): Val[] {
    return args.map(a => this.eval(a, env))
  }

  eval(n: Node, env: Env): Val {
    if (++this.steps > 60000) return mk(0)
    switch (n.k) {
      case 'lit':
        return mk(0, n.v)
      case 'unknown':
        return clean()
      case 'id': {
        return env.vars.get(n.name) ?? clean()
      }
      case 'member': {
        const o = this.eval(n.obj, env)
        if (n.name === 'length' && o.list) return mk(0, o.list.length)
        return { m: o.m }
      }
      case 'arr': {
        const list = n.items.map(i => this.eval(i, env))
        return { m: 0, list }
      }
      case 'un': {
        const v = this.eval(n.e, env)
        let c: Const = undefined
        if (typeof v.c === 'boolean' && n.op === '!') c = !v.c
        else if (typeof v.c === 'number') {
          c =
            n.op === '-'
              ? -v.c
              : n.op === '+'
                ? v.c
                : n.op === '~'
                  ? ~v.c
                  : undefined
        }
        return mk(v.m, c)
      }
      case 'bin':
        return this.evalBin(n, env)
      case 'cond': {
        const c = this.eval(n.c, env)
        if (typeof c.c === 'boolean') {
          return this.eval(c.c ? n.a : n.b, env)
        }
        // Both arms are evaluated for sinks; the value is the join.
        const a = this.eval(n.a, env)
        const b = this.eval(n.b, env)
        return join(a, b)
      }
      case 'index': {
        const a = this.eval(n.a, env)
        const i = this.eval(n.i, env)
        if (a.list) {
          if (typeof i.c === 'number' && a.list[i.c]) return a.list[i.c]!
          return mk(flat(a))
        }
        return mk(flat(a))
      }
      case 'assign':
        return this.evalAssign(n, env)
      case 'new':
        return this.evalNew(n, env)
      case 'call':
        return this.evalCall(n, env)
    }
  }

  private evalBin(n: Extract<Node, { k: 'bin' }>, env: Env): Val {
    // Short-circuit constant folding keeps `false && x` / `true || x` exact.
    const l = this.eval(n.l, env)
    if (n.op === '&&' && l.c === false) return mk(0, false)
    if (n.op === '||' && l.c === true) return mk(0, true)
    const r = this.eval(n.r, env)
    const m = l.m | r.m
    const a = l.c
    const b = r.c
    let c: Const = undefined
    if (n.op === '+') {
      if (typeof a === 'number' && typeof b === 'number') c = a + b
      else if (a !== undefined && b !== undefined) c = String(a) + String(b)
    } else if (typeof a === 'number' && typeof b === 'number') {
      switch (n.op) {
        case '-':
          c = a - b
          break
        case '*':
          c = a * b
          break
        case '/':
          c = b === 0 ? undefined : Math.trunc(a / b)
          break
        case '%':
          c = b === 0 ? undefined : a % b
          break
        case '>':
          c = a > b
          break
        case '<':
          c = a < b
          break
        case '>=':
          c = a >= b
          break
        case '<=':
          c = a <= b
          break
        case '==':
          c = a === b
          break
        case '!=':
          c = a !== b
          break
      }
    } else if (a !== undefined && b !== undefined) {
      if (n.op === '==') c = a === b
      else if (n.op === '!=') c = a !== b
      else if (
        n.op === '&&' &&
        typeof a === 'boolean' &&
        typeof b === 'boolean'
      )
        c = a && b
      else if (
        n.op === '||' &&
        typeof a === 'boolean' &&
        typeof b === 'boolean'
      )
        c = a || b
    }
    if (n.op === '+') {
      // String concat of containers is not meaningful; flatten.
      return mk(flat(l) | flat(r), c)
    }
    // Comparisons / arithmetic produce a number or boolean: not a carrier of
    // injection payload, unless it is a string concat handled above.
    if (c !== undefined) return mk(0, c)
    return mk(m & 0, undefined)
  }

  private assignTo(target: Node, v: Val, env: Env): void {
    if (target.k === 'id') {
      env.vars.set(target.name, v)
    } else if (target.k === 'index' && target.a.k === 'id') {
      const base = env.vars.get(target.a.name)
      const i = this.eval(target.i, env)
      if (base?.list && typeof i.c === 'number' && base.list[i.c]) {
        base.list[i.c] = v
      } else if (base) {
        base.m |= flat(v)
        if (base.list) base.list = [mk(flat(base) | flat(v))]
      } else env.vars.set(target.a.name, { m: 0, list: [v] })
    } else if (target.k === 'member' && target.obj.k === 'id') {
      // field write: this.x = v / obj.x = v — keep taint on the receiver name.
      const key = `${target.obj.name}.${target.name}`
      env.vars.set(key, v)
    }
  }

  private evalAssign(n: Extract<Node, { k: 'assign' }>, env: Env): Val {
    let v = this.eval(n.e, env)
    if (n.op !== '=') {
      const cur = n.target.k === 'id' ? this.eval(n.target, env) : clean()
      const c: Const =
        n.op === '+=' && cur.c !== undefined && v.c !== undefined
          ? typeof cur.c === 'number' && typeof v.c === 'number'
            ? cur.c + v.c
            : String(cur.c) + String(v.c)
          : undefined
      v = mk(flat(cur) | flat(v), c)
    }
    this.assignTo(n.target, v, env)
    return v
  }

  private evalNew(n: Extract<Node, { k: 'new' }>, env: Env): Val {
    const args = this.evalList(n.args, env)
    const t = n.type.replace(/^.*\./, '')
    const argMask = args.reduce((a, x) => a | flat(x), 0)
    if (
      t === 'ArrayList' ||
      t === 'LinkedList' ||
      t === 'Vector' ||
      t === 'Stack'
    ) {
      return {
        m: 0,
        list:
          args[0] && (args[0].list || args[0].m)
            ? (args[0].list ?? [mk(flat(args[0]))]).slice()
            : [],
      }
    }
    if (
      t === 'HashMap' ||
      t === 'LinkedHashMap' ||
      t === 'TreeMap' ||
      t === 'Hashtable' ||
      t === 'ConcurrentHashMap'
    ) {
      return { m: 0, map: new Map() }
    }
    if (t === 'Cookie') return { m: 0, kind: 'cookie', secure: false }
    if (t === 'ProcessBuilder') {
      this.sinkCheck(
        n.pos,
        CMD,
        'CWE-78',
        'command_injection',
        'OS command built from untrusted input (ProcessBuilder)',
        'Use a fixed argument array and validate input against an allow-list',
        argMask
      )
      return { m: argMask, kind: 'pb' }
    }
    if (
      /^(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile|FileSystemResource|PrintWriter|Scanner)$/.test(
        t
      ) &&
      !(t === 'PrintWriter' || t === 'Scanner')
    ) {
      this.sinkCheck(
        n.pos,
        PATH,
        'CWE-22',
        'path_traversal',
        `Untrusted data reaches a file path (new ${t})`,
        'Canonicalise and validate the path against a base directory',
        argMask
      )
      return { m: argMask, kind: 'file' }
    }
    if (t === 'StringBuilder' || t === 'StringBuffer' || t === 'String') {
      const a = args[0]
      return mk(a ? flat(a) : 0, t === 'String' ? a?.c : undefined)
    }
    if (t === 'SeparateClassRequest') return { m: 0, kind: 'req' }
    return { m: argMask }
  }

  private sinkCheck(
    pos: number,
    bit: number,
    cwe: Sink['cwe'],
    type: string,
    description: string,
    recommendation: string,
    mask: number
  ): void {
    this.record(pos, cwe, type, description, recommendation, (mask & bit) !== 0)
  }

  private evalCall(n: Extract<Node, { k: 'call' }>, env: Env): Val {
    const recvNode = n.recv
    const recvText = this.text(recvNode)
    const recvVal = recvNode ? this.eval(recvNode, env) : null
    const args = this.evalList(n.args, env)
    const name = n.name
    const anyArg = args.reduce((a, x) => a | flat(x), 0)

    // A request routed through a wrapper object is still the request.
    if (recvVal?.kind === 'req') this.sawSource = true

    // ---- sources
    if (
      SOURCE_METHODS.has(name) &&
      !/^response\b|\bresponse$/i.test(recvText)
    ) {
      if (!/^(?:getName|getPart)$/.test(name) || /request/i.test(recvText)) {
        this.sawSource = true
        return mk(ALL)
      }
    }
    if (name === 'getValue' || name === 'nextElement' || name === 'nextToken') {
      // Cookie values / enumerations: taint comes from the receiver.
      return mk(recvVal ? flat(recvVal) : 0)
    }
    if (name === 'getTheValue') return mk(0)

    // ---- sanitizers (clear the classes they neutralise)
    for (const [re, bits] of SANITIZERS) {
      if (re.test(name)) {
        if (
          name === 'sanitize' &&
          !/esapi|encoder|owasp|policy/i.test(recvText)
        )
          break
        return mk(anyArg & ~bits)
      }
    }

    // ---- sinks
    this.checkSinks(n, recvText, recvVal, args, env)

    // ---- containers / builders / receivers with state
    if (recvNode && recvNode.k === 'id' && recvVal) {
      const target = env.vars.get(recvNode.name)
      if (target) {
        const r = this.containerCall(target, name, args, n, env)
        if (r) return r
      }
    }
    if (name === 'getSession') return { m: 0, kind: 'session' }
    if (name === 'getWriter' || name === 'getOutputStream')
      return { m: 0, kind: 'writer' }
    if (name === 'createThing') return { m: 0, kind: 'thing' }
    if (name === 'get' && recvVal?.kind === undefined && recvVal) {
      return mk(flat(recvVal))
    }

    // ---- in-file helper methods
    const callee = this.resolve(n, recvNode, env)
    if (callee && this.depth < 6) {
      return this.invoke(callee, args)
    }

    // ---- known clean-returning calls and generic propagation
    if (CLEAN_RESULT.has(name)) return mk(0)
    if (
      /^(?:valueOf|toString)$/.test(name) &&
      /^(?:Integer|Long|Double|Boolean|Float|Short|Byte)$/.test(recvText)
    ) {
      return mk(0)
    }
    if (
      name === 'charAt' &&
      recvVal &&
      typeof recvVal.c === 'string' &&
      args[0] &&
      typeof args[0].c === 'number'
    ) {
      const ch = recvVal.c[args[0].c]
      return mk(recvVal.m, ch)
    }
    return mk((recvVal ? flat(recvVal) : 0) | anyArg)
  }

  private containerCall(
    target: Val,
    name: string,
    args: Val[],
    n: Extract<Node, { k: 'call' }>,
    env: Env
  ): Val | null {
    void env
    if (target.list) {
      const L = target.list
      switch (name) {
        case 'add':
        case 'addElement':
        case 'push':
          if (args.length === 2 && typeof args[0]!.c === 'number')
            L.splice(args[0]!.c, 0, args[1]!)
          else if (args[0]) L.push(args[0])
          return mk(0)
        case 'addAll':
          L.push(mk(flat(args[0] ?? clean())))
          return mk(0)
        case 'remove':
        case 'removeElementAt':
          if (
            args[0] &&
            typeof args[0].c === 'number' &&
            L[args[0].c] !== undefined
          ) {
            return L.splice(args[0].c, 1)[0] ?? mk(0)
          }
          return mk(flat(target))
        case 'clear':
          L.length = 0
          return mk(0)
        case 'get':
        case 'elementAt':
        case 'getFirst':
          if (name === 'getFirst') return L[0] ?? mk(0)
          if (args[0] && typeof args[0].c === 'number' && L[args[0].c])
            return L[args[0].c]!
          return mk(flat(target))
        case 'set':
          if (args[0] && typeof args[0].c === 'number' && L[args[0].c]) {
            const old = L[args[0].c]!
            L[args[0].c] = args[1] ?? mk(0)
            return old
          }
          L.push(args[1] ?? mk(0))
          return mk(0)
        case 'size':
        case 'isEmpty':
          return mk(0)
        case 'toString':
        case 'iterator':
        case 'stream':
          return mk(flat(target))
      }
    }
    if (target.map) {
      const M = target.map
      const key = args[0] && args[0].c !== undefined ? String(args[0].c) : null
      switch (name) {
        case 'put':
        case 'putIfAbsent':
          if (key !== null) {
            const old = M.get(key)
            M.set(key, args[1] ?? mk(0))
            return old ?? mk(0)
          }
          M.set(`?${M.size}`, args[1] ?? mk(0))
          return mk(0)
        case 'get':
        case 'getOrDefault':
          if (key !== null && M.has(key)) return M.get(key)!
          if (key !== null && ![...M.keys()].some(k => k.startsWith('?'))) {
            return args[1] ?? mk(0)
          }
          return mk(flat(target))
        case 'remove':
          if (key !== null && M.has(key)) {
            const old = M.get(key)!
            M.delete(key)
            return old
          }
          return mk(0)
        case 'clear':
          M.clear()
          return mk(0)
        case 'containsKey':
        case 'size':
        case 'isEmpty':
          return mk(0)
        case 'keySet':
        case 'values':
        case 'entrySet':
          return mk(flat(target))
      }
    }
    if (target.kind === 'cookie') {
      if (name === 'setSecure') {
        const a = args[0]
        target.secure = a?.c === true ? true : a?.c === false ? false : true
        return mk(0)
      }
    }
    if (target.kind === 'pb' && name === 'command') {
      this.sinkCheck(
        n.pos,
        CMD,
        'CWE-78',
        'command_injection',
        'OS command built from untrusted input (ProcessBuilder.command)',
        'Use a fixed argument array and validate input against an allow-list',
        args.reduce((a, x) => a | flat(x), 0)
      )
      target.m |= args.reduce((a, x) => a | flat(x), 0)
      return target
    }
    // StringBuilder-like: mutate in place.
    if (
      /^(?:append|insert|replace|setCharAt|concat|reverse|delete|deleteCharAt|setLength)$/.test(
        name
      ) &&
      !target.list &&
      !target.map &&
      !target.kind
    ) {
      const nm = args.reduce((a, x) => a | flat(x), 0)
      if (
        name === 'append' ||
        name === 'insert' ||
        name === 'replace' ||
        name === 'setCharAt'
      ) {
        target.m |= nm
        target.c = undefined
      }
      return target
    }
    return null
  }

  private checkSinks(
    n: Extract<Node, { k: 'call' }>,
    recvText: string,
    recvVal: Val | null,
    args: Val[],
    env: Env
  ): void {
    void env
    const name = n.name
    const a0 = args[0] ? flat(args[0]) : 0
    const all = args.reduce((a, x) => a | flat(x), 0)
    const pos = n.pos

    // SQL
    if (
      /^(?:executeQuery|executeUpdate|executeLargeUpdate|execute|addBatch|prepareStatement|prepareCall|nativeSQL|createQuery|createSQLQuery|createNativeQuery)$/.test(
        name
      ) &&
      args.length > 0 &&
      !/runtime|processbuilder|\bpb\b|\br$/i.test(recvText)
    ) {
      this.sinkCheck(
        pos,
        SQL,
        'CWE-89',
        'sql_injection',
        'Untrusted data reaches a SQL statement',
        'Use a parameterised query (PreparedStatement with ? placeholders)',
        a0
      )
    } else if (
      /^(?:query|queryForList|queryForObject|queryForMap|queryForRowSet|queryForInt|queryForLong|update|batchUpdate|call)$/.test(
        name
      ) &&
      args.length > 0 &&
      /jdbc|template|statement|stmt|conn|session|dao|db/i.test(recvText)
    ) {
      this.sinkCheck(
        pos,
        SQL,
        'CWE-89',
        'sql_injection',
        'Untrusted data reaches a SQL statement (JdbcTemplate)',
        'Use bind parameters with the JdbcTemplate API',
        a0
      )
    }
    // OS command
    if (name === 'exec' && /runtime|getRuntime|^r$|\brt\b/i.test(recvText)) {
      this.sinkCheck(
        pos,
        CMD,
        'CWE-78',
        'command_injection',
        'OS command built from untrusted input (Runtime.exec)',
        'Use ProcessBuilder with a fixed argument array and validate input',
        all
      )
    }
    // XSS: response writer
    if (WRITE_METHODS.has(name) && args.length > 0) {
      const isWriter =
        recvVal?.kind === 'writer' ||
        /getWriter|getOutputStream/.test(recvText) ||
        /^(?:out|writer|pw|printWriter)$/.test(recvText)
      if (isWriter) {
        this.sinkCheck(
          pos,
          XSS,
          'CWE-79',
          'xss',
          'Untrusted data written to the HTTP response without encoding',
          'Encode output for the HTML context (e.g. ESAPI encodeForHTML)',
          all
        )
      }
    }
    // Trust boundary
    if (/^(?:setAttribute|putValue)$/.test(name) && args.length >= 2) {
      const isSession =
        recvVal?.kind === 'session' || /getSession|session/i.test(recvText)
      if (isSession) {
        this.sinkCheck(
          pos,
          TB,
          'CWE-501',
          'trust_boundary_violation',
          'Untrusted data stored in the HTTP session (trust boundary violation)',
          'Validate the value before storing it in the session',
          all
        )
      }
    }
    // LDAP
    if (
      name === 'search' &&
      args.length >= 2 &&
      (recvVal?.kind === 'ldap' || /ctx|context|ldap|dir/i.test(recvText))
    ) {
      this.sinkCheck(
        pos,
        LDAP,
        'CWE-90',
        'ldap_injection',
        'Untrusted data reaches an LDAP search filter',
        'Escape filter values (ESAPI encodeForLDAP) or use parameterised filters',
        all
      )
    }
    // LDAP bind DN: `env.put(Context.SECURITY_PRINCIPAL, <DN built from input>)`.
    // The principal is a distinguished name, so a request value concatenated
    // into it is DN injection.
    if (
      /^(?:put|addToEnvironment|setProperty)$/.test(name) &&
      args.length >= 2 &&
      isLdapPrincipalKey(n.args[0])
    ) {
      this.sinkCheck(
        pos,
        LDAP,
        'CWE-90',
        'ldap_injection',
        'Untrusted data reaches an LDAP bind DN (security principal)',
        'Escape DN components (Rdn.escapeValue / LdapNameBuilder) instead of concatenating the user name',
        flat(args[1]!)
      )
    }
    // XPath
    if (
      /^(?:evaluate|compile|selectNodes|selectSingleNode)$/.test(name) &&
      args.length > 0 &&
      (recvVal?.kind === 'xpath' || /xp|xpath/i.test(recvText))
    ) {
      this.sinkCheck(
        pos,
        XPATH,
        'CWE-643',
        'xpath_injection',
        'Untrusted data reaches an XPath expression',
        'Use XPath variable resolvers or escape the value',
        a0
      )
    }
    // Path traversal via Paths/Path.of/resource
    if (
      (/^(?:Paths|Path)$/.test(recvText.replace(/^.*\./, '')) &&
        /^(?:get|of)$/.test(name)) ||
      /^(?:getResourceAsStream|getResource|getRealPath)$/.test(name)
    ) {
      if (name === 'get' || name === 'of') {
        this.sinkCheck(
          pos,
          PATH,
          'CWE-22',
          'path_traversal',
          'Untrusted data reaches a file path (Paths.get)',
          'Canonicalise and validate the path against a base directory',
          all
        )
      }
    }
    // Insecure cookie
    if (name === 'addCookie' && args[0]) {
      const c = args[0]
      if (c.kind === 'cookie') {
        this.record(
          pos,
          'CWE-614',
          'insecure_cookie',
          'Cookie sent without the Secure flag',
          'Call cookie.setSecure(true) before adding the cookie to the response',
          c.secure !== true
        )
      }
    }
  }

  private resolve(
    n: Extract<Node, { k: 'call' }>,
    recvNode: Node | null,
    env: Env
  ): MethodDef | null {
    void env
    const cands = this.methods.filter(
      m => m.name === n.name && m.params.length === n.args.length && m.body
    )
    if (!cands.length) return null
    if (!recvNode) return cands[0]!
    if (recvNode.k === 'new') {
      const t = recvNode.type.replace(/^.*\./, '')
      return cands.find(m => m.cls === t) ?? null
    }
    if (recvNode.k === 'id' && recvNode.name === 'this') return cands[0]!
    return cands.length === 1 &&
      !/^(?:thing|scr|request|response)$/i.test(
        recvNode.k === 'id' ? recvNode.name : ''
      )
      ? cands[0]!
      : null
  }

  private invoke(m: MethodDef, args: Val[]): Val {
    const env = new Env()
    m.params.forEach((p, i) => env.vars.set(p, args[i] ?? clean()))
    this.returns.push([])
    this.depth++
    this.execBlock(m.body!, env)
    this.depth--
    const rs = this.returns.pop()!
    if (!rs.length) return clean()
    return rs.reduce((a, b) => join(a, b))
  }

  // ---- statements
  execBlock(body: Stmt[], env: Env): Flow {
    for (const st of body) {
      const f = this.exec(st, env)
      if (f !== 'normal') return f
    }
    return 'normal'
  }

  private mergeBranches(
    env: Env,
    results: Array<{ env: Env; flow: Flow }>
  ): Flow {
    const live = results.filter(r => r.flow === 'normal')
    const source = live.length ? live : results
    const merged = Env.merge(source.map(r => r.env))
    env.vars = merged.vars
    if (live.length) return 'normal'
    return results.some(r => r.flow === 'return') &&
      results.every(r => r.flow !== 'break')
      ? 'return'
      : results[0]!.flow
  }

  exec(st: Stmt, env: Env): Flow {
    switch (st.k) {
      case 'expr':
        this.eval(st.e, env)
        return 'normal'
      case 'decl': {
        const v = st.init ? this.eval(st.init, env) : clean()
        // Declaration without initialiser must not erase an existing alias.
        if (st.init || !env.vars.has(st.name)) {
          if (/\[\s*\]$/.test(st.type) && !st.init)
            env.vars.set(st.name, { m: 0, list: [] })
          else {
            // A declared type is the best receiver evidence a variable has.
            const t = st.type.replace(/^.*\./, '')
            const kind = DECL_KINDS[t]
            env.vars.set(st.name, kind && !v.kind ? { ...v, kind } : v)
          }
        }
        return 'normal'
      }
      case 'block':
        return this.execBlock(st.body, env)
      case 'return': {
        const v = st.e ? this.eval(st.e, env) : clean()
        this.returns[this.returns.length - 1]?.push(v)
        return 'return'
      }
      case 'break':
        this.breaks[this.breaks.length - 1]?.push(env.clone())
        return 'break'
      case 'skip':
        return 'normal'
      case 'if': {
        const c = this.eval(st.c, env)
        if (typeof c.c === 'boolean') {
          if (c.c) return this.exec(st.a, env)
          return st.b ? this.exec(st.b, env) : 'normal'
        }
        const e1 = env.clone()
        const f1 = this.exec(st.a, e1)
        const e2 = env.clone()
        const f2 = st.b ? this.exec(st.b, e2) : 'normal'
        return this.mergeBranches(env, [
          { env: e1, flow: f1 },
          { env: e2, flow: f2 },
        ])
      }
      case 'loop': {
        const before = env.clone()
        if (st.v && st.iter) {
          const it = this.eval(st.iter, env)
          env.vars.set(st.v, mk(flat(it)))
        } else if (st.iter) this.eval(st.iter, env)
        this.breaks.push([])
        const f = this.exec(st.body, env)
        const broke = this.breaks.pop()!
        const merged = Env.merge([
          before,
          ...(f === 'normal' ? [env] : []),
          ...broke,
        ])
        env.vars = merged.vars
        return 'normal'
      }
      case 'switch': {
        const sel = this.eval(st.sel, env)
        const matchIdx = (): number => {
          if (sel.c === undefined) return -2
          for (let i = 0; i < st.cases.length; i++) {
            const labels = st.cases[i]!.labels
            if (labels === 'default') continue
            for (const l of labels) {
              const lv = this.eval(l, env)
              if (lv.c !== undefined && String(lv.c) === String(sel.c)) return i
            }
          }
          return st.cases.findIndex(c => c.labels === 'default')
        }
        const idx = matchIdx()
        if (idx >= 0) {
          this.breaks.push([])
          let end: Flow = 'normal'
          for (let i = idx; i < st.cases.length; i++) {
            const f = this.execBlock(st.cases[i]!.body, env)
            if (f !== 'normal') {
              end = f
              break
            }
          }
          const broke = this.breaks.pop()!
          if (end === 'return' && !broke.length) return 'return'
          const live = [...(end === 'normal' ? [env] : []), ...broke]
          if (live.length) env.vars = Env.merge(live).vars
          return 'normal'
        }
        if (idx === -1) return 'normal'
        // Unknown selector: every case group may run (with fallthrough).
        const results: Array<{ env: Env; flow: Flow }> = [
          { env: env.clone(), flow: 'normal' },
        ]
        for (let i = 0; i < st.cases.length; i++) {
          const e = env.clone()
          let flow: Flow = 'normal'
          this.breaks.push([])
          for (let j = i; j < st.cases.length; j++) {
            flow = this.execBlock(st.cases[j]!.body, e)
            if (flow !== 'normal') break
          }
          const broke = this.breaks.pop()!
          if (flow === 'break') flow = 'normal'
          results.push({ env: e, flow })
          for (const b of broke) results.push({ env: b, flow: 'normal' })
        }
        return this.mergeBranches(env, results)
      }
      case 'try': {
        for (const r of st.res) this.exec(r, env)
        const before = env.clone()
        const f = this.exec(st.body, env)
        const results: Array<{ env: Env; flow: Flow }> = [{ env, flow: f }]
        for (const c of st.catches) {
          const e = Env.merge([before, env])
          const cf = this.exec(c, e)
          results.push({ env: e, flow: cf })
        }
        const flow = this.mergeBranches(env, results)
        if (st.fin) this.exec(st.fin, env)
        return flow
      }
    }
  }
}

// ---------------------------------------------------------------- entry
function collectMethods(src: Src): MethodDef[] {
  const { blank, code } = src
  const out: MethodDef[] = []
  const classes: Array<{ name: string; open: number; close: number }> = []
  const classRe = /\b(?:class|interface|enum)\s+([A-Za-z_]\w*)\b[^{;]*\{/g
  let m: RegExpExecArray | null
  while ((m = classRe.exec(blank)) !== null) {
    const open = m.index + m[0].length - 1
    const close = matchBrace(blank, open)
    if (close >= 0) classes.push({ name: m[1]!, open, close })
  }
  const clsAt = (idx: number): string => {
    let best = ''
    let bo = -1
    for (const c of classes) {
      if (idx > c.open && idx < c.close && c.open > bo) {
        best = c.name
        bo = c.open
      }
    }
    return best
  }
  const sigRe =
    /\b([A-Za-z_]\w*)\s*\(([^()]*)\)\s*(?:throws\s+[\w.,\s]+?)?\s*\{/g
  const NOT = new Set([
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
    'do',
  ])
  let skip = -1
  while ((m = sigRe.exec(blank)) !== null) {
    if (m.index < skip) continue
    if (NOT.has(m[1]!)) continue
    const before = blank.slice(Math.max(0, m.index - 80), m.index).trimEnd()
    const prev = /([A-Za-z_]\w*|[>\]])$/.exec(before)
    if (
      !prev ||
      ['new', 'return', 'else', 'throw', 'case', 'do'].includes(prev[1]!)
    )
      continue
    const open = m.index + m[0].length - 1
    const close = matchBrace(blank, open)
    if (close < 0) continue
    const params = m[2]!.trim()
      ? m[2]!
          .split(',')
          .map(
            p =>
              /([A-Za-z_$][\w$]*)\s*$/.exec(
                p.replace(/\[\s*\]/g, '').trim()
              )?.[1] ?? ''
          )
      : []
    out.push({
      name: m[1]!,
      cls: clsAt(m.index),
      params,
      body: null,
      open,
      close,
    })
    skip = close
  }
  for (const md of out) {
    md.body = null
    try {
      md.body = parseBlock(src, md.open + 1, md.close)
    } catch {
      md.body = null
    }
  }
  return out
}

/**
 * Cheap pre-filter: skip files that cannot contain a servlet entry point so
 * the common case costs one regex.
 */
const ENTRY_HINT = /\b(?:doGet|doPost|doPut|doDelete|service)\s*\(/

export function analyzeJavaServletFlow(code: string): ServletFlowResult {
  const empty: ServletFlowResult = {
    findings: [],
    analysed: [],
    safe: new Map(),
  }
  if (!ENTRY_HINT.test(code) || !/HttpServletRe(?:quest|sponse)/.test(code))
    return empty
  const blank = blankNonCode(code)
  const src: Src = { code, blank }
  const lineStarts: number[] = [0]
  for (let i = 0; i < code.length; i++)
    if (code[i] === '\n') lineStarts.push(i + 1)
  const lineOf = (pos: number): number => {
    let lo = 0
    let hi = lineStarts.length - 1
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1
      if (lineStarts[mid]! <= pos) lo = mid
      else hi = mid - 1
    }
    return lo + 1
  }
  const methods = collectMethods(src)
  const result: ServletFlowResult = {
    findings: [],
    analysed: [],
    safe: new Map(),
  }
  for (const entry of methods) {
    if (!ENTRY_NAMES.test(entry.name) || !entry.body) continue
    if (entry.params.length < 2) continue
    const it = new Interp(src, methods, lineOf)
    const env = new Env()
    try {
      it.returns.push([])
      it.execBlock(entry.body, env)
    } catch {
      continue
    }
    if (!it.sawSource) continue
    result.analysed.push([lineOf(entry.open), lineOf(entry.close)])
    for (const s of it.sinks.values()) {
      if (s.danger) {
        if (result.findings.some(f => f.cweId === s.cwe && f.line === s.line))
          continue
        result.findings.push({
          cweId: s.cwe,
          line: s.line,
          column: 0,
          type: s.type,
          description: s.description,
          recommendation: s.recommendation,
          taintConfirmed: true,
        })
      } else {
        let set = result.safe.get(s.cwe)
        if (!set) result.safe.set(s.cwe, (set = new Set()))
        set.add(s.line)
      }
    }
  }
  return result
}
