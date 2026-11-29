/**
 * Minimal, dependency-free Python syntax layer used by python-flow.ts.
 *
 * Not a full parser: it tokenizes, splits logical lines, builds an
 * indentation block tree and parses the expression subset the flow analysis
 * understands. Anything it cannot parse degrades to an `opaque` node that
 * carries the identifiers it mentions, so callers stay conservative.
 *
 * Handles Python 3.12 f-strings with nested same-type quotes.
 */

export interface Tok {
  t: 'name' | 'num' | 'str' | 'op'
  v: string
  /** str only: f-string literal prefix present */
  f?: boolean
  /** str only: embedded `{...}` field expressions (source text) */
  fields?: string[]
  bytes?: boolean
}

// ---------------------------------------------------------------------------
// Strings
// ---------------------------------------------------------------------------

interface ScannedString {
  end: number // index after closing quote
  prefix: string
  value: string
  fields: string[]
}

const STR_PREFIX = /^[rRbBuUfF]{1,2}(?=['"])/

function unescapeSimple(s: string): string {
  return s.replace(/\\(n|t|r|\\|'|"|0)/g, (_m, c: string) =>
    c === 'n'
      ? '\n'
      : c === 't'
        ? '\t'
        : c === 'r'
          ? '\r'
          : c === '0'
            ? '\0'
            : c
  )
}

/** Split a replacement field into its expression (drop `!r`, `:spec`, `=`). */
function fieldExpr(field: string): string {
  let depth = 0
  let quote: string | null = null
  for (let i = 0; i < field.length; i++) {
    const c = field[i]
    if (quote) {
      if (c === '\\') i++
      else if (c === quote) quote = null
      continue
    }
    if (c === '"' || c === "'") quote = c
    else if ('([{'.includes(c)) depth++
    else if (')]}'.includes(c)) depth--
    else if (depth === 0) {
      if (c === '!' && field[i + 1] !== '=') return field.slice(0, i)
      if (c === ':') return field.slice(0, i)
      if (
        c === '=' &&
        field[i + 1] !== '=' &&
        !'=!<>'.includes(field[i - 1] || ' ')
      )
        return field.slice(0, i)
    }
  }
  return field
}

export function scanString(src: string, start: number): ScannedString {
  let i = start
  let prefix = ''
  while (/[rRbBuUfF]/.test(src[i] || '')) prefix += src[i++]
  const q = src[i]
  const triple = src.startsWith(q.repeat(3), i)
  const delim = triple ? q.repeat(3) : q
  i += delim.length
  const isF = /f/i.test(prefix)
  const isRaw = /r/i.test(prefix)
  let value = ''
  const fields: string[] = []
  while (i < src.length) {
    if (src.startsWith(delim, i)) {
      return { end: i + delim.length, prefix, value, fields }
    }
    const c = src[i]
    // Unterminated single-line string: stop at the end of ITS line. (This used to fall through to
    // `return { end: src.length }`, which swallowed the entire rest of the file as one statement.)
    if (!triple && (c === '\n' || c === '\r'))
      return { end: i, prefix, value, fields }
    if (c === '\\' && !isRaw) {
      // `\` + newline is a line continuation inside the string; with CRLF files the newline is
      // two characters and must be consumed as a unit, or the stray `\n` would end the string.
      const crlf = src[i + 1] === '\r' && src[i + 2] === '\n'
      value += src.slice(i, i + (crlf ? 3 : 2))
      i += crlf ? 3 : 2
      continue
    }
    if (isF && c === '{') {
      if (src[i + 1] === '{') {
        value += '{'
        i += 2
        continue
      }
      let depth = 1
      let k = i + 1
      while (k < src.length && depth > 0) {
        const ch = src[k]
        if (ch === '"' || ch === "'") {
          // nested string inside a replacement field (3.12: may reuse quote)
          const nested = ch.repeat(3)
          if (src.startsWith(nested, k)) {
            const e = src.indexOf(nested, k + 3)
            k = e < 0 ? src.length : e + 3
          } else {
            let m = k + 1
            while (m < src.length && src[m] !== ch) m += src[m] === '\\' ? 2 : 1
            k = m + 1
          }
          continue
        }
        if (ch === '{') depth++
        else if (ch === '}') depth--
        k++
      }
      fields.push(fieldExpr(src.slice(i + 1, k - 1)))
      value += '\u0001' // placeholder: a non-constant part
      i = k
      continue
    }
    if (isF && c === '}' && src[i + 1] === '}') {
      value += '}'
      i += 2
      continue
    }
    value += c
    i++
  }
  return { end: src.length, prefix, value, fields }
}

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

const OPS3 = ['**=', '//=', '>>=', '<<=', '...']
const OPS2 = [
  '==',
  '!=',
  '<=',
  '>=',
  '+=',
  '-=',
  '*=',
  '/=',
  '%=',
  '&=',
  '|=',
  '^=',
  '@=',
  '->',
  ':=',
  '**',
  '//',
  '<<',
  '>>',
]

export function tokenize(src: string): Tok[] {
  const out: Tok[] = []
  let i = 0
  const n = src.length
  while (i < n) {
    const c = src[i]
    if (c === ' ' || c === '\t' || c === '\r' || c === '\n') {
      i++
      continue
    }
    if (c === '\\' && (src[i + 1] === '\n' || src[i + 1] === '\r')) {
      i += 2
      continue
    }
    if (c === '#') {
      while (i < n && src[i] !== '\n') i++
      continue
    }
    const rest = src.slice(i, i + 3)
    const pm = STR_PREFIX.exec(src.slice(i, i + 3))
    if (c === '"' || c === "'" || pm) {
      const s = scanString(src, i)
      out.push({
        t: 'str',
        v: /r/i.test(s.prefix) ? s.value : unescapeSimple(s.value),
        f: /f/i.test(s.prefix),
        fields: s.fields,
        bytes: /b/i.test(s.prefix),
      })
      i = s.end
      continue
    }
    if (/[A-Za-z_\u0080-￿]/.test(c)) {
      let j = i + 1
      while (j < n && /[\w\u0080-￿]/.test(src[j])) j++
      out.push({ t: 'name', v: src.slice(i, j) })
      i = j
      continue
    }
    if (/\d/.test(c) || (c === '.' && /\d/.test(src[i + 1] || ''))) {
      let j = i + 1
      while (j < n && /[\w.]/.test(src[j])) {
        if ((src[j] === 'e' || src[j] === 'E') && /[+-]/.test(src[j + 1] || ''))
          j++
        j++
      }
      out.push({ t: 'num', v: src.slice(i, j) })
      i = j
      continue
    }
    const op3 = OPS3.find(o => rest === o)
    if (op3) {
      out.push({ t: 'op', v: op3 })
      i += 3
      continue
    }
    const op2 = OPS2.find(o => src.startsWith(o, i))
    if (op2) {
      out.push({ t: 'op', v: op2 })
      i += 2
      continue
    }
    out.push({ t: 'op', v: c })
    i++
  }
  return out
}

// ---------------------------------------------------------------------------
// Logical lines
// ---------------------------------------------------------------------------

export interface LogicalLine {
  text: string
  line: number
  endLine: number
  indent: number
}

export function splitLogicalLines(src: string): LogicalLine[] {
  const out: LogicalLine[] = []
  let i = 0
  const n = src.length
  let line = 1
  let buf = ''
  let startLine = 1
  let indent = 0
  let depth = 0
  let atLineStart = true

  const flush = (endLine: number) => {
    if (buf.trim()) out.push({ text: buf, line: startLine, endLine, indent })
    buf = ''
    atLineStart = true
  }

  while (i < n) {
    const c = src[i]
    if (atLineStart && depth === 0) {
      // measure indent
      let j = i
      let w = 0
      while (j < n && (src[j] === ' ' || src[j] === '\t')) {
        w += src[j] === '\t' ? 4 : 1
        j++
      }
      if (src[j] === '\n' || src[j] === '\r' || src[j] === '#' || j >= n) {
        // blank / comment-only line
        while (j < n && src[j] !== '\n') j++
        i = j + 1
        line++
        continue
      }
      indent = w
      startLine = line
      atLineStart = false
      i = j
      continue
    }
    if (
      c === '\\' &&
      (src[i + 1] === '\n' || (src[i + 1] === '\r' && src[i + 2] === '\n'))
    ) {
      buf += ' '
      i += src[i + 1] === '\r' ? 3 : 2 // CRLF files: the newline is two characters
      line++
      continue
    }
    if (c === '#') {
      while (i < n && src[i] !== '\n') i++
      continue
    }
    if (
      c === '"' ||
      c === "'" ||
      (STR_PREFIX.test(src.slice(i, i + 3)) && !/[\w]/.test(src[i - 1] || ' '))
    ) {
      const s = scanString(src, i)
      const chunk = src.slice(i, s.end)
      buf += chunk
      line += (chunk.match(/\n/g) || []).length
      i = s.end
      continue
    }
    if ('([{'.includes(c)) depth++
    else if (')]}'.includes(c)) depth = Math.max(0, depth - 1)
    if (c === '\n') {
      if (depth === 0) {
        flush(line)
        line++
        i++
        continue
      }
      buf += ' '
      line++
      i++
      continue
    }
    if (c === '\r') {
      i++
      continue
    }
    buf += c
    i++
  }
  flush(line)
  return out
}

// ---------------------------------------------------------------------------
// Expressions
// ---------------------------------------------------------------------------

export type Node =
  | { t: 'str'; v: string; fields: Node[]; hasFields: boolean }
  | { t: 'num'; v: number }
  | { t: 'const'; v: boolean | null }
  | { t: 'name'; n: string }
  | { t: 'attr'; o: Node; a: string }
  | {
      t: 'call'
      f: Node
      args: Node[]
      kw: Array<{ n: string | null; v: Node }>
    }
  | { t: 'sub'; o: Node; i: Node; slice?: boolean }
  | { t: 'bin'; op: string; l: Node; r: Node }
  | { t: 'un'; op: string; x: Node }
  | { t: 'cmp'; ops: string[]; xs: Node[] }
  | { t: 'bool'; op: 'and' | 'or'; xs: Node[] }
  | { t: 'tern'; c: Node; a: Node; b: Node }
  | { t: 'seq'; kind: 'list' | 'tuple' | 'set'; xs: Node[] }
  | { t: 'dict'; ks: Array<Node | null>; vs: Node[] }
  | { t: 'opaque'; ids: string[] }

const KEYWORDS = new Set([
  'and',
  'or',
  'not',
  'in',
  'is',
  'if',
  'else',
  'lambda',
  'for',
  'None',
  'True',
  'False',
  'await',
  'yield',
  'async',
])

export function identifiersOf(toks: Tok[]): string[] {
  const ids: string[] = []
  for (const t of toks) {
    if (t.t === 'name' && !KEYWORDS.has(t.v)) ids.push(t.v)
    if (t.t === 'str' && t.fields) {
      for (const f of t.fields) ids.push(...identifiersOf(tokenize(f)))
    }
  }
  return ids
}

class ExprParser {
  private p = 0
  constructor(private toks: Tok[]) {}

  private peek(o = 0): Tok | undefined {
    return this.toks[this.p + o]
  }
  private isOp(v: string, o = 0): boolean {
    const t = this.peek(o)
    return !!t && t.t === 'op' && t.v === v
  }
  private isKw(v: string, o = 0): boolean {
    const t = this.peek(o)
    return !!t && t.t === 'name' && t.v === v
  }
  private expectOp(v: string): void {
    if (!this.isOp(v)) throw new Error(`expected ${v}`)
    this.p++
  }
  done(): boolean {
    return this.p >= this.toks.length
  }
  pos(): number {
    return this.p
  }

  parseExpr(): Node {
    return this.parseTernary()
  }

  /** Comma-separated expressions (tuple without parens). */
  parseExprList(): Node {
    const first = this.parseStarOrExpr()
    if (!this.isOp(',')) return first
    const xs = [first]
    while (this.isOp(',')) {
      this.p++
      if (this.done() || this.isOp(')') || this.isOp(']') || this.isOp('}'))
        break
      xs.push(this.parseStarOrExpr())
    }
    return { t: 'seq', kind: 'tuple', xs }
  }

  private parseStarOrExpr(): Node {
    if (this.isOp('*') || this.isOp('**')) {
      this.p++
      return this.parseBitOr()
    }
    return this.parseExpr()
  }

  private parseTernary(): Node {
    if (this.isKw('lambda')) {
      // lambda ...: expr — opaque
      const start = this.p
      this.p++
      let depth = 0
      while (!this.done()) {
        const t = this.peek()!
        if (t.t === 'op' && '([{'.includes(t.v)) depth++
        else if (t.t === 'op' && ')]}'.includes(t.v)) depth--
        else if (depth === 0 && t.t === 'op' && t.v === ':') break
        this.p++
      }
      this.p++ // colon
      const body = this.parseTernary()
      void start
      return { t: 'opaque', ids: collectIds(body) }
    }
    const a = this.parseOr()
    if (this.isKw('if')) {
      this.p++
      const c = this.parseOr()
      if (!this.isKw('else')) throw new Error('ternary else')
      this.p++
      const b = this.parseTernary()
      return { t: 'tern', c, a, b }
    }
    return a
  }

  private parseOr(): Node {
    const xs = [this.parseAnd()]
    while (this.isKw('or')) {
      this.p++
      xs.push(this.parseAnd())
    }
    return xs.length === 1 ? xs[0] : { t: 'bool', op: 'or', xs }
  }
  private parseAnd(): Node {
    const xs = [this.parseNot()]
    while (this.isKw('and')) {
      this.p++
      xs.push(this.parseNot())
    }
    return xs.length === 1 ? xs[0] : { t: 'bool', op: 'and', xs }
  }
  private parseNot(): Node {
    if (this.isKw('not')) {
      this.p++
      return { t: 'un', op: 'not', x: this.parseNot() }
    }
    return this.parseCmp()
  }
  private parseCmp(): Node {
    const first = this.parseBitOr()
    const ops: string[] = []
    const xs: Node[] = [first]
    for (;;) {
      let op: string | null = null
      if (
        this.peek()?.t === 'op' &&
        ['==', '!=', '<', '>', '<=', '>='].includes(this.peek()!.v)
      ) {
        op = this.peek()!.v
        this.p++
      } else if (this.isKw('in')) {
        op = 'in'
        this.p++
      } else if (this.isKw('not') && this.isKw('in', 1)) {
        op = 'not in'
        this.p += 2
      } else if (this.isKw('is')) {
        this.p++
        if (this.isKw('not')) {
          this.p++
          op = 'is not'
        } else op = 'is'
      }
      if (!op) break
      ops.push(op)
      xs.push(this.parseBitOr())
    }
    return ops.length ? { t: 'cmp', ops, xs } : first
  }
  private parseBitOr(): Node {
    let l = this.parseArith()
    while (
      this.peek()?.t === 'op' &&
      ['|', '^', '&', '<<', '>>'].includes(this.peek()!.v)
    ) {
      const op = this.peek()!.v
      this.p++
      l = { t: 'bin', op, l, r: this.parseArith() }
    }
    return l
  }
  private parseArith(): Node {
    let l = this.parseTerm()
    while (this.isOp('+') || this.isOp('-')) {
      const op = this.peek()!.v
      this.p++
      l = { t: 'bin', op, l, r: this.parseTerm() }
    }
    return l
  }
  private parseTerm(): Node {
    let l = this.parseUnary()
    while (
      this.peek()?.t === 'op' &&
      ['*', '/', '//', '%', '@'].includes(this.peek()!.v)
    ) {
      const op = this.peek()!.v
      this.p++
      l = { t: 'bin', op, l, r: this.parseUnary() }
    }
    return l
  }
  private parseUnary(): Node {
    if (this.isOp('-') || this.isOp('+') || this.isOp('~')) {
      const op = this.peek()!.v
      this.p++
      return { t: 'un', op, x: this.parseUnary() }
    }
    return this.parsePow()
  }
  private parsePow(): Node {
    let base = this.parseAwait()
    if (this.isOp('**')) {
      this.p++
      base = { t: 'bin', op: '**', l: base, r: this.parseUnary() }
    }
    return base
  }
  private parseAwait(): Node {
    if (this.isKw('await')) this.p++
    return this.parsePostfix()
  }

  private parsePostfix(): Node {
    let node = this.parseAtom()
    for (;;) {
      if (this.isOp('.')) {
        this.p++
        const t = this.peek()
        if (!t || t.t !== 'name') throw new Error('attr name')
        this.p++
        node = { t: 'attr', o: node, a: t.v }
      } else if (this.isOp('(')) {
        this.p++
        const args: Node[] = []
        const kw: Array<{ n: string | null; v: Node }> = []
        while (!this.isOp(')')) {
          if (this.done()) throw new Error('unclosed call')
          if (this.isOp('*') || this.isOp('**')) {
            this.p++
            kw.push({ n: null, v: this.parseExpr() })
          } else if (
            this.peek()?.t === 'name' &&
            this.isOp('=', 1) &&
            !this.isOp('==', 1)
          ) {
            const n = this.peek()!.v
            this.p += 2
            kw.push({ n, v: this.parseExpr() })
          } else {
            const e = this.parseExpr()
            if (
              this.isKw('for') ||
              (this.isKw('async') && this.isKw('for', 1))
            ) {
              this.skipComprehension()
              args.push({ t: 'opaque', ids: collectIds(e) })
            } else args.push(e)
          }
          if (this.isOp(',')) this.p++
          else break
        }
        this.expectOp(')')
        node = { t: 'call', f: node, args, kw }
      } else if (this.isOp('[')) {
        this.p++
        const i = this.parseSubscript()
        this.expectOp(']')
        node = { t: 'sub', o: node, i: i.node, slice: i.slice }
      } else break
    }
    return node
  }

  private parseSubscript(): { node: Node; slice: boolean } {
    let slice = false
    let first: Node | null = null
    const parts: Node[] = []
    if (!this.isOp(':')) first = this.parseExprList()
    if (this.isOp(':')) {
      slice = true
      while (this.isOp(':') || !this.isOp(']')) {
        if (this.isOp(':')) this.p++
        else if (!this.done() && !this.isOp(']')) parts.push(this.parseExpr())
        else break
        if (this.done()) throw new Error('unclosed subscript')
      }
    }
    const all = [first, ...parts].filter((x): x is Node => !!x)
    if (slice)
      return {
        node: { t: 'opaque', ids: all.flatMap(collectIds) },
        slice: true,
      }
    return { node: first as Node, slice: false }
  }

  private skipComprehension(): void {
    let depth = 0
    while (!this.done()) {
      const t = this.peek()!
      if (t.t === 'op' && '([{'.includes(t.v)) depth++
      else if (t.t === 'op' && ')]}'.includes(t.v)) {
        if (depth === 0) return
        depth--
      } else if (depth === 0 && t.t === 'op' && t.v === ',') return
      this.p++
    }
  }

  private parseAtom(): Node {
    const t = this.peek()
    if (!t) throw new Error('eof')
    if (t.t === 'num') {
      this.p++
      const v = Number(t.v.replace(/_/g, ''))
      return Number.isNaN(v) ? { t: 'opaque', ids: [] } : { t: 'num', v }
    }
    if (t.t === 'str') {
      // adjacent string literal concatenation
      let value = ''
      let hasFields = false
      const fields: Node[] = []
      while (this.peek()?.t === 'str') {
        const s = this.peek()!
        value += s.v
        if (s.f && s.fields?.length) {
          hasFields = true
          for (const f of s.fields) fields.push(parseExpression(f))
        }
        this.p++
      }
      return { t: 'str', v: value, fields, hasFields }
    }
    if (t.t === 'name') {
      this.p++
      if (t.v === 'True') return { t: 'const', v: true }
      if (t.v === 'False') return { t: 'const', v: false }
      if (t.v === 'None') return { t: 'const', v: null }
      if (KEYWORDS.has(t.v) && t.v !== 'await')
        throw new Error(`keyword ${t.v}`)
      return { t: 'name', n: t.v }
    }
    if (t.t === 'op') {
      if (t.v === '(') {
        this.p++
        if (this.isOp(')')) {
          this.p++
          return { t: 'seq', kind: 'tuple', xs: [] }
        }
        const e = this.parseExprList()
        if (this.isKw('for') || (this.isKw('async') && this.isKw('for', 1))) {
          this.skipComprehension()
          this.expectOp(')')
          return { t: 'opaque', ids: collectIds(e) }
        }
        this.expectOp(')')
        // `(x)` is x; `(x,)` already a tuple
        return e
      }
      if (t.v === '[') {
        this.p++
        const xs: Node[] = []
        while (!this.isOp(']')) {
          if (this.done()) throw new Error('unclosed list')
          const e = this.parseStarOrExpr()
          if (this.isKw('for') || (this.isKw('async') && this.isKw('for', 1))) {
            this.skipComprehension()
            this.expectOp(']')
            return { t: 'opaque', ids: collectIds(e) }
          }
          xs.push(e)
          if (this.isOp(',')) this.p++
          else break
        }
        this.expectOp(']')
        return { t: 'seq', kind: 'list', xs }
      }
      if (t.v === '{') {
        this.p++
        const ks: Array<Node | null> = []
        const vs: Node[] = []
        const setItems: Node[] = []
        let isDict = false
        while (!this.isOp('}')) {
          if (this.done()) throw new Error('unclosed brace')
          if (this.isOp('**')) {
            this.p++
            ks.push(null)
            vs.push(this.parseBitOr())
            isDict = true
          } else {
            const k = this.parseStarOrExpr()
            if (this.isOp(':')) {
              this.p++
              const v = this.parseExpr()
              isDict = true
              if (
                this.isKw('for') ||
                (this.isKw('async') && this.isKw('for', 1))
              ) {
                this.skipComprehension()
                this.expectOp('}')
                return {
                  t: 'opaque',
                  ids: [...collectIds(k), ...collectIds(v)],
                }
              }
              ks.push(k)
              vs.push(v)
            } else {
              if (
                this.isKw('for') ||
                (this.isKw('async') && this.isKw('for', 1))
              ) {
                this.skipComprehension()
                this.expectOp('}')
                return { t: 'opaque', ids: collectIds(k) }
              }
              setItems.push(k)
            }
          }
          if (this.isOp(',')) this.p++
          else break
        }
        this.expectOp('}')
        // `{}` is an empty dict in Python, not a set
        const emptyBraces = !isDict && setItems.length === 0
        return isDict || emptyBraces
          ? { t: 'dict', ks, vs }
          : { t: 'seq', kind: 'set', xs: setItems }
      }
      if (t.v === '...') {
        this.p++
        return { t: 'const', v: null }
      }
    }
    throw new Error(`unexpected ${t.v}`)
  }
}

export function collectIds(n: Node): string[] {
  switch (n.t) {
    case 'name':
      return [n.n]
    case 'str':
      return n.fields.flatMap(collectIds)
    case 'attr':
      return collectIds(n.o)
    case 'call':
      return [
        ...collectIds(n.f),
        ...n.args.flatMap(collectIds),
        ...n.kw.flatMap(k => collectIds(k.v)),
      ]
    case 'sub':
      return [...collectIds(n.o), ...collectIds(n.i)]
    case 'bin':
      return [...collectIds(n.l), ...collectIds(n.r)]
    case 'un':
      return collectIds(n.x)
    case 'cmp':
      return n.xs.flatMap(collectIds)
    case 'bool':
      return n.xs.flatMap(collectIds)
    case 'tern':
      return [...collectIds(n.c), ...collectIds(n.a), ...collectIds(n.b)]
    case 'seq':
      return n.xs.flatMap(collectIds)
    case 'dict':
      return [
        ...n.ks.flatMap(k => (k ? collectIds(k) : [])),
        ...n.vs.flatMap(collectIds),
      ]
    case 'opaque':
      return n.ids
    default:
      return []
  }
}

/** Parse a full expression from tokens; falls back to an opaque node. */
export function parseTokens(toks: Tok[]): Node {
  if (!toks.length) return { t: 'opaque', ids: [] }
  try {
    const p = new ExprParser(toks)
    const e = p.parseExprList()
    if (!p.done()) throw new Error('trailing tokens')
    return e
  } catch {
    return { t: 'opaque', ids: identifiersOf(toks) }
  }
}

export function parseExpression(src: string): Node {
  return parseTokens(tokenize(src))
}

// ---------------------------------------------------------------------------
// Statements / blocks
// ---------------------------------------------------------------------------

export type Stmt =
  | { k: 'simple'; toks: Tok[]; line: number; endLine: number }
  | {
      k: 'if'
      branches: Array<{
        cond: Tok[]
        body: Stmt[]
        line: number
        endLine: number
      }>
      orelse: Stmt[]
    }
  | {
      k: 'for'
      target: Tok[]
      iter: Tok[]
      body: Stmt[]
      line: number
      endLine: number
    }
  | { k: 'while'; cond: Tok[]; body: Stmt[]; line: number; endLine: number }
  | {
      k: 'try'
      body: Stmt[]
      handlers: Array<{ name?: string; body: Stmt[] }>
      orelse: Stmt[]
      final: Stmt[]
    }
  | { k: 'with'; items: Tok[]; body: Stmt[]; line: number; endLine: number }
  | {
      k: 'def'
      name: string
      params: Tok[]
      decorators: Tok[][]
      body: Stmt[]
      line: number
      endLine: number
    }
  | { k: 'class'; name: string; body: Stmt[] }
  | {
      k: 'match'
      subject: Tok[]
      cases: Array<{ pat: Tok[]; guard?: Tok[]; body: Stmt[] }>
      line: number
      endLine: number
    }

interface Header {
  head: Tok[]
  inline: Tok[]
}

/** Split `header: inline-body` at the header's top-level colon. */
function splitHeader(toks: Tok[]): Header | null {
  let depth = 0
  let lambdas = 0
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i]
    if (t.t !== 'op') {
      if (t.t === 'name' && t.v === 'lambda') lambdas++
      continue
    }
    if ('([{'.includes(t.v)) depth++
    else if (')]}'.includes(t.v)) depth--
    else if (depth === 0 && t.v === ':') {
      if (lambdas > 0) {
        lambdas--
        continue
      }
      return { head: toks.slice(0, i), inline: toks.slice(i + 1) }
    }
  }
  return null
}

function splitSemicolons(toks: Tok[]): Tok[][] {
  const out: Tok[][] = []
  let cur: Tok[] = []
  let depth = 0
  for (const t of toks) {
    if (t.t === 'op') {
      if ('([{'.includes(t.v)) depth++
      else if (')]}'.includes(t.v)) depth--
      else if (depth === 0 && t.v === ';') {
        if (cur.length) out.push(cur)
        cur = []
        continue
      }
    }
    cur.push(t)
  }
  if (cur.length) out.push(cur)
  return out
}

const COMPOUND = new Set([
  'if',
  'elif',
  'else',
  'for',
  'while',
  'try',
  'except',
  'finally',
  'with',
  'def',
  'class',
  'match',
  'case',
])

export function parseBlock(lines: LogicalLine[]): Stmt[] {
  const toks = lines.map(l => tokenize(l.text))
  let i = 0

  const inlineBody = (inline: Tok[], line: number, endLine: number): Stmt[] =>
    splitSemicolons(inline).map(t => ({
      k: 'simple' as const,
      toks: t,
      line,
      endLine,
    }))

  function block(indent: number): Stmt[] {
    const out: Stmt[] = []
    while (i < lines.length && lines[i].indent === indent) {
      out.push(...statement(indent))
    }
    return out
  }

  /** Body after a header: inline statements or the following deeper block. */
  function body(h: Header, owner: LogicalLine): Stmt[] {
    if (h.inline.length) return inlineBody(h.inline, owner.line, owner.endLine)
    if (i < lines.length && lines[i].indent > owner.indent)
      return block(lines[i].indent)
    return []
  }

  function statement(indent: number): Stmt[] {
    const ln = lines[i]
    let tk = toks[i]
    i++
    if (!tk.length) return []

    // decorators
    const decorators: Tok[][] = []
    while (tk[0]?.t === 'op' && tk[0].v === '@') {
      decorators.push(tk.slice(1))
      if (i >= lines.length) return []
      tk = toks[i]
      i++
    }
    let kwIdx = 0
    if (tk[0]?.t === 'name' && tk[0].v === 'async' && tk[1]?.t === 'name')
      kwIdx = 1
    const kw = tk[kwIdx]
    const isKw = kw?.t === 'name' && COMPOUND.has(kw.v)
    const h = isKw ? splitHeader(tk.slice(kwIdx + 1)) : null
    // `match`/`case` are soft keywords: require a header colon and no assignment
    const softOk =
      !kw ||
      !['match', 'case'].includes(kw.v) ||
      (h &&
        !tk
          .slice(kwIdx + 1, kwIdx + 2)
          .some(
            t =>
              t.t === 'op' &&
              ['=', '.', '(', ')', ','].includes(t.v) &&
              kw.v === 'match' &&
              t.v !== '('
          ))

    if (!isKw || !h || !softOk) {
      return splitSemicolons(tk).map(t => ({
        k: 'simple' as const,
        toks: t,
        line: ln.line,
        endLine: ln.endLine,
      }))
    }
    const owner = ln
    switch (kw.v) {
      case 'if': {
        const branches = [
          {
            cond: h.head,
            body: body(h, owner),
            line: ln.line,
            endLine: ln.endLine,
          },
        ]
        let orelse: Stmt[] = []
        for (;;) {
          if (i >= lines.length || lines[i].indent !== indent) break
          const nk = toks[i]
          if (nk[0]?.t === 'name' && nk[0].v === 'elif') {
            const nl = lines[i]
            const nh = splitHeader(nk.slice(1))
            i++
            if (!nh) break
            branches.push({
              cond: nh.head,
              body: body(nh, nl),
              line: nl.line,
              endLine: nl.endLine,
            })
          } else if (
            nk[0]?.t === 'name' &&
            nk[0].v === 'else' &&
            nk[1]?.t === 'op' &&
            nk[1].v === ':'
          ) {
            const nl = lines[i]
            const nh = splitHeader(nk.slice(1)) || {
              head: [],
              inline: nk.slice(2),
            }
            i++
            orelse = body(nh, nl)
            break
          } else break
        }
        return [{ k: 'if', branches, orelse }]
      }
      case 'for': {
        const inIdx = h.head.findIndex(t => t.t === 'name' && t.v === 'in')
        const target = inIdx >= 0 ? h.head.slice(0, inIdx) : []
        const iter = inIdx >= 0 ? h.head.slice(inIdx + 1) : h.head
        const b = body(h, owner)
        skipElse(indent)
        return [
          {
            k: 'for',
            target,
            iter,
            body: b,
            line: ln.line,
            endLine: ln.endLine,
          },
        ]
      }
      case 'while': {
        const b = body(h, owner)
        skipElse(indent)
        return [
          {
            k: 'while',
            cond: h.head,
            body: b,
            line: ln.line,
            endLine: ln.endLine,
          },
        ]
      }
      case 'try': {
        const b = body(h, owner)
        const handlers: Array<{ name?: string; body: Stmt[] }> = []
        let orelse: Stmt[] = []
        let final: Stmt[] = []
        for (;;) {
          if (i >= lines.length || lines[i].indent !== indent) break
          const nk = toks[i]
          const first = nk[0]?.t === 'name' ? nk[0].v : ''
          const nl = lines[i]
          if (first === 'except') {
            const nh = splitHeader(nk.slice(1)) || { head: [], inline: [] }
            i++
            const asIdx = nh.head.findIndex(t => t.t === 'name' && t.v === 'as')
            handlers.push({
              name: asIdx >= 0 ? nh.head[asIdx + 1]?.v : undefined,
              body: body(nh, nl),
            })
          } else if (first === 'else') {
            const nh = splitHeader(nk.slice(1)) || { head: [], inline: [] }
            i++
            orelse = body(nh, nl)
          } else if (first === 'finally') {
            const nh = splitHeader(nk.slice(1)) || { head: [], inline: [] }
            i++
            final = body(nh, nl)
          } else break
        }
        return [{ k: 'try', body: b, handlers, orelse, final }]
      }
      case 'with':
        return [
          {
            k: 'with',
            items: h.head,
            body: body(h, owner),
            line: ln.line,
            endLine: ln.endLine,
          },
        ]
      case 'def': {
        const name = h.head[0]?.v || ''
        const params = h.head.slice(
          h.head.findIndex(t => t.t === 'op' && t.v === '(') + 1
        )
        return [
          {
            k: 'def',
            name,
            params,
            decorators,
            body: body(h, owner),
            line: ln.line,
            endLine: ln.endLine,
          },
        ]
      }
      case 'class':
        return [{ k: 'class', name: h.head[0]?.v || '', body: body(h, owner) }]
      case 'match': {
        const cases: Array<{ pat: Tok[]; guard?: Tok[]; body: Stmt[] }> = []
        if (!h.inline.length && i < lines.length && lines[i].indent > indent) {
          const ci = lines[i].indent
          while (i < lines.length && lines[i].indent === ci) {
            const ck = toks[i]
            const cl = lines[i]
            if (!(ck[0]?.t === 'name' && ck[0].v === 'case')) {
              i++
              continue
            }
            const ch = splitHeader(ck.slice(1))
            i++
            if (!ch) continue
            const ifIdx = ch.head.findIndex(t => t.t === 'name' && t.v === 'if')
            cases.push({
              pat: ifIdx >= 0 ? ch.head.slice(0, ifIdx) : ch.head,
              guard: ifIdx >= 0 ? ch.head.slice(ifIdx + 1) : undefined,
              body: body(ch, cl),
            })
          }
        }
        return [
          {
            k: 'match',
            subject: h.head,
            cases,
            line: ln.line,
            endLine: ln.endLine,
          },
        ]
      }
      default:
        // stray elif/else/except/finally/case — ignore its body
        body(h, owner)
        return []
    }
  }

  function skipElse(indent: number): void {
    if (i < lines.length && lines[i].indent === indent) {
      const nk = toks[i]
      if (
        nk[0]?.t === 'name' &&
        nk[0].v === 'else' &&
        nk[1]?.t === 'op' &&
        nk[1].v === ':'
      ) {
        const nl = lines[i]
        i++
        const nh = splitHeader(nk.slice(1)) || { head: [], inline: nk.slice(2) }
        void body(nh, nl)
      }
    }
  }

  const stmts: Stmt[] = []
  while (i < lines.length) {
    const base = lines[i].indent
    const before = i
    stmts.push(...block(base))
    // dedent below the first line's indent: continue at whatever comes next
    if (i === before) i++
  }
  return stmts
}
