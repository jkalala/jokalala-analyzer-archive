/**
 * Semgrep-lite AST pattern IR + duck-typed matcher (P4 MVP).
 *
 * Supports CallExpression / MemberExpression / Identifier / literals /
 * `new` calls, `$META` bindings with text unification, and limited `...`
 * in argument lists. No Babel dependency — callers parse and pass nodes.
 */

export type AstPat =
  | { kind: 'meta'; name: string }
  | { kind: 'id'; name: string }
  | { kind: 'literal'; value: string | number | boolean | null }
  | { kind: 'member'; object: AstPat; property: AstPat }
  | {
      kind: 'call'
      callee: AstPat
      args: AstPat[]
      /** Keyword args: `shell=True` (Python-style). */
      kwargs?: Array<{ name: string; value: AstPat }>
      /** Trailing bare `...` — extra args allowed after `args`. */
      ellipsis?: boolean
      /** Semgrep `$...ARGS` — bind remaining args text under this name. */
      restMeta?: string
      /** `new Foo(...)` */
      isNew?: boolean
    }
  | { kind: 'assign'; left: AstPat; right: AstPat }
  /**
   * JSX attribute shorthand: `dangerouslySetInnerHTML={$VAL}` or
   * `dangerouslySetInnerHTML={...}`.
   */
  | { kind: 'jsx-attr'; name: string; value?: AstPat; ellipsisValue?: boolean }

/** Minimal AST duck type compatible with Babel nodes. */
export interface AstLikeNode {
  type: string
  name?: string
  value?: unknown
  raw?: string
  callee?: AstLikeNode | null
  arguments?: Array<AstLikeNode | null>
  object?: AstLikeNode | null
  property?: AstLikeNode | null
  computed?: boolean
  left?: AstLikeNode | null
  right?: AstLikeNode | null
  operator?: string
  start?: number | null
  end?: number | null
  loc?: {
    start: { line: number; column: number }
    end: { line: number; column: number }
  } | null
  body?: AstLikeNode | AstLikeNode[] | null
  program?: AstLikeNode
  expression?: AstLikeNode | null
  declarations?: AstLikeNode[]
  init?: AstLikeNode | null
  elements?: Array<AstLikeNode | null>
  properties?: AstLikeNode[]
  key?: AstLikeNode | null
  id?: AstLikeNode | null
  params?: AstLikeNode[]
  argument?: AstLikeNode | null
  /** Python keyword_argument / synthetic kwarg node */
  keyword?: string | null
  [key: string]: unknown
}

export interface AstPatternMatch {
  node: AstLikeNode
  start: number
  end: number
  matchedText: string
  bindings: Record<string, { node: AstLikeNode; text: string }>
  line: number
  column: number
  endLine: number
  endColumn: number
}

type Tok =
  | { t: 'meta'; name: string }
  | { t: 'meta_ellipsis'; name: string }
  | { t: 'id'; name: string }
  | { t: 'str'; value: string }
  | { t: 'num'; value: number }
  | { t: 'bool'; value: boolean }
  | { t: 'null' }
  | { t: 'dot' }
  | { t: 'lparen' }
  | { t: 'rparen' }
  | { t: 'lbrace' }
  | { t: 'rbrace' }
  | { t: 'comma' }
  | { t: 'eq' }
  | { t: 'ellipsis' }
  | { t: 'new' }
  | { t: 'eof' }

function tokenize(src: string): Tok[] {
  const tokens: Tok[] = []
  let i = 0
  const s = src.trim()
  while (i < s.length) {
    const c = s[i]
    if (/\s/.test(c)) {
      i++
      continue
    }
    if (s.startsWith('...', i)) {
      tokens.push({ t: 'ellipsis' })
      i += 3
      continue
    }
    if (c === '.') {
      tokens.push({ t: 'dot' })
      i++
      continue
    }
    if (c === '(') {
      tokens.push({ t: 'lparen' })
      i++
      continue
    }
    if (c === ')') {
      tokens.push({ t: 'rparen' })
      i++
      continue
    }
    if (c === '{') {
      tokens.push({ t: 'lbrace' })
      i++
      continue
    }
    if (c === '}') {
      tokens.push({ t: 'rbrace' })
      i++
      continue
    }
    if (c === ',') {
      tokens.push({ t: 'comma' })
      i++
      continue
    }
    if (c === '=') {
      tokens.push({ t: 'eq' })
      i++
      continue
    }
    if (c === "'" || c === '"' || c === '`') {
      const quote = c
      i++
      let value = ''
      while (i < s.length && s[i] !== quote) {
        if (s[i] === '\\' && i + 1 < s.length) {
          value += s[i + 1]
          i += 2
          continue
        }
        value += s[i]
        i++
      }
      if (s[i] === quote) i++
      tokens.push({ t: 'str', value })
      continue
    }
    if (c === '$') {
      const rest = s.slice(i).match(/^\$\.\.\.([A-Z_][A-Z0-9_]*)/)
      if (rest) {
        tokens.push({ t: 'meta_ellipsis', name: rest[1] })
        i += rest[0].length
        continue
      }
      const m = s.slice(i).match(/^\$([A-Z_][A-Z0-9_]*)/)
      if (!m) throw new Error(`Invalid metavar at ${i}`)
      tokens.push({ t: 'meta', name: m[1] })
      i += m[0].length
      continue
    }
    if (/[0-9]/.test(c)) {
      const m = s.slice(i).match(/^[0-9]+(?:\.[0-9]+)?/)
      if (!m) throw new Error(`Invalid number at ${i}`)
      tokens.push({ t: 'num', value: Number(m[0]) })
      i += m[0].length
      continue
    }
    if (/[A-Za-z_$]/.test(c)) {
      const m = s.slice(i).match(/^[A-Za-z_$][\w$]*/)
      if (!m) throw new Error(`Invalid ident at ${i}`)
      const name = m[0]
      if (name === 'new') tokens.push({ t: 'new' })
      else if (name === 'true' || name === 'True')
        tokens.push({ t: 'bool', value: true })
      else if (name === 'false' || name === 'False')
        tokens.push({ t: 'bool', value: false })
      else if (name === 'null' || name === 'None') tokens.push({ t: 'null' })
      else tokens.push({ t: 'id', name })
      i += name.length
      continue
    }
    throw new Error(`Unexpected character '${c}' in AST pattern`)
  }
  tokens.push({ t: 'eof' })
  return tokens
}

class Parser {
  private i = 0
  constructor(private tokens: Tok[]) {}

  private peek(): Tok {
    return this.tokens[this.i] || { t: 'eof' }
  }

  private next(): Tok {
    return this.tokens[this.i++] || { t: 'eof' }
  }

  private expect(t: Tok['t']): Tok {
    const tok = this.next()
    if (tok.t !== t) throw new Error(`Expected ${t}, got ${tok.t}`)
    return tok
  }

  parse(): AstPat {
    // JSX attribute shorthand: name={...} / name={$VAL}
    if (this.peek().t === 'id') {
      const saved = this.i
      const nameTok = this.next() as Extract<Tok, { t: 'id' }>
      if (this.peek().t === 'eq' && this.tokens[this.i + 1]?.t === 'lbrace') {
        this.next() // =
        this.expect('lbrace')
        let value: AstPat | undefined
        let ellipsisValue = false
        if (this.peek().t === 'ellipsis') {
          this.next()
          ellipsisValue = true
        } else if (this.peek().t === 'meta_ellipsis') {
          const t = this.next() as Extract<Tok, { t: 'meta_ellipsis' }>
          value = { kind: 'meta', name: t.name }
          ellipsisValue = true
        } else if (this.peek().t !== 'rbrace') {
          value = this.parseAssign()
        } else {
          ellipsisValue = true
        }
        this.expect('rbrace')
        if (this.peek().t === 'eof') {
          return {
            kind: 'jsx-attr',
            name: nameTok.name,
            value,
            ellipsisValue: ellipsisValue || undefined,
          }
        }
      }
      this.i = saved
    }

    const expr = this.parseAssign()
    if (this.peek().t !== 'eof') {
      throw new Error(`Trailing tokens in AST pattern (${this.peek().t})`)
    }
    return expr
  }

  private parseAssign(): AstPat {
    const left = this.parseCallMember()
    if (this.peek().t === 'eq') {
      this.next()
      const right = this.parseAssign()
      return { kind: 'assign', left, right }
    }
    return left
  }

  private parseCallMember(): AstPat {
    let node = this.parsePrimary()
    for (;;) {
      if (this.peek().t === 'dot') {
        this.next()
        const propTok = this.next()
        let property: AstPat
        if (propTok.t === 'meta')
          property = { kind: 'meta', name: propTok.name }
        else if (propTok.t === 'id')
          property = { kind: 'id', name: propTok.name }
        else throw new Error('Expected property after "."')
        node = { kind: 'member', object: node, property }
        continue
      }
      if (this.peek().t === 'lparen') {
        this.next()
        const argPart = this.parseArgs()
        this.expect('rparen')
        node = {
          kind: 'call',
          callee: node,
          args: argPart.args,
          kwargs: argPart.kwargs,
          ellipsis: argPart.ellipsis,
          restMeta: argPart.restMeta,
        }
        continue
      }
      break
    }
    return node
  }

  private parsePrimary(): AstPat {
    const tok = this.peek()
    if (tok.t === 'new') {
      this.next()
      const callee = this.parseCallMember()
      // `new Foo` or `new Foo()` — if already a call, mark isNew; else require call
      if (callee.kind === 'call') {
        return { ...callee, isNew: true }
      }
      if (this.peek().t === 'lparen') {
        this.next()
        const argPart = this.parseArgs()
        this.expect('rparen')
        return {
          kind: 'call',
          callee,
          args: argPart.args,
          kwargs: argPart.kwargs,
          ellipsis: argPart.ellipsis,
          restMeta: argPart.restMeta,
          isNew: true,
        }
      }
      return { kind: 'call', callee, args: [], isNew: true }
    }
    this.next()
    if (tok.t === 'meta') return { kind: 'meta', name: tok.name }
    if (tok.t === 'id') return { kind: 'id', name: tok.name }
    if (tok.t === 'str') return { kind: 'literal', value: tok.value }
    if (tok.t === 'num') return { kind: 'literal', value: tok.value }
    if (tok.t === 'bool') return { kind: 'literal', value: tok.value }
    if (tok.t === 'null') return { kind: 'literal', value: null }
    if (tok.t === 'lparen') {
      const inner = this.parseAssign()
      this.expect('rparen')
      return inner
    }
    throw new Error(`Unexpected token ${tok.t}`)
  }

  private parseArgs(): {
    args: AstPat[]
    kwargs?: Array<{ name: string; value: AstPat }>
    ellipsis?: boolean
    restMeta?: string
  } {
    const args: AstPat[] = []
    const kwargs: Array<{ name: string; value: AstPat }> = []
    let ellipsis = false
    let restMeta: string | undefined
    if (this.peek().t === 'rparen') return { args }
    for (;;) {
      if (this.peek().t === 'ellipsis') {
        this.next()
        ellipsis = true
        // Allow kwargs after bare ... : (..., shell=True)
        if (this.peek().t === 'comma') {
          this.next()
          continue
        }
        break
      }
      if (this.peek().t === 'meta_ellipsis') {
        const t = this.next() as Extract<Tok, { t: 'meta_ellipsis' }>
        ellipsis = true
        restMeta = t.name
        if (this.peek().t === 'comma') {
          this.next()
          continue
        }
        break
      }
      // Keyword arg: name=value (Python-style)
      if (this.peek().t === 'id' && this.tokens[this.i + 1]?.t === 'eq') {
        const nameTok = this.next() as Extract<Tok, { t: 'id' }>
        this.next() // =
        const value = this.parseCallMember()
        kwargs.push({ name: nameTok.name, value })
      } else {
        args.push(this.parseAssign())
      }
      if (this.peek().t === 'comma') {
        this.next()
        continue
      }
      break
    }
    return {
      args,
      kwargs: kwargs.length ? kwargs : undefined,
      ellipsis: ellipsis || undefined,
      restMeta,
    }
  }
}

/**
 * Parse a Semgrep-like surface pattern into an AST pattern IR.
 * @example parseAstPattern('eval($CODE)')
 * @example parseAstPattern('$OBJ.innerHTML = $HTML')
 */
export function parseAstPattern(pattern: string): AstPat {
  if (!pattern || !pattern.trim()) {
    throw new Error('AST pattern must be non-empty')
  }
  return new Parser(tokenize(pattern)).parse()
}

function nodeSpan(
  node: AstLikeNode,
  code: string
): { start: number; end: number } {
  if (typeof node.start === 'number' && typeof node.end === 'number') {
    return { start: node.start, end: node.end }
  }
  return { start: 0, end: Math.min(code.length, 1) }
}

function nodeText(node: AstLikeNode, code: string): string {
  if (typeof node.start === 'number' && typeof node.end === 'number') {
    return code.slice(node.start, node.end)
  }
  if (typeof node.value === 'string') return node.value
  return ''
}

function locOf(node: AstLikeNode): {
  line: number
  column: number
  endLine: number
  endColumn: number
} {
  const loc = node.loc
  if (!loc) return { line: 1, column: 1, endLine: 1, endColumn: 1 }
  return {
    line: loc.start.line,
    column: loc.start.column + 1,
    endLine: loc.end.line,
    endColumn: loc.end.column + 1,
  }
}

type Bindings = Map<string, { node: AstLikeNode; text: string }>

/**
 * Flatten a callee pattern to a dotted string for tree-sitter adapters that
 * emit `Identifier { name: "os.system" }` / `"Runtime.getRuntime().exec"`.
 */
export function flattenCalleePattern(pat: AstPat): string | null {
  if (pat.kind === 'id') return pat.name
  if (pat.kind === 'member') {
    const obj = flattenCalleePattern(pat.object)
    const prop = flattenCalleePattern(pat.property)
    if (obj && prop) return `${obj}.${prop}`
    return null
  }
  if (pat.kind === 'call') {
    // Zero-arg calls only: Runtime.getRuntime() — kwargs/args break flatten
    if (
      pat.args.length > 0 ||
      pat.restMeta ||
      (pat.kwargs && pat.kwargs.length > 0)
    ) {
      return null
    }
    const callee = flattenCalleePattern(pat.callee)
    return callee ? `${callee}()` : null
  }
  return null
}

function matchPat(
  pat: AstPat,
  node: AstLikeNode | null | undefined,
  code: string,
  bindings: Bindings,
  constraints?: Record<string, string>
): boolean {
  if (!node) return false

  if (pat.kind === 'meta') {
    const text = nodeText(node, code)
    const prev = bindings.get(pat.name)
    if (prev) {
      // Unify: same source text (Semgrep-lite)
      return prev.text === text
    }
    const constraint = constraints?.[pat.name]
    if (constraint) {
      try {
        if (!new RegExp(constraint).test(text)) return false
      } catch {
        return false
      }
    }
    bindings.set(pat.name, { node, text })
    return true
  }

  if (pat.kind === 'id') {
    return node.type === 'Identifier' && node.name === pat.name
  }

  if (pat.kind === 'literal') {
    if (node.type === 'StringLiteral' || node.type === 'Literal') {
      // Python True/False often arrive as Identifier or Literal with text
      if (typeof pat.value === 'boolean') {
        if (node.value === pat.value) return true
        if (node.value === 'True' && pat.value === true) return true
        if (node.value === 'False' && pat.value === false) return true
        if (node.value === 'None' && pat.value === null) return true
      }
      return node.value === pat.value
    }
    if (node.type === 'NumericLiteral') return node.value === pat.value
    if (node.type === 'BooleanLiteral') return node.value === pat.value
    if (node.type === 'NullLiteral') return pat.value === null
    // tree-sitter: True/False as identifier
    if (
      typeof pat.value === 'boolean' &&
      node.type === 'Identifier' &&
      typeof node.name === 'string'
    ) {
      if (pat.value === true && (node.name === 'True' || node.name === 'true'))
        return true
      if (
        pat.value === false &&
        (node.name === 'False' || node.name === 'false')
      )
        return true
    }
    if (
      pat.value === null &&
      node.type === 'Identifier' &&
      node.name === 'None'
    )
      return true
    if (node.type === 'TemplateLiteral') {
      // Only match empty/static single quasi if pattern is string — skip
      return false
    }
    return false
  }

  if (pat.kind === 'member') {
    // Flat dotted Identifier from tree-sitter adapters (os.system)
    if (node.type === 'Identifier' && typeof node.name === 'string') {
      const flat = flattenCalleePattern(pat)
      return flat !== null && node.name === flat
    }
    if (node.type !== 'MemberExpression') return false
    if (node.computed) {
      // Only non-computed for MVP unless property is meta
      if (pat.property.kind !== 'meta') return false
    }
    return (
      matchPat(pat.object, node.object, code, bindings, constraints) &&
      matchPat(pat.property, node.property, code, bindings, constraints)
    )
  }

  if (pat.kind === 'call') {
    if (pat.isNew) {
      if (node.type !== 'NewExpression') {
        // Flat adapter: CallExpression with callee "new Type"
        if (
          node.type === 'CallExpression' &&
          node.callee?.type === 'Identifier' &&
          typeof node.callee.name === 'string' &&
          node.callee.name.startsWith('new ')
        ) {
          const want = flattenCalleePattern(pat.callee)
          const got = node.callee.name.replace(/^new\s+/, '')
          if (!want || want !== got) return false
          // fall through to args matching below using synthetic shape
        } else {
          return false
        }
      }
    } else if (node.type !== 'CallExpression') {
      return false
    }

    const isFlatNew =
      pat.isNew &&
      node.type === 'CallExpression' &&
      node.callee?.type === 'Identifier' &&
      typeof node.callee.name === 'string' &&
      node.callee.name.startsWith('new ')

    if (!isFlatNew && node.type === 'NewExpression') {
      if (!matchPat(pat.callee, node.callee, code, bindings, constraints)) {
        return false
      }
    } else if (!isFlatNew) {
      if (!matchPat(pat.callee, node.callee, code, bindings, constraints)) {
        // Flat Identifier callee: os.system / Runtime.getRuntime().exec
        const flat = flattenCalleePattern(pat.callee)
        if (
          !(
            flat &&
            node.callee?.type === 'Identifier' &&
            node.callee.name === flat
          )
        ) {
          return false
        }
      }
    }

    const rawArgs = (node.arguments || []).filter(Boolean) as AstLikeNode[]
    const positional: AstLikeNode[] = []
    const kwByName = new Map<string, AstLikeNode>()
    for (const a of rawArgs) {
      if (a.type === 'KeywordArgument' && typeof a.name === 'string') {
        kwByName.set(a.name, a.value as AstLikeNode)
      } else if (
        a.type === 'KeywordArgument' &&
        typeof a.keyword === 'string'
      ) {
        kwByName.set(a.keyword, (a.value as AstLikeNode) || a)
      } else {
        positional.push(a)
      }
    }

    const allowExtra = Boolean(pat.ellipsis || pat.restMeta)
    if (allowExtra) {
      if (positional.length < pat.args.length) return false
    } else if (positional.length !== pat.args.length) {
      return false
    }
    for (let i = 0; i < pat.args.length; i++) {
      if (!matchPat(pat.args[i], positional[i], code, bindings, constraints)) {
        return false
      }
    }
    if (pat.kwargs) {
      for (const kw of pat.kwargs) {
        const val = kwByName.get(kw.name)
        if (!val) return false
        if (!matchPat(kw.value, val, code, bindings, constraints)) return false
      }
    }
    if (pat.restMeta) {
      const rest = positional.slice(pat.args.length)
      const text = rest.map(a => nodeText(a, code)).join(', ')
      const prev = bindings.get(pat.restMeta)
      if (prev && prev.text !== text) return false
      const constraint = constraints?.[pat.restMeta]
      if (constraint) {
        try {
          if (!new RegExp(constraint).test(text)) return false
        } catch {
          return false
        }
      }
      bindings.set(pat.restMeta, {
        node: rest[0] || node,
        text,
      })
    }
    return true
  }

  if (pat.kind === 'assign') {
    if (node.type !== 'AssignmentExpression') return false
    if (node.operator && node.operator !== '=') return false
    return (
      matchPat(pat.left, node.left, code, bindings, constraints) &&
      matchPat(pat.right, node.right, code, bindings, constraints)
    )
  }

  if (pat.kind === 'jsx-attr') {
    if (node.type !== 'JSXAttribute') return false
    const nameNode = node.name as unknown as AstLikeNode | undefined
    let attrName = ''
    if (nameNode?.type === 'JSXIdentifier')
      attrName = String(nameNode.name || '')
    else if (nameNode?.type === 'JSXNamespacedName') {
      const n = nameNode.name as unknown as AstLikeNode | undefined
      attrName = String(n?.name || '')
    }
    if (attrName !== pat.name) return false
    if (pat.ellipsisValue && !pat.value) return true
    const val = node.value as AstLikeNode | null | undefined
    if (!pat.value) return true
    if (!val) return false
    if (val.type === 'JSXExpressionContainer') {
      return matchPat(
        pat.value,
        val.expression as AstLikeNode,
        code,
        bindings,
        constraints
      )
    }
    return matchPat(pat.value, val, code, bindings, constraints)
  }

  return false
}

/** Depth-first walk of common Babel node shapes. */
export function walkAstLike(
  node: AstLikeNode | null | undefined,
  visit: (n: AstLikeNode) => void,
  seen = new Set<AstLikeNode>()
): void {
  if (!node || typeof node !== 'object') return
  if (seen.has(node)) return
  seen.add(node)
  visit(node)

  const keys = [
    'body',
    'program',
    'expression',
    'callee',
    'object',
    'property',
    'left',
    'right',
    'init',
    'id',
    'key',
    'argument',
    'discriminant',
    'test',
    'consequent',
    'alternate',
    'block',
    'handler',
    'finalizer',
    'superClass',
    'tag',
    'quasi',
    'openingElement',
    'closingElement',
    'name',
    'value',
  ] as const

  for (const k of keys) {
    const child = node[k as string]
    if (Array.isArray(child)) {
      for (const c of child) walkAstLike(c as AstLikeNode, visit, seen)
    } else if (
      child &&
      typeof child === 'object' &&
      'type' in (child as object)
    ) {
      walkAstLike(child as AstLikeNode, visit, seen)
    }
  }

  for (const k of [
    'arguments',
    'params',
    'elements',
    'properties',
    'declarations',
    'cases',
    'expressions',
    'attributes',
    'children',
  ] as const) {
    const arr = node[k as string]
    if (Array.isArray(arr)) {
      for (const c of arr) walkAstLike(c as AstLikeNode, visit, seen)
    }
  }

  // BlockStatement / Program body
  if (Array.isArray(node.body)) {
    for (const c of node.body) walkAstLike(c, visit, seen)
  } else if (node.body && typeof node.body === 'object') {
    walkAstLike(node.body as AstLikeNode, visit, seen)
  }
}

/**
 * Find all matches of an AST pattern under `root`.
 */
export function findAstPatternMatches(
  root: AstLikeNode,
  code: string,
  pattern: AstPat | string,
  constraints?: Record<string, string>
): AstPatternMatch[] {
  const pat = typeof pattern === 'string' ? parseAstPattern(pattern) : pattern
  const matches: AstPatternMatch[] = []

  walkAstLike(root, node => {
    // Fast shape filter
    if (pat.kind === 'call' && pat.isNew) {
      const flatNew =
        node.type === 'CallExpression' &&
        node.callee?.type === 'Identifier' &&
        typeof node.callee.name === 'string' &&
        node.callee.name.startsWith('new ')
      if (node.type !== 'NewExpression' && !flatNew) return
    }
    if (pat.kind === 'call' && !pat.isNew && node.type !== 'CallExpression') {
      return
    }
    if (pat.kind === 'member' && node.type !== 'MemberExpression') return
    if (pat.kind === 'assign' && node.type !== 'AssignmentExpression') return
    if (pat.kind === 'id' && node.type !== 'Identifier') return
    if (pat.kind === 'jsx-attr' && node.type !== 'JSXAttribute') return

    const bindings: Bindings = new Map()
    if (!matchPat(pat, node, code, bindings, constraints)) return

    const { start, end } = nodeSpan(node, code)
    const loc = locOf(node)
    const bindingObj: AstPatternMatch['bindings'] = {}
    for (const [k, v] of bindings) bindingObj[k] = v

    matches.push({
      node,
      start,
      end,
      matchedText: code.slice(start, end),
      bindings: bindingObj,
      line: loc.line,
      column: loc.column,
      endLine: loc.endLine,
      endColumn: loc.endColumn,
    })
  })

  return matches
}

export function isAstPatternEngine(engine: string | undefined): boolean {
  return engine === 'ast-pattern'
}
