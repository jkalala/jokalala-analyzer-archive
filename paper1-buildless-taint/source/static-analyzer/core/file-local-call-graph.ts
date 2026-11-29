/**
 * File-local call graph helpers (P2) — JS/TS same-file only.
 *
 * Maps simple Identifier callees to local function names (FunctionDeclaration
 * and `const`/`let` arrow / function expressions) so the data-flow analyzer
 * can wire `fn.return → call_result` and arg→param edges.
 */

import type { ASTNode } from '../types'

export interface LocalFunctionDef {
  name: string
  node: ASTNode
  /** Absolute fileMap path where the function body was defined (P2e re-exports) */
  sourcePath?: string
}

export interface LocalCallSite {
  callee: string
  node: ASTNode
  line: number
  column: number
}

function walk(node: ASTNode, visit: (n: ASTNode) => void): void {
  visit(node)
  if (Array.isArray(node.body)) {
    for (const child of node.body) {
      if (child && typeof child === 'object') walk(child as ASTNode, visit)
    }
  }
  for (const key of Object.keys(node)) {
    if (key === 'body' || key === 'type' || key === 'loc') continue
    const value = (node as Record<string, unknown>)[key]
    if (value && typeof value === 'object') {
      if (Array.isArray(value)) {
        for (const item of value) {
          if (item && typeof item === 'object' && 'type' in (item as object)) {
            walk(item as ASTNode, visit)
          }
        }
      } else if ('type' in (value as object)) {
        walk(value as ASTNode, visit)
      }
    }
  }
}

/**
 * Named FunctionDeclaration, or VariableDeclaration whose init is a
 * FunctionDeclaration-shaped node (adapter converts arrows / function exprs).
 * Cap 80. Const arrows are stored with the binding name (not `<anonymous>`).
 */
export function collectLocalFunctions(
  ast: ASTNode
): Map<string, LocalFunctionDef> {
  const defs = new Map<string, LocalFunctionDef>()

  const add = (name: string, node: ASTNode) => {
    if (defs.size >= 80) return
    if (!name || name === '<anonymous>') return
    if (defs.has(name)) return
    defs.set(name, { name, node })
  }

  walk(ast, node => {
    if (defs.size >= 80) return

    if (node.type === 'FunctionDeclaration') {
      const id = node.id as { name?: string } | undefined
      add(String(id?.name || ''), node)
      return
    }

    // const getComment = (req) => …  /  let fn = function (…) { … }
    // Adapter emits VariableDeclaration with FunctionDeclaration-shaped init.
    if (node.type === 'VariableDeclaration') {
      const id = node.id as { name?: string } | undefined
      const name = id?.name
      const init = (node as { init?: ASTNode }).init
      if (!name || !init || init.type !== 'FunctionDeclaration') return
      const namedNode: ASTNode = {
        ...init,
        id: { type: 'Identifier', name },
      }
      add(name, namedNode)
    }
  })
  return defs
}

/** Identifier or string literal that names a local function reference. */
function resolveInitFunctionRef(expr?: ASTNode): string | undefined {
  if (!expr) return undefined
  if (expr.type === 'Identifier' && expr.name) return String(expr.name)
  if (typeof expr.value === 'string') {
    const t = expr.value.trim()
    if (/^[A-Za-z_$][\w$]*$/.test(t)) return t
  }
  return undefined
}

/**
 * Map variable bindings to local function names, e.g.
 * `const fn = getComment` → fn → getComment (B03 function pointers).
 */
export function buildFunctionAliasMap(
  ast: ASTNode,
  localNames: Set<string>
): Map<string, string> {
  const aliases = new Map<string, string>()
  walk(ast, node => {
    if (aliases.size >= 80) return

    if (node.type === 'VariableDeclaration') {
      const id = node.id as { name?: string } | undefined
      const init = (node as { init?: ASTNode }).init
      const varName = id?.name
      if (!varName) return
      const fnName = resolveInitFunctionRef(init)
      if (fnName && localNames.has(fnName)) aliases.set(varName, fnName)
      return
    }

    if (node.type === 'AssignmentExpression') {
      const left = node.left as { name?: string } | undefined
      const right = node.right as ASTNode | undefined
      const varName = left?.name
      if (!varName) return
      const fnName = resolveInitFunctionRef(right)
      if (fnName && localNames.has(fnName)) aliases.set(varName, fnName)
    }
  })
  return aliases
}

/** Resolve a call callee through function-pointer aliases and `this.method`. */
export function resolveLocalCallee(
  raw: string,
  localNames: Set<string>,
  aliases?: Map<string, string>
): string | undefined {
  if (!raw) return undefined

  // this.method() — same-class method call (P01)
  const thisMethod = raw.match(/^this\.([A-Za-z_$][\w$]*)$/)
  if (thisMethod?.[1] && localNames.has(thisMethod[1])) {
    return thisMethod[1]
  }

  if (/^[A-Za-z_$][\w$]*$/.test(raw)) {
    if (localNames.has(raw)) return raw
    const resolved = aliases?.get(raw)
    if (resolved && localNames.has(resolved)) return resolved
  }
  return undefined
}

/** `.then` / `.map` higher-order call on the callee text from the adapter. */
export function higherOrderCallbackKind(
  calleeName: string
): 'then' | 'map' | undefined {
  if (/\.then$/.test(calleeName) || calleeName === 'then') return 'then'
  if (/\.map$/.test(calleeName) || calleeName === 'map') return 'map'
  return undefined
}

/** Argument expression inside `Promise.resolve(arg).then`. */
export function extractThenResolveArg(calleeName: string): string | undefined {
  const m = calleeName.match(/\.resolve\((.+)\)\.then$/)
  return m?.[1]?.trim()
}

/** Receiver expression for `receiver.map(...)`. */
export function extractMapReceiver(calleeName: string): string | undefined {
  const m = calleeName.match(/^(.+)\.map$/)
  return m?.[1]?.trim()
}

/**
 * True when a function only returns one of its parameters (`return x` /
 * expression-bodied `(x) => x`). Used for 1-CFA-lite: wire that call's arg
 * straight to the call-site result so shared `.return` does not conflate
 * contexts (X02).
 */
export function passThroughParamName(
  def: LocalFunctionDef
): string | undefined {
  const params = (def.node.params || []) as Array<{ name?: string }>
  const paramNames = new Set(
    params.map(p => p.name).filter((n): n is string => !!n)
  )
  if (paramNames.size === 0) return undefined

  const returns: string[] = []
  const body = Array.isArray(def.node.body) ? def.node.body : []

  if (
    body.length === 1 &&
    body[0] &&
    body[0].type !== 'ReturnStatement' &&
    body[0].type !== 'FunctionDeclaration'
  ) {
    returns.push(...extractReturnedVariables(body[0] as ASTNode))
  }

  walk(def.node, node => {
    if (node.type !== 'ReturnStatement') return
    const argument = (node as { argument?: ASTNode }).argument
    returns.push(...extractReturnedVariables(argument))
  })

  const only = returns.filter(v => paramNames.has(v))
  if (only.length === 0) return undefined
  // Must not also return non-param values (would be more than a pass-through)
  if (returns.some(v => !paramNames.has(v))) return undefined
  const unique = [...new Set(only)]
  return unique.length === 1 ? unique[0] : undefined
}

/**
 * Collect 1-based line numbers inside `if (false)` / `if (0)` then-branches
 * (and `if (true)` else-branches). Used to skip DFG edges from dead code (X01).
 */
export function collectConstantFalseDeadLines(ast: ASTNode): Set<number> {
  const dead = new Set<number>()

  const isConstantFalse = (test?: ASTNode): boolean => {
    if (!test) return false
    const v = String(test.value ?? test.name ?? '').trim()
    return v === 'false' || v === '0'
  }
  const isConstantTrue = (test?: ASTNode): boolean => {
    if (!test) return false
    const v = String(test.value ?? test.name ?? '').trim()
    return v === 'true' || v === '1'
  }

  const markLines = (nodes: ASTNode[] | undefined) => {
    if (!nodes) return
    for (const n of nodes) {
      walk(n, child => {
        const line = child.loc?.start?.line
        if (typeof line === 'number' && line > 0) dead.add(line)
      })
    }
  }

  walk(ast, node => {
    if (node.type !== 'IfStatement') return
    const test = (node as { test?: ASTNode }).test
    const consequent = (node as { consequent?: ASTNode[] }).consequent
    const alternate = (node as { alternate?: ASTNode[] }).alternate
    if (isConstantFalse(test)) markLines(consequent)
    else if (isConstantTrue(test)) markLines(alternate)
  })

  return dead
}

/** Collect CallExpressions whose callee is a simple local name (or alias). */
export function collectLocalCallSites(
  ast: ASTNode,
  localNames: Set<string>,
  aliases?: Map<string, string>
): LocalCallSite[] {
  const sites: LocalCallSite[] = []
  walk(ast, node => {
    if (sites.length >= 200) return
    if (node.type !== 'CallExpression') return
    const callee = node.callee as { name?: string } | undefined
    const raw = String(callee?.name || '')
    const resolved = resolveLocalCallee(raw, localNames, aliases)
    if (!resolved) return
    sites.push({
      callee: resolved,
      node,
      line: node.loc?.start.line || 0,
      column: node.loc?.start.column || 0,
    })
  })
  return sites
}

/** Extract identifier-like variables from a return/expression node. */
export function extractReturnedVariables(expr: ASTNode | undefined): string[] {
  if (!expr) return []
  const vars = new Set<string>()

  const consider = (text: string) => {
    const t = text.trim()
    if (/^[A-Za-z_$][\w$]*$/.test(t)) {
      vars.add(t)
      return
    }
    // req.body.x / obj.prop — include full path and prefixes for taint join
    const prop = t.match(/^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+)/)
    if (prop) {
      const full = prop[1]
      vars.add(full)
      const parts = full.split('.')
      for (let i = 1; i < parts.length; i++) {
        vars.add(parts.slice(0, i + 1).join('.'))
      }
      vars.add(parts[0])
      return
    }
    // concat parts
    const chunks = t.split('+').map(p => p.trim())
    for (const p of chunks) {
      if (/^[A-Za-z_$][\w$]*$/.test(p)) vars.add(p)
      const m = p.match(/^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+)/)
      if (m) {
        vars.add(m[1])
        const segs = m[1].split('.')
        for (let i = 1; i < segs.length; i++) {
          vars.add(segs.slice(0, i + 1).join('.'))
        }
      }
    }
  }

  if (expr.type === 'Identifier' && expr.name) {
    vars.add(String(expr.name))
  }
  if (typeof expr.value === 'string') {
    consider(expr.value)
  }
  if (expr.type === 'CallExpression') {
    const callee = expr.callee as { name?: string } | undefined
    const cname = String(callee?.name || '')
    // Sanitizer barrier — do not propagate args through sanitize/escape
    if (/sanitize|escapeHtml|escape|encodeURIComponent/i.test(cname)) {
      return Array.from(vars)
    }
    if (callee?.name) consider(callee.name)
    const args = (expr.arguments || []) as ASTNode[]
    for (const arg of args) {
      for (const v of extractReturnedVariables(arg)) vars.add(v)
    }
  }
  const nested = (expr as { expressions?: ASTNode[] }).expressions
  if (Array.isArray(nested)) {
    for (const e of nested) {
      for (const v of extractReturnedVariables(e)) vars.add(v)
    }
  }

  return Array.from(vars)
}
