/**
 * Cross-file module graph helpers (P2c/P2e) — JS/TS relative imports only.
 *
 * Resolves `./` / `../` imports against a provided file map (no node_modules)
 * and collects exported named/default/const functions for DFG wiring.
 * P2e: export const / default / export-from re-exports (one–few hops).
 */

import type { ASTNode } from '../types'
import { parseJsOrTsToASTNode } from '../utils/ts-ast-adapter'
import {
  collectLocalFunctions,
  type LocalFunctionDef,
} from './file-local-call-graph'

export interface CrossFileContext {
  /** path → source */
  fileMap: Map<string, string>
  /** Path of the entry file being analyzed (key in fileMap) */
  entryPath: string
}

export interface ImportedBinding {
  /** Local name used in the entry file */
  localName: string
  /** Export name in the dependency (`default` for default imports) */
  importedName: string
  /** Resolved path in fileMap */
  fromPath: string
}

type ExportEntry =
  | { kind: 'function'; def: LocalFunctionDef }
  | { kind: 'reexport'; fromPath: string; importedName: string }

const EXT_CANDIDATES = [
  '',
  '.js',
  '.jsx',
  '.ts',
  '.tsx',
  '/index.js',
  '/index.jsx',
  '/index.ts',
  '/index.tsx',
]

function normalizePath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '')
}

function dirname(p: string): string {
  const n = normalizePath(p)
  const i = n.lastIndexOf('/')
  return i === -1 ? '' : n.slice(0, i)
}

function joinPath(baseDir: string, rel: string): string {
  const parts = (baseDir ? baseDir.split('/') : []).concat(rel.split('/'))
  const out: string[] = []
  for (const part of parts) {
    if (!part || part === '.') continue
    if (part === '..') out.pop()
    else out.push(part)
  }
  return out.join('/')
}

/** Resolve a relative specifier against fileMap keys. */
export function resolveRelativeInMap(
  fromPath: string,
  specifier: string,
  fileMap: Map<string, string>
): string | null {
  if (!specifier.startsWith('./') && !specifier.startsWith('../')) {
    return null
  }
  const base = joinPath(dirname(fromPath), specifier)
  const keys = Array.from(fileMap.keys())
  const keySet = new Set(keys.map(normalizePath))

  for (const ext of EXT_CANDIDATES) {
    const candidate = normalizePath(base + ext)
    if (keySet.has(candidate)) {
      return keys.find(k => normalizePath(k) === candidate) || candidate
    }
  }
  return null
}

/** Collect relative named + default imports (ESM + simple CJS). Cap 20. */
export function collectRelativeImports(
  code: string,
  entryPath: string,
  fileMap: Map<string, string>
): ImportedBinding[] {
  const bindings: ImportedBinding[] = []

  // import { foo, bar as baz } from './x'
  const esm = /import\s*\{([^}]+)\}\s*from\s*['"](\.[^'"]+)['"]/g
  let m: RegExpExecArray | null
  while ((m = esm.exec(code)) !== null && bindings.length < 20) {
    const spec = m[2]
    const resolved = resolveRelativeInMap(entryPath, spec, fileMap)
    if (!resolved) continue
    for (const part of m[1].split(',')) {
      const bit = part.trim()
      if (!bit) continue
      const asMatch = bit.match(
        /^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/
      )
      if (asMatch) {
        bindings.push({
          importedName: asMatch[1],
          localName: asMatch[2],
          fromPath: resolved,
        })
      } else {
        const name = bit.match(/^([A-Za-z_$][\w$]*)$/)
        if (name) {
          bindings.push({
            importedName: name[1],
            localName: name[1],
            fromPath: resolved,
          })
        }
      }
    }
  }

  // import foo from './x'  |  import foo, { bar } from './x'
  const defaultImp =
    /import\s+([A-Za-z_$][\w$]*)\s*(?:,\s*\{[^}]*\})?\s*from\s*['"](\.[^'"]+)['"]/g
  while ((m = defaultImp.exec(code)) !== null && bindings.length < 20) {
    const resolved = resolveRelativeInMap(entryPath, m[2], fileMap)
    if (!resolved) continue
    if (bindings.some(b => b.localName === m![1] && b.fromPath === resolved)) {
      continue
    }
    bindings.push({
      localName: m[1],
      importedName: 'default',
      fromPath: resolved,
    })
  }

  // Named bindings from `import foo, { bar } from './x'`
  const defaultPlusNamed =
    /import\s+[A-Za-z_$][\w$]*\s*,\s*\{([^}]+)\}\s*from\s*['"](\.[^'"]+)['"]/g
  while ((m = defaultPlusNamed.exec(code)) !== null && bindings.length < 20) {
    const resolved = resolveRelativeInMap(entryPath, m[2], fileMap)
    if (!resolved) continue
    for (const part of m[1].split(',')) {
      const bit = part.trim()
      if (!bit) continue
      const asMatch = bit.match(
        /^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/
      )
      if (asMatch) {
        if (
          !bindings.some(
            b => b.localName === asMatch[2] && b.fromPath === resolved
          )
        ) {
          bindings.push({
            importedName: asMatch[1],
            localName: asMatch[2],
            fromPath: resolved,
          })
        }
      } else {
        const name = bit.match(/^([A-Za-z_$][\w$]*)$/)
        if (
          name &&
          !bindings.some(
            b => b.localName === name[1] && b.fromPath === resolved
          )
        ) {
          bindings.push({
            importedName: name[1],
            localName: name[1],
            fromPath: resolved,
          })
        }
      }
    }
  }

  // const { foo } = require('./x')
  const cjs =
    /(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\s*\(\s*['"](\.[^'"]+)['"]\s*\)/g
  while ((m = cjs.exec(code)) !== null && bindings.length < 20) {
    const spec = m[2]
    const resolved = resolveRelativeInMap(entryPath, spec, fileMap)
    if (!resolved) continue
    for (const part of m[1].split(',')) {
      const name = part.trim().match(/^([A-Za-z_$][\w$]*)$/)
      if (name) {
        bindings.push({
          importedName: name[1],
          localName: name[1],
          fromPath: resolved,
        })
      }
    }
  }

  // const foo = require('./x') — treat as default
  const cjsDefault =
    /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"](\.[^'"]+)['"]\s*\)/g
  while ((m = cjsDefault.exec(code)) !== null && bindings.length < 20) {
    const resolved = resolveRelativeInMap(entryPath, m[2], fileMap)
    if (!resolved) continue
    if (bindings.some(b => b.localName === m![1] && b.fromPath === resolved)) {
      continue
    }
    bindings.push({
      localName: m[1],
      importedName: 'default',
      fromPath: resolved,
    })
  }

  return bindings
}

function findMatchingBrace(code: string, openIdx: number): number {
  let depth = 0
  for (let i = openIdx; i < code.length; i++) {
    const ch = code[i]
    if (ch === '{') depth++
    else if (ch === '}') {
      depth--
      if (depth === 0) return i
    }
  }
  return -1
}

function findMatchingParen(code: string, openIdx: number): number {
  let depth = 0
  for (let i = openIdx; i < code.length; i++) {
    const ch = code[i]
    if (ch === '(') depth++
    else if (ch === ')') {
      depth--
      if (depth === 0) return i
    }
  }
  return -1
}

/**
 * Parse a standalone function source into a FunctionDeclaration AST node.
 */
function parseFunctionSource(
  source: string,
  language: 'javascript' | 'typescript'
): ASTNode | null {
  try {
    const ast = parseJsOrTsToASTNode(source, language)
    const locals = collectLocalFunctions(ast)
    const first = locals.values().next().value as LocalFunctionDef | undefined
    return first?.node || null
  } catch {
    return null
  }
}

function tryParseNamedFunction(
  name: string,
  params: string,
  bodyOrExpr: string,
  asyncKw: string,
  language: 'javascript' | 'typescript',
  isExpressionBody: boolean
): LocalFunctionDef | null {
  const body = isExpressionBody
    ? `{ return ${bodyOrExpr.trim()}; }`
    : bodyOrExpr.trim().startsWith('{')
      ? bodyOrExpr.trim()
      : `{ ${bodyOrExpr.trim()} }`
  const synthetic = `${asyncKw}function ${name}(${params}) ${body}`
  const node = parseFunctionSource(synthetic, language)
  return node ? { name, node } : null
}

/**
 * Exported functions in a dependency file (P2e surface).
 * Function-only map (re-exports resolved by resolveImportedFunctions).
 */
export function collectExportedFunctions(
  code: string,
  language: 'javascript' | 'typescript',
  fileMap?: Map<string, string>,
  currentPath?: string
): Map<string, LocalFunctionDef> {
  const entries = collectExportEntries(code, language, fileMap, currentPath)
  const exported = new Map<string, LocalFunctionDef>()
  for (const [name, entry] of entries) {
    if (entry.kind === 'function') {
      exported.set(name, entry.def)
    }
  }
  return exported
}

/** Full export table including re-export pointers (for multi-hop resolve). */
export function collectExportEntries(
  code: string,
  language: 'javascript' | 'typescript',
  fileMap?: Map<string, string>,
  currentPath?: string
): Map<string, ExportEntry> {
  const exported = new Map<string, ExportEntry>()

  const setFn = (name: string, def: LocalFunctionDef | null) => {
    if (!def || exported.has(name)) return
    exported.set(name, { kind: 'function', def })
  }

  // export function name(...) { ... }
  const exportFn =
    /export\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{/g
  let m: RegExpExecArray | null
  while ((m = exportFn.exec(code)) !== null) {
    const name = m[1]
    const brace = m.index + m[0].length - 1
    const end = findMatchingBrace(code, brace)
    if (end < 0) continue
    const slice = code.slice(m.index, end + 1).replace(/^export\s+/, '')
    const node = parseFunctionSource(slice, language)
    if (node) setFn(name, { name, node })
  }

  // export default function name?(...) { ... }
  const exportDefaultFn =
    /export\s+default\s+(async\s+)?function(\s+[A-Za-z_$][\w$]*)?\s*\(([^)]*)\)\s*\{/g
  while ((m = exportDefaultFn.exec(code)) !== null) {
    if (exported.has('default')) continue
    const asyncKw = m[1] ? 'async ' : ''
    const named = (m[2] || '').trim() || 'defaultExport'
    const params = m[3] || ''
    const brace = m.index + m[0].length - 1
    const end = findMatchingBrace(code, brace)
    if (end < 0) continue
    const body = code.slice(brace, end + 1)
    setFn(
      'default',
      tryParseNamedFunction(named, params, body, asyncKw, language, false)
    )
  }

  // export const name = function / arrow
  const exportConst = /export\s+const\s+([A-Za-z_$][\w$]*)\s*=\s*(async\s+)?/g
  while ((m = exportConst.exec(code)) !== null) {
    const name = m[1]
    if (exported.has(name)) continue
    const asyncKw = m[2] ? 'async ' : ''
    let i = m.index + m[0].length

    const fnMatch = code
      .slice(i)
      .match(/^function(?:\s+[A-Za-z_$][\w$]*)?\s*\(/)
    if (fnMatch) {
      const parenOpen = i + fnMatch[0].length - 1
      const parenClose = findMatchingParen(code, parenOpen)
      if (parenClose < 0) continue
      const params = code.slice(parenOpen + 1, parenClose)
      let j = parenClose + 1
      while (j < code.length && /\s/.test(code[j])) j++
      if (code[j] !== '{') continue
      const end = findMatchingBrace(code, j)
      if (end < 0) continue
      setFn(
        name,
        tryParseNamedFunction(
          name,
          params,
          code.slice(j, end + 1),
          asyncKw,
          language,
          false
        )
      )
      continue
    }

    if (code[i] === '(') {
      const parenClose = findMatchingParen(code, i)
      if (parenClose < 0) continue
      const params = code.slice(i + 1, parenClose)
      let j = parenClose + 1
      while (j < code.length && /\s/.test(code[j])) j++
      if (code.slice(j, j + 2) !== '=>') continue
      j += 2
      while (j < code.length && /\s/.test(code[j])) j++
      if (code[j] === '{') {
        const end = findMatchingBrace(code, j)
        if (end < 0) continue
        setFn(
          name,
          tryParseNamedFunction(
            name,
            params,
            code.slice(j, end + 1),
            asyncKw,
            language,
            false
          )
        )
      } else {
        let end = j
        while (
          end < code.length &&
          code[end] !== ';' &&
          code[end] !== '\n' &&
          code[end] !== '\r'
        ) {
          end++
        }
        setFn(
          name,
          tryParseNamedFunction(
            name,
            params,
            code.slice(j, end),
            asyncKw,
            language,
            true
          )
        )
      }
      continue
    }

    const single = code.slice(i).match(/^([A-Za-z_$][\w$]*)\s*=>/)
    if (single) {
      const params = single[1]
      let j = i + single[0].length
      while (j < code.length && /\s/.test(code[j])) j++
      if (code[j] === '{') {
        const end = findMatchingBrace(code, j)
        if (end < 0) continue
        setFn(
          name,
          tryParseNamedFunction(
            name,
            params,
            code.slice(j, end + 1),
            asyncKw,
            language,
            false
          )
        )
      } else {
        let end = j
        while (
          end < code.length &&
          code[end] !== ';' &&
          code[end] !== '\n' &&
          code[end] !== '\r'
        ) {
          end++
        }
        setFn(
          name,
          tryParseNamedFunction(
            name,
            params,
            code.slice(j, end),
            asyncKw,
            language,
            true
          )
        )
      }
    }
  }

  const localFns = new Map<string, LocalFunctionDef>()
  try {
    const ast = parseJsOrTsToASTNode(code, language)
    for (const [n, def] of collectLocalFunctions(ast)) {
      localFns.set(n, def)
    }
  } catch {
    // ignore
  }
  for (const [n, e] of exported) {
    if (e.kind === 'function') localFns.set(n, e.def)
  }

  // export { foo, bar as baz } [from './x']
  const exportList = /export\s*\{([^}]+)\}\s*(?:from\s*['"]([^'"]+)['"])?/g
  while ((m = exportList.exec(code)) !== null) {
    const fromSpec = m[2]
    let fromPath: string | null = null
    if (fromSpec && fileMap && currentPath) {
      fromPath = resolveRelativeInMap(currentPath, fromSpec, fileMap)
    }
    for (const part of m[1].split(',')) {
      const bit = part.trim()
      if (!bit) continue
      const asMatch = bit.match(
        /^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/
      )
      const localName = asMatch
        ? asMatch[1]
        : bit.match(/^([A-Za-z_$][\w$]*)$/)?.[1]
      const exportName = asMatch ? asMatch[2] : localName
      if (!localName || !exportName || exported.has(exportName)) continue

      if (fromPath) {
        exported.set(exportName, {
          kind: 'reexport',
          fromPath,
          importedName: localName,
        })
      } else if (localFns.has(localName)) {
        const def = localFns.get(localName)!
        exported.set(exportName, {
          kind: 'function',
          def: {
            name: exportName,
            node: {
              ...def.node,
              id: { type: 'Identifier', name: exportName },
            },
          },
        })
      }
    }
  }

  // exports.name = function ...
  const assign =
    /(?:exports|module\.exports)\.([A-Za-z_$][\w$]*)\s*=\s*(async\s+)?function(?:\s+[A-Za-z_$][\w$]*)?\s*\(([^)]*)\)\s*\{/g
  while ((m = assign.exec(code)) !== null) {
    const name = m[1]
    if (exported.has(name)) continue
    const brace = m.index + m[0].length - 1
    const end = findMatchingBrace(code, brace)
    if (end < 0) continue
    const params = m[3] || ''
    const asyncKw = m[2] ? 'async ' : ''
    setFn(
      name,
      tryParseNamedFunction(
        name,
        params,
        code.slice(brace, end + 1),
        asyncKw,
        language,
        false
      )
    )
  }

  // module.exports = function ... (default)
  const modDefault =
    /module\.exports\s*=\s*(async\s+)?function(?:\s+[A-Za-z_$][\w$]*)?\s*\(([^)]*)\)\s*\{/g
  while ((m = modDefault.exec(code)) !== null) {
    if (exported.has('default')) continue
    const asyncKw = m[1] ? 'async ' : ''
    const params = m[2] || ''
    const brace = m.index + m[0].length - 1
    const end = findMatchingBrace(code, brace)
    if (end < 0) continue
    setFn(
      'default',
      tryParseNamedFunction(
        'defaultExport',
        params,
        code.slice(brace, end + 1),
        asyncKw,
        language,
        false
      )
    )
  }

  return exported
}

/**
 * Resolve a named export, following re-exports up to `maxHops`.
 * Returns the function def and the file where its body lives.
 */
function resolveExportEntry(
  exportedName: string,
  fromPath: string,
  language: 'javascript' | 'typescript',
  fileMap: Map<string, string>,
  cache: Map<string, Map<string, ExportEntry>>,
  maxHops: number,
  seen: Set<string>
): { def: LocalFunctionDef; sourcePath: string } | null {
  if (maxHops < 0) return null
  const key = `${fromPath}::${exportedName}`
  if (seen.has(key)) return null
  seen.add(key)

  if (!cache.has(fromPath)) {
    const depCode = fileMap.get(fromPath)
    if (!depCode) return null
    cache.set(
      fromPath,
      collectExportEntries(depCode, language, fileMap, fromPath)
    )
  }
  const entries = cache.get(fromPath)!
  const entry = entries.get(exportedName)
  if (!entry) return null
  if (entry.kind === 'function') {
    return { def: entry.def, sourcePath: fromPath }
  }
  return resolveExportEntry(
    entry.importedName,
    entry.fromPath,
    language,
    fileMap,
    cache,
    maxHops - 1,
    seen
  )
}

/**
 * For each imported binding, attach the dependency's function def under the
 * local name used in the entry file. P2e: follows default + re-export hops.
 */
export function resolveImportedFunctions(
  ctx: CrossFileContext,
  language: string
): Map<string, LocalFunctionDef> {
  const lang =
    language === 'typescript' || language === 'tsx'
      ? 'typescript'
      : 'javascript'
  const entryCode = ctx.fileMap.get(ctx.entryPath)
  if (!entryCode) return new Map()

  const imports = collectRelativeImports(entryCode, ctx.entryPath, ctx.fileMap)
  const resolved = new Map<string, LocalFunctionDef>()
  const cache = new Map<string, Map<string, ExportEntry>>()
  let filesTouched = 0

  for (const binding of imports) {
    if (filesTouched > 8 && !cache.has(binding.fromPath)) continue
    if (!cache.has(binding.fromPath)) {
      const depCode = ctx.fileMap.get(binding.fromPath)
      if (!depCode) continue
      cache.set(
        binding.fromPath,
        collectExportEntries(depCode, lang, ctx.fileMap, binding.fromPath)
      )
      filesTouched++
    }

    const resolvedEntry = resolveExportEntry(
      binding.importedName,
      binding.fromPath,
      lang,
      ctx.fileMap,
      cache,
      3,
      new Set()
    )
    if (!resolvedEntry) continue
    resolved.set(binding.localName, {
      name: binding.localName,
      sourcePath: resolvedEntry.sourcePath,
      node: {
        ...resolvedEntry.def.node,
        id: { type: 'Identifier', name: binding.localName },
      },
    })
  }

  return resolved
}

/**
 * P2f: pull in functions imported by already-resolved callees (nested hops).
 * E.g. entry imports wrap from b.js, and wrap calls getComment from a.js.
 */
export function expandNestedImportedFunctions(
  seed: Map<string, LocalFunctionDef>,
  ctx: CrossFileContext,
  language: string,
  maxExtraHops = 2
): Map<string, LocalFunctionDef> {
  const lang =
    language === 'typescript' || language === 'tsx'
      ? 'typescript'
      : 'javascript'
  const out = new Map(seed)
  let frontier = Array.from(seed.values()).filter(d => d.sourcePath)

  for (let hop = 0; hop < maxExtraHops && frontier.length > 0; hop++) {
    const next: LocalFunctionDef[] = []
    for (const def of frontier) {
      const path = def.sourcePath
      if (!path) continue
      const depCode = ctx.fileMap.get(path)
      if (!depCode) continue
      const nested = resolveImportedFunctions(
        { fileMap: ctx.fileMap, entryPath: path },
        lang
      )
      for (const [name, nestedDef] of nested) {
        if (out.has(name)) continue
        out.set(name, nestedDef)
        if (nestedDef.sourcePath) next.push(nestedDef)
      }
    }
    frontier = next
  }

  return out
}
