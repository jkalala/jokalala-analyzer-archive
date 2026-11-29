/**
 * Shared web-tree-sitter loader for vendored WASM grammars.
 * Grammars + runtime live under lib/services/static-analyzer/wasm/
 * (not node_modules) so Vercel packaging does not break on pnpm symlinks.
 * Runtime is the modern VS Code-compatible binding (Ruby-safe).
 */

import path from 'path'
import type ParserTypes from 'web-tree-sitter'
import Parser from './web-tree-sitter-runtime'

let initPromise: Promise<void> | null = null
const parserCache = new Map<string, Promise<ParserTypes>>()

export function resolveWasmDir(): string {
  return path.join(process.cwd(), 'lib/services/static-analyzer/wasm')
}

async function ensureInit(): Promise<void> {
  if (!initPromise) {
    const wasmDir = resolveWasmDir()
    const attempt = Parser.init({
      locateFile(scriptName: string) {
        return path.join(wasmDir, scriptName)
      },
    })
    initPromise = attempt
    // A rejected init must not be cached forever: the next call retries.
    attempt.catch(() => {
      if (initPromise === attempt) initPromise = null
    })
  }
  await initPromise
}

/**
 * @param grammarFile e.g. 'tree-sitter-go.wasm'
 */
export async function getTreeSitterParser(
  grammarFile: string
): Promise<ParserTypes> {
  let cached = parserCache.get(grammarFile)
  if (!cached) {
    const attempt = (async () => {
      await ensureInit()
      const language = await Parser.Language.load(
        path.join(resolveWasmDir(), grammarFile)
      )
      const parser = new Parser()
      parser.setLanguage(language)
      return parser
    })()
    cached = attempt
    parserCache.set(grammarFile, attempt)
    // A failed load must not poison the cache for the life of the process.
    attempt.catch(() => {
      if (parserCache.get(grammarFile) === attempt) {
        parserCache.delete(grammarFile)
      }
    })
  }
  return cached
}

/**
 * True for errors thrown by the WebAssembly runtime itself ("memory access out
 * of bounds", "unreachable", ...). After one of these the parser instance may
 * hold corrupt state, so it must be discarded rather than reused.
 */
export function isWasmFault(err: unknown): boolean {
  if (
    typeof WebAssembly !== 'undefined' &&
    err instanceof WebAssembly.RuntimeError
  ) {
    return true
  }
  const message = err instanceof Error ? err.message : String(err)
  return /memory access out of bounds|table index is out of bounds|null function or function signature mismatch|unreachable|indirect call|integer overflow|divide by zero|out of memory/i.test(
    message
  )
}

/**
 * Drop the cached parser for a grammar so the next parse builds a fresh one.
 * When `only` is given, the entry is removed only if it still holds that
 * parser, so a concurrent request that already replaced it is not undone.
 */
export async function evictTreeSitterParser(
  grammarFile: string,
  only?: ParserTypes
): Promise<void> {
  const cached = parserCache.get(grammarFile)
  if (!cached) return
  let current: ParserTypes | undefined
  try {
    current = await cached
  } catch {
    parserCache.delete(grammarFile)
    return
  }
  if (only && current !== only) return
  if (parserCache.get(grammarFile) === cached) parserCache.delete(grammarFile)
  try {
    current.delete() // free WASM memory; the instance may be faulted
  } catch {
    // ignore: the parser is being discarded anyway
  }
}

/** Test hook: forget every cached parser and the runtime init. */
export function resetTreeSitterForTests(): void {
  parserCache.clear()
  initPromise = null
}

/**
 * Parse `code`, hand the root node to `convert`, and ALWAYS free the tree.
 *
 * Trees live in WASM linear memory and are not garbage collected; skipping
 * `tree.delete()` leaks memory for every file in a long-running service.
 * `convert` must copy what it needs (text, offsets) and not retain nodes.
 *
 * On a WebAssembly fault the faulted parser is evicted and the parse is retried
 * once on a fresh parser, so one bad input cannot disable parsing for the rest
 * of the process lifetime.
 */
export async function withParsedTree<T>(
  grammarFile: string,
  code: string,
  convert: (root: ParserTypes.SyntaxNode) => T
): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    const parser = await getTreeSitterParser(grammarFile)
    let tree: ParserTypes.Tree | undefined
    try {
      tree = parser.parse(code)
      const diagnostics = inspectParseTree(tree.rootNode)
      // A recovered tree is not clean coverage. Callers record the count and
      // the CLI --fail-on-parse gate treats it like a thrown parse.
      if (diagnostics.hasParseErrors) {
        throw new TreeSitterSyntaxError(diagnostics.parseErrorCount)
      }
      return convert(tree.rootNode)
    } catch (err) {
      if (attempt === 0 && isWasmFault(err)) {
        await evictTreeSitterParser(grammarFile, parser)
        continue
      }
      throw err
    } finally {
      try {
        tree?.delete()
      } catch {
        // the tree belongs to a faulted instance; nothing more to free
      }
    }
  }
}

/** ERROR/MISSING nodes, or `hasError` when the grammar recovered a partial tree. */
export interface ParseTreeDiagnostics {
  hasParseErrors: boolean
  parseErrorCount: number
}

/** Thrown when tree-sitter returns a tree that still contains syntax gaps. */
export class TreeSitterSyntaxError extends Error {
  readonly hasParseErrors = true
  readonly parseErrorCount: number

  constructor(count: number) {
    super(`tree-sitter reported ${count} ERROR or MISSING node(s)`)
    this.name = 'TreeSitterSyntaxError'
    this.parseErrorCount = count
  }
}

/**
 * Count `ERROR` and `MISSING` nodes. `hasError` covers a recovered tree whose
 * gap is not a node of those two types.
 */
export function inspectParseTree(
  root: ParserTypes.SyntaxNode
): ParseTreeDiagnostics {
  const counted = countSyntaxGaps(root)
  const hasParseErrors = root.hasError === true || counted > 0
  return {
    hasParseErrors,
    parseErrorCount: hasParseErrors ? Math.max(counted, 1) : 0,
  }
}

export function assertNoSyntaxGaps(root: ParserTypes.SyntaxNode): void {
  const diagnostics = inspectParseTree(root)
  if (diagnostics.hasParseErrors) {
    throw new TreeSitterSyntaxError(diagnostics.parseErrorCount)
  }
}

function countSyntaxGaps(node: ParserTypes.SyntaxNode): number {
  let count = node.type === 'ERROR' || node.type === 'MISSING' ? 1 : 0
  for (let i = 0; i < node.childCount; i++) {
    const child = node.child(i)
    if (child) count += countSyntaxGaps(child)
  }
  return count
}

export function namedChildren(
  node: ParserTypes.SyntaxNode
): ParserTypes.SyntaxNode[] {
  const children: ParserTypes.SyntaxNode[] = []
  for (let i = 0; i < node.namedChildCount; i++) {
    const child = node.namedChild(i)
    if (child) children.push(child)
  }
  return children
}

export function locOf(node: ParserTypes.SyntaxNode): {
  start: { line: number; column: number }
  end: { line: number; column: number }
} {
  return {
    start: {
      line: node.startPosition.row + 1,
      column: node.startPosition.column,
    },
    end: { line: node.endPosition.row + 1, column: node.endPosition.column },
  }
}
