/**
 * Builds a real ts.Program (and ts.TypeChecker) from an in-memory fileMap,
 * so the interprocedural engine gets REAL module resolution (ts.resolveModuleName)
 * and REAL symbol resolution (checker.getSymbolAtLocation / getAliasedSymbol)
 * instead of the regex-over-source-text approach used by
 * core/cross-file-module-graph.ts for the existing (intra-procedural) engine.
 *
 * Everything is in-memory except the TypeScript package's own shipped
 * lib.*.d.ts files, which are read from the real filesystem via a delegate
 * host — that's inherent to using the compiler API at all, not a "read the
 * user's other files" concern.
 */
import * as ts from 'typescript'
import type { InterproceduralConfig } from './types'

const VIRTUAL_ROOT = '/__jokalala_virtual__/'

export interface InMemoryProgram {
  program: ts.Program
  checker: ts.TypeChecker
  /** fileMap key -> virtual absolute path used inside the ts.Program */
  virtualPathOf: (fileMapKey: string) => string
  /** virtual absolute path -> original fileMap key (for reporting findings) */
  fileMapKeyOf: (virtualPath: string) => string | undefined
  /** every virtual path actually included as a root file in the Program */
  virtualPaths: string[]
}

function normalizeKey(key: string): string {
  return key.replace(/^\.\//, '').replace(/\\/g, '/')
}

function scriptKindForPath(p: string): ts.ScriptKind {
  if (p.endsWith('.tsx')) return ts.ScriptKind.TSX
  if (p.endsWith('.ts')) return ts.ScriptKind.TS
  if (p.endsWith('.jsx')) return ts.ScriptKind.JSX
  return ts.ScriptKind.JS
}

const COMPILER_OPTIONS: ts.CompilerOptions = {
  allowJs: true,
  checkJs: false,
  jsx: ts.JsxEmit.Preserve,
  target: ts.ScriptTarget.Latest,
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  noEmit: true,
  skipLibCheck: true,
  allowSyntheticDefaultImports: true,
  esModuleInterop: true,
}

/**
 * Builds an in-memory ts.Program covering every file in `fileMap`. Bare
 * specifiers and relative imports that don't resolve within `fileMap`
 * (node_modules, node builtins, or a genuinely missing sibling) resolve to
 * `undefined` rather than throwing — callers of unresolved specifiers become
 * `external-unknown` call-graph boundary nodes, not errors.
 */
export function buildInMemoryProgram(
  fileMap: Map<string, string>,
  config: InterproceduralConfig
): InMemoryProgram {
  const keyToVirtual = new Map<string, string>()
  const virtualToKey = new Map<string, string>()
  const sourceByVirtual = new Map<string, string>()

  let totalBytes = 0
  let filesIncluded = 0
  for (const [rawKey, content] of fileMap) {
    if (filesIncluded >= config.maxFilesInProgram) break
    if (content.length > config.maxFileSizeBytes) continue
    totalBytes += content.length
    if (totalBytes > config.maxTotalFileMapBytes) break

    const key = normalizeKey(rawKey)
    const virtual = VIRTUAL_ROOT + key
    keyToVirtual.set(rawKey, virtual)
    keyToVirtual.set(key, virtual)
    virtualToKey.set(virtual, rawKey)
    sourceByVirtual.set(virtual, content)
    filesIncluded++
  }

  const realHost = ts.createCompilerHost(COMPILER_OPTIONS, true)
  const sourceFileCache = new Map<string, ts.SourceFile>()

  const moduleResolutionHost: ts.ModuleResolutionHost = {
    fileExists: (fileName: string) =>
      sourceByVirtual.has(fileName) || realHost.fileExists(fileName),
    readFile: (fileName: string) =>
      sourceByVirtual.get(fileName) ?? realHost.readFile(fileName),
    directoryExists: (dirName: string) => {
      const withSlash = dirName.endsWith('/') ? dirName : dirName + '/'
      for (const virtual of sourceByVirtual.keys()) {
        if (virtual.startsWith(withSlash)) return true
      }
      return realHost.directoryExists?.(dirName) ?? false
    },
    getCurrentDirectory: () => VIRTUAL_ROOT,
    getDirectories: (dirName: string) =>
      realHost.getDirectories?.(dirName) ?? [],
    realpath: (p: string) => p,
  }

  const host: ts.CompilerHost = {
    ...realHost,
    getSourceFile: (fileName, languageVersionOrOptions, onError) => {
      if (sourceByVirtual.has(fileName)) {
        const cached = sourceFileCache.get(fileName)
        if (cached) return cached
        const created = ts.createSourceFile(
          fileName,
          sourceByVirtual.get(fileName)!,
          typeof languageVersionOrOptions === 'object'
            ? languageVersionOrOptions.languageVersion
            : languageVersionOrOptions,
          /* setParentNodes */ true,
          scriptKindForPath(fileName)
        )
        sourceFileCache.set(fileName, created)
        return created
      }
      return realHost.getSourceFile(fileName, languageVersionOrOptions, onError)
    },
    fileExists: (fileName: string) =>
      sourceByVirtual.has(fileName) || realHost.fileExists(fileName),
    readFile: (fileName: string) =>
      sourceByVirtual.get(fileName) ?? realHost.readFile(fileName),
    getCurrentDirectory: () => VIRTUAL_ROOT,
    resolveModuleNames: (
      moduleNames: string[],
      containingFile: string
    ): (ts.ResolvedModule | undefined)[] => {
      return moduleNames.map(specifier => {
        const result = ts.resolveModuleName(
          specifier,
          containingFile,
          COMPILER_OPTIONS,
          moduleResolutionHost
        )
        const resolved = result.resolvedModule
        if (resolved && sourceByVirtual.has(resolved.resolvedFileName)) {
          return resolved
        }
        // Bare specifier (node_modules/node builtin) or a relative path not
        // present in the fileMap — treat as unresolved, not an error. The
        // call-graph builder turns these into 'external-unknown' boundary
        // nodes instead of crashing module resolution.
        return undefined
      })
    },
  }

  const rootNames = Array.from(sourceByVirtual.keys())
  const program = ts.createProgram({
    rootNames,
    options: COMPILER_OPTIONS,
    host,
  })
  const checker = program.getTypeChecker()

  return {
    program,
    checker,
    virtualPathOf: (fileMapKey: string) => {
      const direct = keyToVirtual.get(fileMapKey)
      if (direct) return direct
      return VIRTUAL_ROOT + normalizeKey(fileMapKey)
    },
    fileMapKeyOf: (virtualPath: string) => virtualToKey.get(virtualPath),
    virtualPaths: rootNames,
  }
}
