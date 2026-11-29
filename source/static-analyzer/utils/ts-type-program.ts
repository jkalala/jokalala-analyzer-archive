/**
 * Per-file TypeScript program + TypeChecker cache for type-aware SAST suppressions.
 * Parse-only adapters elsewhere; this path actually type-checks.
 */

import * as fs from 'fs'
import * as path from 'path'
import * as ts from 'typescript'

export interface TypeProgramHandle {
  program: ts.Program
  checker: ts.TypeChecker
  sourceFile: ts.SourceFile
  /** True when the handle was served from the LRU cache */
  fromCache: boolean
  /** Cache key used (path + content hash / mtime) */
  cacheKey: string
}

interface CacheEntry {
  key: string
  handle: Omit<TypeProgramHandle, 'fromCache'>
  lastAccess: number
}

const MAX_CACHE = 64
const cache = new Map<string, CacheEntry>()
let hits = 0
let misses = 0

function defaultCompilerOptions(): ts.CompilerOptions {
  return {
    target: ts.ScriptTarget.ES2020,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    strictNullChecks: true,
    skipLibCheck: true,
    noEmit: true,
    allowJs: false,
    esModuleInterop: true,
    jsx: ts.JsxEmit.ReactJSX,
  }
}

function findNearestTsconfig(startDir: string): string | undefined {
  let dir = path.resolve(startDir)
  for (let i = 0; i < 12; i++) {
    const candidate = path.join(dir, 'tsconfig.json')
    if (fs.existsSync(candidate)) return candidate
    const parent = path.dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  return undefined
}

function loadCompilerOptions(filePath: string): ts.CompilerOptions {
  const dir = path.dirname(path.resolve(filePath))
  const configPath = findNearestTsconfig(dir)
  if (!configPath) return defaultCompilerOptions()
  try {
    const read = ts.readConfigFile(configPath, ts.sys.readFile)
    if (read.error) return defaultCompilerOptions()
    const parsed = ts.parseJsonConfigFileContent(
      read.config,
      ts.sys,
      path.dirname(configPath)
    )
    return {
      ...defaultCompilerOptions(),
      ...parsed.options,
      noEmit: true,
      skipLibCheck: true,
    }
  } catch {
    return defaultCompilerOptions()
  }
}

function contentKey(filePath: string, sourceText: string): string {
  // Prefer mtime when file exists on disk; always mix in a short content hash
  let mtime = 'mem'
  try {
    if (fs.existsSync(filePath)) {
      mtime = String(fs.statSync(filePath).mtimeMs)
    }
  } catch {
    /* ignore */
  }
  let hash = 0
  const sample =
    sourceText.length > 4000
      ? sourceText.slice(0, 2000) + sourceText.slice(-2000)
      : sourceText
  for (let i = 0; i < sample.length; i++) {
    hash = (hash * 31 + sample.charCodeAt(i)) | 0
  }
  return `${path.normalize(filePath)}::${mtime}::${sourceText.length}::${hash}`
}

function evictIfNeeded(): void {
  if (cache.size <= MAX_CACHE) return
  let oldestKey: string | undefined
  let oldest = Infinity
  for (const [k, v] of cache) {
    if (v.lastAccess < oldest) {
      oldest = v.lastAccess
      oldestKey = k
    }
  }
  if (oldestKey) cache.delete(oldestKey)
}

function createInMemoryProgram(
  filePath: string,
  sourceText: string,
  options: ts.CompilerOptions
): TypeProgramHandle | null {
  const normalized = path.normalize(filePath).replace(/\\/g, '/')
  const scriptKind = normalized.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : ts.ScriptKind.TS

  const compilerHost: ts.CompilerHost = {
    getSourceFile: (
      fileName,
      languageVersion,
      _onError,
      shouldCreateNewSourceFile
    ) => {
      const name = fileName.replace(/\\/g, '/')
      if (
        name === normalized ||
        name.endsWith('/' + path.basename(normalized)) ||
        path.basename(name) === path.basename(normalized)
      ) {
        return ts.createSourceFile(
          normalized,
          sourceText,
          languageVersion,
          true,
          scriptKind
        )
      }
      // Allow default lib resolution via sys when possible
      if (fileName.includes('lib.') && ts.sys.fileExists(fileName)) {
        const text = ts.sys.readFile(fileName)
        if (text != null) {
          return ts.createSourceFile(
            fileName,
            text,
            languageVersion,
            true,
            shouldCreateNewSourceFile ? undefined : undefined
          )
        }
      }
      // Missing imports → no source file (types become any; we fail-open)
      return undefined
    },
    getDefaultLibFileName: opts => ts.getDefaultLibFilePath(opts),
    writeFile: () => {},
    getCurrentDirectory: () => path.dirname(path.resolve(filePath)),
    getCanonicalFileName: f => f.replace(/\\/g, '/'),
    useCaseSensitiveFileNames: () => ts.sys.useCaseSensitiveFileNames,
    getNewLine: () => ts.sys.newLine,
    fileExists: f => {
      const name = f.replace(/\\/g, '/')
      if (
        name === normalized ||
        path.basename(name) === path.basename(normalized)
      ) {
        return true
      }
      return ts.sys.fileExists(f)
    },
    readFile: f => {
      const name = f.replace(/\\/g, '/')
      if (
        name === normalized ||
        path.basename(name) === path.basename(normalized)
      ) {
        return sourceText
      }
      return ts.sys.readFile(f)
    },
  }

  try {
    const program = ts.createProgram([normalized], options, compilerHost)
    const checker = program.getTypeChecker()
    const sourceFile =
      program.getSourceFile(normalized) ||
      program
        .getSourceFiles()
        .find(sf => sf.fileName.includes(path.basename(normalized)))
    if (!sourceFile) return null
    const key = contentKey(filePath, sourceText)
    return { program, checker, sourceFile, fromCache: false, cacheKey: key }
  } catch {
    return null
  }
}

/**
 * Build or fetch a TypeChecker for a single TS/TSX file.
 * Returns null when the file is not TS/TSX or program creation fails.
 */
export function getCheckerForFile(
  filePath: string,
  sourceText: string
): TypeProgramHandle | null {
  const lower = filePath.toLowerCase()
  if (!lower.endsWith('.ts') && !lower.endsWith('.tsx')) {
    // Virtual path for in-memory analysis when caller passes a generic name
    if (!/\.tsx?$/i.test(filePath)) {
      filePath = filePath.endsWith('x') ? `${filePath}.tsx` : `${filePath}.ts`
      if (!/\.tsx?$/i.test(filePath)) {
        filePath = 'analysis.ts'
      }
    }
  }

  // Re-check after virtual rename
  const checkPath = /\.tsx?$/i.test(filePath) ? filePath : 'analysis.ts'
  const key = contentKey(checkPath, sourceText)
  const existing = cache.get(key)
  if (existing && existing.key === key) {
    hits += 1
    existing.lastAccess = Date.now()
    return { ...existing.handle, fromCache: true, cacheKey: key }
  }

  misses += 1
  const options = loadCompilerOptions(checkPath)
  const handle = createInMemoryProgram(checkPath, sourceText, options)
  if (!handle) return null

  evictIfNeeded()
  cache.set(key, {
    key,
    handle: {
      program: handle.program,
      checker: handle.checker,
      sourceFile: handle.sourceFile,
      cacheKey: key,
    },
    lastAccess: Date.now(),
  })
  return handle
}

export function clearTypeProgramCache(): void {
  cache.clear()
  hits = 0
  misses = 0
}

export function getTypeProgramCacheStats(): {
  size: number
  hits: number
  misses: number
} {
  return { size: cache.size, hits, misses }
}

export function isTypeScriptPath(filePath?: string): boolean {
  if (!filePath) return false
  const lower = filePath.toLowerCase().split('?')[0]
  return lower.endsWith('.ts') || lower.endsWith('.tsx')
}
