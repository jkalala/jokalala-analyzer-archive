/**
 * Embedding text is the enclosing function plus the source-to-sink statements,
 * not a fixed line window. Renamed locals stay inside the same block, so the
 * vector still neighbors the original vulnerability.
 */

import ts from 'typescript'

export interface EmbeddingWindowOptions {
  /** 1-based sink line */
  line: number
  language?: string
  /** Statements or signatures that must be present even when they sit outside the sink function. */
  taintStatements?: string[]
  maxChars?: number
  /** Other project files so a cross-file taint step can include its function. */
  relatedFiles?: RelatedSource[]
  /**
   * When true, embed `filePath` from `relatedFiles` instead of the entry buffer.
   * The entry file stays on the entry buffer so a rewritten copy is not replaced.
   */
  preferIssueFile?: boolean
}

export interface RelatedSource {
  path: string
  content: string
  language?: string
}

/** Structural taint flow. Fields are optional so partial analyzer traces still slice. */
export interface LooseTaintFlow {
  source?: {
    variable?: string
    description?: string
    location?: { line?: number; file?: string }
  }
  sink?: {
    function?: string
    sourceLine?: string
    location?: { line?: number; file?: string }
  }
  path?: Array<{
    variable?: string
    operation?: string
    location?: { line?: number; file?: string }
  }>
}

export interface TaintSlice {
  statements: string[]
  files: string[]
  lines: number[]
}

function lineText(code: string | undefined, line: number | undefined): string {
  if (!code || !line || line < 1) return ''
  return code.split(/\r?\n/)[line - 1]?.trim() || ''
}

function normalizePath(value: string): string {
  return value.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '')
}

function languageFromPath(filePath: string): string {
  const path = filePath.toLowerCase()
  if (path.endsWith('.py')) return 'python'
  if (path.endsWith('.java')) return 'java'
  if (path.endsWith('.go')) return 'go'
  if (path.endsWith('.php')) return 'php'
  if (path.endsWith('.rb')) return 'ruby'
  if (path.endsWith('.rs')) return 'rust'
  if (path.endsWith('.tsx')) return 'tsx'
  if (path.endsWith('.jsx')) return 'jsx'
  if (path.endsWith('.ts')) return 'typescript'
  return 'javascript'
}

function exactRelated(
  files: RelatedSource[] | undefined,
  file: string | undefined
): RelatedSource | null {
  if (!files?.length || !file) return null
  const target = normalizePath(file)
  return files.find(item => normalizePath(item.path) === target) || null
}

function findRelated(
  files: RelatedSource[] | undefined,
  file: string | undefined
): RelatedSource | null {
  if (!files?.length || !file) return null
  const target = normalizePath(file)
  let best: RelatedSource | null = null
  let bestScore = 0
  for (const item of files) {
    const name = normalizePath(item.path)
    const score =
      name === target
        ? 100
        : name.endsWith(`/${target}`) || target.endsWith(`/${name}`)
          ? 80
          : 0
    if (score > bestScore) {
      best = item
      bestScore = score
    }
  }
  return best
}

function crossFileWindow(
  step: { line?: number; file?: string },
  relatedFiles: RelatedSource[] | undefined
): string {
  const source = findRelated(relatedFiles, step.file)
  if (!source?.content.trim()) return ''
  const line = step.line && step.line > 0 ? step.line : 1
  const window = extractEmbeddingWindow(source.content, {
    line,
    language: source.language || languageFromPath(source.path),
    maxChars: 2000,
  }).trim()
  if (!window) return ''
  return `${normalizePath(source.path)}\n${window}`
}

/**
 * Ordered source-to-sink statements. Same-file steps use the line text.
 * A step in another project file uses that file's function, not only the variable name.
 */
export function taintSlice(
  flow: LooseTaintFlow | null | undefined,
  code?: string,
  currentFile?: string,
  relatedFiles?: RelatedSource[]
): TaintSlice {
  if (!flow) return { statements: [], files: [], lines: [] }
  const steps: Array<{
    label: string
    line?: number
    file?: string
    text?: string
  }> = []
  if (flow.source) {
    steps.push({
      label: 'source',
      line: flow.source.location?.line,
      file: flow.source.location?.file,
      text: flow.source.variable || flow.source.description,
    })
  }
  for (const node of flow.path || []) {
    steps.push({
      label: node.operation || 'prop',
      line: node.location?.line,
      file: node.location?.file,
      text: node.variable,
    })
  }
  if (flow.sink) {
    steps.push({
      label: 'sink',
      line: flow.sink.location?.line,
      file: flow.sink.location?.file,
      text: flow.sink.sourceLine || flow.sink.function,
    })
  }

  const statements: string[] = []
  const files: string[] = []
  const lines: number[] = []
  for (const step of steps) {
    const sameFile =
      !step.file ||
      !currentFile ||
      step.file.replace(/\\/g, '/').endsWith(currentFile.replace(/\\/g, '/'))
    const text =
      (sameFile ? lineText(code, step.line) : '') ||
      crossFileWindow(step, relatedFiles) ||
      step.text ||
      ''
    if (step.line && step.line > 0) lines.push(step.line)
    if (step.file) files.push(step.file.replace(/\\/g, '/'))
    if (text) statements.push(`${step.label} ${text}`.trim())
  }
  return {
    statements: [...new Set(statements)].slice(0, 32),
    files: [...new Set(files)].slice(0, 12),
    lines: [...new Set(lines)],
  }
}

function isPython(language: string | undefined): boolean {
  return (language || '').toLowerCase().startsWith('py')
}

function keywordBoundary(code: string, index: number): boolean {
  const next = code[index]
  return (
    next === undefined ||
    next === ' ' ||
    next === '\t' ||
    next === '(' ||
    next === ':'
  )
}

function pythonHeaders(code: string): Array<{ line: number; indent: number }> {
  const headers: Array<{ line: number; indent: number }> = []
  let index = 0
  let line = 0
  let atLineStart = true
  let indent = 0
  while (index < code.length) {
    const ch = code[index]
    if (ch === '\n') {
      line += 1
      atLineStart = true
      indent = 0
      index += 1
      continue
    }
    if (atLineStart && (ch === ' ' || ch === '\t')) {
      indent += ch === '\t' ? 4 : 1
      index += 1
      continue
    }
    if (atLineStart && ch === '#') {
      while (index < code.length && code[index] !== '\n') index += 1
      continue
    }
    if (ch === '"' || ch === "'") {
      const triple = code.startsWith(ch.repeat(3), index)
      const token = triple ? ch.repeat(3) : ch
      index += token.length
      atLineStart = false
      while (index < code.length) {
        if (!triple && code[index] === '\\') {
          index += 2
          continue
        }
        if (code[index] === '\n') line += 1
        if (code.startsWith(token, index)) {
          index += token.length
          break
        }
        index += 1
      }
      continue
    }
    if (
      atLineStart &&
      ((code.startsWith('async def', index) &&
        keywordBoundary(code, index + 9)) ||
        (code.startsWith('def', index) && keywordBoundary(code, index + 3)) ||
        (code.startsWith('class', index) && keywordBoundary(code, index + 5)))
    ) {
      headers.push({ line, indent })
    }
    atLineStart = false
    index += 1
  }
  return headers
}

/** def/class bounds ignore defs that live inside strings or comments. */
function pythonBlock(lines: string[], lineNo: number): string {
  if (lines.length === 0) return ''
  const headers = pythonHeaders(lines.join('\n'))
  const idx = Math.min(Math.max(lineNo - 1, 0), lines.length - 1)
  let chosen: { line: number; indent: number } | null = null
  for (const header of headers) {
    if (header.line <= idx) chosen = header
    else break
  }
  if (!chosen) return lines[idx] || ''
  let start = chosen.line
  while (start > 0 && /^\s*@/.test(lines[start - 1] || '')) start -= 1
  let end = lines.length - 1
  for (const header of headers) {
    if (header.line > chosen.line && header.indent <= chosen.indent) {
      end = header.line - 1
      break
    }
  }
  while (end > start && !(lines[end] || '').trim()) end -= 1
  return lines.slice(start, end + 1).join('\n')
}

function skipQuoted(code: string, index: number, quote: string): number {
  const triple = code.startsWith(quote.repeat(3), index)
  const token = triple ? quote.repeat(3) : quote
  index += token.length
  while (index < code.length) {
    if (!triple && code[index] === '\\') {
      index += 2
      continue
    }
    if (code.startsWith(token, index)) return index + token.length
    index += 1
  }
  return index
}

function braceSpans(code: string): Array<{ start: number; end: number }> {
  const spans: Array<{ start: number; end: number }> = []
  const stack: number[] = []
  let index = 0
  while (index < code.length) {
    const ch = code[index]
    if (ch === '/' && code[index + 1] === '/') {
      index += 2
      while (index < code.length && code[index] !== '\n') index += 1
      continue
    }
    if (ch === '/' && code[index + 1] === '*') {
      index += 2
      const close = code.indexOf('*/', index)
      index = close === -1 ? code.length : close + 2
      continue
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      index = skipQuoted(code, index, ch)
      continue
    }
    if (ch === '{') {
      stack.push(index)
      index += 1
      continue
    }
    if (ch === '}' && stack.length > 0) {
      const start = stack.pop() as number
      spans.push({ start, end: index + 1 })
    }
    index += 1
  }
  return spans
}

function lineStartsOf(code: string): number[] {
  const starts = [0]
  for (let i = 0; i < code.length; i++) {
    if (code[i] === '\n') starts.push(i + 1)
  }
  return starts
}

function signatureStart(code: string, braceOffset: number): number {
  const lineBreak = code.lastIndexOf('\n', braceOffset - 1)
  const start = lineBreak === -1 ? 0 : lineBreak + 1
  if (code.slice(start, braceOffset).trim()) return start
  const previousBreak = code.lastIndexOf('\n', start - 2)
  const previous = previousBreak === -1 ? 0 : previousBreak + 1
  const previousLine = code
    .slice(previous, Math.max(previous, start - 1))
    .trim()
  if (
    previousLine &&
    !previousLine.endsWith(';') &&
    !previousLine.endsWith('}')
  ) {
    return previous
  }
  return start
}

/** Innermost brace block, ignoring braces that sit in strings or comments. */
function braceBlock(lines: string[], lineNo: number): string {
  if (lines.length === 0) return ''
  const code = lines.join('\n')
  const starts = lineStartsOf(code)
  const idx = Math.min(Math.max(lineNo - 1, 0), starts.length - 1)
  const lineStart = starts[idx] ?? 0
  const lineEnd =
    idx + 1 < starts.length ? (starts[idx + 1] ?? code.length) - 1 : code.length
  const position = Math.max(lineStart, lineEnd - 1)
  let best: { start: number; end: number } | null = null
  let bestWidth = Number.POSITIVE_INFINITY
  for (const span of braceSpans(code)) {
    const width = span.end - span.start
    if (span.start <= position && position < span.end && width < bestWidth) {
      best = span
      bestWidth = width
    }
  }
  if (!best) return lines[idx] || ''
  return code.slice(signatureStart(code, best.start), best.end).trim()
}

function isScript(language: string | undefined): boolean {
  const lang = (language || '').toLowerCase()
  if (!lang) return true
  return (
    lang.includes('javascript') ||
    lang.includes('typescript') ||
    lang === 'js' ||
    lang === 'ts' ||
    lang === 'jsx' ||
    lang === 'tsx'
  )
}

function scriptKind(language: string | undefined): ts.ScriptKind {
  const lang = (language || '').toLowerCase()
  if (lang.includes('tsx')) return ts.ScriptKind.TSX
  if (lang.includes('jsx')) return ts.ScriptKind.JSX
  if (lang.includes('javascript') || lang === 'js') return ts.ScriptKind.JS
  return ts.ScriptKind.TS
}

function isFunctionNode(node: ts.Node): boolean {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isConstructorDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node)
  )
}

function signatureText(node: ts.Node, sourceFile: ts.SourceFile): string {
  const parent = node.parent
  if (
    (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) &&
    parent &&
    ts.isVariableDeclaration(parent) &&
    parent.parent &&
    ts.isVariableDeclarationList(parent.parent) &&
    parent.parent.parent &&
    ts.isVariableStatement(parent.parent.parent)
  ) {
    return parent.parent.parent.getText(sourceFile)
  }
  return node.getText(sourceFile)
}

/** Innermost function or method whose span contains the sink line. */
function astFunctionBlock(
  code: string,
  lineNo: number,
  language: string | undefined
): string | null {
  if (isPython(language) || !isScript(language)) return null
  try {
    const sourceFile = ts.createSourceFile(
      'embed.ts',
      code,
      ts.ScriptTarget.Latest,
      true,
      scriptKind(language)
    )
    const starts = sourceFile.getLineStarts()
    if (starts.length === 0) return null
    const index = Math.min(Math.max(lineNo - 1, 0), starts.length - 1)
    const position = starts[index] ?? 0
    let best: ts.Node | null = null
    let bestWidth = Number.POSITIVE_INFINITY
    const visit = (node: ts.Node): void => {
      if (isFunctionNode(node)) {
        const start = node.getStart(sourceFile)
        const end = node.getEnd()
        if (start <= position && position < end && end - start < bestWidth) {
          best = node
          bestWidth = end - start
        }
      }
      ts.forEachChild(node, visit)
    }
    visit(sourceFile)
    if (!best) return null
    const text = signatureText(best, sourceFile).trim()
    return text.length > 0 ? text : null
  } catch {
    return null
  }
}

export function extractEmbeddingWindow(
  code: string,
  options: EmbeddingWindowOptions
): string {
  const lines = code.split(/\r?\n/)
  const line = Number.isFinite(options.line) ? options.line : 1
  const block =
    astFunctionBlock(code, line, options.language) ||
    (isPython(options.language)
      ? pythonBlock(lines, line)
      : braceBlock(lines, line))
  const fallback =
    block.trim().length > 0
      ? block
      : lines
          .slice(Math.max(0, line - 6), Math.min(lines.length, line + 5))
          .join('\n')
  const taint = (options.taintStatements || [])
    .map(statement => statement.trim())
    .filter(Boolean)
    .filter(statement => !fallback.includes(statement))
  const withTaint =
    taint.length > 0
      ? `${fallback}\n<taint_path>\n${taint.join('\n')}\n</taint_path>`
      : fallback
  const max = options.maxChars ?? 12000
  if (withTaint.length <= max) return withTaint
  return withTaint.slice(0, max)
}

/** Function block plus the source-to-sink statements from an analyzer taint flow. */
export function embeddingWindowForIssue(
  code: string,
  options: EmbeddingWindowOptions & {
    dataFlow?: LooseTaintFlow | null
    filePath?: string
  }
): string {
  const owned = options.preferIssueFile
    ? exactRelated(options.relatedFiles, options.filePath)
    : null
  const sourceCode = owned?.content || code
  const sourcePath = owned?.path || options.filePath
  const slice = taintSlice(
    options.dataFlow,
    sourceCode,
    sourcePath,
    options.relatedFiles
  )
  const taintStatements = [
    ...(options.taintStatements || []),
    ...slice.statements,
  ]
  return extractEmbeddingWindow(sourceCode, { ...options, taintStatements })
}
