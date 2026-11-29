/**
 * Fix order: pack, mechanical, AST, language-aware, template, then LLM.
 * The model runs only when every deterministic step misses, and its patch
 * may only import modules already present in the project or a CVE neighbor diff.
 */

import ts from 'typescript'
import { PYTHON_STDLIB } from '../../../../../../packages/analyzer-rule-packs/src/hallucinated-imports-python'

export interface LadderFix {
  fixedCode: string
  vulnerablePattern?: string
}

export type DeterministicStep =
  | 'pack'
  | 'mechanical'
  | 'ast'
  | 'language_aware'
  | 'template'

const DETERMINISTIC_ORDER: DeterministicStep[] = [
  'pack',
  'mechanical',
  'ast',
  'language_aware',
  'template',
]

export interface RemediationLadderInput {
  pack?: () => Promise<LadderFix | null> | LadderFix | null
  mechanical?: () => Promise<LadderFix | null> | LadderFix | null
  ast?: () => Promise<LadderFix | null> | LadderFix | null
  language_aware?: () => Promise<LadderFix | null> | LadderFix | null
  template?: () => Promise<LadderFix | null> | LadderFix | null
  llm?: (grounding: {
    projectChunks: string[]
    cveNeighborDiffs: string[]
  }) => Promise<LadderFix | null> | LadderFix | null
  projectChunks?: string[]
  cveNeighborDiffs?: string[]
  originalSource?: string
}

export interface RemediationLadderResult {
  method: DeterministicStep | 'llm'
  fix: LadderFix
  llmCalled: boolean
  hallucinatedImports: string[]
}

async function callStep(
  step: (() => Promise<LadderFix | null> | LadderFix | null) | undefined
): Promise<LadderFix | null> {
  if (!step) return null
  const value = await step()
  if (!value?.fixedCode?.trim()) return null
  return value
}

export function sourceParses(source: string): boolean {
  try {
    const file = ts.createSourceFile(
      'patch.ts',
      source,
      ts.ScriptTarget.Latest,
      true,
      ts.ScriptKind.TS
    )
    const diagnostics =
      (file as ts.SourceFile & { parseDiagnostics?: ts.Diagnostic[] })
        .parseDiagnostics || []
    return diagnostics.length === 0
  } catch {
    return false
  }
}

function collectModules(source: string): Set<string> {
  const modules = new Set<string>()
  const pattern = /(?:from\s+|import\s+|require\(\s*)['"]([^'"]+)['"]/g
  for (const match of source.matchAll(pattern)) {
    if (match[1]) modules.add(match[1])
  }
  try {
    const file = ts.createSourceFile(
      'mods.ts',
      source,
      ts.ScriptTarget.Latest,
      true,
      ts.ScriptKind.TS
    )
    const visit = (node: ts.Node): void => {
      if (
        (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
        node.moduleSpecifier &&
        ts.isStringLiteral(node.moduleSpecifier)
      ) {
        modules.add(node.moduleSpecifier.text)
      }
      if (ts.isCallExpression(node)) {
        const spec = calledModule(node)
        if (spec) modules.add(spec)
      }
      ts.forEachChild(node, visit)
    }
    visit(file)
  } catch {
    // Regex collection above still applies to fragments that are not a full module.
  }
  return modules
}

function calledModule(node: ts.CallExpression): string | null {
  const expression = node.expression
  const isRequire = ts.isIdentifier(expression) && expression.text === 'require'
  const isDynamic = expression.kind === ts.SyntaxKind.ImportKeyword
  if (!isRequire && !isDynamic) return null
  const arg = node.arguments[0]
  return arg && ts.isStringLiteral(arg) ? arg.text : null
}

function removableStatement(
  node: ts.CallExpression
): { start: number; end: number } | null {
  const parent = node.parent
  if (parent && ts.isExpressionStatement(parent)) {
    return { start: parent.getFullStart(), end: parent.getEnd() }
  }
  if (
    parent &&
    ts.isVariableDeclaration(parent) &&
    parent.initializer === node &&
    parent.parent &&
    ts.isVariableDeclarationList(parent.parent) &&
    parent.parent.declarations.length === 1 &&
    parent.parent.parent &&
    ts.isVariableStatement(parent.parent.parent)
  ) {
    const statement = parent.parent.parent
    return { start: statement.getFullStart(), end: statement.getEnd() }
  }
  return null
}

function passedValue(node: ts.CallExpression, file: ts.SourceFile): string {
  if (node.arguments.length === 1) return node.arguments[0].getText(file)
  return 'undefined'
}

const BARE_GLOBALS = new Set([
  'parseInt',
  'parseFloat',
  'isNaN',
  'isFinite',
  'encodeURIComponent',
  'decodeURIComponent',
  'encodeURI',
  'decodeURI',
  'String',
  'Number',
  'Boolean',
  'Object',
  'Array',
  'JSON',
  'Math',
  'Date',
  'Promise',
  'Error',
  'RegExp',
  'Map',
  'Set',
  'WeakMap',
  'WeakSet',
  'Symbol',
  'BigInt',
  'fetch',
  'setTimeout',
  'setInterval',
  'clearTimeout',
  'clearInterval',
  'console',
  'require',
  'Buffer',
  'process',
  'structuredClone',
  'queueMicrotask',
])

const BUILTIN_METHODS = new Set([
  'trim',
  'trimStart',
  'trimEnd',
  'toString',
  'valueOf',
  'toJSON',
  'toFixed',
  'slice',
  'substring',
  'split',
  'replace',
  'replaceAll',
  'match',
  'matchAll',
  'search',
  'includes',
  'indexOf',
  'lastIndexOf',
  'startsWith',
  'endsWith',
  'toLowerCase',
  'toUpperCase',
  'padStart',
  'padEnd',
  'charAt',
  'charCodeAt',
  'concat',
  'join',
  'map',
  'filter',
  'reduce',
  'forEach',
  'find',
  'findIndex',
  'some',
  'every',
  'flat',
  'flatMap',
  'push',
  'pop',
  'shift',
  'unshift',
  'splice',
  'sort',
  'reverse',
  'keys',
  'values',
  'entries',
  'has',
  'get',
  'set',
  'add',
  'delete',
  'clear',
  'then',
  'catch',
  'finally',
  'test',
  'exec',
  'bind',
  'call',
  'apply',
  'hasOwnProperty',
])

function looksLikeScript(source: string): boolean {
  return /\b(function|const|let|var|class|require)\b|=>|^\s*import\s/m.test(
    source
  )
}

function mentionedNames(text: string): Set<string> {
  const names = new Set<string>()
  for (const match of text.matchAll(/\b[A-Za-z_$][A-Za-z0-9_$]*\b/g)) {
    names.add(match[0])
  }
  return names
}

function localBindings(file: ts.SourceFile): Set<string> {
  const names = new Set<string>()
  const visit = (node: ts.Node): void => {
    if (
      (ts.isFunctionDeclaration(node) ||
        ts.isFunctionExpression(node) ||
        ts.isClassDeclaration(node)) &&
      node.name
    ) {
      names.add(node.name.text)
    }
    if (
      (ts.isVariableDeclaration(node) ||
        ts.isParameter(node) ||
        ts.isBindingElement(node)) &&
      ts.isIdentifier(node.name)
    ) {
      names.add(node.name.text)
    }
    ts.forEachChild(node, visit)
  }
  visit(file)
  return names
}

function looksLikePython(source: string): boolean {
  if (/\b(?:function|const|let|require)\b|=>/.test(source)) return false
  if (/^\s*import\s+.+\s+from\s+['"]/m.test(source)) return false
  if (/^\s*import\s+[\w.]+\s*;/m.test(source)) return false
  return (
    /^\s*(?:async\s+def|def)\s+/m.test(source) ||
    /^\s*from\s+[.\w]+\s+import\b/m.test(source) ||
    /^\s*import\s+[.\w]+\s*$/m.test(source)
  )
}

function pythonModulesOnLine(line: string): string[] {
  const from = line.match(/^\s*from\s+([.\w]+)\s+import\b/)
  if (from?.[1]) return [from[1]]
  const imported = line.match(/^\s*import\s+(.+)$/)
  if (!imported?.[1]) return []
  return imported[1]
    .split(',')
    .map(
      part =>
        part
          .trim()
          .split(/\s+as\s+/)[0]
          ?.trim() || ''
    )
    .filter(name => /^[.\w]+$/.test(name))
}

function pythonModuleRoot(moduleName: string): string {
  return moduleName.replace(/^\.+/, '').split('.')[0] || moduleName
}

function quoteStateAfter(
  line: string,
  state: '"' | "'" | null
): '"' | "'" | null {
  let index = 0
  let current = state
  while (index < line.length) {
    if (
      !current &&
      (line.startsWith('"""', index) || line.startsWith("'''", index))
    ) {
      const quote = line[index] as '"' | "'"
      const close = line.indexOf(quote.repeat(3), index + 3)
      if (close === -1) return quote
      index = close + 3
      continue
    }
    if (current && line.startsWith(current.repeat(3), index)) {
      current = null
      index += 3
      continue
    }
    index += 1
  }
  return current
}

const PYTHON_BUILTINS = new Set([
  'abs',
  'all',
  'any',
  'ascii',
  'bin',
  'bool',
  'breakpoint',
  'bytearray',
  'bytes',
  'callable',
  'chr',
  'classmethod',
  'compile',
  'complex',
  'delattr',
  'dict',
  'dir',
  'divmod',
  'enumerate',
  'eval',
  'exec',
  'filter',
  'float',
  'format',
  'frozenset',
  'getattr',
  'globals',
  'hasattr',
  'hash',
  'help',
  'hex',
  'id',
  'input',
  'int',
  'isinstance',
  'issubclass',
  'iter',
  'len',
  'list',
  'locals',
  'map',
  'max',
  'memoryview',
  'min',
  'next',
  'object',
  'oct',
  'open',
  'ord',
  'pow',
  'print',
  'property',
  'range',
  'repr',
  'reversed',
  'round',
  'set',
  'setattr',
  'slice',
  'sorted',
  'staticmethod',
  'str',
  'sum',
  'super',
  'tuple',
  'type',
  'vars',
  'zip',
])

const PYTHON_METHODS = new Set([
  'append',
  'capitalize',
  'close',
  'commit',
  'copy',
  'count',
  'decode',
  'digest',
  'dump',
  'dumps',
  'encode',
  'endswith',
  'extend',
  'fetchall',
  'fetchmany',
  'fetchone',
  'findall',
  'find',
  'flush',
  'format',
  'get',
  'hexdigest',
  'index',
  'insert',
  'items',
  'join',
  'keys',
  'load',
  'loads',
  'lower',
  'lstrip',
  'match',
  'pop',
  'read',
  'readline',
  'readlines',
  'remove',
  'replace',
  'rfind',
  'rollback',
  'rsplit',
  'rstrip',
  'search',
  'seek',
  'split',
  'startswith',
  'strip',
  'sub',
  'tell',
  'title',
  'update',
  'upper',
  'values',
  'write',
  'writelines',
])

function pythonBindings(source: string): Set<string> {
  const names = new Set<string>()
  for (const match of source.matchAll(
    /^\s*(?:async\s+def|def|class)\s+([A-Za-z_]\w*)/gm
  )) {
    if (match[1]) names.add(match[1])
  }
  for (const match of source.matchAll(
    /^\s*(?:async\s+def|def)\s+[A-Za-z_]\w*\s*\(([^)]*)\)/gm
  )) {
    for (const param of (match[1] || '').split(',')) {
      const name = param.trim().split(/[:=]/)[0]?.replace(/^\*+/, '').trim()
      if (name && /^[A-Za-z_]\w*$/.test(name)) names.add(name)
    }
  }
  for (const match of source.matchAll(/^\s*([A-Za-z_]\w*)\s*(?::[^=]+)?=/gm)) {
    if (match[1]) names.add(match[1])
  }
  return names
}

function pythonStatementCall(
  line: string
): { kind: 'bare' | 'method'; name: string; receiver?: string } | null {
  const code = line.trim()
  if (
    !code ||
    code.startsWith('#') ||
    /^(?:return|if|elif|else|for|while|with|assert|raise|def|class|try|except|finally|yield|from|import|async)\b/.test(
      code
    )
  ) {
    return null
  }
  const member = code.match(/^([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*\(/)
  if (member?.[1] && member[2]) {
    return { kind: 'method', receiver: member[1], name: member[2] }
  }
  const bare = code.match(/^([A-Za-z_]\w*)\s*\(/)
  if (bare?.[1]) return { kind: 'bare', name: bare[1] }
  return null
}

function singlePythonArg(args: string): string | null {
  let depth = 0
  for (const ch of args) {
    if (ch === '(' || ch === '[' || ch === '{') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}') depth -= 1
    else if (ch === ',' && depth === 0) return null
  }
  const trimmed = args.trim()
  return trimmed.length > 0 ? trimmed : null
}

function splitCallee(callee: string): { name: string; receiver?: string } {
  const dot = callee.lastIndexOf('.')
  const arrow = callee.lastIndexOf('->')
  const scope = callee.lastIndexOf('::')
  let cut = dot
  let width = 1
  if (arrow > cut) {
    cut = arrow
    width = 2
  }
  if (scope > cut) {
    cut = scope
    width = 2
  }
  if (cut <= 0) return { name: callee }
  return { receiver: callee.slice(0, cut), name: callee.slice(cut + width) }
}

function callSpans(
  expr: string,
  hashComment: boolean,
  members: 'dot' | 'php' = 'dot'
): Array<{ start: number; end: number; callee: string; args: string }> {
  const spans: Array<{
    start: number
    end: number
    callee: string
    args: string
  }> = []
  const walk = (from: number, to: number): void => {
    let i = from
    let quote: '"' | "'" | '`' | null = null
    while (i < to) {
      const ch = expr[i]
      if (quote) {
        if (ch === '\\') {
          i += 2
          continue
        }
        if (ch === quote) quote = null
        i += 1
        continue
      }
      if (ch === '"' || ch === "'" || ch === '`') {
        quote = ch
        i += 1
        continue
      }
      if (ch === '/' && expr[i + 1] === '/') return
      if (hashComment && ch === '#') return
      if ((ch && /[A-Za-z_]/.test(ch)) || (members === 'php' && ch === '$')) {
        const calleeStart = i
        if (expr[i] === '$') i += 1
        if (!expr[i] || !/[A-Za-z_]/.test(expr[i])) continue
        const token = members === 'php' ? /\w/ : /[\w.]/
        while (i < to && expr[i] && token.test(expr[i] as string)) i += 1
        if (members === 'php') {
          while (
            i < to &&
            (expr.startsWith('->', i) || expr.startsWith('::', i)) &&
            expr[i + 2] &&
            /[A-Za-z_]/.test(expr[i + 2] as string)
          ) {
            i += 2
            while (i < to && expr[i] && /\w/.test(expr[i] as string)) i += 1
          }
        }
        if (expr[i] !== '(') continue
        const callee = expr.slice(calleeStart, i)
        const argsStart = i + 1
        let depth = 1
        i += 1
        let inner: '"' | "'" | '`' | null = null
        while (i < to && depth > 0) {
          const current = expr[i]
          if (inner) {
            if (current === '\\') {
              i += 2
              continue
            }
            if (current === inner) inner = null
            i += 1
            continue
          }
          if (current === '"' || current === "'" || current === '`') {
            inner = current
            i += 1
            continue
          }
          if (current === '(') depth += 1
          else if (current === ')') depth -= 1
          i += 1
        }
        if (depth === 0) {
          spans.push({
            start: calleeStart,
            end: i,
            callee,
            args: expr.slice(argsStart, i - 1),
          })
          walk(argsStart, i - 1)
        }
        continue
      }
      i += 1
    }
  }
  walk(0, expr.length)
  return spans
}

function unknownPythonCallee(callee: string, knownNames: Set<string>): boolean {
  const { name, receiver } = splitCallee(callee)
  if (!receiver) return !PYTHON_BUILTINS.has(name) && !knownNames.has(name)
  if (PYTHON_METHODS.has(name) || knownNames.has(name)) return false
  return knownNames.has(receiver.split('.')[0] || receiver)
}

function stripNestedUnknownCalls(
  line: string,
  isUnknown: (callee: string) => boolean,
  fallback: string,
  hashComment: boolean,
  members: 'dot' | 'php' = 'dot'
): { line: string; names: string[] } | null {
  let current = line
  const names: string[] = []
  for (let pass = 0; pass < 8; pass += 1) {
    const spans = callSpans(current, hashComment, members)
    const nested = spans.filter(
      span =>
        isUnknown(span.callee) &&
        spans.some(other => other.start < span.start && other.end > span.end)
    )
    if (nested.length === 0) break
    nested.sort((a, b) => a.end - a.start - (b.end - b.start))
    const target = nested[0]
    if (!target) break
    const value = singlePythonArg(target.args) ?? fallback
    current = current.slice(0, target.start) + value + current.slice(target.end)
    names.push(splitCallee(target.callee).name)
  }
  return names.length > 0 ? { line: current, names } : null
}

function rewritePythonReturn(
  line: string,
  knownNames: Set<string>
): { line: string; name: string } | null {
  const indent = line.match(/^\s*/)?.[0] ?? ''
  const expr = line
    .trim()
    .match(/^return\s+(.+)$/)?.[1]
    ?.replace(/\s+#.*$/, '')
    .trim()
  if (!expr) return null
  const member = expr.match(/^([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*\((.*)\)\s*$/)
  if (member?.[1] && member[2] && member[3] !== undefined) {
    if (
      PYTHON_METHODS.has(member[2]) ||
      knownNames.has(member[2]) ||
      !knownNames.has(member[1])
    ) {
      return null
    }
    return {
      line: `${indent}return ${singlePythonArg(member[3]) ?? 'None'}`,
      name: member[2],
    }
  }
  const bare = expr.match(/^([A-Za-z_]\w*)\s*\((.*)\)\s*$/)
  if (!bare?.[1] || bare[2] === undefined) return null
  if (PYTHON_BUILTINS.has(bare[1]) || knownNames.has(bare[1])) return null
  return {
    line: `${indent}return ${singlePythonArg(bare[2]) ?? 'None'}`,
    name: bare[1],
  }
}

function rewritePythonAssign(
  line: string,
  knownNames: Set<string>
): { line: string; name: string } | null {
  const indent = line.match(/^\s*/)?.[0] ?? ''
  const assign = line.trim().match(/^([A-Za-z_]\w*)\s*=\s*(.+)$/)
  if (!assign?.[1] || !assign[2]) return null
  const expr = assign[2].replace(/\s+#.*$/, '').trim()
  const member = expr.match(/^([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*\((.*)\)\s*$/)
  if (member?.[1] && member[2] && member[3] !== undefined) {
    if (
      PYTHON_METHODS.has(member[2]) ||
      knownNames.has(member[2]) ||
      !knownNames.has(member[1])
    ) {
      return null
    }
    return {
      line: `${indent}${assign[1]} = ${singlePythonArg(member[3]) ?? 'None'}`,
      name: member[2],
    }
  }
  const bare = expr.match(/^([A-Za-z_]\w*)\s*\((.*)\)\s*$/)
  if (!bare?.[1] || bare[2] === undefined) return null
  if (PYTHON_BUILTINS.has(bare[1]) || knownNames.has(bare[1])) return null
  return {
    line: `${indent}${assign[1]} = ${singlePythonArg(bare[2]) ?? 'None'}`,
    name: bare[1],
  }
}

function groundPythonImports(options: {
  originalSource: string
  patchedSource: string
  projectChunks?: string[]
  cveNeighborDiffs?: string[]
}): { source: string; hallucinatedImports: string[] } {
  const allowed = new Set<string>()
  for (const text of [
    options.originalSource,
    ...(options.projectChunks || []),
    ...(options.cveNeighborDiffs || []),
  ]) {
    let state: '"' | "'" | null = null
    for (const line of text.split(/\r?\n/)) {
      if (!state && !/^\s*#/.test(line)) {
        for (const moduleName of pythonModulesOnLine(line)) {
          if (!moduleName.startsWith('.'))
            allowed.add(pythonModuleRoot(moduleName))
        }
      }
      state = quoteStateAfter(line, state)
    }
  }

  const knownNames = new Set<string>(pythonBindings(options.patchedSource))
  for (const text of [
    options.originalSource,
    ...(options.projectChunks || []),
    ...(options.cveNeighborDiffs || []),
  ]) {
    for (const name of mentionedNames(text)) knownNames.add(name)
  }

  const kept: string[] = []
  const removed: string[] = []
  let state: '"' | "'" | null = null
  for (const line of options.patchedSource.split(/\r?\n/)) {
    const modules =
      !state && !/^\s*#/.test(line) ? pythonModulesOnLine(line) : []
    const blocked = modules.filter(moduleName => {
      if (moduleName.startsWith('.')) return false
      const root = pythonModuleRoot(moduleName)
      return !PYTHON_STDLIB.has(root) && !allowed.has(root)
    })
    if (blocked.length > 0) {
      removed.push(...blocked.map(pythonModuleRoot))
    } else {
      let current = line
      const nested = !state
        ? stripNestedUnknownCalls(
            current,
            callee => unknownPythonCallee(callee, knownNames),
            'None',
            true
          )
        : null
      if (nested) {
        removed.push(...nested.names)
        current = nested.line
      }
      const rewritten = !state
        ? rewritePythonReturn(current, knownNames) ||
          rewritePythonAssign(current, knownNames)
        : null
      if (rewritten) {
        removed.push(rewritten.name)
        kept.push(rewritten.line)
      } else {
        const call = !state ? pythonStatementCall(current) : null
        const unknownBare =
          call?.kind === 'bare' &&
          !PYTHON_BUILTINS.has(call.name) &&
          !knownNames.has(call.name)
        const unknownMethod =
          call?.kind === 'method' &&
          !PYTHON_METHODS.has(call.name) &&
          !knownNames.has(call.name) &&
          Boolean(call.receiver && knownNames.has(call.receiver))
        if (unknownBare || unknownMethod) {
          removed.push(call.name)
        } else {
          kept.push(current)
        }
      }
    }
    state = quoteStateAfter(line, state)
  }

  const source = kept.join('\n').trim()
  return {
    source: source.length > 0 ? source : options.patchedSource,
    hallucinatedImports: removed,
  }
}

const JVM_PREFIXES = ['java.', 'javax.', 'jakarta.', 'org.w3c.', 'org.xml.']

function corpusText(options: {
  originalSource: string
  projectChunks?: string[]
  cveNeighborDiffs?: string[]
}): string {
  return [
    options.originalSource,
    ...(options.projectChunks || []),
    ...(options.cveNeighborDiffs || []),
  ].join('\n')
}

function looksLikeGo(source: string): boolean {
  return (
    /^\s*package\s+\w+/m.test(source) ||
    /^\s*func\s+\(/m.test(source) ||
    /^\s*func\s+\w+\s*\(/m.test(source)
  )
}

function looksLikeJvm(source: string): boolean {
  if (looksLikePython(source) || looksLikeGo(source)) return false
  if (/\b(?:function|const|let|require)\b|=>/.test(source)) return false
  return /^\s*(?:package\s+[\w.]+\s*;|import\s+(?:static\s+)?[\w.]+\s*;|using\s+[\w.]+\s*;|namespace\s+[\w.]+\s*[{;]|class\s+\w+\s*\{)/m.test(
    source
  )
}

function looksLikeCSharp(source: string): boolean {
  if (/^\s*(?:package|import)\s+[\w.]+\s*;/m.test(source)) return false
  return (
    /^\s*using\s+(?:static\s+)?[\w.]+\s*;/m.test(source) ||
    /^\s*namespace\s+[\w.]+/m.test(source) ||
    /\b(?:string|bool|async|Task)\b/.test(source)
  )
}

function jvmImport(line: string): string | null {
  return (
    line.match(/^\s*using\s+(?:static\s+)?[\w.]+\s*=\s*([\w.]+)\s*;/)?.[1] ||
    line.match(/^\s*import\s+(?:static\s+)?([\w.]+)\s*;/)?.[1] ||
    line.match(/^\s*using\s+(?:static\s+)?([\w.]+)\s*;/)?.[1] ||
    null
  )
}

function goImportPath(line: string): string | null {
  return (
    line.match(/^\s*(?:import\s+)?(?:[\w.]+\s+)?"([^"]+)"\s*$/)?.[1] || null
  )
}

function keepJvmImport(name: string, corpus: string): boolean {
  if (
    JVM_PREFIXES.some(
      prefix => name.startsWith(prefix) || name === prefix.slice(0, -1)
    )
  ) {
    return true
  }
  if (name === 'System' || name.startsWith('System.')) return true
  return corpus.includes(name)
}

function keepGoImport(path: string, corpus: string): boolean {
  if (!path.includes('.')) return true
  return corpus.includes(path)
}

const NATIVE_METHODS = new Set([
  'trim',
  'equals',
  'hashCode',
  'toString',
  'length',
  'isEmpty',
  'println',
  'print',
  'printf',
  'format',
  'setString',
  'setInt',
  'setLong',
  'setObject',
  'setBoolean',
  'prepareStatement',
  'executeQuery',
  'executeUpdate',
  'Query',
  'QueryRow',
  'Exec',
  'Println',
  'Printf',
  'Sprintf',
  'Sprint',
  'Error',
  'New',
  'Close',
  'Scan',
])

const CSHARP_METHODS = new Set([
  'Trim',
  'TrimStart',
  'TrimEnd',
  'Replace',
  'Substring',
  'ToLower',
  'ToUpper',
  'StartsWith',
  'EndsWith',
  'Contains',
  'Split',
  'PadLeft',
  'PadRight',
  'IsNullOrEmpty',
  'IsNullOrWhiteSpace',
  'AddWithValue',
  'ExecuteReader',
  'ExecuteScalar',
  'ExecuteNonQuery',
  'FromSqlRaw',
  'ToList',
  'HtmlEncode',
  'UrlEncode',
])

const NATIVE_RECEIVERS = new Set([
  'System',
  'String',
  'Math',
  'Objects',
  'Arrays',
  'Collections',
  'Optional',
  'fmt',
  'os',
  'strings',
  'strconv',
  'sql',
  'http',
  'json',
  'errors',
  'context',
])

function nativeCallLine(line: string): {
  name: string
  receiver?: string
  args: string
  returned: boolean
  assigned?: string
  operator?: '=' | ':='
  indent: string
} | null {
  const indent = line.match(/^\s*/)?.[0] ?? ''
  let code = line.trim().replace(/;$/, '').trim()
  if (!code || code.startsWith('//') || code.startsWith('/*')) return null
  const returned = /^return\s+/.test(code)
  let assigned: string | undefined
  let operator: '=' | ':=' | undefined
  if (returned) code = code.replace(/^return\s+/, '').trim()
  else if (
    /^(?:if|for|while|switch|class|func|public|private|protected|package|import|using|namespace|else|try|catch|void)\b/.test(
      code
    )
  ) {
    return null
  } else {
    const target = code.match(/^(.*?)(?<![:=])\s*(:=|=)(?!=)\s*(.+)$/)
    if (target?.[1] && (target[2] === '=' || target[2] === ':=') && target[3]) {
      assigned = target[1].trim()
      operator = target[2]
      code = target[3].trim()
    }
  }
  const member = code.match(/^([\w.]+)\.(\w+)\s*\((.*)\)\s*$/)
  if (member?.[1] && member[2] && member[3] !== undefined) {
    return {
      name: member[2],
      receiver: member[1],
      args: member[3],
      returned,
      assigned,
      operator,
      indent,
    }
  }
  const bare = code.match(/^(\w+)\s*\((.*)\)\s*$/)
  if (bare?.[1] && bare[2] !== undefined) {
    return {
      name: bare[1],
      args: bare[2],
      returned,
      assigned,
      operator,
      indent,
    }
  }
  return null
}

function unknownNativeCall(
  call: { name: string; receiver?: string },
  knownNames: Set<string>,
  csharp = false
): boolean {
  if (knownNames.has(call.name) || NATIVE_METHODS.has(call.name)) return false
  if (csharp && CSHARP_METHODS.has(call.name)) return false
  const root = call.receiver?.split('.')[0]
  if (root && NATIVE_RECEIVERS.has(root)) return false
  return true
}

function groundNativeImports(
  options: {
    originalSource: string
    patchedSource: string
    projectChunks?: string[]
    cveNeighborDiffs?: string[]
  },
  kind: 'jvm' | 'go'
): { source: string; hallucinatedImports: string[] } {
  const corpus = corpusText(options)
  const knownNames = mentionedNames(corpus)
  const csharp = kind === 'jvm' && looksLikeCSharp(options.patchedSource)
  const kept: string[] = []
  const removed: string[] = []
  for (const line of options.patchedSource.split(/\r?\n/)) {
    const imported = kind === 'go' ? goImportPath(line) : jvmImport(line)
    const keepImport =
      !imported ||
      (kind === 'go'
        ? keepGoImport(imported, corpus)
        : keepJvmImport(imported, corpus))
    if (!keepImport) {
      removed.push(imported as string)
      continue
    }
    let current = line
    const nested = stripNestedUnknownCalls(
      current,
      callee => unknownNativeCall(splitCallee(callee), knownNames, csharp),
      kind === 'go' ? 'nil' : 'null',
      false
    )
    if (nested) {
      removed.push(...nested.names)
      current = nested.line
    }
    const call = nativeCallLine(current)
    if (call && unknownNativeCall(call, knownNames, csharp)) {
      removed.push(call.name)
      const arg = singlePythonArg(call.args)
      const semi = current.trim().endsWith(';') ? ';' : ''
      const value = arg ?? (kind === 'go' ? 'nil' : 'null')
      if (call.returned) {
        kept.push(`${call.indent}return ${value}${semi}`)
      } else if (call.assigned && call.operator) {
        kept.push(
          `${call.indent}${call.assigned} ${call.operator} ${value}${semi}`
        )
      }
      continue
    }
    kept.push(current)
  }
  const source = kept.join('\n').trim()
  return {
    source: source.length > 0 ? source : options.patchedSource,
    hallucinatedImports: removed,
  }
}

const PHP_BUILTINS = new Set([
  'htmlspecialchars',
  'htmlentities',
  'trim',
  'ltrim',
  'rtrim',
  'intval',
  'floatval',
  'strval',
  'preg_match',
  'preg_replace',
  'json_encode',
  'json_decode',
  'sprintf',
  'str_replace',
  'explode',
  'implode',
  'count',
  'strlen',
  'substr',
  'strtolower',
  'strtoupper',
  'array_map',
  'array_filter',
  'in_array',
  'urlencode',
  'rawurlencode',
  'addslashes',
  'strip_tags',
  'is_string',
  'is_array',
  'is_numeric',
  'hash',
  'hash_hmac',
  'base64_encode',
  'base64_decode',
])

const PHP_METHODS = new Set([
  'prepare',
  'bindParam',
  'bindValue',
  'bind_param',
  'fetch',
  'fetchAll',
  'fetch_assoc',
  'query',
  'close',
  'commit',
  'rollBack',
  'beginTransaction',
  'quote',
  'setFetchMode',
  'rowCount',
])

const PHP_IMPORTS = new Set([
  'PDO',
  'PDOStatement',
  'DateTime',
  'DateTimeImmutable',
  'Exception',
  'RuntimeException',
  'mysqli',
  'DOMDocument',
])

const RUBY_BUILTINS = new Set([
  'puts',
  'print',
  'sprintf',
  'format',
  'Integer',
  'Float',
  'String',
  'Array',
  'Hash',
])

const RUBY_METHODS = new Set([
  'strip',
  'lstrip',
  'rstrip',
  'chomp',
  'to_s',
  'to_i',
  'to_sym',
  'length',
  'size',
  'gsub',
  'sub',
  'match',
  'scan',
  'split',
  'join',
  'map',
  'select',
  'reject',
  'each',
  'keys',
  'values',
  'fetch',
  'dig',
  'downcase',
  'upcase',
  'encode',
  'empty?',
  'nil?',
])

const RUBY_STDLIB = new Set([
  'json',
  'uri',
  'cgi',
  'erb',
  'yaml',
  'set',
  'openssl',
  'digest',
  'pathname',
  'fileutils',
  'logger',
  'securerandom',
  'stringio',
  'tempfile',
  'time',
  'date',
  'base64',
  'net/http',
  'cgi/escape',
  'open-uri',
])

function looksLikePhp(source: string): boolean {
  return (
    /<\?php\b/i.test(source) ||
    /^\s*namespace\s+[\w\\]+/m.test(source) ||
    /^\s*use\s+(?:function\s+|const\s+)?[\w\\]+/m.test(source) ||
    /\$[A-Za-z_]\w*\s*->/.test(source)
  )
}

function looksLikeRuby(source: string): boolean {
  if (looksLikePhp(source) || looksLikeGo(source)) return false
  if (/\b(?:function|const|let|var)\b|=>/.test(source)) return false
  if (/^\s*from\s+[.\w]+\s+import\b/m.test(source)) return false
  if (/^\s*import\s+[.\w]+\s*$/m.test(source)) return false
  if (/^\s*import\s+[\w.]+\s*;/m.test(source)) return false
  const hasDef = /^\s*def\s+\w+/m.test(source)
  const hasEnd = /^\s*end\s*$/m.test(source)
  const hasRequire = /^\s*require(?:_relative)?\s+['"]/m.test(source)
  return (hasDef && hasEnd) || hasRequire
}

function phpImported(line: string): string | null {
  return (
    line.match(
      /^\s*use\s+(?:function\s+|const\s+)?([\w\\]+)(?:\s+as\s+\w+)?\s*;/
    )?.[1] ||
    line.match(
      /^\s*(?:require|require_once|include|include_once)\s+['"]([^'"]+)['"]/
    )?.[1] ||
    null
  )
}

function keepPhpImport(name: string, corpus: string): boolean {
  if (PHP_IMPORTS.has(name) || corpus.includes(name)) return true
  const base =
    name
      .split(/[/\\]/)
      .pop()
      ?.replace(/\.php$/, '') || name
  return PHP_IMPORTS.has(base) || (base.length > 0 && corpus.includes(base))
}

function rubyRequired(line: string): string | null {
  return line.match(/^\s*require(?:_relative)?\s+['"]([^'"]+)['"]/)?.[1] || null
}

function keepRubyRequire(name: string, corpus: string): boolean {
  if (RUBY_STDLIB.has(name) || corpus.includes(name)) return true
  const base = name.split('/').pop() || name
  return base.length > 0 && corpus.includes(base)
}

function unknownScriptCall(
  call: { name: string; receiver?: string },
  knownNames: Set<string>,
  kind: 'php' | 'ruby'
): boolean {
  const builtins = kind === 'php' ? PHP_BUILTINS : RUBY_BUILTINS
  const methods = kind === 'php' ? PHP_METHODS : RUBY_METHODS
  return (
    !knownNames.has(call.name) &&
    !builtins.has(call.name) &&
    !methods.has(call.name)
  )
}

function scriptCallLine(
  line: string,
  kind: 'php' | 'ruby'
): {
  name: string
  receiver?: string
  args: string
  returned: boolean
  assigned?: string
  indent: string
} | null {
  const indent = line.match(/^\s*/)?.[0] ?? ''
  let code = line.trim().replace(/;$/, '').trim()
  if (
    !code ||
    code.startsWith('//') ||
    code.startsWith('#') ||
    code.startsWith('/*')
  ) {
    return null
  }
  const returned = /^return\s+/.test(code)
  let assigned: string | undefined
  if (returned) code = code.replace(/^return\s+/, '').trim()
  else if (
    /^(?:if|elsif|elseif|else|unless|foreach|for|while|switch|case|class|module|function|public|private|protected|namespace|use|echo|def|end|do|require|require_once|require_relative|include|include_once|try|catch|finally)\b/.test(
      code
    )
  ) {
    return null
  } else {
    const target = code.match(/^(.*?)(?<![:=])\s*=(?!=)\s*(.+)$/)
    if (target?.[1] && target[2]) {
      assigned = target[1].trim()
      code = target[2].trim()
    }
  }
  const pattern =
    kind === 'php'
      ? /^(\$?[A-Za-z_]\w*(?:(?:->|::)[A-Za-z_]\w*)*)\s*\((.*)\)\s*$/
      : /^([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\((.*)\)\s*$/
  const match = code.match(pattern)
  if (!match?.[1] || match[2] === undefined) return null
  const parts = splitCallee(match[1])
  return {
    name: parts.name,
    receiver: parts.receiver,
    args: match[2],
    returned,
    assigned,
    indent,
  }
}

function groundScriptImports(
  options: {
    originalSource: string
    patchedSource: string
    projectChunks?: string[]
    cveNeighborDiffs?: string[]
  },
  kind: 'php' | 'ruby'
): { source: string; hallucinatedImports: string[] } {
  const corpus = corpusText(options)
  const knownNames = mentionedNames(corpus)
  const kept: string[] = []
  const removed: string[] = []
  const fallback = kind === 'php' ? 'null' : 'nil'
  for (const line of options.patchedSource.split(/\r?\n/)) {
    const imported = kind === 'php' ? phpImported(line) : rubyRequired(line)
    const keepImport =
      !imported ||
      (kind === 'php'
        ? keepPhpImport(imported, corpus)
        : keepRubyRequire(imported, corpus))
    if (!keepImport) {
      removed.push(imported as string)
      continue
    }
    let current = line
    const nested = stripNestedUnknownCalls(
      current,
      callee => unknownScriptCall(splitCallee(callee), knownNames, kind),
      fallback,
      true,
      kind === 'php' ? 'php' : 'dot'
    )
    if (nested) {
      removed.push(...nested.names)
      current = nested.line
    }
    const call = scriptCallLine(current, kind)
    if (call && unknownScriptCall(call, knownNames, kind)) {
      removed.push(call.name)
      const arg = singlePythonArg(call.args)
      const semi = kind === 'php' && current.trim().endsWith(';') ? ';' : ''
      const value = arg ?? fallback
      if (call.returned) {
        kept.push(`${call.indent}return ${value}${semi}`)
      } else if (call.assigned) {
        kept.push(`${call.indent}${call.assigned} = ${value}${semi}`)
      }
      continue
    }
    kept.push(current)
  }
  const source = kept.join('\n').trim()
  return {
    source: source.length > 0 ? source : options.patchedSource,
    hallucinatedImports: removed,
  }
}

export function groundPatchToProject(options: {
  originalSource: string
  patchedSource: string
  projectChunks?: string[]
  cveNeighborDiffs?: string[]
}): { source: string; hallucinatedImports: string[] } {
  if (looksLikePhp(options.patchedSource)) {
    return groundScriptImports(options, 'php')
  }
  if (looksLikeRuby(options.patchedSource)) {
    return groundScriptImports(options, 'ruby')
  }
  if (looksLikePython(options.patchedSource)) {
    return groundPythonImports(options)
  }
  if (looksLikeGo(options.patchedSource)) {
    return groundNativeImports(options, 'go')
  }
  if (looksLikeJvm(options.patchedSource)) {
    return groundNativeImports(options, 'jvm')
  }
  const allowed = new Set<string>()
  for (const text of [
    options.originalSource,
    ...(options.projectChunks || []),
    ...(options.cveNeighborDiffs || []),
  ]) {
    for (const name of collectModules(text)) allowed.add(name)
  }

  let removed: string[] = []
  let next = options.patchedSource
  const script = looksLikeScript(options.patchedSource)
  const knownNames = new Set<string>()
  const localNames = new Set<string>()
  if (script) {
    for (const text of [
      options.originalSource,
      ...(options.projectChunks || []),
      ...(options.cveNeighborDiffs || []),
    ]) {
      for (const name of mentionedNames(text)) knownNames.add(name)
    }
  }
  try {
    const file = ts.createSourceFile(
      'patch.ts',
      options.patchedSource,
      ts.ScriptTarget.Latest,
      true,
      ts.ScriptKind.TS
    )
    if (script) {
      for (const name of localBindings(file)) {
        knownNames.add(name)
        localNames.add(name)
      }
    }
    const ranges: Array<{
      start: number
      end: number
      spec: string
      replacement: string
    }> = []
    const visit = (node: ts.Node): void => {
      if (
        ts.isImportDeclaration(node) &&
        ts.isStringLiteral(node.moduleSpecifier) &&
        !allowed.has(node.moduleSpecifier.text)
      ) {
        ranges.push({
          start: node.getFullStart(),
          end: node.getEnd(),
          spec: node.moduleSpecifier.text,
          replacement: '',
        })
      }
      if (ts.isCallExpression(node)) {
        const spec = calledModule(node)
        if (spec && !allowed.has(spec)) {
          const statement = removableStatement(node)
          ranges.push({
            start: statement ? statement.start : node.getStart(file),
            end: statement ? statement.end : node.getEnd(),
            spec,
            replacement: statement ? '' : 'undefined',
          })
          return
        }
        if (
          script &&
          ts.isIdentifier(node.expression) &&
          !BARE_GLOBALS.has(node.expression.text) &&
          !knownNames.has(node.expression.text)
        ) {
          const statement = removableStatement(node)
          ranges.push({
            start: statement ? statement.start : node.getStart(file),
            end: statement ? statement.end : node.getEnd(),
            spec: node.expression.text,
            replacement: statement ? '' : passedValue(node, file),
          })
          return
        }
        if (
          script &&
          ts.isPropertyAccessExpression(node.expression) &&
          ts.isIdentifier(node.expression.expression)
        ) {
          const receiver = node.expression.expression.text
          const method = node.expression.name.text
          const statement = removableStatement(node)
          if (
            localNames.has(receiver) &&
            !BARE_GLOBALS.has(receiver) &&
            !BUILTIN_METHODS.has(method) &&
            !knownNames.has(method)
          ) {
            ranges.push({
              start: statement ? statement.start : node.getStart(file),
              end: statement ? statement.end : node.getEnd(),
              spec: method,
              replacement: statement ? '' : passedValue(node, file),
            })
            return
          }
        }
      }
      ts.forEachChild(node, visit)
    }
    visit(file)
    ranges.sort((a, b) => b.start - a.start)
    for (const range of ranges) {
      next =
        next.slice(0, range.start) + range.replacement + next.slice(range.end)
      removed.push(range.spec)
    }
  } catch {
    removed = []
    next = options.patchedSource
  }

  next = next.replace(/^\s*\n/, '')
  if (!sourceParses(next) && sourceParses(options.patchedSource)) {
    return { source: options.patchedSource, hallucinatedImports: [] }
  }
  return {
    source: next.trim().length > 0 ? next : options.patchedSource,
    hallucinatedImports: removed,
  }
}

export async function runRemediationLadder(
  input: RemediationLadderInput
): Promise<RemediationLadderResult | null> {
  for (const method of DETERMINISTIC_ORDER) {
    const fix = await callStep(input[method])
    if (fix) {
      return { method, fix, llmCalled: false, hallucinatedImports: [] }
    }
  }

  if (!input.llm) return null
  const projectChunks = input.projectChunks || []
  const cveNeighborDiffs = input.cveNeighborDiffs || []
  const raw = await input.llm({ projectChunks, cveNeighborDiffs })
  if (!raw?.fixedCode?.trim()) return null
  const grounded = groundPatchToProject({
    originalSource: input.originalSource || '',
    patchedSource: raw.fixedCode,
    projectChunks,
    cveNeighborDiffs,
  })
  return {
    method: 'llm',
    fix: { ...raw, fixedCode: grounded.source },
    llmCalled: true,
    hallucinatedImports: grounded.hallucinatedImports,
  }
}
