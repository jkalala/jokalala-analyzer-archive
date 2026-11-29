/**
 * JS/TS precision guards.
 *
 * The JS rules were written as raw regexes over source text, so they matched
 * things that merely look like the sink:
 *
 * - CWE-78: `pattern.exec(code)` / `/re/.exec(s)` / `re.exec(line)` are
 *   RegExp#exec, not child_process.exec.
 * - CWE-191: a regex character class such as `[a-z]` reads as `a - z`, and
 *   ordinary array arithmetic cannot underflow, because a JS Number is a signed
 *   IEEE-754 double. Unsigned wrap-around only exists when a value is written
 *   into an unsigned typed array (Uint8Array, Uint16Array, Uint32Array,
 *   BigUint64Array, Buffer).
 *
 * These helpers give the shared suppression layer, and the CWE-191 detector,
 * the context the regexes lack.
 */

const JS_LANGUAGES = new Set([
  'javascript',
  'typescript',
  'js',
  'ts',
  'jsx',
  'tsx',
])

/** Exact CWE-number match: `cweIs('CWE-789', '78')` is false (789 contains 78). */
export function cweIs(cwe: string, n: string): boolean {
  return new RegExp(`(?<![0-9])${n}(?![0-9])`).test(cwe)
}

export function isJsFamily(language: string | undefined): boolean {
  return JS_LANGUAGES.has((language || '').toLowerCase())
}

const CHILD_PROCESS_MODULE = String.raw`['"](?:node:)?child_process['"]`

export interface ChildProcessImports {
  /** Names bound to the whole module (`cp`, `child_process`, `* as cp`). */
  modules: Set<string>
  /**
   * Local name -> the child_process function it is bound to. A renamed
   * specifier keeps its original: `execFile as runBinary` records
   * `runBinary -> execFile`, so the call is judged as execFile.
   */
  functions: Map<string, string>
}

/** Parse `a, b as c` (import) or `a, b: c` (destructuring) into local -> original. */
function parseBindings(
  list: string,
  separator: RegExp
): Array<[string, string]> {
  const out: Array<[string, string]> = []
  for (const raw of list.split(',')) {
    const part = raw.trim().replace(/^type\s+/, '')
    if (!part) continue
    const [original, local] = part.split(separator).map(x => x.trim())
    if (original && local) out.push([local, original])
    else if (original) out.push([original, original])
  }
  return out
}

export function childProcessImports(code: string): ChildProcessImports {
  const modules = new Set<string>(['child_process', 'childProcess', 'cp'])
  const functions = new Map<string, string>()
  const CP = CHILD_PROCESS_MODULE
  const IDENT = String.raw`[A-Za-z_$][\w$]*`
  const addBindings = (list: string, separator: RegExp) => {
    for (const [local, original] of parseBindings(list, separator)) {
      functions.set(local, original)
    }
  }

  // import cp from 'child_process' / import * as cp from 'node:child_process'
  for (const m of code.matchAll(
    new RegExp(
      String.raw`import\s+(?:type\s+)?(?:\*\s+as\s+)?(${IDENT})\s*(?:,\s*\{[^}]*\}\s*)?from\s+${CP}`,
      'g'
    )
  )) {
    modules.add(m[1]!)
  }
  // import { exec, execFile as runBinary } from 'node:child_process'
  // (also the default+named form: import cp, { exec } from ...)
  for (const m of code.matchAll(
    new RegExp(
      String.raw`import\s+(?:type\s+)?(?:${IDENT}\s*,\s*)?\{([^}]*)\}\s*from\s*${CP}`,
      'g'
    )
  )) {
    addBindings(m[1]!, /\s+as\s+/)
  }
  // TypeScript: import cp = require('child_process')
  for (const m of code.matchAll(
    new RegExp(
      String.raw`import\s+(${IDENT})\s*=\s*require\s*\(\s*${CP}\s*\)`,
      'g'
    )
  )) {
    modules.add(m[1]!)
  }
  // const cp = require('child_process') / = await import('node:child_process')
  for (const m of code.matchAll(
    new RegExp(
      String.raw`(?:const|let|var)\s+(${IDENT})\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*${CP}\s*\)\s*(?:;|$|\n)`,
      'gm'
    )
  )) {
    modules.add(m[1]!)
  }
  // const { exec, execFile: runBinary } = require('child_process') / await import(...)
  for (const m of code.matchAll(
    new RegExp(
      String.raw`(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*${CP}\s*\)`,
      'g'
    )
  )) {
    addBindings(m[1]!, /\s*:\s*/)
  }
  // const run = require('child_process').exec
  for (const m of code.matchAll(
    new RegExp(
      String.raw`(?:const|let|var)\s+(${IDENT})\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*${CP}\s*\)\s*\)?\s*\.\s*(\w+)`,
      'g'
    )
  )) {
    functions.set(m[1]!, m[2]!)
  }

  // Propagated aliases, to a fixed point:
  //   const proc = cp               -> proc is the module
  //   const { exec: sh } = proc     -> sh is exec
  //   const run = proc.execFile     -> run is execFile
  for (let pass = 0; pass < 4; pass++) {
    const before = modules.size + functions.size
    for (const m of code.matchAll(
      new RegExp(
        String.raw`(?:const|let|var)\s+(${IDENT})\s*=\s*(?:await\s+)?\(?\s*(${IDENT})\s*\)?\s*(?:;|$|\n)`,
        'gm'
      )
    )) {
      if (modules.has(m[2]!)) modules.add(m[1]!)
    }
    for (const m of code.matchAll(
      new RegExp(
        String.raw`(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:await\s+)?(${IDENT})\s*(?:;|$|\n)`,
        'gm'
      )
    )) {
      if (modules.has(m[2]!)) addBindings(m[1]!, /\s*:\s*/)
    }
    for (const m of code.matchAll(
      new RegExp(
        String.raw`(?:const|let|var)\s+(${IDENT})\s*=\s*(${IDENT})\s*\.\s*(\w+)\s*(?:;|$|\n)`,
        'gm'
      )
    )) {
      if (modules.has(m[2]!) && SINK_NAME_SET.has(m[3]!)) {
        functions.set(m[1]!, m[3]!)
      }
    }
    if (modules.size + functions.size === before) break
  }
  return { modules, functions }
}

const SINK_NAMES = 'exec|execSync|execFile|execFileSync|spawn|spawnSync|fork'
const SINK_NAME_SET = new Set(SINK_NAMES.split('|'))

/**
 * Does the source line contain a real child_process call?
 *
 * - `recv.exec(...)`: valid only when `recv` is a child_process module alias,
 *   or the call is `require('child_process').exec(...)`. A RegExp (a variable,
 *   `new RegExp(...)`, or a `/literal/`) is never a shell sink.
 * - bare `exec(...)`: valid unless the file defines its own function of that
 *   name (an imported one from child_process still counts).
 */
export function lineHasChildProcessSink(code: string, line1: number): boolean {
  const lines = code.split(/\r?\n/)
  const text = lines[Math.max(0, line1 - 1)] || ''
  const imports = childProcessImports(code)
  // A renamed import (`execFile as runBinary`) is a sink under its local name.
  const aliasNames = [...imports.functions.keys()]
    .filter(n => !SINK_NAME_SET.has(n))
    .map(n => n.replace(/\$/g, String.raw`\$`))
  const names = [SINK_NAMES, ...aliasNames].join('|')
  const callRe = new RegExp(
    String.raw`(?:([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*|\)|\]|\/[a-z]*)\s*\.\s*)?(?<![\w$])(${names})\s*\(`,
    'g'
  )

  for (const m of text.matchAll(callRe)) {
    const receiver = m[1]?.replace(/\s+/g, '')
    const name = m[2]!
    const before = text.slice(0, m.index ?? 0)

    if (receiver === undefined) {
      // Declaration (`function exec(`, method definition) is not a call.
      if (/\b(?:function|async)\s*$/.test(before.trimEnd() + ' ')) continue
      if (imports.functions.has(name)) return true
      const definedLocally = new RegExp(
        String.raw`\b(?:function\s+${name}\b|(?:const|let|var)\s+${name}\s*=(?!\s*require)|class\s+\w+[^{]*\{[^}]*\b${name}\s*\()`
      ).test(code)
      if (!definedLocally) return true
      continue
    }

    if (receiver === ')') {
      // `require('child_process').exec(...)`
      if (
        new RegExp(
          String.raw`require\s*\(\s*${CHILD_PROCESS_MODULE}\s*\)\s*$`
        ).test(text.slice(0, (m.index ?? 0) + 1))
      ) {
        return true
      }
      continue
    }
    if (receiver.startsWith('/') || receiver === ']') continue // regex literal

    const root = receiver.split('.')[0]!
    if (imports.modules.has(root) || imports.modules.has(receiver)) return true
  }
  return false
}

/**
 * Receivers that are RegExp objects by name when no declaration is visible
 * (a parameter, an import, a class field): `re`, `regex`, `pattern`,
 * `emailRegex`, `rx`, ...
 */
const REGEXP_NAME =
  /^(?:re|rx|rgx|regex|regexp|pattern|matcher)(?:[A-Z_\d]\w*)?$|(?:Regex|RegExp|Pattern|Re|Rx)$/

/** Is `receiver` (`re`, `this.re`, `/x/g`) positively a RegExp object? */
function isRegExpReceiver(code: string, receiver: string): boolean {
  if (receiver.startsWith('/')) return true // regex literal
  const name = receiver.split('.').pop() ?? ''
  if (!/^[A-Za-z_$][\w$]*$/.test(name)) return false
  const esc = name.replace(/\$/g, String.raw`\$`)
  const assignedRegExp = new RegExp(
    String.raw`(?<![\w$.])${esc}\s*(?::\s*RegExp\b[^=]*)?=\s*(?:\/(?![\/*])|new\s+RegExp\b|RegExp\s*\()`
  )
  const typedRegExp = new RegExp(
    String.raw`(?<![\w$.])${esc}\s*\??\s*:\s*RegExp\b`
  )
  return (
    assignedRegExp.test(code) ||
    typedRegExp.test(code) ||
    REGEXP_NAME.test(name)
  )
}

/**
 * True only when every exec-style call on the line is POSITIVELY something
 * other than a command: a RegExp#exec (a regex literal, new RegExp(..), a
 * variable assigned or typed as a RegExp, or a conventional regex name), or a
 * bare call to a function this file defines itself.
 *
 * An unrecognised receiver is NOT proof of safety. proc.exec(cmd) where proc
 * came from somewhere the import tracker cannot follow (an injected dependency,
 * a property, a parameter) stays reported. Callers suppress CWE-78 only when
 * this returns true.
 */
export function lineIsNonCommandExec(code: string, line1: number): boolean {
  const text = code.split(/\r?\n/)[Math.max(0, line1 - 1)] || ''
  const callRe =
    /(?:([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*|\)|\]|\/[a-z]*)\s*\.\s*)?(?<![\w$])(exec|execSync)\s*\(/g
  let calls = 0
  let declarations = 0
  for (const m of text.matchAll(callRe)) {
    const receiver = m[1]?.replace(/\s+/g, '')
    const before = text.slice(0, m.index ?? 0)
    if (receiver === undefined) {
      // `function exec(` declares a function; it is not a command either.
      if (/\b(?:function|async)\s*$/.test(before.trimEnd() + ' ')) {
        declarations++
        continue
      }
      const name = m[2]!
      const definedLocally = new RegExp(
        String.raw`\b(?:function\s+${name}\b|(?:const|let|var)\s+${name}\s*=(?!\s*require)|class\s+\w+[^{]*\{[^}]*\b${name}\s*\()`
      ).test(code)
      if (!definedLocally) return false
      calls++
      continue
    }
    if (receiver === ')') {
      // new RegExp(...).exec(s); any other call result is unknown.
      const upToCall = text.slice(0, (m.index ?? 0) + 1)
      if (!/new\s+RegExp\s*\([^)]*\)\s*$/.test(upToCall)) return false
      calls++
      continue
    }
    if (!isRegExpReceiver(code, receiver)) return false
    calls++
  }
  return calls > 0 || declarations > 0
}

// ---------------------------------------------------------------------------
// CWE-78 detector (import-aware)
// ---------------------------------------------------------------------------

export interface ChildProcessInjection {
  line: number
  column: number
  /** The sink as written (`runBinary`, `cp.exec`). */
  callee: string
  reason: string
}

function skipQuoted(code: string, i: number, quote: string): number {
  for (let k = i + 1; k < code.length; k++) {
    if (code[k] === '\\') k++
    else if (code[k] === quote) return k
  }
  return code.length - 1
}

function skipTemplate(code: string, i: number): number {
  for (let k = i + 1; k < code.length; k++) {
    const c = code[k]
    if (c === '\\') k++
    else if (c === '`') return k
    else if (c === '$' && code[k + 1] === '{') {
      let depth = 1
      for (k += 2; k < code.length && depth > 0; k++) {
        const d = code[k]
        if (d === '"' || d === "'") k = skipQuoted(code, k, d)
        else if (d === '`') k = skipTemplate(code, k)
        else if (d === '{') depth++
        else if (d === '}') depth--
      }
      k--
    }
  }
  return code.length - 1
}

/** Top-level comma-separated pieces of the bracketed list opening at `open`. */
function splitBracketed(code: string, open: number): string[] | null {
  const pieces: string[] = []
  let depth = 0
  let start = open + 1
  for (let i = open; i < code.length; i++) {
    const c = code[i]!
    if (c === '"' || c === "'") i = skipQuoted(code, i, c)
    else if (c === '`') i = skipTemplate(code, i)
    else if (c === '/' && code[i + 1] === '/') {
      while (i < code.length && code[i] !== '\n') i++
    } else if (c === '/' && code[i + 1] === '*') {
      const end = code.indexOf('*/', i + 2)
      i = end === -1 ? code.length : end + 1
    } else if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') {
      depth--
      if (depth === 0) {
        const last = code.slice(start, i).trim()
        if (last) pieces.push(last)
        return pieces
      }
    } else if (c === ',' && depth === 1) {
      pieces.push(code.slice(start, i).trim())
      start = i + 1
    }
  }
  return null
}

/** Top-level `+` operands of an expression. */
function splitConcat(expr: string): string[] {
  const parts: string[] = []
  let depth = 0
  let start = 0
  for (let i = 0; i < expr.length; i++) {
    const c = expr[i]!
    if (c === '"' || c === "'") i = skipQuoted(expr, i, c)
    else if (c === '`') i = skipTemplate(expr, i)
    else if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') depth--
    else if (
      c === '+' &&
      depth === 0 &&
      expr[i + 1] !== '+' &&
      expr[i - 1] !== '+'
    ) {
      parts.push(expr.slice(start, i).trim())
      start = i + 1
    }
  }
  parts.push(expr.slice(start).trim())
  return parts
}

/** Module-level `const NAME = "literal"` constants, so `exec(NAME)` is not user data. */
function stringConstants(code: string): Set<string> {
  const out = new Set<string>()
  const re =
    /^[ \t]*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*('(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\$]|\\.|\$(?!\{))*`)\s*;?\s*$/gm
  for (let m = re.exec(code); m; m = re.exec(code)) out.add(m[1]!)
  return out
}

function isConstantExpr(expr: string, constants: Set<string>): boolean {
  const e = expr.trim()
  if (!e) return false
  if (/^'(?:[^'\\]|\\.)*'$/.test(e) || /^"(?:[^"\\]|\\.)*"$/.test(e))
    return true
  if (/^`(?:[^`\\$]|\\.|\$(?!\{))*`$/.test(e)) return true
  if (/^[A-Za-z_$][\w$]*$/.test(e)) return constants.has(e)
  const parts = splitConcat(e)
  if (parts.length > 1) return parts.every(p => isConstantExpr(p, constants))
  if (e.startsWith('(') && e.endsWith(')'))
    return isConstantExpr(e.slice(1, -1), constants)
  return false
}

const SHELL_BINARY =
  /^(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|dash|ksh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)$/i
const SHELL_FLAGS = new Set([
  '-c',
  '/c',
  '/C',
  '-Command',
  '-command',
  '-EncodedCommand',
])

function unquote(expr: string): string | null {
  const m = /^(['"`])([\s\S]*)\1$/.exec(expr.trim())
  return m ? m[2]! : null
}

/** Why this call is a command injection, or null when it is not. */
function judgeChildProcessCall(
  original: string,
  args: string[],
  code: string,
  argsOpen: number,
  constants: Set<string>
): string | null {
  if (args.length === 0) return null
  if (original === 'exec' || original === 'execSync') {
    return isConstantExpr(args[0]!, constants)
      ? null
      : 'The shell command passed to ' +
          original +
          '() is built from non-constant input'
  }
  if (!['execFile', 'execFileSync', 'spawn', 'spawnSync'].includes(original))
    return null

  if (!isConstantExpr(args[0]!, constants)) {
    return 'The program run by ' + original + '() comes from non-constant input'
  }
  const program = unquote(args[0]!) ?? ''
  const listOpen = args[1] ? code.indexOf(args[1], argsOpen) : -1
  const list =
    args[1] && args[1].startsWith('[') && listOpen >= 0
      ? splitBracketed(code, listOpen)
      : null

  // sh -c <script> / cmd /c <script>: the script is interpreted by a shell.
  if (list && SHELL_BINARY.test(program)) {
    const flagAt = list.findIndex(el => SHELL_FLAGS.has(unquote(el) ?? ''))
    if (
      flagAt >= 0 &&
      list.slice(flagAt + 1).some(el => !isConstantExpr(el, constants))
    ) {
      return (
        'A shell script run through ' +
        original +
        '(' +
        program +
        ', ...) is built from non-constant input'
      )
    }
  }
  // { shell: true } joins the arguments into one shell command line. The
  // options object is followed by a callback in the async forms, so look at
  // every argument after the list, not just the last.
  const hasShellOption = args.slice(2).some(a => /\bshell\s*:\s*true\b/.test(a))
  if (
    list &&
    hasShellOption &&
    list.some(el => !isConstantExpr(el, constants))
  ) {
    return original + '() with shell: true receives non-constant arguments'
  }
  return null
}

/**
 * Command injection through `child_process`, found by following what the
 * file actually imports instead of matching the names `exec`/`spawn`:
 *
 *   - renamed specifiers: `import { execFile as runBinary } from 'node:child_process'`
 *     and `const { exec: sh } = require(...)` (the call is judged as execFile / exec);
 *   - module members: `cp.exec(..)`, `child_process.execSync(..)`;
 *   - inline `require('child_process').exec(..)` and `(await import(..)).exec(..)`.
 *
 * `node:child_process` and `child_process` are the same module. A call is reported when
 * the shell command (exec/execSync), the program (execFile/spawn), or the script of an
 * `sh -c` wrapper is not a constant. RegExp#exec and a same-named function imported
 * from somewhere else never match, because nothing ties them to child_process.
 */
export function findChildProcessInjections(
  code: string
): ChildProcessInjection[] {
  if (!/child_process/.test(code)) return []
  const imports = childProcessImports(code)
  const constants = stringConstants(code)
  const out: ChildProcessInjection[] = []
  const seen = new Set<number>()
  const lineOf = (idx: number) => code.slice(0, idx).split(/\r?\n/).length
  const colOf = (idx: number) => idx - (code.lastIndexOf('\n', idx - 1) + 1)

  const consider = (
    callee: string,
    original: string,
    start: number,
    openParen: number
  ) => {
    if (seen.has(openParen)) return
    // `function exec(` / `async function runBinary(` declares, it does not call.
    if (/\bfunction\s*\*?\s*$/.test(code.slice(Math.max(0, start - 20), start)))
      return
    seen.add(openParen)
    const args = splitBracketed(code, openParen)
    if (!args) return
    const reason = judgeChildProcessCall(
      original,
      args,
      code,
      openParen,
      constants
    )
    if (reason) {
      out.push({ line: lineOf(start), column: colOf(start), callee, reason })
    }
  }

  const NAMES = Array.from(SINK_NAME_SET)
    .filter(n => n !== 'fork')
    .join('|')
  const esc = (n: string) => n.replace(/\$/g, String.raw`\$`)

  // (a) renamed / imported function: runBinary(...), exec(...)
  for (const [local, original] of imports.functions) {
    const re = new RegExp(String.raw`(?<![\w$.])${esc(local)}\s*\(`, 'g')
    for (let m = re.exec(code); m; m = re.exec(code)) {
      consider(local, original, m.index, m.index + m[0].length - 1)
    }
  }
  // (b) module member: cp.exec(...), child_process.spawn(...)
  for (const mod of imports.modules) {
    const re = new RegExp(
      String.raw`(?<![\w$.])${esc(mod)}\s*\.\s*(${NAMES})\s*\(`,
      'g'
    )
    for (let m = re.exec(code); m; m = re.exec(code)) {
      consider(mod + '.' + m[1], m[1]!, m.index, m.index + m[0].length - 1)
    }
  }
  // (c) inline: require('child_process').exec(...) / (await import('node:child_process')).exec(...)
  const inline = new RegExp(
    String.raw`(?:require|import)\s*\(\s*${CHILD_PROCESS_MODULE}\s*\)\s*\)?\s*\.\s*(${NAMES})\s*\(`,
    'g'
  )
  for (let m = inline.exec(code); m; m = inline.exec(code)) {
    consider('child_process.' + m[1], m[1]!, m.index, m.index + m[0].length - 1)
  }
  return out
}

const UNSIGNED_TYPED_ARRAYS = String.raw`(?:Uint8Array|Uint16Array|Uint32Array|BigUint64Array)`

/** Names of variables/params known to hold an unsigned typed array or Buffer. */
export function unsignedTypedArrayNames(code: string): Set<string> {
  const names = new Set<string>()
  for (const m of code.matchAll(
    new RegExp(
      String.raw`(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*new\s+${UNSIGNED_TYPED_ARRAYS}\b`,
      'g'
    )
  )) {
    names.add(m[1]!)
  }
  for (const m of code.matchAll(
    new RegExp(
      String.raw`(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*Buffer\s*\.\s*(?:alloc|allocUnsafe|from)\s*\(`,
      'g'
    )
  )) {
    names.add(m[1]!)
  }
  // Typed parameters / fields: `(buf: Uint8Array)`, `private data: Uint32Array`
  for (const m of code.matchAll(
    new RegExp(
      String.raw`([A-Za-z_$][\w$]*)\s*\??:\s*(?:${UNSIGNED_TYPED_ARRAYS}|Buffer)\b`,
      'g'
    )
  )) {
    names.add(m[1]!)
  }
  return names
}

export interface JsUnderflowFinding {
  line: number
  column: number
}

/**
 * Unsigned wrap-around: a subtraction (or decrement) whose result is written
 * into an element of an unsigned typed array, with no proof that it cannot
 * underflow.
 *
 * Skipped when the subtraction is deliberately masked (`& 0xff`, `>>> 0`,
 * `BigInt.asUintN`, `Math.max(0, ...)`), or when a comparison on THE OPERANDS
 * BEING SUBTRACTED guards the write in the right direction:
 *
 *   if (a >= b) out[0] = a - b           // same line
 *   if (a >= b) {                        // previous line
 *     out[0] = a - b
 *   if (a < b) return;                   // early exit above the write
 *
 * Any other comparison (`if (u[0] < 1) u[0] = u[0] - 1`, a different variable,
 * the wrong direction) proves nothing, and the write is reported.
 */
export function findUnsignedTypedArrayUnderflow(
  code: string
): JsUnderflowFinding[] {
  const names = unsignedTypedArrayNames(code)
  if (names.size === 0) return []
  const lines = code.split(/\r?\n/)
  const findings: JsUnderflowFinding[] = []

  const MASKED =
    /&\s*(?:0x[fF]+|255|65535)\b|>>>\s*0\b|BigInt\.asUintN|Math\.max\s*\(\s*0\b/

  for (let i = 0; i < lines.length; i++) {
    const text = lines[i]!
    if (MASKED.test(text)) continue

    for (const name of names) {
      const op = subtractionInto(text, name)
      if (!op) continue
      if (underflowGuarded(lines, i, op)) break
      findings.push({ line: i + 1, column: op.column })
      break
    }
  }
  return findings
}

interface SubtractionWrite {
  column: number
  /** Whitespace-free text of the value subtracted from, and of the amount. */
  minuend: string
  subtrahend: string
  /** Index in the line where the write statement starts. */
  at: number
}

const squash = (e: string) => e.replace(/\s+/g, '')

/** Index of the first binary minus at the top level of `expr`, or -1. */
function topLevelMinus(expr: string): number {
  let depth = 0
  for (let i = 0; i < expr.length; i++) {
    const c = expr[i]!
    if (c === '"' || c === "'" || c === '`') {
      i = skipQuoted(expr, i, c)
    } else if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') depth--
    else if (
      depth === 0 &&
      c === '-' &&
      expr[i + 1] !== '-' &&
      expr[i - 1] !== '-' &&
      expr[i + 1] !== '>' &&
      /[\w)\]]/.test(expr.slice(0, i).trimEnd().slice(-1))
    ) {
      return i
    }
  }
  return -1
}

/** The subtraction written into an element of the unsigned array `name`, if any. */
function subtractionInto(text: string, name: string): SubtractionWrite | null {
  const esc = name.replace(/\$/g, String.raw`\$`)
  // The operand ends at `;`, a top-level `,`, or a closer that has no opener
  // inside it (`... a - b }` / `... a - b)`).
  const stmtEnd = (rest: string) => {
    let depth = 0
    for (let i = 0; i < rest.length; i++) {
      const c = rest[i]!
      if (c === '"' || c === "'" || c === '`') {
        i = skipQuoted(rest, i, c)
      } else if (c === '(' || c === '[' || c === '{') depth++
      else if (c === ')' || c === ']' || c === '}') {
        if (depth === 0) return rest.slice(0, i).trim()
        depth--
      } else if ((c === ';' || c === ',') && depth === 0) {
        return rest.slice(0, i).trim()
      }
    }
    return rest.trim()
  }

  // name[i] -= amount
  const compound = new RegExp(
    String.raw`\b${esc}\s*(\[[^\]\n]+\])\s*-=\s*([^;\n]*)`
  ).exec(text)
  if (compound) {
    return {
      column: compound.index,
      minuend: squash(name + compound[1]!),
      subtrahend: squash(stmtEnd(compound[2]!)),
      at: compound.index,
    }
  }

  // name[i]-- / --name[i]
  const decrement = new RegExp(
    String.raw`\b${esc}\s*(\[[^\]\n]+\])\s*--|--\s*${esc}\s*(\[[^\]\n]+\])`
  ).exec(text)
  if (decrement) {
    return {
      column: decrement.index,
      minuend: squash(name + (decrement[1] ?? decrement[2])),
      subtrahend: '1',
      at: decrement.index,
    }
  }

  // name[i] = X - Y
  const assign = new RegExp(
    String.raw`\b${esc}\s*\[[^\]\n]+\]\s*=(?!=)\s*([^;\n]*)`
  ).exec(text)
  if (assign) {
    const rhs = stmtEnd(assign[1]!)
    const at = topLevelMinus(rhs)
    if (at >= 0) {
      const strip = (e: string) => {
        let t = e.trim()
        while (t.startsWith('(') && t.endsWith(')')) t = t.slice(1, -1).trim()
        return squash(t)
      }
      return {
        column: assign.index,
        minuend: strip(rhs.slice(0, at)),
        subtrahend: strip(stmtEnd(rhs.slice(at + 1))),
        at: assign.index,
      }
    }
  }
  return null
}

type CompareOp = '>=' | '<=' | '>' | '<' | '!==' | '!=' | '===' | '=='

/** Parse one comparison `A op B` (no && / ||), or null. */
function parseComparison(
  expr: string
): { a: string; op: CompareOp; b: string } | null {
  let t = expr.trim()
  while (t.startsWith('(') && t.endsWith(')')) t = t.slice(1, -1).trim()
  const m = /^(.+?)\s*(>=|<=|!==|===|!=|==|>|<)\s*(.+)$/.exec(t)
  if (!m) return null
  return { a: squash(m[1]!), op: m[2] as CompareOp, b: squash(m[3]!) }
}

const NEGATE: Record<CompareOp, CompareOp> = {
  '>=': '<',
  '<=': '>',
  '>': '<=',
  '<': '>=',
  '!==': '===',
  '!=': '==',
  '===': '!==',
  '==': '!=',
}

const isInt = (s: string) => /^\d+$/.test(s)

/** Does the comparison, when TRUE, guarantee `minuend >= subtrahend`? */
function comparisonProves(
  c: { a: string; op: CompareOp; b: string },
  minuend: string,
  subtrahend: string
): boolean {
  const { a, op, b } = c
  // a >= b / a > b, with the operands being subtracted
  if ((op === '>=' || op === '>') && a === minuend && b === subtrahend)
    return true
  // b <= a / b < a (mirrored)
  if ((op === '<=' || op === '<') && a === subtrahend && b === minuend)
    return true

  // Constant amount k: X >= k, X > k-1, X !== 0 (k = 1), mirrored forms
  if (isInt(subtrahend)) {
    const k = Number(subtrahend)
    if (a === minuend && isInt(b)) {
      const n = Number(b)
      if (op === '>=' && n >= k) return true
      if (op === '>' && n >= k - 1) return true
      if ((op === '!==' || op === '!=') && n === 0 && k === 1) return true
    }
    if (b === minuend && isInt(a)) {
      const n = Number(a)
      if (op === '<=' && n >= k) return true
      if (op === '<' && n >= k - 1) return true
      if ((op === '!==' || op === '!=') && n === 0 && k === 1) return true
    }
  }
  return false
}

/** Conjunct-wise: does `cond` (true) guarantee minuend >= subtrahend? */
function conditionProves(cond: string, op: SubtractionWrite): boolean {
  for (const part of splitTopLevel(cond, '&&')) {
    const p = part.trim()
    if (
      isInt(op.subtrahend) &&
      Number(op.subtrahend) === 1 &&
      squash(p) === op.minuend
    ) {
      return true // if (x) with a decrement by 1
    }
    const cmp = parseComparison(p)
    if (cmp && comparisonProves(cmp, op.minuend, op.subtrahend)) return true
  }
  return false
}

/** Does the NEGATION of `cond` guarantee it? (an early-exit guard) */
function negationProves(cond: string, op: SubtractionWrite): boolean {
  for (const part of splitTopLevel(cond, '||')) {
    const p = part.trim()
    if (
      p.startsWith('!') &&
      squash(p.slice(1)) === op.minuend &&
      op.subtrahend === '1'
    ) {
      return true // if (!x) return;  then x - 1
    }
    const cmp = parseComparison(p)
    if (
      cmp &&
      comparisonProves(
        { ...cmp, op: NEGATE[cmp.op] },
        op.minuend,
        op.subtrahend
      )
    ) {
      return true
    }
  }
  return false
}

/** Split on a top-level two-character operator (&& or ||). */
function splitTopLevel(expr: string, sep: '&&' | '||'): string[] {
  const out: string[] = []
  let depth = 0
  let start = 0
  for (let i = 0; i < expr.length; i++) {
    const c = expr[i]!
    if (c === '(' || c === '[') depth++
    else if (c === ')' || c === ']') depth--
    else if (depth === 0 && expr.startsWith(sep, i)) {
      out.push(expr.slice(start, i))
      start = i + 2
      i++
    }
  }
  out.push(expr.slice(start))
  return out
}

/** The text inside the parentheses of the first `if (` in `s`, from `from`. */
function ifCondition(
  s: string,
  from = 0
): { cond: string; end: number } | null {
  const m = /\bif\s*\(/.exec(s.slice(from))
  if (!m) return null
  const open = from + m.index + m[0].length - 1
  let depth = 0
  for (let i = open; i < s.length; i++) {
    if (s[i] === '(') depth++
    else if (s[i] === ')') {
      depth--
      if (depth === 0) return { cond: s.slice(open + 1, i), end: i + 1 }
    }
  }
  return null
}

function underflowGuarded(
  lines: string[],
  i: number,
  op: SubtractionWrite
): boolean {
  const text = lines[i]!

  // Same line: `if (cond) write`
  const same = ifCondition(text)
  if (same && same.end <= op.at && conditionProves(same.cond, op)) return true

  // Directly above: `if (cond) {` or `if (cond)` guarding this statement
  let k = i - 1
  while (k >= 0 && lines[k]!.trim() === '') k--
  if (k >= 0) {
    const above = ifCondition(lines[k]!)
    if (above && /^\s*(?:\{\s*)?$/.test(lines[k]!.slice(above.end))) {
      if (conditionProves(above.cond, op)) return true
    }
  }

  // Early exit within the last few lines: `if (cond) return|throw|continue|break`
  for (let j = Math.max(0, i - 4); j < i; j++) {
    const exit = ifCondition(lines[j]!)
    if (
      exit &&
      /^\s*(?:\{\s*)?(?:return|throw|continue|break)\b/.test(
        lines[j]!.slice(exit.end)
      ) &&
      negationProves(exit.cond, op)
    ) {
      return true
    }
  }
  return false
}
