/**
 * Java code-quality checks, batch 5 (Sonar-parity set from the IEEE Access 2024
 * Juliet study). Purely syntactic and name-free, built on the blanked source
 * (comments / literal contents removed, length-preserving) from
 * java-value-flow.ts; the raw text is consulted only to tell whether a comment
 * sits inside an otherwise-empty body.
 *
 *   CWE-398  empty if / else / for / while body, empty standalone block, a
 *            `case X: break;` group, an empty private method (even if
 *            commented: a private method is never an extension point),
 *            self-assignment `x = x;`, a stray `;`
 *   CWE-477  call to a long-deprecated JDK method (Date.parse(String),
 *            DataInputStream.readLine(), String.getBytes(int,int,byte[],int),
 *            URLEncoder.encode(String) / URLDecoder.decode(String),
 *            Character.isSpace, runFinalizersOnExit, new Date(y, m, d...))
 *   CWE-193  loop bound `i <= a.length` / `i <= l.size()` whose body indexes the same
 *            array / list with `i` (off by one)
 *   CWE-382  System.exit / Runtime.exit / Runtime.halt called in servlet code
 *   CWE-390  an error handler that does nothing: an empty catch block (completely
 *            completely empty; a comment marks a deliberate choice) or an empty
 *            body after a failed file operation (`if (!f.mkdirs()) { }`)
 *   CWE-395  catch (NullPointerException ...)
 *   CWE-482  a comparison whose result is compared with a boolean literal,
 *            `(a == b) == true` (an assignment was probably intended)
 *   CWE-486  classes compared by name: `a.getClass().getName().equals(..)`
 *   CWE-535  a session id written to the console (System.err / System.out, or a
 *            writer built on them)
 *   Wave C batch 2: CWE-209 (printStackTrace to console / response), 256 (password
 *   read from a properties file and used as is), 321 / 329 / 336 (constant key,
 *   IV or PRNG seed), 325 (digest() without update(), KeyGenerator without init()),
 *   759 / 760 (unsalted password hash, salt from java.util.Random), 379 / 459
 *   (temp file in an unrestricted directory / never deleted), 526 (environment
 *   variable printed), 539 (sensitive persistent cookie), 835 (endless loop)
 *
 *   Wave C batch 4: CWE-319 (a password read over http:// or a raw socket used as a
 *   credential without decrypting it), CWE-833 (lock-order inversion; a
 *   synchronized method calling a synchronized method on another instance)
 *
 *   CWE-546  a tagged "to-do" comment: TODO, FIXME, HACK, XXX, BUG or LATER at
 *            the start of a comment
 *
 * QUALITY findings, not security findings: callers run them only when
 * `includeQualityChecks` is on, at low severity.
 */

import {
  buildJavaFlowModel,
  javaExprIsConstant,
  javaMethodAtIndex,
  javaVarMayOriginateFrom,
  matchBrace,
  type JavaFlowModel,
} from './java-value-flow'

export type JavaMiscQualityCweId =
  | 'CWE-193'
  | 'CWE-209'
  | 'CWE-256'
  | 'CWE-319'
  | 'CWE-321'
  | 'CWE-325'
  | 'CWE-329'
  | 'CWE-336'
  | 'CWE-379'
  | 'CWE-400'
  | 'CWE-382'
  | 'CWE-390'
  | 'CWE-395'
  | 'CWE-398'
  | 'CWE-459'
  | 'CWE-477'
  | 'CWE-482'
  | 'CWE-486'
  | 'CWE-526'
  | 'CWE-535'
  | 'CWE-539'
  | 'CWE-546'
  | 'CWE-759'
  | 'CWE-760'
  | 'CWE-833'
  | 'CWE-835'

export interface JavaMiscQualityFinding {
  cweId: JavaMiscQualityCweId
  line: number
  column: number
  type: string
  description: string
  recommendation: string
}

const lineAt = (code: string, index: number): number => {
  let n = 1
  for (let i = 0; i < index && i < code.length; i++) if (code[i] === '\n') n++
  return n
}

/** Index of the `)` matching the `(` at `open` in blanked text, or -1. */
function matchParen(b: string, open: number): number {
  let depth = 0
  for (let i = open; i < b.length; i++) {
    if (b[i] === '(') depth++
    else if (b[i] === ')') {
      depth--
      if (depth === 0) return i
    }
  }
  return -1
}

/** Is the span (open, close) — exclusive — blank in the blanked text *and* free of comments in the raw text? */
function isEmptyBody(
  code: string,
  b: string,
  open: number,
  close: number
): { empty: boolean; commented: boolean } {
  const inner = b.slice(open + 1, close)
  if (inner.trim() !== '') return { empty: false, commented: false }
  const raw = code.slice(open + 1, close)
  return { empty: true, commented: raw.trim() !== '' }
}

const DEPRECATED_DATE_CTOR = /\bnew\s+(?:java\.util\.)?Date\s*\(/g

export function findJavaMiscQualityIssues(
  code: string
): JavaMiscQualityFinding[] {
  const out: JavaMiscQualityFinding[] = []
  const seen = new Set<string>()
  let model: JavaFlowModel
  try {
    model = buildJavaFlowModel(code)
  } catch {
    return out
  }
  const b = model.blank

  const push = (
    cweId: JavaMiscQualityCweId,
    index: number,
    type: string,
    description: string,
    recommendation: string
  ) => {
    const line = lineAt(code, index)
    const key = `${cweId}:${line}:${type}`
    if (seen.has(key)) return
    seen.add(key)
    out.push({ cweId, line, column: 0, type, description, recommendation })
  }

  const insideMethod = (idx: number) => javaMethodAtIndex(model, idx) !== null

  // ---- CWE-398: empty if / else / for / while bodies ------------------------
  // `if (...) { }`, `for (...) { }`, `while (...) { }` and `else { }` with
  // nothing — not even a comment — inside. A comment inside means the author
  // meant it (Sonar S108 makes the same exception).
  const headRe = /\b(if|for|while)\s*\(/g
  let m: RegExpExecArray | null
  while ((m = headRe.exec(b)) !== null) {
    const po = m.index + m[0].length - 1
    const pc = matchParen(b, po)
    if (pc < 0) continue
    // `} while (cond);` closes a do-while: no body to be empty.
    if (
      m[1] === 'while' &&
      /\}\s*$/.test(b.slice(Math.max(0, m.index - 6), m.index))
    ) {
      const after = b.slice(pc + 1).trimStart()
      if (after.startsWith(';')) continue
    }
    const ob = b.slice(pc + 1).search(/\S/)
    if (ob < 0 || b[pc + 1 + ob] !== '{') continue
    const open = pc + 1 + ob
    const close = matchBrace(b, open)
    if (close < 0) continue
    const { empty, commented } = isEmptyBody(code, b, open, close)
    if (empty && !commented && insideMethod(m.index)) {
      push(
        'CWE-398',
        m.index,
        `empty_${m[1]}_body`,
        `This ${m[1]} statement has an empty body and does nothing`,
        'Remove the statement, or put the intended code (or an explanatory comment) in the body'
      )
    }
  }
  const elseRe = /\belse\s*\{/g
  while ((m = elseRe.exec(b)) !== null) {
    const open = m.index + m[0].length - 1
    const close = matchBrace(b, open)
    if (close < 0) continue
    const { empty, commented } = isEmptyBody(code, b, open, close)
    if (empty && !commented && insideMethod(m.index)) {
      push(
        'CWE-398',
        m.index,
        'empty_else_body',
        'This else branch is empty and has no effect',
        'Remove the empty else branch'
      )
    }
  }

  // ---- CWE-398: empty standalone block `{ }` ---------------------------------
  const blockRe = /\{\s*\}/g
  while ((m = blockRe.exec(b)) !== null) {
    const open = m.index
    if (!insideMethod(open)) continue
    const before = b.slice(0, open).trimEnd()
    const last = before[before.length - 1]
    // A bare block is a statement: it follows `;`, `{` or `}` — never `)`,
    // `=`, `else`, `try`, a class head, a lambda arrow, an array initialiser...
    const afterLabel =
      last === ':' && /(?:\bcase\b[^:;{}]*|\bdefault)\s*:$/.test(before)
    if (last !== ';' && last !== '{' && last !== '}' && !afterLabel) continue
    // `} {` after a method/class: instance initialiser, not a statement block.
    if (last === '}' && !insideMethod(before.length - 1)) continue
    const { empty, commented } = isEmptyBody(
      code,
      b,
      open,
      open + m[0].length - 1
    )
    if (!empty || commented) continue
    // `foo(new X() {})` etc. never start a statement; also skip `switch` group labels.
    push(
      'CWE-398',
      open,
      'empty_block',
      'This block is empty and has no effect',
      'Remove the empty block'
    )
  }

  // ---- CWE-398: `case X: break;` ----------------------------------------------
  const caseRe = /\bcase\b[^:;{}]*?:(?!:)\s*break\s*;/g
  while ((m = caseRe.exec(b)) !== null) {
    if (!insideMethod(m.index)) continue
    push(
      'CWE-398',
      m.index,
      'empty_case',
      'This case does nothing but break, so it has no effect',
      'Remove the empty case (it falls to default) or give it a body'
    )
  }

  // ---- CWE-398: empty method ----------------------------------------------------
  // A private method can never be an extension point, so an empty body is dead
  // weight even when commented. Other methods are only flagged when they are
  // uncommented, not an @Override, and not part of an abstract class/interface
  // (empty hooks are idiomatic there).
  const methodRe =
    /(?:^|[;{}])\s*((?:@\w+(?:\([^)]*\))?\s*)*)((?:(?:public|protected|private|static|final|synchronized)\s+)*)(?:<[^>]*>\s*)?(?:void|[A-Za-z_][\w.<>,\[\]?\s]*?)\s+([A-Za-z_]\w*)\s*\(([^()]*)\)\s*(?:throws\s+[\w.,\s]+?)?\s*\{/g
  while ((m = methodRe.exec(b)) !== null) {
    const name = m[3]!
    if (
      /^(?:if|for|while|switch|catch|synchronized|return|new|else|try)$/.test(
        name
      )
    )
      continue
    const open = m.index + m[0].length - 1
    const close = matchBrace(b, open)
    if (close < 0) continue
    const { empty } = isEmptyBody(code, b, open, close)
    if (!empty) continue
    const mods = m[2] || ''
    const annotations = m[1] || ''
    if (/@Override\b/.test(annotations)) continue
    const isPrivate = /\bprivate\b/.test(mods)
    // Non-private empty methods are extension hooks, adapter stubs or deliberate
    // class-init triggers; only the unambiguous private case is reported.
    if (!isPrivate) continue
    push(
      'CWE-398',
      open,
      'empty_method',
      `Method ${name}() has an empty body`,
      'Implement the method, or remove it and its callers'
    )
  }

  // ---- CWE-398: self-assignment ------------------------------------------------
  const selfRe =
    /(?<![\w.$])((?:this\s*\.\s*)?)([A-Za-z_]\w*)\s*=(?!=)\s*((?:this\s*\.\s*)?)([A-Za-z_]\w*)\s*;/g
  while ((m = selfRe.exec(b)) !== null) {
    if (m[2] !== m[4]) continue
    if (!!m[1] !== !!m[3]) continue
    // a declaration `T x = x;` is not a self-assignment
    const before = b.slice(Math.max(0, m.index - 60), m.index)
    if (
      /[\w>\]]\s+$/.test(before) &&
      !/(?:return|else|;|\{|\})\s*$/.test(before)
    )
      continue
    if (!insideMethod(m.index)) continue
    push(
      'CWE-398',
      m.index,
      'self_assignment',
      `${m[2]} is assigned to itself, which has no effect`,
      'Remove the statement, or assign the intended value'
    )
  }

  // ---- CWE-398: stray `;` statement ---------------------------------------------
  const semiRe = /[;{:]\s*(;)/g
  while ((m = semiRe.exec(b)) !== null) {
    const at = m.index + m[0].length - 1
    const me = javaMethodAtIndex(model, at)
    if (!me) continue
    if (
      b[m.index] === ':' &&
      !/(?:\bcase\b[^:;{}]*|\bdefault)\s*$/.test(
        b.slice(Math.max(0, m.index - 80), m.index)
      )
    )
      continue
    // inside parentheses (for(;;)) this is not a statement
    let depth = 0
    for (let i = me.open; i < at; i++) {
      if (b[i] === '(') depth++
      else if (b[i] === ')') depth--
    }
    if (depth > 0) continue
    push(
      'CWE-398',
      at,
      'empty_statement',
      'This semicolon is an empty statement with no effect',
      'Remove the stray semicolon'
    )
    semiRe.lastIndex = at + 1
  }

  // ---- CWE-477: deprecated JDK calls ---------------------------------------------
  const calls: {
    re: RegExp
    argCount?: (n: number) => boolean
    msg: string
    fix: string
  }[] = [
    {
      re: /(?<![\w.])(?:java\s*\.\s*util\s*\.\s*)?Date\s*\.\s*parse\s*\(/g,
      msg: 'Date.parse(String) is deprecated',
      fix: 'Use DateFormat.parse / java.time parsing',
    },
    {
      re: /(?<![\w.])URLEncoder\s*\.\s*encode\s*\(/g,
      argCount: n => n === 1,
      msg: 'URLEncoder.encode(String) without a charset is deprecated',
      fix: 'Use URLEncoder.encode(s, charset)',
    },
    {
      re: /(?<![\w.])URLDecoder\s*\.\s*decode\s*\(/g,
      argCount: n => n === 1,
      msg: 'URLDecoder.decode(String) without a charset is deprecated',
      fix: 'Use URLDecoder.decode(s, charset)',
    },
    {
      re: /\.\s*getBytes\s*\(/g,
      argCount: n => n === 4,
      msg: 'String.getBytes(int, int, byte[], int) is deprecated',
      fix: 'Use String.getBytes(charset)',
    },
    {
      re: /(?<![\w.])Character\s*\.\s*isSpace\s*\(/g,
      msg: 'Character.isSpace(char) is deprecated',
      fix: 'Use Character.isWhitespace',
    },
    {
      re: /\brunFinalizersOnExit\s*\(/g,
      msg: 'runFinalizersOnExit is deprecated and unsafe',
      fix: 'Use shutdown hooks / explicit cleanup',
    },
  ]
  for (const c of calls) {
    c.re.lastIndex = 0
    while ((m = c.re.exec(b)) !== null) {
      const po = m.index + m[0].length - 1
      const pc = matchParen(b, po)
      if (pc < 0) continue
      if (c.argCount) {
        if (!c.argCount(countArgs(code, b, po, pc))) continue
      }
      push('CWE-477', m.index, 'deprecated_api', c.msg, c.fix)
    }
  }
  // new Date(int, int, int[, ...]) — the y/m/d constructors are deprecated.
  DEPRECATED_DATE_CTOR.lastIndex = 0
  while ((m = DEPRECATED_DATE_CTOR.exec(b)) !== null) {
    const po = m.index + m[0].length - 1
    const pc = matchParen(b, po)
    if (pc < 0) continue
    if (countArgs(code, b, po, pc) >= 3) {
      push(
        'CWE-477',
        m.index,
        'deprecated_api',
        'new Date(year, month, day, ...) is deprecated',
        'Use Calendar / java.time'
      )
    }
  }
  // DataInputStream.readLine(): needs the receiver's declared type.
  const disVars = new Set<string>()
  const disDecl = /\bDataInputStream\s+([A-Za-z_]\w*)/g
  while ((m = disDecl.exec(b)) !== null) disVars.add(m[1]!)
  const rlRe = /([A-Za-z_]\w*|\))\s*\.\s*readLine\s*\(\s*\)/g
  while ((m = rlRe.exec(b)) !== null) {
    let isDis = false
    if (m[1] === ')') {
      const po = matchOpenParen(b, m.index)
      isDis =
        po >= 0 &&
        /new\s+(?:java\.io\.)?DataInputStream\s*$/.test(
          b.slice(Math.max(0, po - 40), po)
        )
    } else {
      isDis = disVars.has(m[1]!)
    }
    if (isDis) {
      push(
        'CWE-477',
        m.index,
        'deprecated_api',
        'DataInputStream.readLine() is deprecated (it mis-decodes non-ASCII input)',
        'Use BufferedReader.readLine()'
      )
    }
  }

  // ---- CWE-535: session id written to the console ---------------------------------
  // Console (System.err / System.out) writers: the streams themselves, plus any
  // variable built on one (OutputStreamWriter / PrintWriter / PrintStream ...).
  const consoleVars = new Set<string>(['System.err', 'System.out'])
  const wrapRe =
    /\b([A-Za-z_]\w*)\s*=\s*new\s+(?:java\.io\.)?(?:OutputStreamWriter|PrintWriter|PrintStream|BufferedWriter)\s*\(\s*(?:new\s+(?:java\.io\.)?\w+\s*\(\s*)*([\w.]+)/g
  for (let pass = 0; pass < 3; pass++) {
    wrapRe.lastIndex = 0
    while ((m = wrapRe.exec(b)) !== null) {
      if (consoleVars.has(m[2]!.replace(/\s+/g, ''))) consoleVars.add(m[1]!)
    }
  }
  const sessionVars = new Set<string>()
  const sessDecl = /\bHttpSession\s+([A-Za-z_]\w*)/g
  while ((m = sessDecl.exec(b)) !== null) sessionVars.add(m[1]!)
  const writeRe =
    /(System\s*\.\s*(?:err|out)|[A-Za-z_]\w*)\s*\.\s*(?:println|print|printf|write|append)\s*\(/g
  while ((m = writeRe.exec(b)) !== null) {
    const recv = m[1]!.replace(/\s+/g, '')
    if (!consoleVars.has(recv)) continue
    const po = m.index + m[0].length - 1
    const pc = matchParen(b, po)
    if (pc < 0) continue
    const args = b.slice(po + 1, pc)
    const idRe = /([A-Za-z_]\w*|\))\s*\.\s*getId\s*\(\s*\)/g
    let hit = false
    let g: RegExpExecArray | null
    while ((g = idRe.exec(args)) !== null) {
      if (g[1] === ')') {
        hit = /getSession\s*\([^()]*\)\s*\.\s*getId/.test(args)
      } else hit = sessionVars.has(g[1]!)
      if (hit) break
    }
    if (hit) {
      push(
        'CWE-535',
        m.index,
        'session_id_to_console',
        'The session id is written to the console / error stream, where other local users or log collectors can read it',
        'Do not log session identifiers; log a non-reversible reference instead'
      )
    }
  }

  // ---- CWE-395: catching NullPointerException --------------------------------
  const npeRe = /\bcatch\s*\([^)]*\bNullPointerException\b/g
  while ((m = npeRe.exec(b)) !== null) {
    push(
      'CWE-395',
      m.index,
      'catch_null_pointer_exception',
      'Catching NullPointerException hides a null dereference instead of checking for null',
      'Check the value for null before using it'
    )
  }

  // ---- CWE-482: (a == b) == true ----------------------------------------------------
  const cmpLitRe = /\)\s*(?:==|!=)\s*(?:true|false)\b/g
  while ((m = cmpLitRe.exec(b)) !== null) {
    const open = matchOpenParen(b, m.index)
    if (open < 0) continue
    const inner = b.slice(open + 1, m.index)
    let depth = 0
    let hasCmp = false
    for (let i = 0; i < inner.length - 1; i++) {
      const ch = inner[i]
      if (ch === '(') depth++
      else if (ch === ')') depth--
      else if (
        depth === 0 &&
        ch === '=' &&
        inner[i + 1] === '=' &&
        !/[=!<>]/.test(inner[i - 1] ?? ' ') &&
        inner[i + 2] !== '='
      ) {
        hasCmp = true
        break
      }
    }
    if (hasCmp) {
      push(
        'CWE-482',
        open,
        'comparison_instead_of_assignment',
        'A comparison result is compared with a boolean literal; an assignment was probably intended',
        'Use = to assign (and drop the redundant comparison with true / false), or simplify the condition'
      )
    }
  }

  // ---- CWE-486: classes compared by name ----------------------------------------------
  const clsName =
    'getClass\\s*\\(\\s*\\)\\s*\\.\\s*get(?:Simple)?Name\\s*\\(\\s*\\)'
  const nameCmp = new RegExp(
    clsName +
      '\\s*(?:\\.\\s*equals(?:IgnoreCase)?\\s*\\(|[!=]=)|\\bequals(?:IgnoreCase)?\\s*\\(\\s*[^;]*?' +
      clsName,
    'g'
  )
  while ((m = nameCmp.exec(b)) !== null) {
    push(
      'CWE-486',
      m.index,
      'compare_classes_by_name',
      'Classes are compared by name; two different classes can share a name when loaded by different class loaders',
      'Compare the Class objects (a.getClass() == b.getClass()) instead of their names'
    )
  }

  // ---- CWE-382: System.exit in servlet code -------------------------------------------
  if (
    /\b(?:HttpServlet|HttpServletRequest|javax\.servlet|jakarta\.servlet)\b/.test(
      b
    )
  ) {
    const exitRe =
      /\bSystem\s*\.\s*exit\s*\(|\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*(?:exit|halt)\s*\(/g
    while ((m = exitRe.exec(b)) !== null) {
      if (!insideMethod(m.index)) continue
      push(
        'CWE-382',
        m.index,
        'system_exit_in_servlet',
        'System.exit / Runtime.exit shuts down the whole container, not just this request',
        'Return an error response (or throw) instead of terminating the JVM'
      )
    }
  }

  // ---- CWE-193: off-by-one loop bound ---------------------------------------------------
  const obo =
    /([A-Za-z_]\w*)\s*<=\s*([A-Za-z_]\w*)\s*\.\s*(?:length\b(?!\s*\()|size\s*\(\s*\))(?!\s*-)/g
  while ((m = obo.exec(b)) !== null) {
    const idx = m[1]!
    const arr = m[2]!
    const me = javaMethodAtIndex(model, m.index)
    if (!me) continue
    const around = b.slice(me.open, me.close)
    const indexes =
      new RegExp('\\b' + arr + '\\s*\\[\\s*' + idx + '\\s*\\]').test(around) ||
      new RegExp(
        '\\b' +
          arr +
          '\\s*\\.\\s*(?:get|charAt|remove|set)\\s*\\(\\s*' +
          idx +
          '\\b'
      ).test(around)
    if (indexes) {
      push(
        'CWE-193',
        m.index,
        'off_by_one_loop_bound',
        'The loop runs one step past the end: ' +
          idx +
          ' <= ' +
          arr +
          '.length reaches index ' +
          arr +
          '.length',
        'Use < instead of <= when the bound is the length / size'
      )
    }
  }

  // ---- CWE-390: error handler that does nothing ----------------------------------------
  // Only a COMPLETELY empty handler counts. A comment inside ("failure, so fall
  // through", "ok, moving on", "don't care") records a decision to ignore the
  // error; on real code every commented handler is of that kind, so treating
  // comment-only blocks as omissions would flag deliberate choices.
  const quiet = (open: number, close: number): boolean => {
    const { empty, commented } = isEmptyBody(code, b, open, close)
    return empty && !commented
  }
  const catchRe = /\bcatch\s*\(([^)]*)\)\s*\{/g
  while ((m = catchRe.exec(b)) !== null) {
    const open = m.index + m[0].length - 1
    const close = matchBrace(b, open)
    if (close < 0 || !insideMethod(open)) continue
    if (quiet(open, close)) {
      push(
        'CWE-390',
        m.index,
        'empty_catch_block',
        'This catch block detects an error and then does nothing about it',
        'Handle the error (log it, recover, or rethrow), or document why it is safe to ignore'
      )
    }
  }
  const failedOp =
    /\bif\s*\(\s*!\s*[A-Za-z_][\w.]*\s*\.\s*(?:mkdirs|mkdir|delete|createNewFile|renameTo)\s*\(/g
  while ((m = failedOp.exec(b)) !== null) {
    const po = b.indexOf('(', m.index)
    const pc = matchParen(b, po)
    if (pc < 0) continue
    const ob = b.slice(pc + 1).search(/\S/)
    if (ob < 0 || b[pc + 1 + ob] !== '{') continue
    const open = pc + 1 + ob
    const close = matchBrace(b, open)
    if (close < 0 || !insideMethod(m.index)) continue
    if (quiet(open, close)) {
      push(
        'CWE-390',
        m.index,
        'failed_file_operation_ignored',
        'The code checks that a file operation failed and then does nothing about it',
        'Report the failure (log or throw) when the operation does not succeed'
      )
    }
  }

  // ===== Wave C batch 2 ==========================================================
  // Argument list of the call whose parentheses are at (po, pc): raw text, split
  // on top-level commas (depth is read from the blanked copy).
  const argsOf = (po: number, pc: number): string[] => {
    const out: string[] = []
    let depth = 0
    let start = po + 1
    for (let i = po + 1; i < pc; i++) {
      const ch = b[i]
      if (ch === '(' || ch === '[' || ch === '{') depth++
      else if (ch === ')' || ch === ']' || ch === '}') depth--
      else if (ch === ',' && depth === 0) {
        out.push(code.slice(start, i).trim())
        start = i + 1
      }
    }
    const last = code.slice(start, pc).trim()
    if (last || out.length) out.push(last)
    return out
  }
  const bodyOf = (idx: number): { blank: string; raw: string } | null => {
    const me = javaMethodAtIndex(model, idx)
    return me
      ? {
          blank: b.slice(me.open, me.close),
          raw: code.slice(me.open, me.close),
        }
      : null
  }
  const wordRe = (v: string, rest: string): RegExp =>
    new RegExp('(?<![\\w.])' + v + '\\s*' + rest, 'g')

  // ---- CWE-209: stack trace sent to the console / response -----------------------
  const pstRe = /\.\s*printStackTrace\s*\(/g
  while ((m = pstRe.exec(b)) !== null) {
    const po = m.index + m[0].length - 1
    const pc = matchParen(b, po)
    if (pc < 0 || !insideMethod(m.index)) continue
    const arg = code.slice(po + 1, pc).trim()
    if (arg === '' || /getWriter|System\s*\.\s*(?:out|err)/.test(arg)) {
      push(
        'CWE-209',
        m.index,
        'stack_trace_exposed',
        'printStackTrace() writes internal details (class names, paths, line numbers) to the console or response',
        'Log the exception through a logger and show the user a generic message'
      )
    }
  }

  // ---- CWE-325 / 759 / 760: MessageDigest used without its input steps -------------
  const mdRe = /([A-Za-z_]\w*)\s*=\s*MessageDigest\s*\.\s*getInstance\s*\(/g
  while ((m = mdRe.exec(b)) !== null) {
    const v = m[1]!
    const body = bodyOf(m.index)
    if (!body) continue
    const updates = [...body.blank.matchAll(wordRe(v, '\\.\\s*update\\s*\\('))]
    // Handed to another object (`new DigestOutputStream(out, md)`): it may be fed there.
    const fedElsewhere = new RegExp('[(,]\\s*' + v + '\\s*[,)]').test(
      body.blank
    )
    const calls = [...body.blank.matchAll(wordRe(v, '\\.\\s*digest\\s*\\('))]
    const me = javaMethodAtIndex(model, m.index)!
    for (const d of calls) {
      const po = me.open + d.index! + d[0].length - 1
      const pc = matchParen(b, po)
      if (pc < 0) continue
      const dArgs = code.slice(po + 1, pc).trim()
      if (dArgs === '' && updates.length === 0 && !fedElsewhere) {
        push(
          'CWE-325',
          po,
          'digest_without_update',
          'digest() is called although nothing was ever fed to the MessageDigest',
          'Call update(...) with the data (and any salt) before digest()'
        )
      }
      // An unsalted hash of a credential: only reported when the hashed value is
      // visibly a password / secret (hashing arbitrary data is ordinary checksumming).
      if (
        dArgs !== '' &&
        updates.length === 0 &&
        !fedElsewhere &&
        /pass(?:word|wd)?\b|pwd|credential|secret|\bpin\b/i.test(dArgs)
      ) {
        push(
          'CWE-759',
          po,
          'unsalted_password_hash',
          'A password is hashed with a one-way hash but no salt was added',
          'Use a per-user random salt (or a password-hashing function such as bcrypt / scrypt / PBKDF2)'
        )
      }
    }
    // CWE-760: the salt comes from a predictable generator.
    const rndVars = new Set(
      [
        ...b.matchAll(
          /\b(?:java\s*\.\s*util\s*\.\s*)?Random\s+([A-Za-z_]\w*)/g
        ),
      ].map(x => x[1]!)
    )
    for (const u of updates) {
      const po = me.open + u.index! + u[0].length - 1
      const pc = matchParen(b, po)
      if (pc < 0) continue
      const arg = b.slice(po + 1, pc)
      let weak =
        /\bMath\s*\.\s*random\s*\(|\bSystem\s*\.\s*(?:currentTimeMillis|nanoTime)\s*\(/.test(
          arg
        )
      for (const r of rndVars) {
        if (
          new RegExp('(?<![\\w.])' + r + '\\s*\\.\\s*next\\w*\\s*\\(').test(arg)
        )
          weak = true
      }
      if (weak) {
        push(
          'CWE-760',
          po,
          'predictable_salt',
          'The salt comes from a predictable source (java.util.Random / Math.random / the clock)',
          'Generate the salt with SecureRandom'
        )
      }
    }
  }

  // ---- CWE-325: KeyGenerator used without init() -----------------------------------
  const kgRe = /([A-Za-z_]\w*)\s*=\s*KeyGenerator\s*\.\s*getInstance\s*\(/g
  while ((m = kgRe.exec(b)) !== null) {
    const v = m[1]!
    const body = bodyOf(m.index)
    if (!body) continue
    const gen = wordRe(v, '\\.\\s*generateKey\\s*\\(').exec(body.blank)
    if (gen && !wordRe(v, '\\.\\s*init\\s*\\(').test(body.blank)) {
      const me = javaMethodAtIndex(model, m.index)!
      push(
        'CWE-325',
        me.open + gen.index,
        'keygenerator_without_init',
        'The KeyGenerator is used without init(), so the key size and randomness are left to the provider default',
        'Call init(keySize[, SecureRandom]) before generateKey()'
      )
    }
  }

  // ---- CWE-321 / 329 / 336: constant key, IV or seed -----------------------------
  const constantAt = (idx: number, expr: string): boolean => {
    try {
      return javaExprIsConstant(model, idx, expr)
    } catch {
      return false
    }
  }
  const keyRe = /\bnew\s+SecretKeySpec\s*\(/g
  while ((m = keyRe.exec(b)) !== null) {
    const po = m.index + m[0].length - 1
    const pc = matchParen(b, po)
    if (pc < 0) continue
    const a = argsOf(po, pc)
    if (a[0] && constantAt(m.index, a[0])) {
      push(
        'CWE-321',
        m.index,
        'hardcoded_crypto_key',
        'The cryptographic key is a constant embedded in the program',
        'Load the key from a key store / secret manager, or generate it with KeyGenerator'
      )
    }
  }
  const ivRe = /\bnew\s+(?:IvParameterSpec|GCMParameterSpec)\s*\(/g
  while ((m = ivRe.exec(b)) !== null) {
    const po = m.index + m[0].length - 1
    const pc = matchParen(b, po)
    if (pc < 0) continue
    const a = argsOf(po, pc)
    const iv = a[a.length - 1] ?? ''
    if (!iv || !constantAt(m.index, iv)) continue
    // an array that is filled in place (nextBytes / read / arraycopy) is not constant
    const body = bodyOf(m.index)
    if (/^[A-Za-z_]\w*$/.test(iv) && body) {
      const filled = new RegExp(
        '\\.\\s*(?:nextBytes|read|readFully)\\s*\\(\\s*' +
          iv +
          '\\b|arraycopy\\s*\\([^;]*,\\s*' +
          iv +
          '\\s*,'
      )
      if (filled.test(body.blank)) continue
    }
    push(
      'CWE-329',
      m.index,
      'constant_iv',
      'The initialization vector is a constant, so identical plaintexts encrypt identically',
      'Generate a fresh random IV with SecureRandom for every encryption'
    )
  }
  const seedRe =
    /\.\s*setSeed\s*\(|\bnew\s+(?:java\s*\.\s*(?:security|util)\s*\.\s*)?(?:Secure)?Random\s*\(/g
  while ((m = seedRe.exec(b)) !== null) {
    const po = m.index + m[0].length - 1
    const pc = matchParen(b, po)
    if (pc < 0 || !insideMethod(m.index)) continue
    const a = argsOf(po, pc)
    if (a.length === 1 && a[0] && constantAt(m.index, a[0])) {
      push(
        'CWE-336',
        m.index,
        'constant_prng_seed',
        'The random number generator is seeded with a constant, so it produces the same sequence every run',
        'Let SecureRandom seed itself, or seed from an unpredictable source'
      )
    }
  }

  // ---- CWE-379 / 459: temporary files ------------------------------------------------
  const tfRe = /\bFile\s*\.\s*createTempFile\s*\(/g
  while ((m = tfRe.exec(b)) !== null) {
    const po = m.index + m[0].length - 1
    const pc = matchParen(b, po)
    const body = bodyOf(m.index)
    if (pc < 0 || !body) continue
    const a = argsOf(po, pc)
    // CWE-379: the directory is one this method created and never locked down
    if (a.length === 3 && /^[A-Za-z_]\w*$/.test(a[2]!)) {
      const dir = a[2]!
      const madeHere = new RegExp(
        '\\bFile\\s+' + dir + '\\s*=\\s*new\\s+File\\s*\\('
      ).test(body.blank)
      const restricted = wordRe(
        dir,
        '\\.\\s*set(?:Writable|Readable|Executable)\\s*\\('
      ).test(body.blank)
      if (madeHere && !restricted) {
        push(
          'CWE-379',
          m.index,
          'temp_file_in_open_directory',
          'A temporary file is created in a directory this code made without restricting its permissions',
          'Create temp files in the platform temp directory, or restrict the directory to its owner first'
        )
      }
    }
    // CWE-459: the temp file is never deleted
    const before = b.slice(Math.max(0, m.index - 80), m.index)
    const asg = /([A-Za-z_]\w*)\s*=\s*$/.exec(before)
    if (asg) {
      const v = asg[1]!
      // deleteOnExit only runs when the JVM exits, so in a servlet container the
      // file (and its registration) lives on for the life of the server.
      const server = /\b(?:HttpServlet|HttpServletRequest)\b/.test(b)
      const cleaned =
        wordRe(
          v,
          server
            ? '\\.\\s*delete\\s*\\('
            : '\\.\\s*(?:delete|deleteOnExit)\\s*\\('
        ).test(body.blank) ||
        new RegExp('\\b(?:delete|deleteIfExists)\\s*\\(\\s*' + v + '\\b').test(
          body.blank
        )
      const escapes =
        new RegExp('\\breturn\\s+' + v + '\\b').test(body.blank) ||
        new RegExp('[(,]\\s*' + v + '\\s*[,)]').test(body.blank) ||
        new RegExp('[\\w.]\\s*=\\s*' + v + '\\s*;').test(
          body.blank.replace(new RegExp('\\b' + v + '\\s*=\\s*File', 'g'), '')
        )
      if (!cleaned && !escapes) {
        push(
          'CWE-459',
          m.index,
          'temp_file_not_deleted',
          'The temporary file is never deleted',
          'Delete the file in a finally block, or call deleteOnExit()'
        )
      }
    }
  }

  // ---- CWE-526: environment variable written to the console / response ------------
  const sinkRe =
    /\bIO\s*\.\s*writeLine\s*\(|\bSystem\s*\.\s*(?:out|err)\s*\.\s*(?:println|print|printf)\s*\(|getWriter\s*\(\s*\)\s*\.\s*(?:println|print|write|printf)\s*\(/
  const stmtAround = (idx: number): { s: number; e: number } => {
    let s = idx
    while (s > 0 && !';{}'.includes(b[s - 1]!)) s--
    let e = idx
    while (e < b.length && b[e] !== ';') e++
    return { s, e }
  }
  const envRe = /\bSystem\s*\.\s*getenv\s*\(/g
  while ((m = envRe.exec(b)) !== null) {
    if (!insideMethod(m.index)) continue
    const st = stmtAround(m.index)
    const text = b.slice(st.s, st.e)
    let exposed = sinkRe.test(text)
    if (!exposed) {
      const asg = /([A-Za-z_]\w*)\s*=\s*$/.exec(b.slice(st.s, m.index))
      const body = bodyOf(m.index)
      if (asg && body) {
        const use = new RegExp('(?<![\\w.])' + asg[1]! + '(?![\\w])')
        for (const sm of body.blank.matchAll(new RegExp(sinkRe.source, 'g'))) {
          const from = sm.index!
          let end = from
          while (end < body.blank.length && body.blank[end] !== ';') end++
          if (use.test(body.blank.slice(from, end))) exposed = true
        }
      }
    }
    if (exposed) {
      push(
        'CWE-526',
        m.index,
        'environment_variable_exposed',
        'An environment variable is written to the console or the response, which can leak configuration and secrets',
        'Do not print environment variables; log only what is needed, and never to users'
      )
    }
  }

  // ---- CWE-539: sensitive value in a persistent cookie ------------------------------------
  const ckRe = /([A-Za-z_]\w*)\s*=\s*new\s+Cookie\s*\(\s*"([^"]*)"/g
  while ((m = ckRe.exec(code)) !== null) {
    if (
      !/secret|passw|pwd|token|session|auth|credential|ssn|account|card|private/i.test(
        m[2]!
      )
    )
      continue
    const body = bodyOf(m.index)
    if (!body) continue
    const me = javaMethodAtIndex(model, m.index)!
    for (const ma of body.blank.matchAll(
      wordRe(m[1]!, '\\.\\s*setMaxAge\\s*\\(')
    )) {
      const po = me.open + ma.index! + ma[0].length - 1
      const pc = matchParen(b, po)
      if (pc < 0) continue
      const arg = code.slice(po + 1, pc).replace(/\s+/g, '')
      if (arg !== '-1' && arg !== '0') {
        push(
          'CWE-539',
          po,
          'sensitive_persistent_cookie',
          `The cookie "${m[2]}" holds sensitive data and is persisted to disk by setMaxAge`,
          'Do not store sensitive data in persistent cookies; use a session cookie (no max age)'
        )
      }
    }
  }

  // ---- CWE-256: password read from a properties file and used as is -------------------
  // Interprocedural: the password may be read in one method and reach the
  // credential sink through parameters / fields. A decrypt / hash step on the
  // way (doFinal, decrypt, digest, hash) neutralises it.
  const pwSinkRe = /\bgetConnection\s*\(|\bnew\s+PasswordAuthentication\s*\(/g
  while ((m = pwSinkRe.exec(b)) !== null) {
    const po = m.index + m[0].length - 1
    const pc = matchParen(b, po)
    if (pc < 0 || !insideMethod(m.index)) continue
    const a = argsOf(po, pc)
    const arg = m[0].includes('getConnection') ? a[2] : a[1]
    if (!arg || !/^[A-Za-z_]\w*$/.test(arg)) continue
    let fromConfig = false
    try {
      fromConfig = javaVarMayOriginateFrom(model, m.index, arg, {
        isSource: rhs =>
          /\.\s*getProperty\s*\(\s*"[^"]*(?:pass|pwd)[^"]*"/i.test(rhs),
        isSanitized: rhs => /doFinal|decrypt|digest|hash/i.test(rhs),
      })
    } catch {
      fromConfig = false
    }
    if (fromConfig) {
      push(
        'CWE-256',
        m.index,
        'plaintext_password_in_config',
        'A password read from a properties file in plaintext is used directly as a credential',
        'Store only a hash, or an encrypted value decrypted with a key held outside the config file'
      )
    }
  }

  // ---- CWE-835: a loop that can never end ----------------------------------------------------
  const exits =
    /\b(?:break|return|throw)\b|\bSystem\s*\.\s*exit\b|\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*(?:exit|halt)\b/
  const blocking =
    /\.\s*(?:take|accept|receive|read|readLine|readObject|sleep|wait|poll|await|park|select|join|acquire)\s*\(/
  const reportLoop = (idx: number, body: string) => {
    if (exits.test(body) || blocking.test(body)) return
    push(
      'CWE-835',
      idx,
      'infinite_loop',
      'This loop has no exit: its condition is always true and its body never breaks, returns or throws',
      'Add a terminating condition or an exit path'
    )
  }
  const loopRe = /\bwhile\s*\(\s*true\s*\)\s*\{|\bfor\s*\(\s*;\s*;\s*\)\s*\{/g
  while ((m = loopRe.exec(b)) !== null) {
    if (!insideMethod(m.index)) continue
    const open = m.index + m[0].length - 1
    const close = matchBrace(b, open)
    if (close > 0) reportLoop(m.index, b.slice(open, close))
  }
  const doRe = /\bdo\s*\{/g
  while ((m = doRe.exec(b)) !== null) {
    if (!insideMethod(m.index)) continue
    const open = m.index + m[0].length - 1
    const close = matchBrace(b, open)
    if (
      close > 0 &&
      /^\s*while\s*\(\s*true\s*\)/.test(b.slice(close + 1, close + 40))
    ) {
      reportLoop(m.index, b.slice(open, close))
    }
  }

  // ---- CWE-319: a credential received over a plaintext network channel ------------------
  // The unit opens an http:// URL or a raw socket, and a password read with readLine()
  // reaches a credential sink with no decrypt step on the way.
  const cleartextChannel =
    /\bnew\s+URL\s*\(\s*"http:/.test(code) ||
    /\bnew\s+(?:java\s*\.\s*net\s*\.\s*)?Socket\s*\(|\bServerSocket\b/.test(b)
  if (cleartextChannel) {
    const credSinkRe =
      /\bgetConnection\s*\(|\bnew\s+PasswordAuthentication\s*\(|\bnew\s+KerberosKey\s*\(/g
    while ((m = credSinkRe.exec(b)) !== null) {
      const po = m.index + m[0].length - 1
      const pc = matchParen(b, po)
      if (pc < 0 || !insideMethod(m.index)) continue
      const a = argsOf(po, pc)
      const raw = m[0].includes('getConnection') ? a[2] : a[1]
      if (!raw) continue
      const arg = raw.replace(/\.\s*toCharArray\s*\(\s*\)\s*$/, '').trim()
      if (!/^[A-Za-z_]\w*$/.test(arg)) continue
      let fromWire = false
      try {
        fromWire = javaVarMayOriginateFrom(model, m.index, arg, {
          isSource: rhs => /\.\s*readLine\s*\(/.test(rhs),
          isSanitized: rhs => /doFinal|decrypt/i.test(rhs),
        })
      } catch {
        fromWire = false
      }
      if (fromWire) {
        push(
          'CWE-319',
          m.index,
          'cleartext_credential_transmission',
          'A password read from a plaintext network channel (http:// or a raw socket) is used as a credential without being decrypted',
          'Receive credentials only over TLS (https / SSLSocket), or decrypt them with a key shared out of band'
        )
      }
    }
  }

  // ---- CWE-319: a password written to a plain (non-TLS) socket ---------------------------
  const sockWriteRe = /\.\s*(?:println|print|write)\s*\(/g
  while ((m = sockWriteRe.exec(b)) !== null) {
    const body = bodyOf(m.index)
    if (
      !body ||
      !/\bnew\s+(?:java\s*\.\s*net\s*\.\s*)?Socket\s*\(/.test(body.blank)
    )
      continue
    const po = m.index + m[0].length - 1
    const pc = matchParen(b, po)
    if (pc < 0) continue
    const a0 = (argsOf(po, pc)[0] ?? '').trim()
    if (!/^[A-Za-z_]\w*$/.test(a0)) continue
    let secret = false
    try {
      secret = javaVarMayOriginateFrom(model, m.index, a0, {
        isSource: rhs => /\bgetPassword\s*\(/.test(rhs),
        isSanitized: rhs => /doFinal|encrypt|digest|hash/i.test(rhs),
      })
    } catch {
      secret = false
    }
    if (secret) {
      push(
        'CWE-319',
        m.index,
        'cleartext_password_write',
        'A password is written to a plain socket, so it crosses the network unencrypted',
        'Use an SSLSocket (TLS), or do not send the password'
      )
    }
  }

  // ---- CWE-400: a request body copied to an output with no size limit --------------------
  const reqStreamRe =
    /([A-Za-z_]\w*)\s*=\s*[A-Za-z_][\w.]*\s*\.\s*getInputStream\s*\(\s*\)/g
  while ((m = reqStreamRe.exec(b)) !== null) {
    const stream = m[1]!
    const body = bodyOf(m.index)
    const me = javaMethodAtIndex(model, m.index)
    if (!body || !me || !/\b(?:HttpServletRequest|request)\b/.test(body.blank))
      continue
    const loopRe = /\bfor\s*\(\s*;\s*;\s*\)\s*\{|\bwhile\s*\([^)]*\)\s*\{/g
    let lm: RegExpExecArray | null
    while ((lm = loopRe.exec(body.blank)) !== null) {
      const open = me.open + lm.index + lm[0].length - 1
      const close = matchBrace(b, open)
      if (close < 0) continue
      const loopBody = b.slice(open, close)
      // reads the request stream and writes it out, with no running total
      if (
        new RegExp('\\b' + stream + '\\s*\\.\\s*read\\s*\\(').test(loopBody) &&
        /\.\s*write\s*\(/.test(loopBody) &&
        !/\+=|\+\+/.test(loopBody)
      ) {
        push(
          'CWE-400',
          me.open + lm.index,
          'unbounded_request_copy',
          'The request body is copied to an output with no limit on its size, so one request can exhaust disk or memory',
          'Count the bytes copied and stop (with an error) at a maximum size'
        )
      }
    }
  }

  // ---- CWE-833: deadlock from inconsistent lock order / nested instance locks -----------
  interface LockEdge {
    from: string
    to: string
    at: number
  }
  const lockEdges: LockEdge[] = []
  const lockName = (e: string): string =>
    e.replace(/\s+/g, '').replace(/^this\./, '')
  for (const me of model.methods) {
    const body = b.slice(me.open, me.close)
    // synchronized (X) { ... } blocks and the blocks nested inside them
    const blocks: Array<{ expr: string; s: number; e: number }> = []
    const syncRe = /\bsynchronized\s*\(\s*([^()]+?)\s*\)\s*\{/g
    let sm: RegExpExecArray | null
    while ((sm = syncRe.exec(body)) !== null) {
      const open = me.open + sm.index + sm[0].length - 1
      const close = matchBrace(b, open)
      if (close > 0) blocks.push({ expr: lockName(sm[1]!), s: open, e: close })
    }
    for (const outer of blocks) {
      for (const inner of blocks) {
        if (
          inner !== outer &&
          inner.s > outer.s &&
          inner.e < outer.e &&
          inner.expr !== outer.expr
        ) {
          lockEdges.push({ from: outer.expr, to: inner.expr, at: inner.s })
        }
      }
    }
    // lock() / unlock() on lock objects, in textual order
    const held: string[] = []
    const lockRe =
      /([A-Za-z_][\w.]*)\s*\.\s*(lock|lockInterruptibly|unlock)\s*\(\s*\)/g
    while ((sm = lockRe.exec(body)) !== null) {
      const name = lockName(sm[1]!)
      if (sm[2] === 'unlock') {
        const i = held.lastIndexOf(name)
        if (i >= 0) held.splice(i, 1)
      } else {
        for (const h of held) {
          if (h !== name)
            lockEdges.push({ from: h, to: name, at: me.open + sm.index })
        }
        held.push(name)
      }
    }
  }
  // an edge that lies on a cycle (A -> B somewhere, B -> A somewhere else)
  const reaches = (
    from: string,
    goal: string,
    seen = new Set<string>()
  ): boolean => {
    if (from === goal) return true
    if (seen.has(from)) return false
    seen.add(from)
    return lockEdges.some(e => e.from === from && reaches(e.to, goal, seen))
  }
  for (const e of lockEdges) {
    if (reaches(e.to, e.from)) {
      push(
        'CWE-833',
        e.at,
        'lock_order_inversion',
        `Lock '${e.to}' is taken while holding '${e.from}', and elsewhere '${e.from}' is taken while holding '${e.to}': two threads can deadlock`,
        'Always acquire locks in one global order (or use tryLock with a timeout)'
      )
    }
  }
  // a synchronized method (or block on this) that calls a synchronized method of the
  // same class on ANOTHER instance: two threads with the instances swapped deadlock
  // Only INSTANCE monitors count: static synchronized methods all take the one
  // class monitor (reentrant), so swapping the instances cannot deadlock them.
  const syncMethods = new Set<string>()
  const isInstanceSync = (sig: string): boolean =>
    /\bsynchronized\b/.test(sig) && !/\bstatic\b/.test(sig)
  for (const me of model.methods) {
    const before = b.slice(Math.max(0, me.open - 200), me.open)
    const sig = before.slice(
      Math.max(
        before.lastIndexOf(';'),
        before.lastIndexOf('}'),
        before.lastIndexOf('{')
      ) + 1
    )
    if (isInstanceSync(sig)) syncMethods.add(me.name)
  }
  if (syncMethods.size) {
    for (const me of model.methods) {
      const before = b.slice(Math.max(0, me.open - 200), me.open)
      const sig = before.slice(
        Math.max(
          before.lastIndexOf(';'),
          before.lastIndexOf('}'),
          before.lastIndexOf('{')
        ) + 1
      )
      const callRe = /(?<![\w.])([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(/g
      const scan = (from: number, to: number) => {
        const seg = b.slice(from, to)
        let cm: RegExpExecArray | null
        callRe.lastIndex = 0
        while ((cm = callRe.exec(seg)) !== null) {
          if (
            cm[1] !== 'this' &&
            cm[1] !== 'super' &&
            syncMethods.has(cm[2]!) &&
            me.params.includes(cm[1]!)
          ) {
            push(
              'CWE-833',
              from + cm.index,
              'nested_instance_lock',
              `A synchronized method calls synchronized ${cm[2]}() on another instance (${cm[1]}) while holding its own lock: two threads with the instances swapped deadlock`,
              'Release the first lock before calling into the other object, or order the two locks consistently'
            )
          }
        }
      }
      if (isInstanceSync(sig)) scan(me.open, me.close)
      const thisRe = /\bsynchronized\s*\(\s*this\s*\)\s*\{/g
      const text = b.slice(me.open, me.close)
      let tm: RegExpExecArray | null
      while ((tm = thisRe.exec(text)) !== null) {
        const open = me.open + tm.index + tm[0].length - 1
        const close = matchBrace(b, open)
        if (close > 0) scan(open, close)
      }
    }
  }

  // ---- CWE-546: tagged to-do comments --------------------------------------------
  // Walk the raw text with a tiny lexer so `//` inside a string is not a comment.
  const tagRe = /^[\s*/@]*(TODO|FIXME|HACK|XXX|BUG|LATER)\b/
  let i = 0
  const n = code.length
  while (i < n) {
    const ch = code[i]!
    const nx = code[i + 1]
    if (ch === '"' || ch === "'") {
      // skip a string / char literal (text blocks are close enough: `"""` ends the loop below)
      const q = ch
      i++
      while (i < n && code[i] !== q && code[i] !== '\n') {
        if (code[i] === '\\') i++
        i++
      }
      i++
      continue
    }
    if (ch === '/' && nx === '/') {
      let e = code.indexOf('\n', i)
      if (e < 0) e = n
      if (tagRe.test(code.slice(i + 2, e))) {
        push(
          'CWE-546',
          i,
          'suspicious_comment',
          'This comment marks unfinished or known-faulty code (TODO/FIXME/HACK/BUG)',
          'Resolve the issue, or track it in the issue tracker and remove the comment'
        )
      }
      i = e
      continue
    }
    if (ch === '/' && nx === '*') {
      let e = code.indexOf('*/', i + 2)
      if (e < 0) e = n
      const body = code.slice(i + 2, e)
      let off = i + 2
      for (const ln of body.split('\n')) {
        if (tagRe.test(ln)) {
          push(
            'CWE-546',
            off,
            'suspicious_comment',
            'This comment marks unfinished or known-faulty code (TODO/FIXME/HACK/BUG)',
            'Resolve the issue, or track it in the issue tracker and remove the comment'
          )
        }
        off += ln.length + 1
      }
      i = e + 2
      continue
    }
    i++
  }

  return out
}

/** Index of the `(` matching the `)` that ends right before `idx`'s receiver, or -1. */
function matchOpenParen(b: string, idx: number): number {
  // `idx` is the start of `)` .readLine — walk back from that `)`.
  const close = b.indexOf(')', idx)
  if (close < 0) return -1
  let depth = 0
  for (let i = close; i >= 0; i--) {
    if (b[i] === ')') depth++
    else if (b[i] === '(') {
      depth--
      if (depth === 0) return i
    }
  }
  return -1
}

/** Number of top-level arguments between ( at `po` and ) at `pc`; literals are blank in `b`, so empty-looking args are checked in the raw text. */
function countArgs(code: string, b: string, po: number, pc: number): number {
  if (code.slice(po + 1, pc).trim() === '') return 0
  let depth = 0
  let n = 1
  for (let i = po + 1; i < pc; i++) {
    const ch = b[i]
    if (ch === '(' || ch === '[' || ch === '{') depth++
    else if (ch === ')' || ch === ']' || ch === '}') depth--
    else if (ch === ',' && depth === 0) n++
  }
  return n
}
