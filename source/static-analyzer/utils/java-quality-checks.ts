/**
 * Java code-quality checks (Sonar-parity set from the IEEE Access 2024 Juliet
 * study): syntactic bug patterns with a CWE mapping. Structural, name-free —
 * no method/class naming conventions are consulted — built on the blanked
 * source (comments and string/char literal contents removed, length-preserving)
 * from java-value-flow.ts.
 *
 * These are QUALITY findings, not security findings: callers must only run
 * them when `includeQualityChecks` is enabled and must not report them at
 * security severity.
 *
 *   CWE-396  catch (Exception | Throwable)
 *   CWE-397  throw new Exception/Throwable/RuntimeException/Error;
 *            `throws Exception|Throwable` on a non-overriding, non-main method
 *   CWE-478  switch statement with no `default`
 *   CWE-481  condition that is itself an assignment: `if (ok = true)`
 *   CWE-483  braceless body with a misleadingly-indented/same-line follow-on
 *            statement, or `if (cond);`
 *   CWE-484  switch group that falls through into the next label
 *   CWE-572  `.run()` called on a Thread instead of `.start()`
 *   CWE-584  `return`/`throw` inside a `finally` block
 *   CWE-586  explicit `.finalize()` call
 *   CWE-597  `==` / `!=` on Strings
 */

import {
  buildJavaFlowModel,
  javaMethodAtIndex,
  type JavaFlowModel,
} from './java-value-flow'

export type JavaQualityCweId =
  | 'CWE-396'
  | 'CWE-397'
  | 'CWE-478'
  | 'CWE-481'
  | 'CWE-483'
  | 'CWE-484'
  | 'CWE-572'
  | 'CWE-584'
  | 'CWE-586'
  | 'CWE-597'

export interface JavaQualityFinding {
  cweId: JavaQualityCweId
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

/** Index of the delimiter matching `open` (one of ( { [), or -1. */
function matchClose(blank: string, open: number): number {
  const o = blank[open]!
  const c = o === '(' ? ')' : o === '{' ? '}' : ']'
  let depth = 0
  for (let i = open; i < blank.length; i++) {
    if (blank[i] === o) depth++
    else if (blank[i] === c) {
      depth--
      if (depth === 0) return i
    }
  }
  return -1
}

/** Index of the opener matching the closer at `close`, or -1. */
function matchOpen(blank: string, close: number): number {
  const c = blank[close]!
  const o = c === ')' ? '(' : c === '}' ? '{' : '['
  let depth = 0
  for (let i = close; i >= 0; i--) {
    if (blank[i] === c) depth++
    else if (blank[i] === o) {
      depth--
      if (depth === 0) return i
    }
  }
  return -1
}

/** Does the (blanked) statement text end by leaving the enclosing switch group? */
function endsWithJump(raw: string): boolean {
  const s = raw.trim()
  if (!s) return false
  if (s.endsWith(';')) {
    const body = s.slice(0, -1)
    const cut = Math.max(
      body.lastIndexOf(';'),
      body.lastIndexOf('{'),
      body.lastIndexOf('}')
    )
    const last = body.slice(cut + 1).trim()
    return (
      /^(?:break|continue|return|throw)\b/.test(last) ||
      /^System\s*\.\s*exit\s*\(/.test(last)
    )
  }
  if (s.endsWith('}')) {
    let sawElse = false
    let end = s.length - 1
    for (let guard = 0; guard < 64; guard++) {
      const open = matchOpen(s, end)
      if (open < 0) return false
      if (!endsWithJump(s.slice(open + 1, end))) return false
      let before = s.slice(0, open).trimEnd()
      if (before.endsWith('else')) {
        sawElse = true
        before = before.slice(0, -4).trimEnd()
        if (before.endsWith('}')) {
          end = before.length - 1
          continue
        }
        return before.endsWith(';') // braceless earlier branch: accept
      }
      if (before.endsWith(')')) {
        // `if (...) {` — head of the chain, or an `else if (...) {` link.
        const po = matchOpen(before, before.length - 1)
        const beforeIf = before.slice(0, po).trimEnd()
        if (!beforeIf.endsWith('if')) return false // for/while/catch/etc.
        const beforeKw = beforeIf.slice(0, -2).trimEnd()
        if (beforeKw.endsWith('else')) {
          const prior = beforeKw.slice(0, -4).trimEnd()
          if (prior.endsWith('}')) {
            end = prior.length - 1
            continue
          }
          return prior.endsWith(';')
        }
        return sawElse // plain `if` head: only terminates if it had an `else`
      }
      return true // plain nested block `{ ...; break; }`
    }
    return false
  }
  return false
}

const DECL_STRING = (name: string) =>
  new RegExp(`\\bString\\s+${name}\\b(?!\\s*\\[)`)

export function findJavaQualityIssues(code: string): JavaQualityFinding[] {
  const out: JavaQualityFinding[] = []
  const seen = new Set<string>()
  const model: JavaFlowModel = buildJavaFlowModel(code)
  const b = model.blank

  const push = (
    cweId: JavaQualityCweId,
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

  // ---- CWE-396: catch (Exception | Throwable) --------------------------------
  const catchRe =
    /\bcatch\s*\(\s*(?:final\s+)?(?:java\.lang\.)?(Exception|Throwable)\s+[A-Za-z_]\w*\s*\)/g
  let m: RegExpExecArray | null
  while ((m = catchRe.exec(b)) !== null) {
    push(
      'CWE-396',
      m.index,
      'catch_generic_exception',
      `Catching generic ${m[1]} hides the specific failures the code can handle`,
      'Catch the specific exception types the guarded code can throw'
    )
  }

  // ---- CWE-397: throw / declare generic exceptions ---------------------------
  const throwRe =
    /\bthrow\s+new\s+(?:java\.lang\.)?(Exception|Throwable|RuntimeException|Error)\s*\(/g
  while ((m = throwRe.exec(b)) !== null) {
    push(
      'CWE-397',
      m.index,
      'throw_generic_exception',
      `Throwing generic ${m[1]} gives callers nothing specific to handle`,
      'Throw a specific (ideally custom) exception type'
    )
  }
  // Concrete definitions only (`{`): an abstract/interface declaration is a
  // contract that implementations narrow, not an implementation that throws.
  const throwsRe = /\b([A-Za-z_]\w*)\s*\([^()]*\)\s*throws\s+([\w.,\s]+?)\s*\{/g
  while ((m = throwsRe.exec(b)) !== null) {
    const name = m[1]!
    if (name === 'main' || /^(?:if|for|while|switch|catch)$/.test(name))
      continue
    const types = m[2]!
      .split(',')
      .map(t => t.trim().replace(/^java\.lang\./, ''))
    if (!types.some(t => t === 'Exception' || t === 'Throwable')) continue
    // Overrides and test fixtures are constrained by their supertype/framework.
    const head = b.slice(Math.max(0, m.index - 160), m.index)
    if (/@Override\b|@Test\b|@Before\w*\b|@After\w*\b|@Bean\b/.test(head))
      continue
    if (/^test/.test(name)) continue
    push(
      'CWE-397',
      m.index,
      'declare_generic_exception',
      `Method ${name} declares generic ${types.find(t => t === 'Exception' || t === 'Throwable')}`,
      'Declare the specific checked exceptions the method can throw'
    )
  }

  // ---- CWE-478 / CWE-484: switch statements ---------------------------------
  const switchRe = /\bswitch\s*\(/g
  while ((m = switchRe.exec(b)) !== null) {
    const condOpen = m.index + m[0].length - 1
    const condClose = matchClose(b, condOpen)
    if (condClose < 0) continue
    const bodyOpen = b.indexOf('{', condClose)
    if (bodyOpen < 0 || b.slice(condClose + 1, bodyOpen).trim() !== '') continue
    const bodyClose = matchClose(b, bodyOpen)
    if (bodyClose < 0) continue
    const body = b.slice(bodyOpen + 1, bodyClose)
    // Arrow-form switches have no fall-through and may be expressions.
    if (/\bcase\b[^:;{}]*->|\bdefault\s*->/.test(body)) continue

    // Label positions at the switch's own nesting depth.
    const labels: Array<{ kind: 'case' | 'default'; at: number; end: number }> =
      []
    let depth = 0
    for (let i = 0; i < body.length; i++) {
      const c = body[i]!
      if (c === '{' || c === '(' || c === '[') depth++
      else if (c === '}' || c === ')' || c === ']') depth--
      else if (
        depth === 0 &&
        /[cd]/.test(c) &&
        (i === 0 || /\W/.test(body[i - 1]!))
      ) {
        const kw = /^(?:case|default)\b/.exec(body.slice(i))
        if (!kw) continue
        const colon = body.slice(i).search(/:(?!:)/)
        if (colon < 0) continue
        labels.push({
          kind: kw[0] as 'case' | 'default',
          at: i,
          end: i + colon + 1,
        })
        i += colon
      }
    }
    if (labels.length === 0) continue
    if (!labels.some(l => l.kind === 'default')) {
      push(
        'CWE-478',
        m.index,
        'switch_without_default',
        'switch statement has no default case',
        'Add a default case that handles (or rejects) unexpected values'
      )
    }
    for (let i = 0; i < labels.length - 1; i++) {
      const stmts = body.slice(labels[i]!.end, labels[i + 1]!.at)
      if (stmts.trim() === '') continue // stacked labels: intentional grouping
      if (!endsWithJump(stmts)) {
        push(
          'CWE-484',
          bodyOpen + 1 + labels[i + 1]!.at,
          'switch_fallthrough',
          'switch case falls through into the next case without break/return/throw',
          'End each non-empty case with break, return or throw (or comment the intentional fall-through)'
        )
      }
    }
  }

  // ---- CWE-481 / CWE-483: conditions and braceless bodies --------------------
  const ctrlRe = /\b(if|while|for)\s*\(/g
  while ((m = ctrlRe.exec(b)) !== null) {
    const kw = m[1]!
    const open = m.index + m[0].length - 1
    const close = matchClose(b, open)
    if (close < 0) continue
    const cond = b.slice(open + 1, close)

    // CWE-481: the whole condition is `lvalue = expr`.
    if (
      kw !== 'for' &&
      /^\s*[A-Za-z_][\w.]*(?:\[[^\]]*\])?\s*=(?!=)/.test(cond) &&
      !/^\s*[A-Za-z_][\w.]*(?:\[[^\]]*\])?\s*(?:[-+*/%&|^]|<<|>>>?)=/.test(cond)
    ) {
      push(
        'CWE-481',
        m.index,
        'assignment_in_condition',
        'Condition is an assignment, not a comparison',
        'Use == (or equals) to compare; extract the assignment if it is intended'
      )
    }

    // CWE-483: stray `;` after if, or a misleadingly-indented follow-on statement.
    let p = close + 1
    while (p < b.length && /\s/.test(b[p]!)) p++
    if (kw === 'if' && b[p] === ';') {
      push(
        'CWE-483',
        m.index,
        'if_empty_statement',
        'if statement is followed by an empty statement (stray semicolon)',
        'Remove the semicolon or add braces around the intended body'
      )
      continue
    }
    if (b[p] === '{' || b[p] === ';') continue
    if (
      /^(?:if|for|while|switch|try|do|synchronized|else)\b/.test(
        b.slice(p, p + 12)
      )
    ) {
      continue
    }
    // First statement of the braceless body: up to the next top-level `;`.
    let depth = 0
    let e = p
    for (; e < b.length; e++) {
      const c = b[e]!
      if (c === '(' || c === '[' || c === '{') depth++
      else if (c === ')' || c === ']' || c === '}') depth--
      else if (c === ';' && depth <= 0) break
    }
    if (e >= b.length) continue
    let q = e + 1
    while (q < b.length && /[ \t]/.test(b[q]!)) q++
    const sameLine = b[q] !== '\n' && b[q] !== '\r' && q < b.length
    while (q < b.length && /\s/.test(b[q]!)) q++
    if (
      q >= b.length ||
      b[q] === '}' ||
      /^(?:else|case|default)\b/.test(b.slice(q, q + 8))
    ) {
      continue
    }
    const bodyLine = lineAt(code, p)
    const ifLine = lineAt(code, m.index)
    const nextLine = lineAt(code, q)
    const indentOf = (idx: number) => {
      const ls = code.lastIndexOf('\n', idx - 1) + 1
      return /^[ \t]*/.exec(code.slice(ls, idx + 1))![0]
    }
    const misleading =
      // `if (c) a(); b();` on one line
      (nextLine === bodyLine && sameLine) ||
      // body on its own line(s), follow-on statement aligned with the body
      (bodyLine > ifLine && nextLine > bodyLine && indentOf(q) === indentOf(p))
    if (misleading) {
      push(
        'CWE-483',
        q,
        'misleading_block_delimitation',
        'Statement after a braceless if/loop body looks like part of the body but is not',
        'Add braces around the body, or fix the indentation'
      )
    }
  }

  // ---- CWE-572: Thread.run() instead of start() -------------------------------
  const threadTypes = new Set<string>(['Thread'])
  const extRe = /\bclass\s+([A-Za-z_]\w*)\s+extends\s+Thread\b/g
  while ((m = extRe.exec(b)) !== null) threadTypes.add(m[1]!)
  const runRe =
    /(?:\bnew\s+([A-Za-z_]\w*)\s*\([^()]*\)\s*|\b([A-Za-z_]\w*)\s*)\.\s*run\s*\(\s*\)/g
  while ((m = runRe.exec(b)) !== null) {
    let isThread = false
    if (m[1]) isThread = threadTypes.has(m[1])
    else if (m[2] && m[2] !== 'super' && m[2] !== 'this') {
      const me = javaMethodAtIndex(model, m.index)
      const scope = me
        ? b.slice(me.open - 200 > 0 ? me.open - 200 : 0, me.close)
        : b
      const types = [...threadTypes].join('|')
      isThread = new RegExp(
        `\\b(?:${types})(?:<[^>]*>)?\\s+${m[2]}\\b|\\b${m[2]}\\s*=\\s*new\\s+(?:${types})\\b`
      ).test(scope)
    }
    if (isThread) {
      push(
        'CWE-572',
        m.index,
        'thread_run_instead_of_start',
        'Thread.run() executes in the current thread; the code never runs concurrently',
        'Call start() to run the Runnable on a new thread'
      )
    }
  }

  // ---- CWE-584: return/throw in finally ---------------------------------------
  const finallyRe = /\bfinally\s*\{/g
  while ((m = finallyRe.exec(b)) !== null) {
    const open = m.index + m[0].length - 1
    const close = matchClose(b, open)
    if (close < 0) continue
    // Blank nested anonymous-class / lambda bodies: their returns are their own.
    let block = b.slice(open + 1, close)
    const nestedRe = /(?:\bnew\s+[A-Za-z_][\w.<>]*\s*\([^()]*\)|->)\s*\{/g
    let nm: RegExpExecArray | null
    while ((nm = nestedRe.exec(block)) !== null) {
      const o = nm.index + nm[0].length - 1
      const c = matchClose(block, o)
      if (c < 0) break
      block = block.slice(0, o) + ' '.repeat(c - o + 1) + block.slice(c + 1)
    }
    const jump = /\b(return|throw)\b/.exec(block)
    if (jump) {
      push(
        'CWE-584',
        open + 1 + jump.index,
        'jump_in_finally',
        `\`${jump[1]}\` inside a finally block discards in-flight exceptions and results`,
        'Move the jump out of finally; let the finally block only release resources'
      )
    }
  }

  // ---- CWE-586: explicit finalize() call --------------------------------------
  const finRe = /(?:\b([A-Za-z_]\w*)\s*)?\.\s*finalize\s*\(\s*\)/g
  while ((m = finRe.exec(b)) !== null) {
    if (m[1] === 'super') {
      const me = javaMethodAtIndex(model, m.index)
      if (me?.name === 'finalize') continue // idiomatic super.finalize() chaining
    }
    push(
      'CWE-586',
      m.index,
      'explicit_finalize_call',
      'finalize() must not be called explicitly; the garbage collector owns it',
      'Use try-with-resources / an explicit close() method for cleanup'
    )
  }

  // ---- CWE-597: == / != on Strings -----------------------------------------------
  const cmpRe = /(==|!=)/g
  while ((m = cmpRe.exec(b)) !== null) {
    const opAt = m.index
    if (b[opAt - 1] === '=' || b[opAt - 1] === '!' || b[opAt + 2] === '=')
      continue
    const left = code.slice(0, opAt).trimEnd()
    const right = code.slice(opAt + 2).trimStart()
    const lLit = /"(?:[^"\\]|\\.)*"$/.test(left)
    const rLit = /^"(?:[^"\\]|\\.)*"/.test(right)
    const lId = /([A-Za-z_]\w*)$/.exec(left)?.[1]
    const rId = /^([A-Za-z_]\w*)\b(?!\s*[.(\[])/.exec(right)?.[1]
    let wrong = false
    if (lLit || rLit) {
      // A String literal on either side: reference comparison, whatever the other type is
      // (except when the other side is `null`, which is a literal of a different kind).
      wrong = true
    } else if (lId && rId) {
      const me = javaMethodAtIndex(model, opAt)
      const scope = me ? code.slice(Math.max(0, me.open - 300), me.close) : code
      wrong = DECL_STRING(lId).test(scope) && DECL_STRING(rId).test(scope)
    }
    if (wrong) {
      push(
        'CWE-597',
        opAt,
        'string_reference_comparison',
        'Strings compared with == / != compare references, not contents',
        'Use .equals() (or Objects.equals) to compare String values'
      )
    }
  }

  return out
}
