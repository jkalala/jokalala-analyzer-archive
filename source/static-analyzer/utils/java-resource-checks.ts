/**
 * Java return-value and resource-lifecycle checks (CWE-252 / CWE-404).
 *
 * Structural and type-based: the receiver's *declared type* decides whether a
 * discarded call result matters or a resource must be released — no method or
 * class naming conventions are consulted.
 *
 *   CWE-252  the result of a call whose return value carries the outcome
 *            (`InputStream.read(..)` count / -1, `File.delete()` success flag,
 *            `Lock.tryLock()`, ...) is discarded.
 *   CWE-772  a closeable resource is allocated in the method and never
 *            released at all (no close() on any path, not in a try-with-
 *            resources, and its ownership never leaves the method).
 *   CWE-404  a closeable resource is released only on the happy path — its
 *            `close()` is not in a `finally` block (and it is not opened in a
 *            try-with-resources) — or a `Lock` is released with `unlock()`
 *            outside a `finally` while code that can throw runs in between.
 *
 * These are reliability findings: callers run them only under
 * `includeQualityChecks` and must not report them at security severity.
 */

import {
  buildJavaFlowModel,
  matchBrace,
  type JavaFlowModel,
} from './java-value-flow'

export interface JavaResourceFinding {
  cweId: 'CWE-252' | 'CWE-404' | 'CWE-772'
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
const colAt = (code: string, index: number): number => {
  let col = 1
  for (let i = index - 1; i >= 0 && code[i] !== '\n'; i--) col++
  return col
}

// ---------------------------------------------------------------------------
// Type tables
// ---------------------------------------------------------------------------

const INPUT_TYPES = new Set([
  'InputStream',
  'FileInputStream',
  'BufferedInputStream',
  'DataInputStream',
  'ObjectInputStream',
  'ByteArrayInputStream',
  'PushbackInputStream',
  'Reader',
  'FileReader',
  'BufferedReader',
  'InputStreamReader',
  'StringReader',
  'CharArrayReader',
  'LineNumberReader',
])
/** Methods of input types whose return value is the read/skip count. */
const INPUT_RESULT_METHODS = new Set(['read', 'skip', 'skipBytes'])

const FILE_TYPES = new Set(['File'])
const FILE_RESULT_METHODS = new Set([
  'delete',
  'mkdir',
  'mkdirs',
  'createNewFile',
  'renameTo',
  'setReadOnly',
  'setReadable',
  'setWritable',
  'setExecutable',
  'setLastModified',
])

const LOCK_TYPES = new Set(['Lock', 'ReentrantLock', 'ReadLock', 'WriteLock'])
const SEMAPHORE_TYPES = new Set(['Semaphore'])

/** Types that must be released with close(). */
const CLOSEABLE_TYPES = new Set([
  'FileReader',
  'FileWriter',
  'FileInputStream',
  'FileOutputStream',
  'InputStreamReader',
  'OutputStreamWriter',
  'BufferedReader',
  'BufferedWriter',
  'BufferedInputStream',
  'BufferedOutputStream',
  'DataInputStream',
  'DataOutputStream',
  'ObjectInputStream',
  'ObjectOutputStream',
  'PrintWriter',
  'RandomAccessFile',
  'ZipFile',
  'JarFile',
  'Scanner',
  'Socket',
  'ServerSocket',
  'Connection',
  'Statement',
  'PreparedStatement',
  'CallableStatement',
  'ResultSet',
  'InputStream',
  'OutputStream',
  'Reader',
  'Writer',
])
/** Wrapper constructors: the wrapper owns (and closes) its argument. */
const OWNING_WRAPPERS = new Set([
  'BufferedReader',
  'BufferedWriter',
  'BufferedInputStream',
  'BufferedOutputStream',
  'DataInputStream',
  'DataOutputStream',
  'ObjectInputStream',
  'ObjectOutputStream',
  'InputStreamReader',
  'OutputStreamWriter',
  'PrintWriter',
])

interface Region {
  open: number
  close: number
}

/** `finally { ... }` block ranges in the blanked source. */
function finallyRegions(blank: string): Region[] {
  const out: Region[] = []
  const re = /\bfinally\s*\{/g
  let m: RegExpExecArray | null
  while ((m = re.exec(blank)) !== null) {
    const open = m.index + m[0].length - 1
    const close = matchBrace(blank, open)
    if (close > 0) out.push({ open, close })
  }
  return out
}
const inAny = (rs: Region[], idx: number): boolean =>
  rs.some(r => idx > r.open && idx < r.close)

/** Declarations `Type name` visible in the method (flow-insensitive). */
function declaredTypes(
  blank: string,
  from: number,
  to: number
): Map<string, string> {
  const out = new Map<string, string>()
  const body = blank.slice(from, to)
  const re =
    /(?<![\w.$])(?:final\s+)?([A-Za-z_]\w*)(?:<[^;=()]*>)?(?:\s*\[\s*\])*\s+([A-Za-z_]\w*)\s*(?=[=;,:)])/g
  let m: RegExpExecArray | null
  while ((m = re.exec(body)) !== null) {
    const type = m[1]!
    if (
      /^(?:return|throw|new|else|case|package|import|instanceof)$/.test(type)
    ) {
      continue
    }
    out.set(m[2]!, type)
  }
  return out
}

/**
 * Declared types of the method's parameters (`void f(File x, int n)`), read
 * from the signature just before the body's opening brace. The local
 * declaration scan does not see them, so `x.delete()` on a parameter would
 * otherwise be invisible.
 */
function paramTypes(blank: string, open: number): Map<string, string> {
  const out = new Map<string, string>()
  const head = blank.slice(Math.max(0, open - 800), open)
  const tail = /\)\s*(?:throws\s+[\w.,\s]+)?\s*$/.exec(head)
  if (!tail) return out
  const closeIdx = tail.index
  let depth = 0
  let openIdx = -1
  for (let k = closeIdx; k >= 0; k--) {
    if (head[k] === ')') depth++
    else if (head[k] === '(') {
      depth--
      if (depth === 0) {
        openIdx = k
        break
      }
    }
  }
  if (openIdx < 0) return out
  const list = head.slice(openIdx + 1, closeIdx)
  const parts: string[] = []
  let angle = 0
  let start = 0
  for (let k = 0; k < list.length; k++) {
    if (list[k] === '<') angle++
    else if (list[k] === '>') angle = Math.max(0, angle - 1)
    else if (list[k] === ',' && angle === 0) {
      parts.push(list.slice(start, k))
      start = k + 1
    }
  }
  parts.push(list.slice(start))
  for (const part of parts) {
    const m =
      /(?:final\s+)?([A-Za-z_]\w*)(?:\s*<[\s\S]*>)?(?:\s*\[\s*\])*\s+([A-Za-z_]\w*)\s*$/.exec(
        part.trim()
      )
    if (m) out.set(m[2]!, m[1]!)
  }
  return out
}

// ---------------------------------------------------------------------------
// CWE-252
// ---------------------------------------------------------------------------

function uncheckedReturns(
  model: JavaFlowModel,
  out: JavaResourceFinding[]
): void {
  const { blank, code } = model
  for (const me of model.methods) {
    // Locals shadow parameters of the same name; fields are not covered.
    const types = new Map([
      ...paramTypes(blank, me.open),
      ...declaredTypes(blank, me.open, me.close),
    ])
    const callRe = /(?<![\w.$)\]])([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(/g
    const body = blank.slice(me.open, me.close)
    let m: RegExpExecArray | null
    while ((m = callRe.exec(body)) !== null) {
      const recv = m[1]!
      const method = m[2]!
      const type = types.get(recv)
      if (!type) continue
      const relevant =
        (INPUT_TYPES.has(type) && INPUT_RESULT_METHODS.has(method)) ||
        (FILE_TYPES.has(type) && FILE_RESULT_METHODS.has(method)) ||
        (LOCK_TYPES.has(type) && method === 'tryLock') ||
        (SEMAPHORE_TYPES.has(type) && method === 'tryAcquire')
      if (!relevant) continue
      // The call must be a whole expression statement: preceded by `;`, `{`,
      // `}` or `)` (after an `if (..)` head) and followed — after its argument
      // list — by `;`.
      const start = me.open + m.index
      const before = blank.slice(0, start).trimEnd()
      const prev = before[before.length - 1]
      if (prev !== ';' && prev !== '{' && prev !== '}') continue
      const openParen = start + m[0].length - 1
      let d = 0
      let end = -1
      for (let i = openParen; i < me.close; i++) {
        if (blank[i] === '(') d++
        else if (blank[i] === ')') {
          d--
          if (d === 0) {
            end = i
            break
          }
        }
      }
      if (end < 0) continue
      const after = blank.slice(end + 1).match(/^\s*(.)/)
      if (!after || after[1] !== ';') continue
      out.push({
        cweId: 'CWE-252',
        line: lineAt(code, start),
        column: colAt(code, start),
        type: 'Unchecked Return Value',
        description: `The result of ${recv}.${method}(...) is ignored; it reports ${
          INPUT_RESULT_METHODS.has(method)
            ? 'how much was read (or end of stream)'
            : 'whether the operation succeeded'
        }.`,
        recommendation:
          'Use the returned value: check it for failure / end-of-stream and handle the unsuccessful outcome.',
      })
    }
  }
}

// ---------------------------------------------------------------------------
// CWE-404
// ---------------------------------------------------------------------------

function resourceShutdown(
  model: JavaFlowModel,
  out: JavaResourceFinding[]
): void {
  const { blank, code } = model
  const fins = finallyRegions(blank)
  for (const me of model.methods) {
    const body = blank.slice(me.open, me.close)
    const types = declaredTypes(blank, me.open, me.close)

    // --- closeable resources --------------------------------------------
    for (const [name, type] of types) {
      if (!CLOSEABLE_TYPES.has(type)) continue
      // Opened in a try-with-resources header: closed automatically.
      if (new RegExp(`try\\s*\\([^)]*\\b${name}\\b\\s*=[^)]*\\)`).test(body)) {
        continue
      }
      // It must actually be opened here (assigned from `new`/a call), and not
      // escape (returned, stored in a field, passed on) — otherwise somebody
      // else owns the shutdown.
      const openedMatch = new RegExp(
        `(?<![\\w.$])${name}\\s*=\\s*(?:new\\s+[A-Za-z_][\\w.]*\\s*\\(|[A-Za-z_][\\w.]*\\s*\\()`
      ).exec(body)
      if (!openedMatch) continue
      // Ownership: an owning wrapper (`new BufferedReader(name)`) closes it
      // for us; returning it, storing it elsewhere or handing it to any other
      // constructor moves the duty to someone else.
      if (ownedByWrapper(body, name)) continue
      const escapes =
        // Returned to the caller only when the WHOLE returned expression is the
        // variable. `return in.read();` returns a value read from it, so the
        // method still owns (and leaks) the stream.
        new RegExp(`\\breturn\\s+\\(?\\s*${name}\\s*\\)?\\s*;`).test(body) ||
        new RegExp(`(?<![\\w.$])[A-Za-z_][\\w.]*\\s*=\\s*${name}\\s*;`).test(
          body
        ) ||
        new RegExp(`\\bnew\\s+[A-Za-z_][\\w.]*\\s*\\([^;]*\\b${name}\\b`).test(
          body
        )
      if (escapes) continue
      const closes: number[] = []
      const closeRe = new RegExp(
        `(?<![\\w.$])${name}\\s*\\.\\s*close\\s*\\(`,
        'g'
      )
      let m: RegExpExecArray | null
      while ((m = closeRe.exec(body)) !== null) closes.push(me.open + m.index)
      if (!closes.length) {
        // Never closed at all: a leak (CWE-772), not an improper shutdown (404).
        if (neverReleased(body, name, type, openedMatch.index)) {
          const at = me.open + openedMatch.index
          out.push({
            cweId: 'CWE-772',
            line: lineAt(code, at),
            column: colAt(code, at),
            type: 'Missing Release of Resource',
            description: `'${name}' (${type}) is opened here and never closed; every call leaks the handle until the garbage collector (or process exit) reclaims it.`,
            recommendation:
              'Open it with try-with-resources, or close it in a finally block.',
          })
        }
        continue
      }
      if (closes.some(i => inAny(fins, i))) continue
      const at = closes[0]!
      out.push({
        cweId: 'CWE-404',
        line: lineAt(code, at),
        column: colAt(code, at),
        type: 'Improper Resource Shutdown',
        description: `'${name}' (${type}) is closed only on the normal path; an exception before this point leaves it open.`,
        recommendation:
          'Close the resource in a finally block, or open it with try-with-resources.',
      })
    }

    // --- locks ----------------------------------------------------------
    for (const [name, type] of types) {
      if (!LOCK_TYPES.has(type)) continue
      reportLock(model, fins, me.open, me.close, name, out)
    }
  }
  // Lock fields (declared at class level, used in methods).
  const fieldRe =
    /(?<![\w.$])(?:final\s+)?(?:Reentrant\w*Lock|Lock)\s+([A-Za-z_]\w*)\s*(?==|;)/g
  const seen = new Set<string>()
  let fm: RegExpExecArray | null
  while ((fm = fieldRe.exec(blank)) !== null) {
    const name = fm[1]!
    if (seen.has(name)) continue
    seen.add(name)
    for (const me of model.methods) {
      reportLock(model, fins, me.open, me.close, name, out, true)
    }
  }
}

/** Allocation forms that make this method the resource's owner. */
const OWNING_FACTORY_RE =
  /(?:\bnew\s+[A-Za-z_][\w.]*\s*\(|\bDriverManager\s*\.\s*getConnection\s*\(|\b(?!DataSourceUtils\b)[A-Za-z_]\w*\s*\.\s*(?:getConnection|createStatement|prepareStatement|prepareCall|executeQuery)\s*\(|\bFiles\s*\.\s*new(?:InputStream|OutputStream|BufferedReader|BufferedWriter)\s*\()/

/**
 * CWE-772: is the resource `name`, allocated at `allocIndex` in `body`, owned
 * by this method and never released? Deliberately conservative: anything that
 * could move the shutdown duty elsewhere means "not reported".
 *
 *  - only allocations that make this method the owner (`new T(..)`,
 *    `DriverManager.getConnection`, `conn.createStatement()`, ...); a stream
 *    obtained from a container call (`request.getReader()`,
 *    `response.getWriter()`) is the container's to close;
 *  - `new Scanner(System.in)` and friends wrap a process stream, not a leak;
 *  - the variable passed to ANY call (it may close it, or take ownership);
 *  - JDBC statements / result sets in a method that closes something else
 *    (closing the connection closes them).
 */
function neverReleased(
  body: string,
  name: string,
  type: string,
  allocIndex: number
): boolean {
  const stmtEnd = body.indexOf(';', allocIndex)
  const alloc = body.slice(allocIndex, stmtEnd === -1 ? undefined : stmtEnd)
  if (!OWNING_FACTORY_RE.test(alloc)) return false
  if (/\bSystem\s*\.\s*(?:in|out|err)\b/.test(alloc)) return false

  const passed = new RegExp(String.raw`[(,]\s*${name}\s*[,)]`, 'g')
  for (let p = passed.exec(body); p; p = passed.exec(body)) {
    // The allocation's own text is not a hand-off.
    if (p.index >= allocIndex && p.index <= allocIndex + alloc.length) continue
    return false
  }
  if (
    /^(?:Statement|PreparedStatement|CallableStatement|ResultSet)$/.test(
      type
    ) &&
    /\.\s*close\s*\(/.test(body)
  ) {
    return false
  }
  return true
}

/** True when `name` is handed to a constructor of an owning wrapper. */
function ownedByWrapper(body: string, name: string): boolean {
  const re = new RegExp(
    `\\bnew\\s+([A-Za-z_]\\w*)\\s*\\([^;]*\\b${name}\\b`,
    'g'
  )
  let m: RegExpExecArray | null
  while ((m = re.exec(body)) !== null) {
    if (OWNING_WRAPPERS.has(m[1]!)) return true
  }
  return false
}

function reportLock(
  model: JavaFlowModel,
  fins: Region[],
  from: number,
  to: number,
  name: string,
  out: JavaResourceFinding[],
  isField = false
): void {
  const { blank, code } = model
  const body = blank.slice(from, to)
  const lockRe = new RegExp(`(?<![\\w.$])${name}\\s*\\.\\s*lock\\s*\\(`, 'g')
  const unlockRe = new RegExp(
    `(?<![\\w.$])${name}\\s*\\.\\s*unlock\\s*\\(`,
    'g'
  )
  const lm = lockRe.exec(body)
  if (!lm) return
  const unlocks: number[] = []
  let um: RegExpExecArray | null
  while ((um = unlockRe.exec(body)) !== null) unlocks.push(from + um.index)
  if (!unlocks.length) return
  if (unlocks.some(i => inAny(fins, i))) return
  // Anything that can throw between lock() and the first unlock()? A call to
  // something other than the lock itself is enough.
  const span = blank.slice(from + lm.index + lm[0].length, unlocks[0]!)
  const risky = /[A-Za-z_]\w*\s*\(/.test(
    span.replace(new RegExp(`${name}\\s*\\.\\s*\\w+\\s*\\(`, 'g'), '')
  )
  if (!risky) return
  const at = unlocks[0]!
  void isField
  out.push({
    cweId: 'CWE-404',
    line: lineAt(code, at),
    column: colAt(code, at),
    type: 'Improper Resource Shutdown',
    description: `Lock '${name}' is released outside a finally block; if the code between lock() and unlock() throws, the lock is never released.`,
    recommendation:
      'Call lock() immediately before a try block and release the lock in its finally block.',
  })
}

/** Cheap file-level gate: does anything here allocate a closeable resource? */
const ALLOCATES_CLOSEABLE_RE =
  /\bnew\s+(?:File(?:Input|Output)Stream|FileReader|FileWriter|RandomAccessFile|ZipFile|JarFile|Scanner|Socket|ServerSocket|PrintWriter|(?:Buffered|Data|Object)(?:Input|Output)Stream|Buffered(?:Reader|Writer)|InputStreamReader|OutputStreamWriter)\b|\.\s*(?:getConnection|createStatement|prepareStatement|prepareCall|executeQuery)\s*\(|\bFiles\s*\.\s*new\w+\s*\(/

export function findJavaResourceIssues(code: string): JavaResourceFinding[] {
  if (code.length > 400_000) return []
  if (
    !/\.\s*(?:read|skip|skipBytes|delete|mkdirs?|createNewFile|renameTo|tryLock|tryAcquire|close|unlock)\s*\(/.test(
      code
    ) &&
    !ALLOCATES_CLOSEABLE_RE.test(code)
  ) {
    return []
  }
  const model = buildJavaFlowModel(code)
  const out: JavaResourceFinding[] = []
  try {
    uncheckedReturns(model, out)
    resourceShutdown(model, out)
  } catch {
    // best-effort
  }
  // De-duplicate (a lock field is visited once per method).
  const seen = new Set<string>()
  return out.filter(f => {
    const k = `${f.cweId}:${f.line}:${f.column}`
    if (seen.has(k)) return false
    seen.add(k)
    return true
  })
}
