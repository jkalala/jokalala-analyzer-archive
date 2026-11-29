/**
 * Two-pass cross-file index for multi-file Java (Spring) scans.
 *
 * Pass 1 (`buildJavaSummaryIndex`) parses every file once and records the
 * structure the resolver needs but a single method body cannot provide:
 *
 *   - classes / interfaces and their `extends` / `implements` links;
 *   - field types, including generic ones (`private final Repo<User> repo`),
 *     and Spring's `@Autowired` / constructor-injected collaborators;
 *   - every method with a body: parameters (names and types), return type, and
 *     its source span.
 *
 * Pass 2 resolves a call site (`userService.search(name)`) to the concrete
 * methods that may run, then reads that method's *summary*:
 *
 *   JavaMethodSummary {
 *     paramsToReturn        parameter indices whose value can reach the return
 *     constantReturn        every return expression is a constant
 *     nullableReturn        some return path yields null
 *     taintedParamsToSink   parameter indices that reach a sink (filled lazily
 *                           by the caller's sink prober and memoised here)
 *   }
 *
 * Summaries are computed on demand and cached on the index, so a repository
 * with hundreds of files only pays for the methods a scan actually reaches.
 *
 * An interface-typed collaborator resolves to every implementation in the
 * project, including Spring Data's `<Repo>Impl` / `<Fragment>Impl` convention.
 * Anything not found in the project (JDK, framework) resolves to nothing.
 */

import {
  buildJavaFlowModel,
  javaExprIsConstant,
  matchBrace,
  type JavaFlowModel,
} from './java-value-flow'

export type JavaClassKind = 'class' | 'interface' | 'enum' | 'record'

export interface JavaClassEntry {
  name: string
  kind: JavaClassKind
  path: string
  code: string
  model: JavaFlowModel
  /** Source span (indices of `{` and `}`) of the class body. */
  open: number
  close: number
  extendsTypes: string[]
  implementsTypes: string[]
  annotations: string[]
  /** field name -> simple type name (generics and arrays stripped). */
  fieldTypes: Map<string, string>
  methods: JavaMethodRef[]
}

export interface JavaMethodRef {
  cls: JavaClassEntry
  name: string
  params: string[]
  paramTypes: string[]
  returnType: string
  /** Index of the body's `{` / `}` in `cls.code`. */
  open: number
  close: number
}

export interface JavaMethodSummary {
  key: string
  paramsToReturn: number[]
  constantReturn: boolean
  nullableReturn: boolean
  /**
   * Parameter indices observed to reach a sink. Filled in as call sites are
   * resolved (a parameter nothing tainted was ever passed to is simply absent).
   */
  taintedParamsToSink?: number[]
}

export interface JavaSummaryIndex {
  readonly classes: ReadonlyMap<string, JavaClassEntry[]>
  classesAtPath(path: string): JavaClassEntry[]
  /** Concrete classes whose methods may run for a receiver of `typeName`. */
  resolveTargets(typeName: string): JavaClassEntry[]
  /** Methods named `name` visible on `cls` (own, then inherited), by arity. */
  findMethods(cls: JavaClassEntry, name: string, argc: number): JavaMethodRef[]
  /** Declared type of field `field` on `cls` or a superclass. */
  fieldType(cls: JavaClassEntry, field: string): string | null
  superClassOf(cls: JavaClassEntry): JavaClassEntry | null
  methodBody(ref: JavaMethodRef): string
  /** 1-based line of the method body's `{` in its file. */
  bodyStartLine(ref: JavaMethodRef): number
  summary(ref: JavaMethodRef): JavaMethodSummary
}

// ---------------------------------------------------------------------------
// Pass 1: structure
// ---------------------------------------------------------------------------

const simpleName = (t: string): string => {
  const base = t
    .replace(/<[\s\S]*$/, '')
    .replace(/\[\s*\]/g, '')
    .trim()
  return base.split('.').pop() ?? base
}

const splitTypes = (list: string | undefined): string[] =>
  (list ?? '')
    .replace(/<[^<>]*(?:<[^<>]*>[^<>]*)*>/g, '')
    .split(',')
    .map(s => simpleName(s.trim()))
    .filter(Boolean)

const KEYWORD_TYPES = new Set([
  'return',
  'new',
  'else',
  'throw',
  'case',
  'import',
  'package',
  'instanceof',
])

function parseClassHeaders(code: string, blank: string) {
  const out: Array<{
    name: string
    kind: JavaClassKind
    open: number
    close: number
    extendsTypes: string[]
    implementsTypes: string[]
    annotations: string[]
  }> = []
  const re =
    /((?:@[A-Za-z_][\w.]*(?:\([^)]*\))?\s*)*)(?:(?:public|protected|private|abstract|final|static|sealed|strictfp)\s+)*\b(class|interface|enum|record)\s+([A-Za-z_]\w*)\s*(?:<[^{]*?>)?\s*(?:\([^)]*\))?\s*(?:extends\s+([^{]*?))?\s*(?:implements\s+([^{]*?))?\s*(?:permits\s+[^{]*?)?\{/g
  for (let m = re.exec(blank); m; m = re.exec(blank)) {
    const open = m.index + m[0].length - 1
    const close = matchBrace(blank, open)
    if (close === -1) continue
    const annotations = [...(m[1] ?? '').matchAll(/@([A-Za-z_]\w*)/g)].map(
      a => a[1]!
    )
    out.push({
      name: m[3]!,
      kind: m[2] as JavaClassKind,
      open,
      close,
      extendsTypes: splitTypes(m[4]),
      implementsTypes: splitTypes(m[5]),
      annotations,
    })
  }
  void code
  return out
}

/** Field declarations at class level (method bodies masked out). */
function parseFieldTypes(
  blank: string,
  cls: { open: number; close: number },
  methodSpans: Array<{ open: number; close: number }>
): Map<string, string> {
  let masked = blank.slice(cls.open + 1, cls.close)
  for (const s of methodSpans) {
    const a = s.open - (cls.open + 1)
    const b = s.close - (cls.open + 1)
    if (b < 0 || a > masked.length) continue
    masked =
      masked.slice(0, Math.max(0, a)) +
      ' '.repeat(Math.max(0, b - a + 1)) +
      masked.slice(b + 1)
  }
  const out = new Map<string, string>()
  const re =
    /(?:^|(?<=[;{}\)]))\s*(?:@[A-Za-z_][\w.]*(?:\([^)]*\))?\s*)*(?:(?:private|protected|public|static|final|volatile|transient)\s+)*([A-Z][\w.]*)(?:\s*<[^;=(){}]*>)?(?:\s*\[\s*\])*\s+([A-Za-z_]\w*)\s*(?:=[^;]*)?;/g
  for (let m = re.exec(masked); m; m = re.exec(masked)) {
    const type = m[1]!
    if (KEYWORD_TYPES.has(type)) continue
    out.set(m[2]!, simpleName(type))
  }
  return out
}

/** `Type name, Type<A,B> other` -> [{type, name}] */
function parseParamList(text: string): Array<{ type: string; name: string }> {
  const parts: string[] = []
  let angle = 0
  let start = 0
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!
    if (c === '<') angle++
    else if (c === '>') angle = Math.max(0, angle - 1)
    else if (c === ',' && angle === 0) {
      parts.push(text.slice(start, i))
      start = i + 1
    }
  }
  parts.push(text.slice(start))
  const out: Array<{ type: string; name: string }> = []
  for (const part of parts) {
    const cleaned = part
      .replace(/@[A-Za-z_][\w.]*(?:\([^)]*\))?/g, ' ')
      .replace(/\bfinal\b/g, ' ')
      .trim()
    const m =
      /([A-Za-z_][\w.]*)(?:\s*<[\s\S]*>)?(?:\s*\[\s*\]|\s*\.\.\.)*\s+([A-Za-z_]\w*)$/.exec(
        cleaned
      )
    if (m) out.push({ type: simpleName(m[1]!), name: m[2]! })
  }
  return out
}

/**
 * Parameter list and return type of the method whose body starts at `open`,
 * read by scanning backwards from the brace (no regex over the whole header:
 * a stack of lazy quantifiers over whitespace-heavy text is quadratic or
 * worse).
 */
function readSignature(
  blank: string,
  open: number,
  name: string
): { params: Array<{ type: string; name: string }>; returnType: string } {
  let i = open - 1
  // Back over `throws A, B` to the closing paren of the parameter list.
  while (i >= 0 && blank[i] !== ')') {
    if (blank[i] === '{' || blank[i] === ';' || blank[i] === '}') {
      return { params: [], returnType: '' }
    }
    i--
  }
  if (i < 0) return { params: [], returnType: '' }
  const closeIdx = i
  let depth = 0
  let openIdx = -1
  for (let k = closeIdx; k >= 0; k--) {
    const c = blank[k]
    if (c === ')') depth++
    else if (c === '(') {
      depth--
      if (depth === 0) {
        openIdx = k
        break
      }
    }
  }
  if (openIdx < 0) return { params: [], returnType: '' }
  const params = parseParamList(blank.slice(openIdx + 1, closeIdx))

  // Name, then the return-type token before it.
  let j = openIdx - 1
  while (j >= 0 && /\s/.test(blank[j]!)) j--
  const nameEnd = j + 1
  while (j >= 0 && /[\w$]/.test(blank[j]!)) j--
  if (blank.slice(j + 1, nameEnd) !== name) return { params, returnType: '' }
  while (j >= 0 && /\s/.test(blank[j]!)) j--
  let typeEnd = j + 1
  if (blank[j] === '>') {
    let angle = 0
    while (j >= 0) {
      if (blank[j] === '>') angle++
      else if (blank[j] === '<') {
        angle--
        if (angle === 0) {
          j--
          break
        }
      }
      j--
    }
    typeEnd = j + 1
  }
  while (j >= 0 && /[\w.$\]\[]/.test(blank[j]!)) j--
  const returnType = simpleName(blank.slice(j + 1, typeEnd))
  return { params, returnType }
}

function methodRefs(
  entry: Omit<JavaClassEntry, 'methods'>,
  model: JavaFlowModel
): JavaMethodRef[] {
  const refs: JavaMethodRef[] = []
  for (const m of model.methods) {
    if (m.cls !== entry.name) continue
    if (m.open < entry.open || m.close > entry.close) continue
    const sig = readSignature(model.blank, m.open, m.name)
    refs.push({
      cls: entry as JavaClassEntry,
      name: m.name,
      params: sig.params.length ? sig.params.map(p => p.name) : m.params,
      paramTypes: sig.params.map(p => p.type),
      returnType: sig.returnType,
      open: m.open,
      close: m.close,
    })
  }
  return refs
}

const lineAt = (code: string, index: number): number => {
  let n = 1
  for (let i = 0; i < index && i < code.length; i++) if (code[i] === '\n') n++
  return n
}

// ---------------------------------------------------------------------------
// Summaries (lazy)
// ---------------------------------------------------------------------------

const NON_TEXT_RETURN =
  /^(?:void|int|long|short|byte|char|boolean|double|float|Integer|Long|Short|Byte|Character|Boolean|Double|Float|Void)$/

const NUMERIC_COERCION =
  /\b(?:Long|Integer|Short|Byte|Double|Float)\s*\.\s*(?:parse\w+|valueOf)\s*\(/

function wordIn(text: string, name: string): boolean {
  return new RegExp(String.raw`(?<![\w.$])${name}(?![\w$])`).test(text)
}

/** Parameter indices whose value can reach a returned expression. */
function computeParamsToReturn(body: string, ref: JavaMethodRef): number[] {
  if (NON_TEXT_RETURN.test(ref.returnType)) return []
  const returns = [...body.matchAll(/\breturn\s+([^;]+);/g)].map(m => m[1]!)
  if (returns.length === 0) return []
  const out: number[] = []
  for (let i = 0; i < ref.params.length; i++) {
    const tainted = new Set([ref.params[i]!])
    // Local data flow, flow-insensitive: `x = <expr mentioning a tainted name>`.
    for (let pass = 0; pass < 4; pass++) {
      let grew = false
      const asg =
        /(?<![\w.$])(?:[A-Za-z_][\w.<>,\[\]]*\s+)?([A-Za-z_]\w*)\s*(?:\+|-)?=(?!=)\s*([^;]+);/g
      for (let m = asg.exec(body); m; m = asg.exec(body)) {
        const rhs = m[2]!
        if (tainted.has(m[1]!)) continue
        if (NUMERIC_COERCION.test(rhs)) continue
        if ([...tainted].some(t => wordIn(rhs, t))) {
          tainted.add(m[1]!)
          grew = true
        }
      }
      if (!grew) break
    }
    const reaches = returns.some(
      r => !NUMERIC_COERCION.test(r) && [...tainted].some(t => wordIn(r, t))
    )
    if (reaches) out.push(i)
  }
  return out
}

function computeNullableReturn(body: string): boolean {
  return [...body.matchAll(/\breturn\s+([^;]+);/g)].some(m =>
    /^null$|\?\s*null\b|:\s*null\s*$/.test(m[1]!.trim())
  )
}

function computeConstantReturn(
  entry: JavaClassEntry,
  ref: JavaMethodRef,
  body: string
): boolean {
  const returns = [...body.matchAll(/\breturn\s+([^;]+);/g)].map(m =>
    m[1]!.trim()
  )
  if (returns.length === 0) return false
  try {
    return returns.every(r => javaExprIsConstant(entry.model, ref.open + 1, r))
  } catch {
    return false
  }
}

// ---------------------------------------------------------------------------
// Index
// ---------------------------------------------------------------------------

export function buildJavaSummaryIndex(
  fileMap: ReadonlyMap<string, string>
): JavaSummaryIndex {
  const classes = new Map<string, JavaClassEntry[]>()
  const byPath = new Map<string, JavaClassEntry[]>()

  for (const [path, code] of fileMap) {
    if (
      !/\.java$/i.test(path) &&
      !/\b(?:class|interface|enum|record)\b/.test(code)
    ) {
      continue
    }
    if (code.length > 600_000) continue
    let model: JavaFlowModel
    try {
      model = buildJavaFlowModel(code)
    } catch {
      continue
    }
    const headers = parseClassHeaders(code, model.blank)
    for (const h of headers) {
      const methodSpans = model.methods
        .filter(m => m.cls === h.name && m.open > h.open && m.close < h.close)
        .map(m => ({ open: m.open, close: m.close }))
      const base: Omit<JavaClassEntry, 'methods'> = {
        name: h.name,
        kind: h.kind,
        path,
        code,
        model,
        open: h.open,
        close: h.close,
        extendsTypes: h.extendsTypes,
        implementsTypes: h.implementsTypes,
        annotations: h.annotations,
        fieldTypes: parseFieldTypes(model.blank, h, methodSpans),
      }
      const entry = base as JavaClassEntry
      entry.methods = methodRefs(base, model)
      const list = classes.get(h.name) ?? []
      list.push(entry)
      classes.set(h.name, list)
      const pl = byPath.get(path) ?? []
      pl.push(entry)
      byPath.set(path, pl)
    }
  }

  // child -> ancestors, for implementer lookup
  const parentsOf = (e: JavaClassEntry): string[] => [
    ...e.extendsTypes,
    ...e.implementsTypes,
  ]
  const ancestorsOf = (e: JavaClassEntry): Set<string> => {
    const seen = new Set<string>()
    const walk = (names: string[]) => {
      for (const n of names) {
        if (seen.has(n)) continue
        seen.add(n)
        for (const p of classes.get(n) ?? []) walk(parentsOf(p))
      }
    }
    walk(parentsOf(e))
    return seen
  }
  const ancestorCache = new Map<JavaClassEntry, Set<string>>()
  const ancestors = (e: JavaClassEntry) => {
    let a = ancestorCache.get(e)
    if (!a) {
      a = ancestorsOf(e)
      ancestorCache.set(e, a)
    }
    return a
  }
  const isConcrete = (e: JavaClassEntry) =>
    e.kind === 'class' || e.kind === 'enum' || e.kind === 'record'
      ? !/\babstract\b/.test(e.code.slice(Math.max(0, e.open - 200), e.open))
      : false

  const summaries = new Map<string, JavaMethodSummary>()
  const keyOf = (ref: JavaMethodRef) =>
    `${ref.cls.path}#${ref.cls.name}.${ref.name}/${ref.params.length}@${ref.open}`

  const index: JavaSummaryIndex = {
    classes,
    classesAtPath: p => byPath.get(p) ?? [],

    resolveTargets(typeName) {
      const name = simpleName(typeName)
      const own = classes.get(name) ?? []
      if (own.length === 0) return []
      // The type and every type it inherits from: Spring Data fragments hang
      // off a super-interface (`Repo extends RepoCustom`), implemented
      // elsewhere.
      const related = new Set<string>([name])
      for (const e of own) for (const a of ancestors(e)) related.add(a)

      const targets: JavaClassEntry[] = []
      const add = (e: JavaClassEntry) => {
        if (!targets.includes(e)) targets.push(e)
      }
      for (const e of own) if (isConcrete(e)) add(e)
      for (const list of classes.values()) {
        for (const e of list) {
          if (!isConcrete(e)) continue
          const anc = ancestors(e)
          if ([...related].some(r => anc.has(r))) add(e)
        }
      }
      // Spring Data convention: <Interface>Impl next to the interface.
      for (const r of related) {
        for (const e of classes.get(`${r}Impl`) ?? []) if (isConcrete(e)) add(e)
      }
      return targets
    },

    findMethods(cls, name, argc) {
      const chain: JavaClassEntry[] = []
      let cur: JavaClassEntry | null = cls
      const seen = new Set<JavaClassEntry>()
      while (cur && !seen.has(cur)) {
        seen.add(cur)
        chain.push(cur)
        cur = index.superClassOf(cur)
      }
      const all = chain.flatMap(c => c.methods.filter(m => m.name === name))
      const exact = all.filter(m => m.params.length === argc)
      return exact.length > 0 ? exact : all
    },

    fieldType(cls, field) {
      let cur: JavaClassEntry | null = cls
      const seen = new Set<JavaClassEntry>()
      while (cur && !seen.has(cur)) {
        seen.add(cur)
        const t = cur.fieldTypes.get(field)
        if (t) return t
        cur = index.superClassOf(cur)
      }
      return null
    },

    superClassOf(cls) {
      for (const t of cls.extendsTypes) {
        const cands = classes.get(t)
        if (cands && cands.length > 0) return cands[0]!
      }
      return null
    },

    methodBody: ref => ref.cls.code.slice(ref.open, ref.close + 1),
    bodyStartLine: ref => lineAt(ref.cls.code, ref.open),

    summary(ref) {
      const key = keyOf(ref)
      let s = summaries.get(key)
      if (s) return s
      const body = index.methodBody(ref)
      s = {
        key,
        paramsToReturn: computeParamsToReturn(body, ref),
        constantReturn: computeConstantReturn(ref.cls, ref, body),
        nullableReturn: computeNullableReturn(body),
      }
      summaries.set(key, s)
      return s
    },
  }
  return index
}

const indexCache = new WeakMap<object, JavaSummaryIndex>()

/** One index per file map (per scan): the map object is the cache key. */
export function getJavaSummaryIndex(
  fileMap: ReadonlyMap<string, string>
): JavaSummaryIndex {
  let idx = indexCache.get(fileMap)
  if (!idx) {
    idx = buildJavaSummaryIndex(fileMap)
    indexCache.set(fileMap, idx)
  }
  return idx
}
