/**
 * Type-aware false-positive suppressions for TypeScript (.ts / .tsx).
 * Post-match filter: uses TypeChecker to drop sinks whose argument type is proven safe.
 *
 * Supports:
 * - String literals / literal unions (incl. control-flow narrowing via getTypeAtLocation)
 * - TrustedHTML / branded sanitizer types
 * - SQL template interpolations where every ${expr} is literal, number, or branded-safe
 */

import * as ts from 'typescript'
import {
  getCheckerForFile,
  isTypeScriptPath,
  type TypeProgramHandle,
} from './ts-type-program'

export type TypeAwareReason =
  | 'type_aware:string_literal'
  | 'type_aware:literal_union'
  | 'type_aware:primitive_non_string'
  | 'type_aware:trusted_html'
  | 'type_aware:trusted_sql'
  | 'type_aware:const_url'
  | 'type_aware:safe_template'
  | 'type_aware:generator_yield'

export interface TypeAwareDecision {
  suppress: boolean
  reason?: TypeAwareReason
  confidence: number
}

export interface TypeAwareOpts {
  code: string
  filePath?: string
  line: number
  column?: number
  cweId?: string
  type?: string
  matchedText?: string
  language?: string
}

const TRUSTED_HTML_NAMES =
  /^(?:TrustedHTML|SafeHtml|SanitizedHtml|SafeString|DOMPurify\.TrustedHTML)$/i

const TRUSTED_SQL_NAMES =
  /^(?:SanitizedSqlParam|SafeSql|TrustedSql|SafeQuery|SanitizedSql|SafeString)$/i

function family(opts: TypeAwareOpts): 'xss' | 'eval' | 'sql' | 'url' | 'other' {
  const cwe = (opts.cweId || '').toUpperCase()
  const type = (opts.type || '').toLowerCase()
  const matched = (opts.matchedText || '').toLowerCase()

  if (
    cwe.includes('79') ||
    type.includes('xss') ||
    /innerhtml|dangerouslysetinnerhtml/.test(type + matched)
  ) {
    return 'xss'
  }
  if (
    cwe.includes('95') ||
    cwe.includes('94') ||
    type.includes('eval') ||
    type.includes('code.?injection') ||
    /\beval\s*\(|new\s+function\b/.test(matched)
  ) {
    return 'eval'
  }
  if (
    cwe.includes('89') ||
    type.includes('sql') ||
    /\.(?:query|execute|raw)\s*\(/.test(matched)
  ) {
    return 'sql'
  }
  if (
    cwe.includes('918') ||
    cwe.includes('601') ||
    type.includes('ssrf') ||
    type.includes('redirect') ||
    type.includes('open redirect')
  ) {
    return 'url'
  }
  return 'other'
}

function isStringLiteralType(type: ts.Type): boolean {
  if (type.flags & ts.TypeFlags.StringLiteral) return true
  if (
    type.isLiteral?.() &&
    typeof (type as ts.LiteralType).value === 'string'
  ) {
    return true
  }
  return false
}

function isLiteralStringUnion(type: ts.Type): boolean {
  if (!type.isUnion()) return isStringLiteralType(type)
  return (
    type.types.every(
      t =>
        isStringLiteralType(t) ||
        !!(t.flags & ts.TypeFlags.Undefined) ||
        !!(t.flags & ts.TypeFlags.Null)
    ) && type.types.some(t => isStringLiteralType(t))
  )
}

function isPrimitiveNonString(type: ts.Type, checker: ts.TypeChecker): boolean {
  if (type.flags & (ts.TypeFlags.Number | ts.TypeFlags.NumberLiteral))
    return true
  if (type.flags & (ts.TypeFlags.Boolean | ts.TypeFlags.BooleanLiteral))
    return true
  if (type.flags & (ts.TypeFlags.BigInt | ts.TypeFlags.BigIntLiteral))
    return true
  if (type.flags & ts.TypeFlags.EnumLike) return true
  if (type.isUnion()) {
    return type.types.every(
      t =>
        isPrimitiveNonString(t, checker) ||
        !!(t.flags & ts.TypeFlags.Undefined) ||
        !!(t.flags & ts.TypeFlags.Null)
    )
  }
  const s = checker.typeToString(type)
  return s === 'number' || s === 'boolean' || s === 'bigint'
}

function typeName(type: ts.Type, checker: ts.TypeChecker): string {
  const sym = type.aliasSymbol || type.getSymbol()
  return sym?.getName() || checker.typeToString(type)
}

function isTrustedHtmlType(type: ts.Type, checker: ts.TypeChecker): boolean {
  const name = typeName(type, checker)
  if (TRUSTED_HTML_NAMES.test(name)) return true
  if (/TrustedHTML/i.test(checker.typeToString(type))) return true
  return false
}

/** Nominal / Opaque SQL sanitizer brands (incl. string & { __brand: 'SanitizedSqlParam' }). */
function isTrustedSqlType(type: ts.Type, checker: ts.TypeChecker): boolean {
  const name = typeName(type, checker)
  if (TRUSTED_SQL_NAMES.test(name)) return true
  const rendered = checker.typeToString(type)
  if (TRUSTED_SQL_NAMES.test(rendered)) return true
  if (
    /__brand\s*:\s*['"](?:SanitizedSqlParam|SafeSql|TrustedSql|SafeQuery|SanitizedSql)['"]/i.test(
      rendered
    )
  ) {
    return true
  }
  if (type.isIntersection?.()) {
    return type.types.some(t => isTrustedSqlType(t, checker))
  }
  return false
}

function looksLikeConstUrl(type: ts.Type): boolean {
  if (!isStringLiteralType(type) && !isLiteralStringUnion(type)) return false
  if (type.isUnion()) {
    return type.types
      .filter(t => isStringLiteralType(t))
      .every(t => {
        const v = String((t as ts.LiteralType).value ?? '')
        return /^(https?:)?\/\//i.test(v) || v.startsWith('/') || v === '#'
      })
  }
  const v = String((type as ts.LiteralType).value ?? '')
  return /^(https?:)?\/\//i.test(v) || v.startsWith('/') || v === '#'
}

function isWideString(type: ts.Type): boolean {
  return (
    !!(type.flags & ts.TypeFlags.String) &&
    !(type.flags & ts.TypeFlags.StringLiteral)
  )
}

function findBindingDeclaration(
  sourceFile: ts.SourceFile,
  name: string,
  from: ts.Node
): ts.VariableDeclaration | undefined {
  let best: ts.VariableDeclaration | undefined
  let bestPos = -1
  const fromPos = from.getStart(sourceFile)
  const visit = (node: ts.Node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name)) {
      if (node.name.text === name && node.getStart(sourceFile) < fromPos) {
        const pos = node.getStart(sourceFile)
        if (pos > bestPos) {
          bestPos = pos
          best = node
        }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sourceFile)
  return best
}

function unwrapAwait(expr: ts.Expression): ts.Expression {
  return ts.isAwaitExpression(expr) ? expr.expression : expr
}

/** `await gen.next()` / `gen.next()` → gen identifier + true */
function matchGenNextCall(
  expr: ts.Expression
): { genName: string } | undefined {
  const call = unwrapAwait(expr)
  if (!ts.isCallExpression(call)) return undefined
  if (!ts.isPropertyAccessExpression(call.expression)) return undefined
  if (call.expression.name.text !== 'next') return undefined
  if (!ts.isIdentifier(call.expression.expression)) return undefined
  return { genName: call.expression.expression.text }
}

function collectYieldExpressions(
  fn: ts.FunctionLikeDeclaration
): ts.Expression[] {
  const out: ts.Expression[] = []
  if (!fn.body) return out
  const visit = (node: ts.Node) => {
    if (ts.isYieldExpression(node) && node.expression) {
      out.push(node.expression)
    }
    ts.forEachChild(node, visit)
  }
  visit(fn.body)
  return out
}

function findGeneratorFunction(
  sourceFile: ts.SourceFile,
  name: string,
  checker: ts.TypeChecker
): ts.FunctionLikeDeclaration | undefined {
  let found: ts.FunctionLikeDeclaration | undefined
  const visit = (node: ts.Node) => {
    if (
      (ts.isFunctionDeclaration(node) ||
        ts.isFunctionExpression(node) ||
        ts.isMethodDeclaration(node)) &&
      node.asteriskToken &&
      node.name &&
      ts.isIdentifier(node.name) &&
      node.name.text === name
    ) {
      found = node
      return
    }
    // const yieldQueries = async function* ...
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name)) {
      if (
        node.name.text === name &&
        node.initializer &&
        (ts.isFunctionExpression(node.initializer) ||
          ts.isArrowFunction(node.initializer)) &&
        (node.initializer as ts.FunctionExpression).asteriskToken
      ) {
        found = node.initializer as ts.FunctionLikeDeclaration
        return
      }
    }
    if (!found) ts.forEachChild(node, visit)
  }
  visit(sourceFile)
  if (found) return found

  // Resolve via checker symbol (imported / overloaded names)
  const sym = checker
    .getSymbolsInScope(
      sourceFile,
      ts.SymbolFlags.Function | ts.SymbolFlags.Value
    )
    .find(s => s.getName() === name)
  const decl = sym?.declarations?.find(
    d =>
      (ts.isFunctionDeclaration(d) || ts.isFunctionExpression(d)) &&
      !!(d as ts.FunctionDeclaration).asteriskToken
  ) as ts.FunctionLikeDeclaration | undefined
  return decl
}

/**
 * Map `result.value` where `result = await gen.next()` to the Nth `yield`
 * expression type in the generator (TS collapses all yields into a union on
 * IteratorResult<T>; we recover per-call precision for sequential next()).
 */
export function resolveGeneratorNthYieldType(
  valueAccess: ts.PropertyAccessExpression,
  checker: ts.TypeChecker,
  sourceFile: ts.SourceFile
): ts.Type | undefined {
  if (valueAccess.name.text !== 'value') return undefined
  if (!ts.isIdentifier(valueAccess.expression)) return undefined

  const resultDecl = findBindingDeclaration(
    sourceFile,
    valueAccess.expression.text,
    valueAccess
  )
  if (!resultDecl?.initializer) return undefined

  const nextMatch = matchGenNextCall(resultDecl.initializer)
  if (!nextMatch) return undefined

  // Index among gen.next() bindings that appear before this use
  const nextCalls: ts.VariableDeclaration[] = []
  const visit = (node: ts.Node) => {
    if (
      ts.isVariableDeclaration(node) &&
      node.initializer &&
      matchGenNextCall(node.initializer)?.genName === nextMatch.genName &&
      node.getStart(sourceFile) <= resultDecl.getStart(sourceFile)
    ) {
      nextCalls.push(node)
    }
    ts.forEachChild(node, visit)
  }
  visit(sourceFile)
  nextCalls.sort((a, b) => a.getStart(sourceFile) - b.getStart(sourceFile))
  const nextIndex = nextCalls.findIndex(
    d => d.getStart(sourceFile) === resultDecl.getStart(sourceFile)
  )
  if (nextIndex < 0) return undefined

  const genDecl = findBindingDeclaration(
    sourceFile,
    nextMatch.genName,
    resultDecl
  )
  if (!genDecl?.initializer || !ts.isCallExpression(genDecl.initializer)) {
    return undefined
  }
  const callee = genDecl.initializer.expression
  if (!ts.isIdentifier(callee)) return undefined

  const genFn = findGeneratorFunction(sourceFile, callee.text, checker)
  if (!genFn) return undefined
  const yields = collectYieldExpressions(genFn)
  if (nextIndex >= yields.length) return undefined
  return checker.getTypeAtLocation(yields[nextIndex])
}

/**
 * Prefer control-flow-aware getTypeAtLocation; refine `.value` from sequential
 * generator next() when IteratorResult erases per-yield literals.
 * Also unwrap `await` / Promise and recover `satisfies` object-literal props.
 */
export function resolveSinkType(
  expr: ts.Expression,
  checker: ts.TypeChecker,
  sourceFile: ts.SourceFile
): { type: ts.Type; fromGeneratorYield?: boolean } {
  // await <expr> — use Awaited<T> / Promise.resolve arg when available
  if (ts.isAwaitExpression(expr)) {
    const unwrapped = unwrapAwaitExpression(expr, checker, sourceFile)
    if (unwrapped) return { type: unwrapped }
  }

  if (ts.isPropertyAccessExpression(expr)) {
    const refined = resolveGeneratorNthYieldType(expr, checker, sourceFile)
    if (refined) {
      return { type: refined, fromGeneratorYield: true }
    }
    const fromObj = resolveObjectLiteralPropType(expr, checker, sourceFile)
    if (
      fromObj &&
      (isStringLiteralType(fromObj) || isLiteralStringUnion(fromObj))
    ) {
      return { type: fromObj }
    }
  }

  // Always query the call-site AST node (narrowing, brands, etc.)
  let type = checker.getTypeAtLocation(expr)

  // Promise<T> still showing as promise — unwrap
  if (typeof checker.getAwaitedType === 'function') {
    const awaited = checker.getAwaitedType(type)
    if (
      awaited &&
      (isStringLiteralType(awaited) ||
        isLiteralStringUnion(awaited) ||
        isPrimitiveNonString(awaited, checker) ||
        isTrustedSqlType(awaited, checker))
    ) {
      type = awaited
    }
  }

  return { type }
}

function unwrapAwaitExpression(
  awaitExpr: ts.AwaitExpression,
  checker: ts.TypeChecker,
  sourceFile: ts.SourceFile
): ts.Type | undefined {
  const op = awaitExpr.expression

  // await promiseVar where promiseVar = Promise.resolve(<literal|template>)
  if (ts.isIdentifier(op)) {
    const decl = findBindingDeclaration(sourceFile, op.text, awaitExpr)
    if (decl?.initializer && ts.isCallExpression(decl.initializer)) {
      const calleeText = decl.initializer.expression.getText(sourceFile)
      if (
        /(?:Promise\s*\.\s*resolve|Promise\s*\.\s*reject)/.test(calleeText) &&
        decl.initializer.arguments.length > 0
      ) {
        return checker.getTypeAtLocation(decl.initializer.arguments[0])
      }
    }
  }

  // Direct: await Promise.resolve(...)
  if (ts.isCallExpression(op)) {
    const calleeText = op.expression.getText(sourceFile)
    if (/Promise\s*\.\s*resolve/.test(calleeText) && op.arguments.length > 0) {
      return checker.getTypeAtLocation(op.arguments[0])
    }
  }

  const atAwait = checker.getTypeAtLocation(awaitExpr)
  if (isStringLiteralType(atAwait) || isLiteralStringUnion(atAwait)) {
    return atAwait
  }
  if (typeof checker.getAwaitedType === 'function') {
    const operandType = checker.getTypeAtLocation(op)
    const awaited = checker.getAwaitedType(operandType)
    if (awaited) return awaited
  }
  return atAwait
}

/**
 * Recover literal property types from object literals (incl. `satisfies`).
 * When the checker widens `.table` to `string`, read the initializer AST instead.
 */
function resolveObjectLiteralPropType(
  access: ts.PropertyAccessExpression,
  checker: ts.TypeChecker,
  sourceFile: ts.SourceFile
): ts.Type | undefined {
  if (!ts.isIdentifier(access.expression)) return undefined
  const decl = findBindingDeclaration(
    sourceFile,
    access.expression.text,
    access
  )
  if (!decl?.initializer) return undefined

  let init: ts.Expression = decl.initializer
  // TS 4.9+ SatisfiesExpression
  if (
    typeof ts.isSatisfiesExpression === 'function' &&
    ts.isSatisfiesExpression(init)
  ) {
    init = init.expression
  }
  if (ts.isAsExpression(init)) {
    init = init.expression
  } else if (ts.isTypeAssertionExpression(init)) {
    init = init.expression
  }
  if (!ts.isObjectLiteralExpression(init)) return undefined

  const propName = access.name.text
  for (const prop of init.properties) {
    if (
      ts.isPropertyAssignment(prop) &&
      !ts.isComputedPropertyName(prop.name) &&
      prop.name.getText(sourceFile) === propName
    ) {
      return checker.getTypeAtLocation(prop.initializer)
    }
  }
  return undefined
}

/**
 * Find a relevant expression node on the given 1-based line for type queries.
 * Prefers call/assignment sinks that contain the reported line (multi-line calls).
 */
export function findSinkExpression(
  sourceFile: ts.SourceFile,
  line1Based: number,
  column?: number
): ts.Expression | undefined {
  const targetLine = line1Based - 1
  let best: ts.Expression | undefined
  let bestScore = -1

  const visit = (node: ts.Node) => {
    const start = sourceFile.getLineAndCharacterOfPosition(
      node.getStart(sourceFile)
    )
    const end = sourceFile.getLineAndCharacterOfPosition(node.getEnd())

    let candidate: ts.Expression | undefined
    let score = 0

    if (
      ts.isCallExpression(node) &&
      start.line <= targetLine &&
      end.line >= targetLine &&
      node.arguments.length > 0
    ) {
      candidate = node.arguments[0]
      score = start.line === targetLine ? 12 : 8
      const callee = node.expression.getText(sourceFile)
      if (/eval|Function|query|execute|raw|fetch|redirect/i.test(callee)) {
        score += 10
      }
    } else if (ts.isNewExpression(node) && start.line === targetLine) {
      if (
        ts.isIdentifier(node.expression) &&
        node.expression.text === 'Function' &&
        node.arguments &&
        node.arguments.length > 0
      ) {
        candidate = node.arguments[0]
        score = 20
      }
    } else if (ts.isBinaryExpression(node) && start.line === targetLine) {
      if (
        node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        /innerHTML|outerHTML/.test(node.left.getText(sourceFile))
      ) {
        candidate = node.right
        score = 20
      }
    } else if (ts.isJsxAttribute(node) && start.line === targetLine) {
      const name = node.name.getText(sourceFile)
      if (
        name === 'dangerouslySetInnerHTML' &&
        node.initializer &&
        ts.isJsxExpression(node.initializer) &&
        node.initializer.expression
      ) {
        const expr = node.initializer.expression
        if (ts.isObjectLiteralExpression(expr)) {
          const htmlProp = expr.properties.find(
            p =>
              ts.isPropertyAssignment(p) &&
              p.name.getText(sourceFile) === '__html'
          ) as ts.PropertyAssignment | undefined
          if (htmlProp) {
            candidate = htmlProp.initializer
            score = 20
          }
        } else {
          candidate = expr
          score = 15
        }
      }
    }

    if (candidate && score > bestScore) {
      if (column != null && column > 0) {
        const cStart = sourceFile.getLineAndCharacterOfPosition(
          candidate.getStart(sourceFile)
        )
        score += Math.max(0, 5 - Math.abs(cStart.character - (column - 1)))
      }
      if (score > bestScore) {
        bestScore = score
        best = candidate
      }
    }

    ts.forEachChild(node, visit)
  }

  visit(sourceFile)
  return best
}

function decideForType(
  type: ts.Type,
  checker: ts.TypeChecker,
  fam: ReturnType<typeof family>
): TypeAwareDecision {
  if (fam === 'xss') {
    if (isTrustedHtmlType(type, checker)) {
      return {
        suppress: true,
        reason: 'type_aware:trusted_html',
        confidence: 0.92,
      }
    }
    if (isStringLiteralType(type)) {
      return {
        suppress: true,
        reason: 'type_aware:string_literal',
        confidence: 0.95,
      }
    }
    if (isLiteralStringUnion(type)) {
      return {
        suppress: true,
        reason: 'type_aware:literal_union',
        confidence: 0.9,
      }
    }
  }

  if (fam === 'eval') {
    if (isStringLiteralType(type)) {
      return {
        suppress: true,
        reason: 'type_aware:string_literal',
        confidence: 0.95,
      }
    }
    if (isLiteralStringUnion(type)) {
      return {
        suppress: true,
        reason: 'type_aware:literal_union',
        confidence: 0.9,
      }
    }
  }

  if (fam === 'sql') {
    if (isPrimitiveNonString(type, checker)) {
      return {
        suppress: true,
        reason: 'type_aware:primitive_non_string',
        confidence: 0.9,
      }
    }
    if (isTrustedSqlType(type, checker)) {
      return {
        suppress: true,
        reason: 'type_aware:trusted_sql',
        confidence: 0.93,
      }
    }
    if (isStringLiteralType(type)) {
      return {
        suppress: true,
        reason: 'type_aware:string_literal',
        confidence: 0.9,
      }
    }
    if (isLiteralStringUnion(type)) {
      return {
        suppress: true,
        reason: 'type_aware:literal_union',
        confidence: 0.88,
      }
    }
  }

  if (fam === 'url') {
    if (looksLikeConstUrl(type) || isStringLiteralType(type)) {
      return { suppress: true, reason: 'type_aware:const_url', confidence: 0.9 }
    }
    if (isLiteralStringUnion(type)) {
      return {
        suppress: true,
        reason: 'type_aware:literal_union',
        confidence: 0.88,
      }
    }
  }

  return { suppress: false, confidence: 0 }
}

function isSafeInterpolation(
  type: ts.Type,
  checker: ts.TypeChecker,
  fam: ReturnType<typeof family>
): boolean {
  if (type.flags & ts.TypeFlags.Any) return false
  if (isStringLiteralType(type) || isLiteralStringUnion(type)) return true
  if (isPrimitiveNonString(type, checker)) return true
  if (fam === 'sql' && isTrustedSqlType(type, checker)) return true
  if (fam === 'xss' && isTrustedHtmlType(type, checker)) return true
  if (
    fam === 'url' &&
    (looksLikeConstUrl(type) || isLiteralStringUnion(type))
  ) {
    return true
  }
  return false
}

/**
 * Template literal SQL/eval args: suppress only when every ${expr} is proven safe.
 * (NoSubstitutionTemplateLiteral is always safe.)
 */
function decideForTemplateArg(
  expr: ts.Expression,
  checker: ts.TypeChecker,
  fam: ReturnType<typeof family>,
  sourceFile?: ts.SourceFile
): TypeAwareDecision | null {
  if (ts.isNoSubstitutionTemplateLiteral(expr)) {
    return {
      suppress: true,
      reason: 'type_aware:string_literal',
      confidence: 0.95,
    }
  }
  if (!ts.isTemplateExpression(expr)) return null

  for (const span of expr.templateSpans) {
    const t = sourceFile
      ? resolveSinkType(span.expression, checker, sourceFile).type
      : checker.getTypeAtLocation(span.expression)
    if (!isSafeInterpolation(t, checker, fam)) {
      return { suppress: false, confidence: 0 }
    }
  }
  return {
    suppress: true,
    reason: 'type_aware:safe_template',
    confidence: 0.92,
  }
}

/**
 * Decide whether a finding should be suppressed using TypeScript types.
 * Fail-open: returns suppress:false when not TS, program fails, or type is unknown/any/string.
 */
export function shouldSuppressTypeAware(
  opts: TypeAwareOpts
): TypeAwareDecision {
  const lang = (opts.language || '').toLowerCase()
  const pathHint = opts.filePath || ''
  const isTs =
    isTypeScriptPath(pathHint) ||
    lang === 'typescript' ||
    lang === 'tsx' ||
    lang === 'typescriptreact'

  if (!isTs) {
    return { suppress: false, confidence: 0 }
  }

  const fam = family(opts)
  if (fam === 'other') {
    return { suppress: false, confidence: 0 }
  }

  const virtualPath =
    pathHint && isTypeScriptPath(pathHint)
      ? pathHint
      : lang.includes('tsx') || lang === 'typescriptreact'
        ? 'analysis.tsx'
        : 'analysis.ts'

  let handle: TypeProgramHandle | null
  try {
    handle = getCheckerForFile(virtualPath, opts.code)
  } catch {
    return { suppress: false, confidence: 0 }
  }
  if (!handle) {
    return { suppress: false, confidence: 0 }
  }

  const expr = findSinkExpression(handle.sourceFile, opts.line, opts.column)
  if (!expr) {
    return { suppress: false, confidence: 0 }
  }

  try {
    // Prefer inspecting template interpolations (whole template type is always `string`)
    const templateDecision = decideForTemplateArg(
      expr,
      handle.checker,
      fam,
      handle.sourceFile
    )
    if (templateDecision) {
      return templateDecision
    }

    // Call-site node: getTypeAtLocation respects CF narrowing; generator
    // next()→yield index refines IteratorResult<T> unions.
    const resolved = resolveSinkType(expr, handle.checker, handle.sourceFile)
    const type = resolved.type

    if (type.flags & ts.TypeFlags.Any) {
      return { suppress: false, confidence: 0 }
    }

    // Branded / intersection types before wide-string fail-open
    const decided = decideForType(type, handle.checker, fam)
    if (decided.suppress) {
      if (resolved.fromGeneratorYield) {
        return {
          ...decided,
          reason: 'type_aware:generator_yield',
          confidence: Math.min(decided.confidence, 0.9),
        }
      }
      return decided
    }

    if (isWideString(type)) {
      return { suppress: false, confidence: 0 }
    }

    return decided
  } catch {
    return { suppress: false, confidence: 0 }
  }
}
