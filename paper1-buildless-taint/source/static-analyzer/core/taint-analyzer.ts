/**
 * Taint Analyzer - Advanced Taint Tracking System
 *
 * This module implements comprehensive taint analysis to track untrusted data
 * from sources (user inputs) through the application to dangerous sinks.
 * It supports multi-hop tracking, sanitizer recognition, and context-aware detection.
 */

import {
  AnalyzerConfiguration,
  CodeLocation,
  DataFlowEdge,
  DataFlowGraph,
  ExecutionContext,
  TaintFlow,
  TaintPathNode,
  TaintSink,
  TaintSource,
  TaintSourceType,
} from '../types'
import {
  DEFAULT_PATTERN_MATCH_BUDGET_MS,
  TimeBudget,
} from '../utils/analysis-time-budget'
import { blankOutComments } from '../utils/comment-safe-text'
import { isCallSiteMatch } from '../utils/call-site-guard'
import {
  collectRelativeImports,
  expandNestedImportedFunctions,
  resolveImportedFunctions,
} from './cross-file-module-graph'

/**
 * Pattern for identifying taint sources in code
 */
export interface TaintSourcePattern {
  pattern: RegExp
  type: TaintSourceType
  trustLevel: 'untrusted' | 'partially_trusted' | 'trusted'
  description: string
  language: string[]
}

/**
 * Pattern for identifying taint sinks in code
 */
export interface TaintSinkPattern {
  pattern: RegExp
  type: string
  context: ExecutionContext
  dangerLevel: 'critical' | 'high' | 'medium' | 'low'
  description: string
  language: string[]
}

/**
 * Taint information tracked during propagation
 */
/** A sanitizer regex plus the CWE classes it is allowed to clear. `*` means any. */
interface SanitizerRule {
  pattern: RegExp
  cwes: readonly string[]
}

interface TaintInfo {
  source: TaintSource
  path: TaintPathNode[]
  depth: number
  sanitized: boolean
  sanitizers: string[]
}

const SINK_CWE: Record<string, string> = {
  sql_injection: 'CWE-89',
  xss: 'CWE-79',
  command_injection: 'CWE-78',
  path_traversal: 'CWE-22',
  ssrf: 'CWE-918',
  deserialization: 'CWE-502',
  ssti: 'CWE-1336',
  template_injection: 'CWE-1336',
  code_injection: 'CWE-94',
  ldap_injection: 'CWE-90',
  nosql_injection: 'CWE-943',
  xxe: 'CWE-611',
  open_redirect: 'CWE-601',
  trust_boundary_violation: 'CWE-501',
}

function cweForSink(sink: TaintSink): string {
  if (SINK_CWE[sink.type]) return SINK_CWE[sink.type]
  if (sink.context === 'sql' || sink.context === 'nosql') return 'CWE-89'
  if (sink.context === 'shell' || sink.context === 'command') return 'CWE-78'
  if (
    sink.context === 'html' ||
    sink.context === 'html_content' ||
    sink.context === 'html_attribute' ||
    sink.context === 'html_error'
  ) {
    return 'CWE-79'
  }
  if (sink.context === 'file_path') return 'CWE-22'
  if (sink.context === 'url' || sink.context === 'http') return 'CWE-918'
  if (sink.context === 'ldap') return 'CWE-90'
  if (sink.context === 'serialization') return 'CWE-502'
  return 'CWE-20'
}

function sanitizerClearsCwe(cwes: readonly string[], sinkCwe: string): boolean {
  return cwes.includes('*') || cwes.includes(sinkCwe)
}

function namesOnTaintPath(info: TaintInfo, usedName: string): string[] {
  const names = new Set<string>()
  if (usedName) names.add(usedName)
  for (const step of info.path) {
    if (step.variable) names.add(step.variable)
  }
  return Array.from(names)
}

function nameAppears(region: string, name: string): boolean {
  if (!name) return false
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  return new RegExp(`(^|[^\\w$])${escaped}(?![\\w$])`).test(region)
}

function regionReferencesTainted(region: string, names: string[]): boolean {
  return names.some(name => nameAppears(region, name))
}

/** Argument list of the call that contains `index`, or the assignment RHS. */
function sanitizerRegion(line: string, index: number, matchText: string): string {
  const immediate = line.indexOf('(', index)
  if (immediate >= 0 && immediate <= index + matchText.length) {
    const close = matchingClose(line, immediate)
    if (close > immediate) return line.slice(immediate + 1, close)
  }
  let depth = 0
  for (let i = index; i >= 0; i--) {
    const ch = line[i]
    if (ch === ')') depth++
    else if (ch === '(') {
      if (depth === 0) {
        const close = matchingClose(line, i)
        if (close > i) return line.slice(i + 1, close)
      } else {
        depth--
      }
    }
  }
  const assign = line.slice(index).match(/=\s*([^;]*)/)
  if (assign && matchText.includes('=')) return assign[1]
  return matchText
}

function matchingClose(line: string, open: number): number {
  let depth = 0
  for (let i = open; i < line.length; i++) {
    if (line[i] === '(') depth++
    else if (line[i] === ')') {
      depth--
      if (depth === 0) return i
    }
  }
  return -1
}

function sanitizerTouchesTainted(
  line: string,
  index: number,
  matchText: string,
  taintedNames: string[]
): boolean {
  const region = sanitizerRegion(line, index, matchText)
  return regionReferencesTainted(region, taintedNames)
}

/**
 * A placeholder plus a bound argument. Concatenation and template
 * interpolation of a tainted name are not parameterized queries.
 */
function isParameterizedSql(
  line: string,
  sink: TaintSink,
  taintedNames: string[]
): boolean {
  if (cweForSink(sink) !== 'CWE-89' && sink.context !== 'sql') return false
  if (!/\.(?:query|execute|executemany)\s*\(|\bprepare\s*\(/.test(line)) {
    return false
  }
  const placeholder = /\$\d+|(?<![:\w]):[A-Za-z_][\w]*|\?(?![?=])/
  if (!placeholder.test(line)) return false
  if (!/,\s*[\[{]/.test(line) && !/\bprepare\s*\(/.test(line)) return false
  for (const name of taintedNames) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const concatenated = new RegExp(
      `['"\`][^'"\`]*\\+\\s*${escaped}\\b|\\b${escaped}\\s*\\+\\s*['"\`]`
    )
    const interpolated = new RegExp(`\\$\\{\\s*${escaped}\\s*\\}`)
    if (concatenated.test(line) || interpolated.test(line)) return false
  }
  return regionReferencesTainted(line, taintedNames)
}

/**
 * TaintAnalyzer - Tracks untrusted data flow from sources to sinks
 */
export class TaintAnalyzer {
  private sourcePatterns: Map<string, TaintSourcePattern[]>
  private sinkPatterns: Map<string, TaintSinkPattern[]>
  private sanitizerPatterns: Map<string, SanitizerRule[]>
  private config: AnalyzerConfiguration
  private depthTruncations = 0

  constructor(config: AnalyzerConfiguration) {
    this.config = config
    this.sourcePatterns = new Map()
    this.sinkPatterns = new Map()
    this.sanitizerPatterns = new Map()
    this.initializeSourcePatterns()
    this.initializeSinkPatterns()
    this.initializeSanitizerPatterns()
  }

  /**
   * Use the configuration for this call. `propagateTaint` reads
   * `this.config.taintAnalysis.maxDepth`, so a shared instance must be
   * pointed at the request depth before the walk.
   */
  useAnalysisConfig(config: AnalyzerConfiguration): void {
    this.config = config
  }

  /**
   * Initialize taint source patterns for all supported languages
   * Implements Task 8.1: Define taint sources
   */
  private initializeSourcePatterns(): void {
    // JavaScript/TypeScript request parameters
    this.addSourcePattern({
      pattern: /req\.(query|body|params|headers|cookies|url|session)\b/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'Express.js request parameters',
      language: ['javascript', 'typescript'],
    })

    // JavaScript/TypeScript URL sources
    this.addSourcePattern({
      pattern: /(?:window\.)?location\.(search|hash|href|pathname)\b/g,
      type: 'url',
      trustLevel: 'untrusted',
      description: 'Browser location object',
      language: ['javascript', 'typescript'],
    })

    this.addSourcePattern({
      pattern: /new\s+URLSearchParams\s*\(/g,
      type: 'url',
      trustLevel: 'untrusted',
      description: 'URL search parameters',
      language: ['javascript', 'typescript'],
    })

    // URLSearchParams.get() method - directly extracts URL parameter values
    this.addSourcePattern({
      pattern: /\w+\.get\s*\(\s*['"`][^'"`]+['"`]\s*\)/g,
      type: 'url',
      trustLevel: 'untrusted',
      description: 'URLSearchParams.get() parameter extraction',
      language: ['javascript', 'typescript'],
    })

    // JavaScript/TypeScript storage sources
    this.addSourcePattern({
      pattern: /(?:localStorage|sessionStorage)\.getItem\s*\(/g,
      type: 'storage',
      trustLevel: 'partially_trusted',
      description: 'Browser storage',
      language: ['javascript', 'typescript'],
    })

    this.addSourcePattern({
      pattern: /document\.cookie\b/g,
      type: 'cookie',
      trustLevel: 'partially_trusted',
      description: 'Browser cookies',
      language: ['javascript', 'typescript'],
    })

    // Next.js App Router sources (next/headers, searchParams, Server Actions)
    this.addSourcePattern({
      pattern: /\bcookies\s*\(\s*\)\.get\s*\(/g,
      type: 'cookie',
      trustLevel: 'untrusted',
      description: 'Next.js cookies() from next/headers',
      language: ['javascript', 'typescript'],
    })

    this.addSourcePattern({
      pattern: /\bheaders\s*\(\s*\)\.get\s*\(/g,
      type: 'header',
      trustLevel: 'untrusted',
      description: 'Next.js headers() from next/headers',
      language: ['javascript', 'typescript'],
    })

    this.addSourcePattern({
      pattern: /\{\s*searchParams\s*\}/g,
      type: 'url',
      trustLevel: 'untrusted',
      description: 'Next.js Route Handler/Page searchParams prop destructure',
      language: ['javascript', 'typescript'],
    })

    this.addSourcePattern({
      pattern: /useSearchParams\s*\(\s*\)/g,
      type: 'url',
      trustLevel: 'untrusted',
      description: 'Next.js useSearchParams() client hook',
      language: ['javascript', 'typescript'],
    })

    this.addSourcePattern({
      pattern: /\bformData\.get\s*\(\s*['"`][^'"`]+['"`]\s*\)/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'Server Action FormData field extraction',
      language: ['javascript', 'typescript'],
    })

    // Python user input sources
    this.addSourcePattern({
      pattern: /input\s*\(/g,
      type: 'input',
      trustLevel: 'untrusted',
      description: 'Python input() function',
      language: ['python'],
    })

    this.addSourcePattern({
      pattern: /sys\.argv\b/g,
      type: 'input',
      trustLevel: 'untrusted',
      description: 'Python command line arguments',
      language: ['python'],
    })

    // Python request parameters (Django/Flask)
    this.addSourcePattern({
      pattern: /request\.(GET|POST|FILES|COOKIES|META)\b/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'Django request parameters',
      language: ['python'],
    })

    this.addSourcePattern({
      pattern: /request\.(args|form|json|cookies|headers)\b/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'Flask request parameters',
      language: ['python'],
    })

    // FastAPI/Starlette sources — typed dependency-injection parameter defaults
    this.addSourcePattern({
      pattern: /=\s*(?:fastapi\.)?(?:Query|Body|Header|Cookie)\s*\(/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'FastAPI Query/Body/Header/Cookie parameter default',
      language: ['python'],
    })

    this.addSourcePattern({
      pattern: /\brequest\.state\.\w+/g,
      type: 'request',
      trustLevel: 'partially_trusted',
      description: 'FastAPI/Starlette Request.state attribute access',
      language: ['python'],
    })

    // Environment variables (all languages)
    this.addSourcePattern({
      pattern: /process\.env\.\w+/g,
      type: 'environment',
      trustLevel: 'partially_trusted',
      description: 'Node.js environment variables',
      language: ['javascript', 'typescript'],
    })

    this.addSourcePattern({
      pattern: /os\.environ\[/g,
      type: 'environment',
      trustLevel: 'partially_trusted',
      description: 'Python environment variables',
      language: ['python'],
    })

    this.addSourcePattern({
      pattern: /\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\[/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'PHP superglobals',
      language: ['php'],
    })

    // Java request parameters
    this.addSourcePattern({
      pattern: /request\.getParameter\s*\(/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'Java servlet request parameters',
      language: ['java'],
    })

    this.addSourcePattern({
      pattern: /@(?:RequestParam|PathVariable|RequestBody|RequestHeader)\b/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'Spring request annotations',
      language: ['java'],
    })

    // Java input streams - critical for deserialization attacks
    this.addSourcePattern({
      pattern: /getInputStream\s*\(\s*\)/g,
      type: 'input',
      trustLevel: 'untrusted',
      description: 'Java input stream from request',
      language: ['java'],
    })

    this.addSourcePattern({
      pattern: /request\.getReader\s*\(\s*\)/g,
      type: 'input',
      trustLevel: 'untrusted',
      description: 'Java buffered reader from request',
      language: ['java'],
    })

    // Standard-library wrapper "propagators": these methods read from
    // whatever stream/tokenizer/env they were constructed against, and in
    // practice always sit downstream of a file/network/request read — treat
    // the read call itself as the source rather than tracing through the
    // wrapper's constructor argument.
    this.addSourcePattern({
      pattern: /\.nextToken\s*\(\s*\)/g,
      type: 'input',
      trustLevel: 'untrusted',
      description: 'Java StringTokenizer.nextToken() — parsed external input',
      language: ['java'],
    })

    this.addSourcePattern({
      pattern: /\.readLine\s*\(\s*\)/g,
      type: 'input',
      trustLevel: 'untrusted',
      description: 'Java BufferedReader.readLine() — external input',
      language: ['java'],
    })

    this.addSourcePattern({
      pattern: /System\.getenv\s*\(/g,
      type: 'input',
      trustLevel: 'untrusted',
      description: 'Java environment variable',
      language: ['java'],
    })

    // =========================================================================
    // ADDITIONAL COMPREHENSIVE SOURCE PATTERNS
    // =========================================================================

    // Ruby sources
    this.addSourcePattern({
      pattern: /params\[/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'Ruby/Rails request parameters',
      language: ['ruby'],
    })

    this.addSourcePattern({
      pattern: /request\.(?:params|headers|env)\b/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'Ruby request object',
      language: ['ruby'],
    })

    // C# ASP.NET sources
    this.addSourcePattern({
      pattern: /Request\.(?:QueryString|Form|Params|Cookies)\[/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'ASP.NET request parameters',
      language: ['csharp'],
    })

    this.addSourcePattern({
      pattern: /\[FromQuery\]|\[FromBody\]|\[FromRoute\]|\[FromForm\]/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'ASP.NET Core model binding attributes',
      language: ['csharp'],
    })

    // Go sources
    this.addSourcePattern({
      pattern: /r\.(?:URL\.Query|FormValue|PostFormValue)\s*\(/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'Go HTTP request parameters',
      language: ['go'],
    })

    this.addSourcePattern({
      pattern: /c\.(?:Query|Param|PostForm|FormValue)\s*\(/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'Go Gin/Echo framework parameters',
      language: ['go'],
    })

    // Additional JavaScript sources
    this.addSourcePattern({
      pattern: /document\.referrer\b/g,
      type: 'url',
      trustLevel: 'untrusted',
      description: 'Document referrer (user-controlled)',
      language: ['javascript', 'typescript'],
    })

    this.addSourcePattern({
      pattern: /postMessage\s*\(/g,
      type: 'message',
      trustLevel: 'untrusted',
      description: 'Window postMessage (cross-origin)',
      language: ['javascript', 'typescript'],
    })

    this.addSourcePattern({
      pattern: /\.on\s*\(\s*['"]message['"]/g,
      type: 'message',
      trustLevel: 'untrusted',
      description: 'Message event listener',
      language: ['javascript', 'typescript'],
    })

    // File upload sources
    this.addSourcePattern({
      pattern: /req\.files?\b/g,
      type: 'file',
      trustLevel: 'untrusted',
      description: 'Express file upload',
      language: ['javascript', 'typescript'],
    })

    this.addSourcePattern({
      pattern: /request\.FILES\b/g,
      type: 'file',
      trustLevel: 'untrusted',
      description: 'Django file upload',
      language: ['python'],
    })

    this.addSourcePattern({
      pattern: /\$_FILES\[/g,
      type: 'file',
      trustLevel: 'untrusted',
      description: 'PHP file upload',
      language: ['php'],
    })

    // Database sources (secondary taint)
    this.addSourcePattern({
      pattern: /\.findOne\s*\(|\.find\s*\(|\.query\s*\(/g,
      type: 'database',
      trustLevel: 'partially_trusted',
      description: 'Database query results (may contain stored XSS)',
      language: ['javascript', 'typescript', 'python', 'java', 'php'],
    })

    // ORM-specific database sources — receiver-qualified to avoid the
    // bare-verb false-positive risk of Array.prototype.find/generic .select()
    // calls (mirrors the db-receiver precedent at the SQL sink pattern above).
    this.addSourcePattern({
      pattern:
        /\b(?:prisma|drizzle|sequelize|repository|repo|orm|db)\.\w+\.(?:findMany|findUnique|findFirst|findAll|select|getMany|getOne)\s*\(/gi,
      type: 'database',
      trustLevel: 'partially_trusted',
      description:
        'ORM query results (Prisma/Drizzle/Sequelize/TypeORM) — may contain stored XSS',
      language: ['javascript', 'typescript'],
    })

    // WebSocket sources
    this.addSourcePattern({
      pattern: /ws\.on\s*\(\s*['"]message['"]/g,
      type: 'websocket',
      trustLevel: 'untrusted',
      description: 'WebSocket message handler',
      language: ['javascript', 'typescript'],
    })

    // Additional Java sources
    this.addSourcePattern({
      pattern: /request\.getHeader\s*\(/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'Java HTTP header',
      language: ['java'],
    })

    this.addSourcePattern({
      pattern: /request\.getCookies\s*\(/g,
      type: 'cookie',
      trustLevel: 'untrusted',
      description: 'Java cookies',
      language: ['java'],
    })

    this.addSourcePattern({
      pattern: /request\.getPathInfo\s*\(/g,
      type: 'url',
      trustLevel: 'untrusted',
      description: 'Java path info',
      language: ['java'],
    })

    this.addSourcePattern({
      pattern: /request\.getQueryString\s*\(/g,
      type: 'url',
      trustLevel: 'untrusted',
      description: 'Java servlet raw query string',
      language: ['java'],
    })

    // Juliet / Java multi-source: TCP, file, DB, properties, env
    this.addSourcePattern({
      pattern: /\.readLine\s*\(\s*\)/g,
      type: 'input',
      trustLevel: 'untrusted',
      description: 'Java BufferedReader/readLine (TCP/file)',
      language: ['java'],
    })

    this.addSourcePattern({
      pattern: /System\.(?:getenv|getProperty)\s*\(/g,
      type: 'environment',
      trustLevel: 'untrusted',
      description: 'Java system environment/property',
      language: ['java'],
    })

    this.addSourcePattern({
      pattern: /Cookie\.getValue\s*\(|cookies\s*\[\s*0\s*\]\.getValue/g,
      type: 'cookie',
      trustLevel: 'untrusted',
      description: 'Java cookie value',
      language: ['java'],
    })

    // Additional PHP sources
    this.addSourcePattern({
      pattern: /file_get_contents\s*\(\s*['"]php:\/\/input['"]\s*\)/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'PHP raw input',
      language: ['php'],
    })

    // GraphQL sources
    this.addSourcePattern({
      pattern: /args\.\w+|context\.req\.body/g,
      type: 'request',
      trustLevel: 'untrusted',
      description: 'GraphQL resolver arguments',
      language: ['javascript', 'typescript'],
    })
  }

  /**
   * Initialize taint sink patterns for all supported languages
   * Implements Task 8.2: Define taint sinks
   */
  private initializeSinkPatterns(): void {
    // XSS sinks - JavaScript/TypeScript
    this.addSinkPattern({
      pattern: /\.innerHTML\s*=/g,
      type: 'xss',
      context: 'html_content',
      dangerLevel: 'critical',
      description: 'Direct HTML injection via innerHTML',
      language: ['javascript', 'typescript'],
    })

    // React-specific XSS sinks (CRITICAL - these are commonly missed)
    this.addSinkPattern({
      pattern: /dangerouslySetInnerHTML\s*[:{]/g,
      type: 'xss',
      context: 'html_content',
      dangerLevel: 'critical',
      description: 'React dangerouslySetInnerHTML XSS vulnerability',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /__html\s*:/g,
      type: 'xss',
      context: 'html_content',
      dangerLevel: 'critical',
      description: 'React __html property - potential XSS vulnerability',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /document\.write\s*\(/g,
      type: 'xss',
      context: 'html_content',
      dangerLevel: 'critical',
      description: 'Direct HTML injection via document.write',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /\.outerHTML\s*=/g,
      type: 'xss',
      context: 'html_content',
      dangerLevel: 'critical',
      description: 'Direct HTML injection via outerHTML',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /\.insertAdjacentHTML\s*\(/g,
      type: 'xss',
      context: 'html_content',
      dangerLevel: 'high',
      description: 'HTML injection via insertAdjacentHTML',
      language: ['javascript', 'typescript'],
    })

    // XSS sinks - Server-side rendering
    this.addSinkPattern({
      pattern: /res\.(?:send|write|end)\s*\(/g,
      type: 'xss',
      context: 'html_content',
      dangerLevel: 'high',
      description: 'Express.js response without escaping',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /(?:echo|print)\s+/g,
      type: 'xss',
      context: 'html_content',
      dangerLevel: 'high',
      description: 'PHP output without escaping',
      language: ['php'],
    })

    this.addSinkPattern({
      pattern: /HttpResponse\s*\(/g,
      type: 'xss',
      context: 'html_content',
      dangerLevel: 'high',
      description: 'Django HttpResponse without escaping',
      language: ['python'],
    })

    // SQL Injection sinks — require a DB-ish receiver so `dao.query` / helpers
    // are not treated as SQL sinks (P02 polymorphic dispatch).
    this.addSinkPattern({
      pattern:
        /\b(?:db|database|conn|connection|client|pool|knex|sequelize|prisma|sql|mysql|pg|postgres|sqlite)\.(?:query|execute)\s*\(/gi,
      type: 'sql_injection',
      context: 'sql',
      dangerLevel: 'critical',
      description: 'Database query execution',
      language: ['javascript', 'typescript', 'python'],
    })

    // Generic `.execute(` retained for ORMs that don't use a db-ish name
    this.addSinkPattern({
      pattern: /\.execute\s*\(\s*[`'"]/g,
      type: 'sql_injection',
      context: 'sql',
      dangerLevel: 'critical',
      description: 'SQL execute with string literal',
      language: ['javascript', 'typescript', 'python'],
    })

    this.addSinkPattern({
      pattern: /(?:mysql_query|pg_query|mysqli_query)\s*\(/g,
      type: 'sql_injection',
      context: 'sql',
      dangerLevel: 'critical',
      description: 'PHP database query',
      language: ['php'],
    })

    this.addSinkPattern({
      pattern: /cursor\.execute\s*\(/g,
      type: 'sql_injection',
      context: 'sql',
      dangerLevel: 'critical',
      description: 'Python database cursor execution',
      language: ['python'],
    })

    this.addSinkPattern({
      pattern: /Statement\.execute(?:Query|Update)?\s*\(/g,
      type: 'sql_injection',
      context: 'sql',
      dangerLevel: 'critical',
      description: 'Java JDBC statement execution',
      language: ['java'],
    })

    this.addSinkPattern({
      pattern:
        /(?:getWriter\s*\(\s*\)\s*\.|(?:^|[^.\w])out\s*\.)(?:print|println|write)\s*\(/g,
      type: 'xss',
      context: 'html_content',
      dangerLevel: 'high',
      description: 'Java servlet response writer output',
      language: ['java'],
    })

    this.addSinkPattern({
      pattern: /(?:response\.)?sendError\s*\(/g,
      type: 'xss',
      context: 'http',
      dangerLevel: 'high',
      description: 'Java servlet sendError with possible XSS payload',
      language: ['java'],
    })

    this.addSinkPattern({
      pattern: /Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(/g,
      type: 'command_injection',
      context: 'command',
      dangerLevel: 'critical',
      description: 'Java Runtime.exec',
      language: ['java'],
    })

    // Command Injection sinks
    this.addSinkPattern({
      pattern: /(?:exec|spawn|execSync|spawnSync)\s*\(/g,
      type: 'command_injection',
      context: 'shell',
      dangerLevel: 'critical',
      description: 'Node.js command execution',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /child_process\.exec\s*\(/g,
      type: 'command_injection',
      context: 'shell',
      dangerLevel: 'critical',
      description: 'Node.js child process execution',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /os\.system\s*\(/g,
      type: 'command_injection',
      context: 'shell',
      dangerLevel: 'critical',
      description: 'Python os.system command execution',
      language: ['python'],
    })

    this.addSinkPattern({
      pattern: /subprocess\.(?:call|run|Popen)\s*\(/g,
      type: 'command_injection',
      context: 'shell',
      dangerLevel: 'critical',
      description: 'Python subprocess execution',
      language: ['python'],
    })

    this.addSinkPattern({
      pattern: /asyncio\.create_subprocess_shell\s*\(/g,
      type: 'command_injection',
      context: 'shell',
      dangerLevel: 'critical',
      description: 'Python asyncio subprocess shell execution',
      language: ['python'],
    })

    this.addSinkPattern({
      pattern: /(?:shell_exec|exec|system|passthru|popen)\s*\(/g,
      type: 'command_injection',
      context: 'shell',
      dangerLevel: 'critical',
      description: 'PHP command execution',
      language: ['php'],
    })

    // Path Traversal sinks
    this.addSinkPattern({
      pattern:
        /fs\.(?:readFile|writeFile|readFileSync|writeFileSync|unlink|unlinkSync)\s*\(/g,
      type: 'path_traversal',
      context: 'file_path',
      dangerLevel: 'high',
      description: 'Node.js file system operations',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /\bres\.sendFile\s*\(/g,
      type: 'path_traversal',
      context: 'file_path',
      dangerLevel: 'high',
      description: 'Express res.sendFile - potential path traversal',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /fs\.promises\.(?:readFile|writeFile|unlink)\s*\(/g,
      type: 'path_traversal',
      context: 'file_path',
      dangerLevel: 'high',
      description: 'Node.js fs.promises file operations',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /open\s*\(/g,
      type: 'path_traversal',
      context: 'file_path',
      dangerLevel: 'high',
      description: 'Python file open',
      language: ['python'],
    })

    this.addSinkPattern({
      pattern: /Path\s*\([^)]*\)\.(?:read_text|write_text)\s*\(/g,
      type: 'path_traversal',
      context: 'file_path',
      dangerLevel: 'medium',
      description: 'Python pathlib Path.read_text/write_text',
      language: ['python'],
    })

    this.addSinkPattern({
      pattern: /\bFileResponse\s*\(/g,
      type: 'path_traversal',
      context: 'file_path',
      dangerLevel: 'low',
      description: 'Django/Starlette FileResponse - potential path traversal',
      language: ['python'],
    })

    this.addSinkPattern({
      pattern: /\bsend_file\s*\(/g,
      type: 'path_traversal',
      context: 'file_path',
      dangerLevel: 'low',
      description: 'Flask send_file - potential path traversal',
      language: ['python'],
    })

    this.addSinkPattern({
      pattern:
        /(?:fopen|file_get_contents|file_put_contents|include|require)\s*\(/g,
      type: 'path_traversal',
      context: 'file_path',
      dangerLevel: 'high',
      description: 'PHP file operations',
      language: ['php'],
    })

    // JavaScript eval sinks
    this.addSinkPattern({
      pattern: /\beval\s*\(/g,
      type: 'code_injection',
      context: 'javascript',
      dangerLevel: 'critical',
      description: 'JavaScript eval execution',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /new\s+Function\s*\(/g,
      type: 'code_injection',
      context: 'javascript',
      dangerLevel: 'critical',
      description: 'Dynamic function creation',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /setTimeout\s*\(\s*['"`]/g,
      type: 'code_injection',
      context: 'javascript',
      dangerLevel: 'high',
      description: 'setTimeout with string argument',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /vm\.runInNewContext\s*\(|vm\.runInContext\s*\(/g,
      type: 'code_injection',
      context: 'javascript',
      dangerLevel: 'medium',
      description: 'Node.js vm module dynamic code execution',
      language: ['javascript', 'typescript'],
    })

    // Java Deserialization sinks (CWE-502) - CRITICAL for RCE
    this.addSinkPattern({
      pattern: /\.readObject\s*\(\s*\)/g,
      type: 'deserialization',
      context: 'serialization',
      dangerLevel: 'critical',
      description:
        'Java ObjectInputStream.readObject() - insecure deserialization',
      language: ['java'],
    })

    this.addSinkPattern({
      pattern: /new\s+ObjectInputStream\s*\(/g,
      type: 'deserialization',
      context: 'serialization',
      dangerLevel: 'critical',
      description: 'Java ObjectInputStream instantiation with untrusted data',
      language: ['java'],
    })

    this.addSinkPattern({
      pattern: /XMLDecoder\s*\(/g,
      type: 'deserialization',
      context: 'serialization',
      dangerLevel: 'critical',
      description: 'Java XMLDecoder - insecure XML deserialization',
      language: ['java'],
    })

    this.addSinkPattern({
      pattern: /\.fromXML\s*\(/g,
      type: 'deserialization',
      context: 'serialization',
      dangerLevel: 'critical',
      description: 'XStream fromXML - insecure XML deserialization',
      language: ['java'],
    })

    // Python Deserialization sinks (CWE-502)
    this.addSinkPattern({
      pattern: /pickle\.loads?\s*\(/g,
      type: 'deserialization',
      context: 'serialization',
      dangerLevel: 'critical',
      description: 'Python pickle deserialization - code execution risk',
      language: ['python'],
    })

    this.addSinkPattern({
      pattern: /yaml\.load\s*\(/g,
      type: 'deserialization',
      context: 'serialization',
      dangerLevel: 'high',
      description: 'Python yaml.load without SafeLoader - code execution risk',
      language: ['python'],
    })

    // PHP Deserialization sink (CWE-502)
    this.addSinkPattern({
      pattern: /unserialize\s*\(/g,
      type: 'deserialization',
      context: 'serialization',
      dangerLevel: 'critical',
      description: 'PHP unserialize - object injection risk',
      language: ['php'],
    })

    // =========================================================================
    // ADDITIONAL COMPREHENSIVE SINK PATTERNS
    // =========================================================================

    // LDAP Injection sinks (CWE-90)
    this.addSinkPattern({
      pattern: /ldap_search\s*\(/g,
      type: 'ldap_injection',
      context: 'ldap',
      dangerLevel: 'critical',
      description: 'PHP LDAP search',
      language: ['php'],
    })

    this.addSinkPattern({
      pattern: /connection\.search\s*\(/g,
      type: 'ldap_injection',
      context: 'ldap',
      dangerLevel: 'critical',
      description: 'Python/Node.js LDAP search',
      language: ['python', 'javascript', 'typescript'],
    })

    // Trust Boundary Violation sinks (CWE-501) - unvalidated data crossing
    // into a trusted store (session) alongside trusted application state.
    // Tolerates a TS type-cast between the session ref and the property
    // access (`(req.session as any).username = `), not just the direct
    // `req.session.username = ` shape.
    this.addSinkPattern({
      pattern:
        /\breq(?:uest)?\.session\b(?:\s+as\s+\w+)?\)?(?:\.\w+|\[[^\]]+\])\s*=(?!=)/g,
      type: 'trust_boundary_violation',
      context: 'session',
      dangerLevel: 'medium',
      description:
        'Request-derived value assigned directly into the session store without validation',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern:
        /(?:ctx|context|dirContext|directoryContext|ldapContext)\.search\s*\(/g,
      type: 'ldap_injection',
      context: 'ldap',
      dangerLevel: 'critical',
      description: 'Java LDAP search',
      language: ['java'],
    })

    // NoSQL Injection sinks (CWE-943)
    this.addSinkPattern({
      pattern: /\$where\s*:/g,
      type: 'nosql_injection',
      context: 'nosql',
      dangerLevel: 'critical',
      description: 'MongoDB $where operator - code execution risk',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /\.aggregate\s*\(/g,
      type: 'nosql_injection',
      context: 'nosql',
      dangerLevel: 'high',
      description: 'MongoDB aggregation pipeline',
      language: ['javascript', 'typescript', 'python'],
    })

    // Template Injection sinks (CWE-1336) — compile/render of user-controlled
    // template source is RCE (Pug #{…}, Handlebars helpers, etc.).
    this.addSinkPattern({
      pattern: /render_template_string\s*\(/g,
      type: 'ssti',
      context: 'template',
      dangerLevel: 'critical',
      description: 'Flask render_template_string - SSTI risk',
      language: ['python'],
    })

    this.addSinkPattern({
      pattern: /Template\s*\([^)]*\)\.render/g,
      type: 'ssti',
      context: 'template',
      dangerLevel: 'critical',
      description: 'Jinja2 Template render - SSTI risk',
      language: ['python'],
    })

    this.addSinkPattern({
      pattern: /ejs\.(?:render|compile)\s*\(/g,
      type: 'ssti',
      context: 'template',
      dangerLevel: 'critical',
      description: 'EJS render/compile - template injection risk',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /pug\.(?:render|compile)\s*\(/g,
      type: 'ssti',
      context: 'template',
      dangerLevel: 'critical',
      description: 'Pug render/compile - template injection / RCE risk',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /jade\.(?:render|compile)\s*\(/g,
      type: 'ssti',
      context: 'template',
      dangerLevel: 'critical',
      description: 'Jade render/compile - template injection risk',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /(?:Handlebars|handlebars)\.compile\s*\(/g,
      type: 'ssti',
      context: 'template',
      dangerLevel: 'critical',
      description: 'Handlebars compile - template injection risk',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /nunjucks\.render(?:String)?\s*\(/g,
      type: 'ssti',
      context: 'template',
      dangerLevel: 'critical',
      description: 'Nunjucks renderString - template injection risk',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /mustache\.render\s*\(/g,
      type: 'ssti',
      context: 'template',
      dangerLevel: 'critical',
      description: 'Mustache render - template injection risk',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /ERB\.new\s*\(/g,
      type: 'ssti',
      context: 'template',
      dangerLevel: 'critical',
      description: 'Ruby ERB - template injection risk',
      language: ['ruby'],
    })

    // SSRF sinks (CWE-918)
    this.addSinkPattern({
      pattern: /axios\.(?:get|post|put|delete)\s*\(/g,
      type: 'ssrf',
      context: 'http',
      dangerLevel: 'high',
      description: 'Axios HTTP request - potential SSRF',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /fetch\s*\(/g,
      type: 'ssrf',
      context: 'http',
      dangerLevel: 'high',
      description: 'Fetch API - potential SSRF',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /requests\.(?:get|post|put|delete)\s*\(/g,
      type: 'ssrf',
      context: 'http',
      dangerLevel: 'high',
      description: 'Python requests - potential SSRF',
      language: ['python'],
    })

    this.addSinkPattern({
      pattern: /urllib\.request\.urlopen\s*\(/g,
      type: 'ssrf',
      context: 'http',
      dangerLevel: 'high',
      description: 'Python urllib - potential SSRF',
      language: ['python'],
    })

    this.addSinkPattern({
      pattern: /file_get_contents\s*\(/g,
      type: 'ssrf',
      context: 'http',
      dangerLevel: 'high',
      description: 'PHP file_get_contents - potential SSRF/LFI',
      language: ['php'],
    })

    this.addSinkPattern({
      pattern: /curl_exec\s*\(/g,
      type: 'ssrf',
      context: 'http',
      dangerLevel: 'high',
      description: 'PHP cURL - potential SSRF',
      language: ['php'],
    })

    this.addSinkPattern({
      pattern: /\bgot\.(?:get|post|put|delete|patch|head)\s*\(/g,
      type: 'ssrf',
      context: 'http',
      dangerLevel: 'high',
      description: 'got HTTP client - potential SSRF',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /\bsuperagent\.(?:get|post|put|delete|patch|head)\s*\(/g,
      type: 'ssrf',
      context: 'http',
      dangerLevel: 'high',
      description: 'superagent HTTP client - potential SSRF',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /\bundici\.(?:request|fetch|stream|pipeline)\s*\(/g,
      type: 'ssrf',
      context: 'http',
      dangerLevel: 'high',
      description: 'undici HTTP client - potential SSRF',
      language: ['javascript', 'typescript'],
    })

    // Bare Node http/https module — receiver-qualified so it doesn't
    // collide with unrelated `.request(`/`.get(` calls on arbitrary objects.
    this.addSinkPattern({
      pattern: /\bhttps?\.(?:request|get)\s*\(/g,
      type: 'ssrf',
      context: 'http',
      dangerLevel: 'high',
      description: 'Node http(s) module request - potential SSRF',
      language: ['javascript', 'typescript'],
    })

    // Open Redirect sinks (CWE-601)
    this.addSinkPattern({
      pattern: /res\.redirect\s*\(/g,
      type: 'open_redirect',
      context: 'url',
      dangerLevel: 'medium',
      description: 'Express redirect - potential open redirect',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /location\.(?:href|replace|assign)\s*=/g,
      type: 'open_redirect',
      context: 'url',
      dangerLevel: 'medium',
      description: 'Client-side redirect - potential open redirect',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /header\s*\(\s*['"]Location:/g,
      type: 'open_redirect',
      context: 'url',
      dangerLevel: 'medium',
      description: 'PHP header redirect - potential open redirect',
      language: ['php'],
    })

    this.addSinkPattern({
      pattern: /HttpResponseRedirect\s*\(/g,
      type: 'open_redirect',
      context: 'url',
      dangerLevel: 'medium',
      description: 'Django redirect - potential open redirect',
      language: ['python'],
    })

    this.addSinkPattern({
      pattern: /response\.sendRedirect\s*\(/g,
      type: 'open_redirect',
      context: 'url',
      dangerLevel: 'medium',
      description: 'Java redirect - potential open redirect',
      language: ['java'],
    })

    // XXE sinks (CWE-611)
    this.addSinkPattern({
      pattern: /DocumentBuilderFactory\.newInstance\s*\(/g,
      type: 'xxe',
      context: 'xml',
      dangerLevel: 'critical',
      description: 'Java XML parser - potential XXE',
      language: ['java'],
    })

    this.addSinkPattern({
      pattern: /SAXParserFactory\.newInstance\s*\(/g,
      type: 'xxe',
      context: 'xml',
      dangerLevel: 'critical',
      description: 'Java SAX parser - potential XXE',
      language: ['java'],
    })

    this.addSinkPattern({
      pattern: /etree\.parse\s*\(/g,
      type: 'xxe',
      context: 'xml',
      dangerLevel: 'critical',
      description: 'Python lxml parser - potential XXE',
      language: ['python'],
    })

    this.addSinkPattern({
      pattern: /simplexml_load_string\s*\(/g,
      type: 'xxe',
      context: 'xml',
      dangerLevel: 'critical',
      description: 'PHP SimpleXML - potential XXE',
      language: ['php'],
    })

    this.addSinkPattern({
      pattern: /DOMDocument.*?loadXML\s*\(/g,
      type: 'xxe',
      context: 'xml',
      dangerLevel: 'critical',
      description: 'PHP DOMDocument - potential XXE',
      language: ['php'],
    })

    // Log Injection sinks (CWE-117)
    this.addSinkPattern({
      pattern: /(?:console|logger|log)\.(?:log|info|warn|error|debug)\s*\(/g,
      type: 'log_injection',
      context: 'log',
      dangerLevel: 'medium',
      description: 'Logging function - potential log injection',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /logging\.(?:info|warning|error|debug)\s*\(/g,
      type: 'log_injection',
      context: 'log',
      dangerLevel: 'medium',
      description: 'Python logging - potential log injection',
      language: ['python'],
    })

    // Prototype Pollution sinks (CWE-1321)
    this.addSinkPattern({
      pattern: /Object\.assign\s*\(/g,
      type: 'prototype_pollution',
      context: 'javascript',
      dangerLevel: 'high',
      description: 'Object.assign - potential prototype pollution',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /(?:_|lodash)\.(?:merge|extend|defaultsDeep|set)\s*\(/g,
      type: 'prototype_pollution',
      context: 'javascript',
      dangerLevel: 'high',
      description: 'Lodash merge/extend - potential prototype pollution',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /\w+\[\s*key\s*\]\s*=\s*\w+\[\s*key\s*\]/g,
      type: 'prototype_pollution',
      context: 'javascript',
      dangerLevel: 'high',
      description:
        'Dynamic key copy without prototype-key rejection (recursive merge)',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /(?:deepMerge|unsafeMerge|recursiveMerge)\s*\(/g,
      type: 'prototype_pollution',
      context: 'javascript',
      dangerLevel: 'high',
      description:
        'Custom deep/recursive merge - potential prototype pollution',
      language: ['javascript', 'typescript'],
    })

    // Ruby sinks
    this.addSinkPattern({
      pattern: /system\s*\(/g,
      type: 'command_injection',
      context: 'shell',
      dangerLevel: 'critical',
      description: 'Ruby system command execution',
      language: ['ruby'],
    })

    this.addSinkPattern({
      pattern: /eval\s*\(/g,
      type: 'code_injection',
      context: 'ruby',
      dangerLevel: 'critical',
      description: 'Ruby eval - code injection risk',
      language: ['ruby'],
    })

    this.addSinkPattern({
      pattern: /send_file\s*\(/g,
      type: 'path_traversal',
      context: 'file_path',
      dangerLevel: 'high',
      description: 'Ruby send_file - path traversal risk',
      language: ['ruby'],
    })

    // C#/.NET sinks
    this.addSinkPattern({
      pattern: /SqlCommand\s*\(/g,
      type: 'sql_injection',
      context: 'sql',
      dangerLevel: 'critical',
      description: '.NET SqlCommand - SQL injection risk',
      language: ['csharp'],
    })

    this.addSinkPattern({
      pattern: /Process\.Start\s*\(/g,
      type: 'command_injection',
      context: 'shell',
      dangerLevel: 'critical',
      description: '.NET Process.Start - command injection risk',
      language: ['csharp'],
    })

    this.addSinkPattern({
      pattern: /BinaryFormatter.*?Deserialize/g,
      type: 'deserialization',
      context: 'serialization',
      dangerLevel: 'critical',
      description: '.NET BinaryFormatter - insecure deserialization',
      language: ['csharp'],
    })

    // Go sinks
    this.addSinkPattern({
      pattern: /exec\.Command\s*\(/g,
      type: 'command_injection',
      context: 'shell',
      dangerLevel: 'critical',
      description: 'Go exec.Command - command injection risk',
      language: ['go'],
    })

    this.addSinkPattern({
      pattern: /db\.(?:Query|Exec)\s*\(/g,
      type: 'sql_injection',
      context: 'sql',
      dangerLevel: 'critical',
      description: 'Go database query - SQL injection risk',
      language: ['go'],
    })

    this.addSinkPattern({
      pattern: /template\.(?:HTML|JS)\s*\(/g,
      type: 'xss',
      context: 'html_content',
      dangerLevel: 'high',
      description: 'Go template - XSS risk if user input',
      language: ['go'],
    })

    // Additional dangerous jQuery/DOM sinks
    this.addSinkPattern({
      pattern: /\$\([^)]*\)\.(?:html|append|prepend|after|before)\s*\(/g,
      type: 'xss',
      context: 'html_content',
      dangerLevel: 'critical',
      description: 'jQuery HTML manipulation - XSS risk',
      language: ['javascript', 'typescript'],
    })

    this.addSinkPattern({
      pattern: /\.setAttribute\s*\(\s*['"]on/g,
      type: 'xss',
      context: 'html_attribute',
      dangerLevel: 'critical',
      description: 'Event handler attribute - XSS risk',
      language: ['javascript', 'typescript'],
    })

    // Angular-specific sinks
    this.addSinkPattern({
      pattern: /bypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\(/g,
      type: 'xss',
      context: 'html_content',
      dangerLevel: 'critical',
      description: 'Angular security bypass - XSS risk if misused',
      language: ['typescript'],
    })

    // Vue-specific sinks
    this.addSinkPattern({
      pattern: /v-html\s*=/g,
      type: 'xss',
      context: 'html_content',
      dangerLevel: 'high',
      description: 'Vue v-html directive - XSS risk',
      language: ['javascript', 'typescript'],
    })
  }

  /**
   * Initialize sanitizer patterns
   */
  private initializeSanitizerPatterns(): void {
    const html = ['CWE-79']
    const sql = ['CWE-89']
    const shell = ['CWE-78']
    const path = ['CWE-22']
    const ssrf = ['CWE-918']
    const deser = ['CWE-502']
    const ldap = ['CWE-90']
    const allow = ['CWE-501']

    // HTML sanitizers — cannot clear SQL or command injection.
    this.addSanitizerPattern(
      'javascript',
      /htmlspecialchars|escapeHtml|DOMPurify\.sanitize/g,
      html
    )
    this.addSanitizerPattern(
      'typescript',
      /htmlspecialchars|escapeHtml|DOMPurify\.sanitize/g,
      html
    )
    this.addSanitizerPattern('javascript', /\.textContent\s*=/g, html)
    this.addSanitizerPattern('typescript', /\.textContent\s*=/g, html)
    this.addSanitizerPattern('php', /htmlspecialchars|htmlentities/g, html)
    this.addSanitizerPattern('python', /html\.escape|bleach\.clean/g, html)

    // SQL sanitizers (parameterized queries). Still require a real binding.
    this.addSanitizerPattern('javascript', /\?\s*,\s*\[/g, sql)
    this.addSanitizerPattern('javascript', /\$\d+/g, sql)
    this.addSanitizerPattern('typescript', /\?\s*,\s*\[/g, sql)
    this.addSanitizerPattern('typescript', /\$\d+/g, sql)
    this.addSanitizerPattern('python', /%s.*?,.*?\(/g, sql)
    this.addSanitizerPattern('php', /prepare\s*\(/g, sql)

    // Shell sanitizers
    this.addSanitizerPattern(
      'javascript',
      /shellwords\.escape|shell-quote/g,
      shell
    )
    this.addSanitizerPattern('python', /shlex\.quote/g, shell)
    this.addSanitizerPattern('php', /escapeshellarg|escapeshellcmd/g, shell)

    // Path sanitizers — basename strips traversal; resolve/normalize alone do NOT
    this.addSanitizerPattern('javascript', /path\.basename\s*\(/g, path)
    this.addSanitizerPattern('typescript', /path\.basename\s*\(/g, path)
    // SSRF: generic URL/path validation before outbound requests
    this.addSanitizerPattern('javascript', /sanitize(?:Path|Url|URL)\s*\(/g, ssrf)
    this.addSanitizerPattern('typescript', /sanitize(?:Path|Url|URL)\s*\(/g, ssrf)
    this.addSanitizerPattern('javascript', /validate(?:Url|URL|Host)\s*\(/g, ssrf)
    this.addSanitizerPattern('typescript', /validate(?:Url|URL|Host)\s*\(/g, ssrf)
    this.addSanitizerPattern(
      'javascript',
      /isAllowed(?:Host|Url|URL|Domain)\s*\(/g,
      ssrf
    )
    this.addSanitizerPattern(
      'typescript',
      /isAllowed(?:Host|Url|URL|Domain)\s*\(/g,
      ssrf
    )
    this.addSanitizerPattern(
      'python',
      /os\.path\.(?:abspath|realpath|basename)/g,
      path
    )

    // Java deserialization sanitizers
    this.addSanitizerPattern('java', /ObjectInputFilter/g, deser)
    this.addSanitizerPattern('java', /setObjectInputFilter/g, deser)
    this.addSanitizerPattern('java', /\.createFilter\s*\(/g, deser)

    // Java HTML-encoding sanitizers (CWE-79)
    this.addSanitizerPattern('java', /HtmlUtils\.htmlEscape\s*\(/g, html)
    this.addSanitizerPattern('java', /ESAPI\.encoder\s*\(\s*\)/g, html)
    this.addSanitizerPattern('java', /StringEscapeUtils\.escapeHtml4?\s*\(/g, html)
    this.addSanitizerPattern('java', /Encode\.forHtml\s*\(/g, html)

    // Java LDAP-escaping sanitizers (CWE-90)
    this.addSanitizerPattern('java', /LdapEncoder\.filterEncode\s*\(/g, ldap)
    this.addSanitizerPattern('java', /Rdn\.escapeValue\s*\(/g, ldap)

    // Allowlist-narrowing ternary/conditional (CWE-501):
    // `ALLOWLIST.includes(param) ? param : 'guest'` constrains the value to
    // a known-safe finite set before it reaches the sink, even though the
    // tainted identifier still appears literally on the sink line.
    this.addSanitizerPattern(
      'javascript',
      /\w+\.includes\s*\([^)]*\)\s*\?\s*\w+\s*:/g,
      allow
    )
    this.addSanitizerPattern(
      'typescript',
      /\w+\.includes\s*\([^)]*\)\s*\?\s*\w+\s*:/g,
      allow
    )
  }

  /**
   * Add a taint source pattern
   */
  private addSourcePattern(pattern: TaintSourcePattern): void {
    for (const lang of pattern.language) {
      if (!this.sourcePatterns.has(lang)) {
        this.sourcePatterns.set(lang, [])
      }
      this.sourcePatterns.get(lang)!.push(pattern)
    }
  }

  /**
   * Add a taint sink pattern
   */
  private addSinkPattern(pattern: TaintSinkPattern): void {
    for (const lang of pattern.language) {
      if (!this.sinkPatterns.has(lang)) {
        this.sinkPatterns.set(lang, [])
      }
      this.sinkPatterns.get(lang)!.push(pattern)
    }
  }

  /**
   * Add a sanitizer pattern
   */
  private addSanitizerPattern(
    language: string,
    pattern: RegExp,
    cwes: readonly string[] = ['*']
  ): void {
    if (!this.sanitizerPatterns.has(language)) {
      this.sanitizerPatterns.set(language, [])
    }
    this.sanitizerPatterns.get(language)!.push({ pattern, cwes })
  }

  /**
   * Identify all taint sources in code
   */
  public identifySources(code: string, language: string): TaintSource[] {
    const sources: TaintSource[] = []
    const patterns = this.sourcePatterns.get(language) || []
    // Blank comments so regex sources cannot fire on comment text
    const lines = blankOutComments(code, language).split('\n')
    const budget = new TimeBudget(DEFAULT_PATTERN_MATCH_BUDGET_MS)

    for (const pattern of patterns) {
      if (budget.isExpired()) break
      for (let lineIndex = 0; lineIndex < lines.length; lineIndex++) {
        const line = lines[lineIndex]
        const matches = Array.from(line.matchAll(pattern.pattern))

        for (const match of matches) {
          const matchIndex = match.index || 0
          let variable = this.extractVariableName(line, matchIndex)

          // for...of destructuring: `for (const [name, value] of Object.entries(req.headers))`.
          // The actual tainted binding used downstream (e.g. `param = String(value)`)
          // is the destructured loop variable, not the raw source expression text
          // (`req.headers`) extractVariableName returns — a for-of has no `=`, so
          // the assignment-target fallback below can never recover it either.
          const forOfDestructure = line
            .substring(0, matchIndex)
            .match(
              /for\s*\(\s*(?:const|let|var)\s+\[\s*([A-Za-z_$][\w$]*)\s*(?:,\s*([A-Za-z_$][\w$]*)\s*)?\]\s+of\s+/
            )
          if (forOfDestructure) {
            variable = forOfDestructure[2] || forOfDestructure[1]
          } else if (!variable || variable.includes('.')) {
            // Fall back to assignment target for patterns like request.getParameter()
            // so we properly taint variables that store untrusted request data.
            const assignmentMatch = line
              .substring(0, matchIndex)
              .match(/([A-Za-z_$][\w$]*)\s*=\s*[^=]*$/)

            if (assignmentMatch?.[1]) {
              variable = assignmentMatch[1]
            }
          }

          sources.push({
            type: pattern.type,
            location: {
              line: lineIndex + 1,
              column: (match.index || 0) + 1,
            },
            variable,
            trustLevel: pattern.trustLevel,
            description: pattern.description,
          })
        }
      }
    }

    return sources
  }

  /**
   * Identify all taint sinks in code
   */
  public identifySinks(code: string, language: string): TaintSink[] {
    const sinks: TaintSink[] = []
    const patterns = this.sinkPatterns.get(language) || []
    // Blank comments so regex sinks cannot fire on comment text (preserve offsets)
    const lines = blankOutComments(code, language).split('\n')
    const budget = new TimeBudget(DEFAULT_PATTERN_MATCH_BUDGET_MS)

    for (const pattern of patterns) {
      if (budget.isExpired()) break
      for (let lineIndex = 0; lineIndex < lines.length; lineIndex++) {
        const line = lines[lineIndex]
        const matches = Array.from(line.matchAll(pattern.pattern))

        for (const match of matches) {
          const matchIndex = match.index || 0
          // Original line (pre-blank) for declaration checks
          const originalLine = code.split('\n')[lineIndex] || line
          if (!isCallSiteMatch(originalLine, matchIndex)) {
            continue
          }
          sinks.push({
            type: pattern.type,
            location: {
              line: lineIndex + 1,
              column: (match.index || 0) + 1,
            },
            function: match[0],
            context: pattern.context,
            dangerLevel: pattern.dangerLevel,
          })
        }
      }
    }

    return sinks
  }

  /**
   * Propagate taint through data flow graph
   * Implements Task 8.3: Implement taint propagation
   */
  public propagateTaint(
    sources: TaintSource[],
    flowGraph: DataFlowGraph
  ): Map<string, TaintInfo> {
    const tainted = new Map<string, TaintInfo>()
    const queue: TaintPathNode[] = sources.map(s => ({
      variable: s.variable,
      location: s.location,
      operation: 'assign',
      source: s,
      depth: 0,
    }))

    const maxDepth = this.config.taintAnalysis.maxDepth
    const visited = new Set<string>()
    this.depthTruncations = 0

    while (queue.length > 0) {
      const node = queue.shift()!

      // Skip if already visited
      if (visited.has(node.variable)) {
        continue
      }
      visited.add(node.variable)

      // Stop if we've exceeded max depth. The node was reachable, so the
      // truncation is telemetry, not a proof that the longer path is safe.
      if (node.depth > maxDepth) {
        this.depthTruncations += 1
        continue
      }

      // Mark variable as tainted
      tainted.set(node.variable, {
        source: node.source!,
        path: this.buildPath(node),
        depth: node.depth,
        sanitized: false,
        sanitizers: [],
      })

      // Find all variables that receive data from this variable
      const targets = this.getTargetsFromGraph(flowGraph, node.variable)

      for (const target of targets) {
        const edge = this.findEdge(flowGraph, node.variable, target.variable)
        if (edge) {
          queue.push({
            variable: target.variable,
            location: target.location,
            operation: edge.operation,
            source: node.source,
            depth: node.depth + 1,
            parent: node,
          })
        }
      }
    }

    for (const variable of Array.from(tainted.keys())) {
      this.trackObjectProperties(variable, flowGraph, tainted)
    }
    this.recordDepthTruncations(flowGraph, maxDepth)

    return tainted
  }

  private recordDepthTruncations(
    flowGraph: DataFlowGraph,
    maxDepth: number
  ): void {
    const metadata = flowGraph.metadata ?? {}
    if (this.depthTruncations > 0) {
      metadata.taintDepthTruncations = this.depthTruncations
      metadata.taintMaxDepth = maxDepth
    } else {
      delete metadata.taintDepthTruncations
      delete metadata.taintMaxDepth
    }
    flowGraph.metadata = metadata
  }

  /**
   * Copy taint onto receiver-qualified property nodes (`a.prop`), never onto
   * another object's property that happens to share the same leaf name.
   */
  private trackObjectProperties(
    variable: string,
    flowGraph: DataFlowGraph,
    tainted: Map<string, TaintInfo>
  ): void {
    const parentTaint = tainted.get(variable)
    if (!parentTaint) return
    const escaped = this.escapeRegex(variable)
    const propertyPattern = new RegExp(
      `^${escaped}\\.[A-Za-z_$][\\w$]*$|^${escaped}\\[['"][\\w$]+['"]\\]$`
    )

    for (const [nodeVar] of Array.from(flowGraph.nodes)) {
      if (nodeVar === variable || !propertyPattern.test(nodeVar)) continue
      if (tainted.has(nodeVar)) continue
      tainted.set(nodeVar, {
        ...parentTaint,
        depth: parentTaint.depth + 1,
      })
    }
  }

  /**
   * Track taint through function parameters
   */
  private trackFunctionParameters(
    variable: string,
    flowGraph: DataFlowGraph,
    tainted: Map<string, TaintInfo>
  ): void {
    if (!this.config.taintAnalysis.trackThroughFunctions) {
      return
    }

    // Find function calls that use the tainted variable
    for (const edge of flowGraph.edges) {
      if (edge.operation === 'call' && edge.from === variable) {
        const parentTaint = tainted.get(variable)
        if (parentTaint) {
          tainted.set(edge.to, {
            ...parentTaint,
            depth: parentTaint.depth + 1,
          })
        }
      }
    }
  }

  /**
   * Find taint flows from sources to sinks
   * Implements Task 8.4: Implement taint flow detection
   */
  public findTaintFlows(
    taintedVariables: Map<string, TaintInfo>,
    sinks: TaintSink[],
    code: string,
    language: string
  ): TaintFlow[] {
    const flows: TaintFlow[] = []
    const lines = code.split('\n')

    for (const sink of sinks) {
      const sinkLine = sink.sourceLine || lines[sink.location.line - 1] || ''
      if (!sinkLine) continue

      let foundFlow = false

      // Extract variable names from the sink line
      const variablesInSink = this.extractVariablesFromLine(sinkLine)

      // Check if any tainted variable is used in the sink
      for (const varInSink of variablesInSink) {
        if (taintedVariables.has(varInSink)) {
          const taintInfo = taintedVariables.get(varInSink)!
          // Secondary DB-result sources must not self-match SQL sinks
          // (`.query(` is both a DB source pattern and a SQL sink pattern).
          if (
            taintInfo.source.type === 'database' &&
            /sql/i.test(String(sink.type || ''))
          ) {
            continue
          }
          const sanitized = this.checkSanitization(
            sinkLine,
            language,
            sink,
            namesOnTaintPath(taintInfo, varInSink),
            code,
            taintInfo.path
          )

          const flow: TaintFlow = {
            source: taintInfo.source,
            sink,
            path: taintInfo.path,
            sanitized: sanitized.isSanitized,
            sanitizers: sanitized.sanitizers,
            confidence: this.calculateConfidence(taintInfo, sink, sanitized),
          }

          flows.push(flow)
          foundFlow = true
          break
        }
      }

      // If not found with simple variable extraction, try pattern matching
      if (!foundFlow) {
        for (const [variable, taintInfo] of Array.from(taintedVariables)) {
          if (
            taintInfo.source.type === 'database' &&
            /sql/i.test(String(sink.type || ''))
          ) {
            continue
          }
          if (this.isVariableUsedInSink(variable, sinkLine, sink)) {
            const sanitized = this.checkSanitization(
              sinkLine,
              language,
              sink,
              namesOnTaintPath(taintInfo, variable),
              code,
              taintInfo.path
            )

            const flow: TaintFlow = {
              source: taintInfo.source,
              sink,
              path: taintInfo.path,
              sanitized: sanitized.isSanitized,
              sanitizers: sanitized.sanitizers,
              confidence: this.calculateConfidence(taintInfo, sink, sanitized),
            }

            flows.push(flow)
            break
          }
        }
      }
    }

    return flows
  }

  /**
   * Extract variable names from a line of code
   */
  private extractVariablesFromLine(line: string): string[] {
    const variables: string[] = []
    // Match simple variable names
    const simpleVarPattern = /\b([a-zA-Z_$][a-zA-Z0-9_$]*)\b/g
    let match
    while ((match = simpleVarPattern.exec(line)) !== null) {
      variables.push(match[1])
    }
    return variables
  }

  /**
   * Check if a variable is used in a sink line
   */
  private isVariableUsedInSink(
    variable: string,
    sinkLine: string,
    sink: TaintSink
  ): boolean {
    void sink
    // Check if the variable name appears in the sink line
    // Handle both simple variables and property access (e.g., req.query)
    const escapedVar = this.escapeRegex(variable)
    const variablePattern = new RegExp(`\\b${escapedVar}\\b|${escapedVar}`)
    if (variablePattern.test(sinkLine)) return true

    // P2i: `innerHTML = wrap(req)` — tainted wrap_result_L_C / wrap.return
    // do not appear as identifiers; match when the callee is invoked on the sink line.
    const resultMatch = variable.match(/^([A-Za-z_$][\w$]*)_result_\d+_\d+$/)
    if (resultMatch) {
      const callee = this.escapeRegex(resultMatch[1])
      if (new RegExp(`\\b${callee}\\s*\\(`).test(sinkLine)) return true
    }
    const returnMatch = variable.match(/^([A-Za-z_$][\w$]*)\.return$/)
    if (returnMatch) {
      const callee = this.escapeRegex(returnMatch[1])
      if (new RegExp(`\\b${callee}\\s*\\(`).test(sinkLine)) return true
    }

    return false
  }

  /**
   * A sanitizer counts only when it wraps a name on this taint path and its
   * CWE class matches the sink. A call on the same line that transforms a
   * different variable, or an HTML encoder in front of SQL, does not.
   */
  private checkSanitization(
    line: string,
    language: string,
    sink: TaintSink,
    taintedNames: string[],
    code = '',
    path: TaintPathNode[] = []
  ): { isSanitized: boolean; sanitizers: string[] } {
    const lines = code ? code.split('\n') : []
    const regions = [line]
    for (const step of path) {
      const stepLine = lines[step.location.line - 1]
      if (stepLine && !regions.includes(stepLine)) regions.push(stepLine)
    }

    const sanitizers: string[] = []
    for (const regionLine of regions) {
      sanitizers.push(
        ...this.sanitizersOnLine(regionLine, language, sink, taintedNames)
      )
    }

    // setObjectInputFilter(ois) sits on the receiver, outside the argument
    // list, and on a later line than the assignment that tainted the stream.
    if (
      sanitizers.length === 0 &&
      (sink.type === 'deserialization' || sink.context === 'serialization') &&
      code
    ) {
      const scanLines = lines.length > 0 ? lines : code.split('\n')
      for (const regionLine of scanLines) {
        if (
          !/setObjectInputFilter|ObjectInputFilter|ValidatingObjectInputStream/.test(
            regionLine
          )
        ) {
          continue
        }
        if (
          taintedNames.length === 0 ||
          regionReferencesTainted(regionLine, taintedNames)
        ) {
          sanitizers.push('ObjectInputFilter')
          break
        }
      }
    }

    return {
      isSanitized: sanitizers.length > 0,
      sanitizers,
    }
  }

  private sanitizersOnLine(
    line: string,
    language: string,
    sink: TaintSink,
    taintedNames: string[]
  ): string[] {
    const scanned = blankOutComments(line, language)
    const patterns = this.sanitizerPatterns.get(language) || []
    const sanitizers: string[] = []
    const sinkCwe = cweForSink(sink)

    for (const rule of patterns) {
      if (!sanitizerClearsCwe(rule.cwes, sinkCwe)) continue
      const flags = rule.pattern.flags.includes('g')
        ? rule.pattern.flags
        : `${rule.pattern.flags}g`
      const pattern = new RegExp(rule.pattern.source, flags)
      for (const match of scanned.matchAll(pattern)) {
        const at = match.index ?? 0
        if (
          !sanitizerTouchesTainted(scanned, at, match[0], taintedNames)
        ) {
          continue
        }
        sanitizers.push(match[0])
      }
    }

    if (isParameterizedSql(scanned, sink, taintedNames)) {
      sanitizers.push('parameterized_query')
    }

    return sanitizers
  }

  /**
   * Calculate confidence score for a taint flow
   */
  private calculateConfidence(
    taintInfo: TaintInfo,
    sink: TaintSink,
    sanitization: { isSanitized: boolean; sanitizers: string[] }
  ): number {
    let confidence = 1.0

    // Reduce confidence based on path length
    confidence -= taintInfo.depth * 0.05

    // Reduce confidence if sanitized
    if (sanitization.isSanitized) {
      confidence *= 0.3
    }

    // Adjust based on trust level
    if (taintInfo.source.trustLevel === 'partially_trusted') {
      confidence *= 0.7
    } else if (taintInfo.source.trustLevel === 'trusted') {
      confidence *= 0.3
    }

    // Elevate confidence when unsanitized taint reaches a known Node FS sink
    if (
      !sanitization.isSanitized &&
      (sink.type === 'path_traversal' || sink.context === 'file_path') &&
      /(?:readFile|writeFile|createReadStream|unlink|sendFile)/.test(
        sink.function || ''
      )
    ) {
      return 1.0
    }

    // Elevate confidence for SSTI / template-engine RCE sinks
    if (
      !sanitization.isSanitized &&
      (sink.type === 'ssti' || sink.context === 'template') &&
      /(?:compile|render|renderString|renderFile)/.test(sink.function || '')
    ) {
      return 1.0
    }

    // Ensure confidence is between 0 and 1
    return Math.max(0, Math.min(1, confidence))
  }

  /**
   * Generate complete flow description
   */
  public generateFlowDescription(flow: TaintFlow): string {
    const pathDescription = flow.path
      .map((node, index) => {
        const prefix = index === 0 ? 'Source' : `Step ${index}`
        return `${prefix}: ${node.variable} at line ${node.location.line} (${node.operation})`
      })
      .join(' → ')

    const sinkDescription = `Sink: ${flow.sink.function} at line ${flow.sink.location.line} (${flow.sink.type})`

    let description = `Taint flow detected:\n${pathDescription} → ${sinkDescription}`

    if (flow.sanitized) {
      description += `\n⚠️ Partially sanitized by: ${flow.sanitizers.join(', ')}`
    }

    description += `\nConfidence: ${(flow.confidence * 100).toFixed(1)}%`

    return description
  }

  /**
   * Main analysis method.
   * P2d: when `crossFile` is provided, also scan imported callee bodies for sinks
   * so arg→param DFG edges can prove source(entry)→sink(dep) without pattern merge.
   */
  public async analyze(
    code: string,
    language: string,
    dataFlowGraph: DataFlowGraph,
    crossFile?: { fileMap: Map<string, string>; entryPath: string }
  ): Promise<TaintFlow[]> {
    // Step 1: Identify all taint sources (entry + imported callee bodies)
    const sources = this.identifySources(code, language)
    // X01: drop sources that only appear on constant-false dead branches
    const deadLines = new Set<number>(
      Array.isArray(dataFlowGraph.metadata?.deadLines)
        ? (dataFlowGraph.metadata!.deadLines as number[])
        : []
    )
    // Dead-line metadata comes from the JS/TS AST. Applying it to Java or PHP
    // drops real sources when that parser cannot read the file.
    const honorDeadLines =
      language === 'javascript' ||
      language === 'typescript' ||
      language === 'tsx' ||
      language === 'jsx'
    const liveSources =
      honorDeadLines && deadLines.size > 0
        ? sources.filter(s => !deadLines.has(s.location.line))
        : sources
    if (crossFile?.fileMap?.size) {
      liveSources.push(
        ...this.identifyCrossFileCalleeSources(
          code,
          language,
          dataFlowGraph,
          crossFile
        )
      )
    }

    // Step 2: Propagate taint through data flow graph
    const taintedVariables = this.propagateTaint(liveSources, dataFlowGraph)
    if (this.depthTruncations > 0) {
      const metadata = dataFlowGraph.metadata ?? {}
      metadata.taintDepthTruncations = this.depthTruncations
      metadata.taintMaxDepth = this.config.taintAnalysis.maxDepth
      dataFlowGraph.metadata = metadata
    }

    // Step 3: Identify dangerous sinks (entry + nested imported callees)
    const sinks = this.identifySinks(code, language)
    if (crossFile?.fileMap?.size) {
      sinks.push(
        ...this.identifyCrossFileCalleeSinks(
          code,
          language,
          dataFlowGraph,
          crossFile
        )
      )
    }

    // Step 4: Find paths from sources to sinks
    const flows = this.findTaintFlows(taintedVariables, sinks, code, language)

    return flows
  }

  /**
   * P2f: sources that appear inside imported (nested) callee bodies.
   * Entry may only pass `req`; the real `req.body.x` read lives in a dependency.
   */
  private identifyCrossFileCalleeSources(
    entryCode: string,
    language: string,
    dataFlowGraph: DataFlowGraph,
    crossFile: { fileMap: Map<string, string>; entryPath: string }
  ): TaintSource[] {
    const imported = resolveImportedFunctions(crossFile, language)
    const deep = expandNestedImportedFunctions(imported, crossFile, language, 2)
    if (deep.size === 0) return []

    const involved = new Set<string>()
    for (const key of dataFlowGraph.nodes.keys()) {
      for (const name of deep.keys()) {
        if (
          key === name ||
          key.startsWith(`${name}.`) ||
          key.startsWith(`${name}_result_`)
        ) {
          involved.add(name)
        }
      }
    }
    for (const edge of dataFlowGraph.edges) {
      const fn = edge.metadata?.function
      if (typeof fn === 'string' && deep.has(fn)) involved.add(fn)
    }

    const sources: TaintSource[] = []
    const seenPaths = new Set<string>()
    for (const localName of involved) {
      const def = deep.get(localName)
      const fromPath = def?.sourcePath
      if (!fromPath || seenPaths.has(fromPath)) continue
      seenPaths.add(fromPath)
      const depCode = crossFile.fileMap.get(fromPath)
      if (!depCode) continue
      for (const src of this.identifySources(depCode, language)) {
        sources.push({
          ...src,
          location: {
            ...src.location,
            file: fromPath,
          },
          description: src.description
            ? `[${fromPath}] ${src.description}`
            : `Cross-file source in ${fromPath}`,
        })
      }
    }
    return sources
  }

  /**
   * P2d/P2f: sinks inside relative-import callee bodies (incl. nested hops)
   * that participate in the DFG — mirrors identifyCrossFileCalleeSources.
   */
  private identifyCrossFileCalleeSinks(
    entryCode: string,
    language: string,
    dataFlowGraph: DataFlowGraph,
    crossFile: { fileMap: Map<string, string>; entryPath: string }
  ): TaintSink[] {
    const imported = resolveImportedFunctions(crossFile, language)
    const deep = expandNestedImportedFunctions(imported, crossFile, language, 2)
    if (deep.size === 0) return []

    const imports = collectRelativeImports(
      entryCode,
      crossFile.entryPath,
      crossFile.fileMap
    )
    const localToPath = new Map(
      imports.map(b => [b.localName, b.fromPath] as const)
    )

    const involved = new Set<string>()
    for (const key of dataFlowGraph.nodes.keys()) {
      for (const name of deep.keys()) {
        if (
          key === name ||
          key.startsWith(`${name}.`) ||
          key.startsWith(`${name}_result_`)
        ) {
          involved.add(name)
        }
      }
    }
    for (const edge of dataFlowGraph.edges) {
      const fn = edge.metadata?.function
      if (typeof fn === 'string' && deep.has(fn)) involved.add(fn)
    }

    const sinks: TaintSink[] = []
    const seenPaths = new Set<string>()
    for (const localName of involved) {
      const def = deep.get(localName)
      // Prefer ultimate body path (P2e re-exports / nested) over import specifier
      const fromPath = def?.sourcePath || localToPath.get(localName)
      if (!fromPath || seenPaths.has(fromPath)) continue
      seenPaths.add(fromPath)
      const depCode = crossFile.fileMap.get(fromPath)
      if (!depCode) continue

      for (const sink of this.identifySinks(depCode, language)) {
        const lines = depCode.split('\n')
        const sourceLine = lines[sink.location.line - 1] || ''
        sinks.push({
          ...sink,
          sourceLine,
          location: {
            ...sink.location,
            file: fromPath,
          },
        })
      }
    }
    return sinks
  }

  // ============================================================================
  // Helper Methods
  // ============================================================================

  /**
   * Extract variable name from a line at a given position
   */
  private extractVariableName(line: string, position: number): string {
    // Try to extract the full expression (e.g., req.query, req.body)
    const beforeMatch = line.substring(0, position + 20)
    const afterMatch = line.substring(position)

    // Match patterns like req.query.id, req.body.name, etc.
    const fullMatch = beforeMatch.match(/(\w+(?:\.\w+)+)(?:\.\w+)?$/)?.[1]
    if (fullMatch) {
      return fullMatch
    }

    // Look backwards for the variable name
    let start = position
    while (start > 0 && /[\w.]/.test(line[start - 1])) {
      start--
    }

    // Look forwards for the end of variable name
    let end = position
    while (end < line.length && /[\w.]/.test(line[end])) {
      end++
    }

    // Extract the variable name (or use a default)
    const variable = line.substring(start, end).trim()
    return variable || `tainted_${position}`
  }

  /**
   * Build complete path from a taint path node
   */
  private buildPath(node: TaintPathNode): TaintPathNode[] {
    const path: TaintPathNode[] = []
    let current: TaintPathNode | undefined = node

    while (current) {
      path.unshift(current)
      current = current.parent
    }

    return path
  }

  /**
   * Get target variables from data flow graph
   */
  private getTargetsFromGraph(
    graph: DataFlowGraph,
    variable: string
  ): Array<{ variable: string; location: CodeLocation }> {
    const targets: Array<{ variable: string; location: CodeLocation }> = []

    for (const edge of graph.edges) {
      if (edge.from === variable) {
        const targetNode = graph.nodes.get(edge.to)
        if (targetNode) {
          targets.push({
            variable: edge.to,
            location: targetNode.location,
          })
        }
      }
    }

    return targets
  }

  /**
   * Find edge between two variables in data flow graph
   */
  private findEdge(
    graph: DataFlowGraph,
    from: string,
    to: string
  ): DataFlowEdge | undefined {
    return graph.edges.find(edge => edge.from === from && edge.to === to)
  }

  /**
   * Escape special regex characters
   */
  private escapeRegex(str: string): string {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  }

  /**
   * Get source patterns for a language
   */
  public getSourcePatterns(language: string): TaintSourcePattern[] {
    return this.sourcePatterns.get(language) || []
  }

  /**
   * Get sink patterns for a language
   */
  public getSinkPatterns(language: string): TaintSinkPattern[] {
    return this.sinkPatterns.get(language) || []
  }

  /**
   * Add custom source pattern
   */
  public addCustomSource(pattern: TaintSourcePattern): void {
    this.addSourcePattern(pattern)
  }

  /**
   * Add custom sink pattern
   */
  public addCustomSink(pattern: TaintSinkPattern): void {
    this.addSinkPattern(pattern)
  }

  /**
   * Add custom sanitizer regex for a language (pack-authored taint mode).
   */
  public addCustomSanitizer(language: string, pattern: RegExp): void {
    this.addSanitizerPattern(language, pattern)
  }
}
