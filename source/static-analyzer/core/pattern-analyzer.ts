/**
 * Pattern Analyzer for Enhanced Security Vulnerability Detection
 *
 * This module implements sophisticated pattern-based vulnerability detection with:
 * - Language-specific pattern selection
 * - Pattern confidence scoring
 * - Context-aware pattern matching
 * - Framework-specific pattern adaptation
 *
 * Task 3.1: Refactored pattern matching logic from StaticCodeAnalyzer
 * - Extracted pattern matching into dedicated PatternAnalyzer class
 * - Implemented language-specific pattern selection
 * - Added pattern confidence scoring
 */

import { IPatternAnalyzer, IRuleEngine } from '../interfaces'
import {
  AnalysisContext,
  CWERule,
  EnhancedSecurityIssue,
  ExecutionContext,
  Severity,
} from '../types'
import {
  isMatchInsideAll,
  isMatchInsideAny,
  offsetFromLineCol,
} from '../rules/packs/pattern-inside'
import { passesMetavariablePatterns } from '../rules/packs/metavariable-pattern'
import { passesMetavariableComparisons } from '../rules/packs/metavariable-comparison'
import {
  DEFAULT_PATTERN_MATCH_BUDGET_MS,
  TimeBudget,
} from '../utils/analysis-time-budget'
import { blankOutComments } from '../utils/comment-safe-text'
import { orderByPriority } from './rule-priority'
import { isCallSiteMatch } from '../utils/call-site-guard'
import { isLiteralOnlyConcat } from '../utils/literal-concat'

/**
 * Pattern match result with enhanced metadata
 */
interface PatternMatch {
  pattern: RegExp
  rule: CWERule
  match: RegExpMatchArray
  line: number
  column: number
  context?: ExecutionContext
  confidence: number
  matchedText: string
  /** Optional metavar captures for pack `fix:` templates */
  captures?: Record<string, string>
}

/**
 * Pattern confidence factors
 */
interface ConfidenceFactors {
  patternSpecificity: number // How specific is the pattern (0-1)
  contextMatch: number // Does context match expected usage (0-1)
  frameworkAlignment: number // Does it align with detected framework (0-1)
  dataFlowConfirmation: number // Is there data flow evidence (0-1)
  taintConfirmation: number // Is there taint flow evidence (0-1)
}

/**
 * Language inheritance mapping for pattern reuse
 */
const LANGUAGE_INHERITANCE: Record<string, string[]> = {
  typescript: ['javascript'],
  jsx: ['javascript'],
  tsx: ['typescript', 'javascript'],
}

/**
 * Pattern Analyzer Implementation
 *
 * Refactored from StaticCodeAnalyzer to provide dedicated pattern-based
 * vulnerability detection with enhanced confidence scoring and language-specific
 * pattern selection.
 */
export class PatternAnalyzer implements IPatternAnalyzer {
  private patterns: Map<string, Map<string, CWERule>> = new Map()
  private customPatterns: Map<string, CWERule> = new Map()
  private ruleEngine?: IRuleEngine
  // findMatches() previously called `new RegExp(pattern.source, ...)` on
  // every (line, pattern) combination — with ~40+ rule packs this recompiled
  // tens of thousands of RegExp objects per file, sometimes pushing whole-file
  // scan time past DEFAULT_PATTERN_MATCH_BUDGET_MS and silently truncating
  // the remaining lines (a real file: a single long line earlier in the file
  // made scanning cross the 4s budget and drop a genuine finding later in the
  // same file). Caching the "global" copy per source RegExp instance avoids
  // the recompilation cost without changing match semantics.
  private globalPatternCache = new WeakMap<RegExp, RegExp>()

  private getGlobalPattern(pattern: RegExp): RegExp {
    let cached = this.globalPatternCache.get(pattern)
    if (!cached) {
      cached = new RegExp(
        pattern.source,
        pattern.flags.includes('g') ? pattern.flags : pattern.flags + 'g'
      )
      this.globalPatternCache.set(pattern, cached)
    }
    cached.lastIndex = 0
    return cached
  }

  constructor(ruleEngine?: IRuleEngine) {
    this.ruleEngine = ruleEngine
    this.initializeDefaultPatterns()
  }

  /**
   * Sets the rule engine for pattern-rule integration
   */
  setRuleEngine(ruleEngine: IRuleEngine): void {
    this.ruleEngine = ruleEngine
  }

  /**
   * Analyzes code using pattern matching with language-specific patterns
   * and confidence scoring
   *
   * Task 3.1: Enhanced pattern matching with:
   * - Language-specific pattern selection with inheritance
   * - Pattern confidence scoring
   * - Context-aware boundary detection
   *
   * Task 3.3: Integration with Rule Engine
   * - Retrieves rules from RuleEngine
   * - Applies only enabled rules
   * - Maps pattern matches to CWE identifiers
   */
  async analyze(
    code: string,
    language: string,
    context: AnalysisContext
  ): Promise<EnhancedSecurityIssue[]> {
    const issues: EnhancedSecurityIssue[] = []
    // Match against comment-blanked text so regex cannot fire inside /* */ or //
    // (offsets/newlines preserved → line numbers stay correct).
    const lines = blankOutComments(code, language).split('\n')
    const budget = new TimeBudget(DEFAULT_PATTERN_MATCH_BUDGET_MS)

    // Get patterns from multiple sources
    let allPatterns: Map<string, CWERule>

    // Task 3.3: Connect to RuleEngine for rule retrieval
    if (this.ruleEngine) {
      // Get enabled rules from RuleEngine (key by ruleId when present so packs
      // can share a CWE with builtins without clobbering)
      const engineRules = this.ruleEngine.getActiveRules()
      allPatterns = new Map(
        engineRules.map(rule => [rule.ruleId || rule.cweId, rule])
      )

      // Merge with language-specific patterns
      const languagePatterns = this.getLanguagePatterns(language)
      for (const [cweId, rule] of Array.from(languagePatterns)) {
        const existing = allPatterns.get(cweId)
        if (!existing) {
          allPatterns.set(cweId, rule)
          continue
        }
        // Language patterns carry sinks the shared rule does not (Python
        // HttpResponse, PHP echo). Keep the engine rule's metadata and add
        // the patterns it does not already have.
        const seen = new Set(existing.patterns.map(p => p.source))
        const extra = rule.patterns.filter(p => !seen.has(p.source))
        if (extra.length === 0) continue
        allPatterns.set(cweId, {
          ...existing,
          patterns: [...existing.patterns, ...extra],
        })
      }

      // Merge with custom patterns
      for (const [cweId, rule] of Array.from(this.customPatterns)) {
        allPatterns.set(cweId, rule)
      }
    } else {
      // Fallback to local patterns if no RuleEngine
      const languagePatterns = this.getLanguagePatterns(language)
      allPatterns = new Map([
        ...Array.from(languagePatterns.entries()),
        ...Array.from(this.customPatterns.entries()),
      ])
    }

    // Filter patterns based on configuration
    const enabledPatterns = this.filterEnabledPatterns(
      allPatterns,
      context.configuration
    )

    // Whole-file text and line offsets: lets per-line matches look past the
    // end of their line (a constant SQL string split across lines with `+`).
    const guardCode = lines.join('\n')
    const lineOffsets: number[] = []
    for (let off = 0, i = 0; i < lines.length; i++) {
      lineOffsets.push(off)
      off += lines[i].length + 1
    }

    // Security rules before hygiene on the per-line pass too (same reason as
    // the multiline pass below): when the budget expires, later rules are lost.
    const orderedLineRules = orderByPriority(
      Array.from(enabledPatterns),
      ([, r]) => r
    )

    // Scan each line for pattern matches
    for (let lineIndex = 0; lineIndex < lines.length; lineIndex++) {
      if (budget.isExpired()) {
        context.warnings?.push(
          `pattern scan stopped at line ${lineIndex + 1} of ${lines.length} (${DEFAULT_PATTERN_MATCH_BUDGET_MS} ms budget): findings on later lines are missing`
        )
        break
      }
      // `element.innerHTML =\n  userInput` is one sink split across lines.
      let line = lines[lineIndex]
      if (/=\s*$/.test(line) && lineIndex + 1 < lines.length) {
        line = `${line.trimEnd()} ${lines[lineIndex + 1].trim()}`
      }
      const lineNumber = lineIndex + 1

      // Task 3.3: Apply only enabled rules
      for (const [, rule] of orderedLineRules) {
        if (!rule.enabled) continue
        if (!this.ruleMatchesLanguage(rule, language)) continue

        for (const pattern of rule.patterns) {
          const matches = this.findMatches(line, pattern, lineNumber, rule)

          for (const match of matches) {
            // Constant SQL (string literals joined by `+`) is not injectable.
            if (
              rule.cweId === 'CWE-89' &&
              isLiteralOnlyConcat(
                guardCode,
                lineOffsets[lineIndex] + (match.match.index ?? 0)
              )
            ) {
              continue
            }

            // P5c: pattern-not suppressions
            if (
              rule.patternNot?.length &&
              this.isMatchSuppressedByPatternNot(
                match.matchedText,
                line,
                rule.patternNot
              )
            ) {
              continue
            }

            // P5f: pattern-inside containment (full-file spans)
            if (rule.patternInside?.length) {
              const start = offsetFromLineCol(lines, match.line, match.column)
              const end = start + match.matchedText.length
              if (!isMatchInsideAll(code, start, end, rule.patternInside)) {
                continue
              }
            }

            // P5g: pattern-not-inside suppressions
            if (rule.patternNotInside?.length) {
              const start = offsetFromLineCol(lines, match.line, match.column)
              const end = start + match.matchedText.length
              if (isMatchInsideAny(code, start, end, rule.patternNotInside)) {
                continue
              }
            }

            // P5j: metavariable-pattern constraints on captures
            if (
              !passesMetavariablePatterns(
                match.match,
                rule.metavariablePatterns
              )
            ) {
              continue
            }

            // P5k: metavariable-comparison numeric filters
            if (
              !passesMetavariableComparisons(
                match.match,
                rule.metavariableComparisons
              )
            ) {
              continue
            }

            // Declared `rule.sanitizers` (e.g. escapeHtml, DOMPurify.sanitize,
            // path.basename) were previously never consulted here — a rule
            // could list sanitizers but still fire on lines that call them.
            // Same convention as taint-analyzer.ts's checkSanitization: plain
            // substring match against the matched line, no word boundaries.
            if (
              rule.sanitizers?.length &&
              this.lineContainsSanitizer(line, rule.sanitizers)
            ) {
              continue
            }
            // ObjectInputFilter is applied on the stream a few lines before
            // readObject(), so a same-line check never sees it.
            if (this.deserializationFilterNearby(lines, lineIndex, rule)) {
              continue
            }

            // Calculate confidence for this match
            const confidence = this.calculateMatchConfidence(match, context)

            // Skip low-confidence matches (below threshold)
            if (confidence < 0.3) {
              continue
            }

            match.confidence = confidence

            // Task 3.3: Create issue with CWE identifier mapping
            const issue = await this.createIssue(match, context)
            if (issue) {
              issues.push(issue)
            }
          }
        }
      }
    }

    // MULTILINE PATTERN SCANNING PASS
    // Some patterns need to match across multiple lines (e.g., function calls with multiline arguments)
    const fullCode = lines.join('\n')
    const multilinePatterns = Array.from(enabledPatterns).filter(([, rule]) => {
      return (
        rule.enabled &&
        rule.patterns.some(
          p =>
            p.flags.includes('m') ||
            p.flags.includes('s') ||
            // Check for multiline pattern markers - need to check actual backslash characters
            // In regex source, [\s\S] appears as literal backslash-s-backslash-S
            p.source.includes(String.raw`[\s\S]`) ||
            p.source.includes(String.raw`\s*\n`)
        )
      )
    })

    // Security rules run before hygiene rules (null-deref getters, generic
    // catch, TODOs): when the budget expires the rules not yet run are lost, so
    // order decides which findings survive. Issues are re-emitted in the
    // original rule order afterwards, so output is unchanged when nothing is cut.
    const orderedMultiline = orderByPriority(multilinePatterns, ([, r]) => r)
    const multilineIssues = new Map<CWERule, EnhancedSecurityIssue[]>()
    for (let ri = 0; ri < orderedMultiline.length; ri++) {
      if (budget.isExpired()) {
        const skipped = orderedMultiline.slice(ri).map(([, r]) => r.cweId)
        const shown = Array.from(new Set(skipped)).slice(0, 6).join(', ')
        context.warnings?.push(
          `multiline rules skipped after the ${DEFAULT_PATTERN_MATCH_BUDGET_MS} ms budget (${skipped.length} rule(s): ${shown}${skipped.length > 6 ? ', …' : ''})`
        )
        break
      }
      const [, rule] = orderedMultiline[ri]
      if (!rule.enabled) continue
      if (!this.ruleMatchesLanguage(rule, language)) continue
      const ruleIssues: EnhancedSecurityIssue[] = []
      multilineIssues.set(rule, ruleIssues)

      for (const pattern of rule.patterns) {
        // Only process patterns with multiline flags or multiline content
        const isMultiline =
          pattern.flags.includes('m') ||
          pattern.flags.includes('s') ||
          pattern.source.includes(String.raw`[\s\S]`) ||
          pattern.source.includes(String.raw`\s*\n`)

        if (!isMultiline) {
          continue
        }

        const globalPattern = this.getGlobalPattern(pattern)
        let match: RegExpExecArray | null

        while ((match = globalPattern.exec(fullCode)) !== null) {
          const matchedText = match[0]

          // Calculate line number from match position
          const textBeforeMatch = fullCode.substring(0, match.index)
          let lineNumber = textBeforeMatch.split('\n').length

          // Sink-based alerting: prefer the executable sink line inside multiline
          // matches (e.g. req.query → path.join → fs.readFile flags readFile).
          const sinkLineOffset = this.findSinkLineOffsetInMatch(
            matchedText,
            rule
          )
          if (sinkLineOffset > 0) {
            lineNumber += sinkLineOffset
          }

          // Skip if this is likely in a comment or string
          const lineContent = lines[lineNumber - 1] || lines[0]
          const posInLine =
            sinkLineOffset > 0
              ? Math.max(
                  0,
                  (lines[lineNumber - 1] || '').search(
                    /(?:fs\.)?(?:readFile|writeFile|createReadStream|unlink|sendFile|download)\b/
                  )
                )
              : match.index - textBeforeMatch.lastIndexOf('\n') - 1
          if (
            this.isInComment(lineContent, posInLine) ||
            (!rule.matchInStrings &&
              this.isInStringLiteral(lineContent, posInLine, matchedText))
          ) {
            continue
          }

          if (
            rule.cweId === 'CWE-89' &&
            isLiteralOnlyConcat(fullCode, match.index)
          ) {
            continue
          }

          if (
            rule.patternNot?.length &&
            this.isMatchSuppressedByPatternNot(
              matchedText,
              lineContent,
              rule.patternNot
            )
          ) {
            continue
          }

          if (
            rule.patternInside?.length &&
            !isMatchInsideAll(
              fullCode,
              match.index,
              match.index + matchedText.length,
              rule.patternInside
            )
          ) {
            continue
          }

          if (
            rule.patternNotInside?.length &&
            isMatchInsideAny(
              fullCode,
              match.index,
              match.index + matchedText.length,
              rule.patternNotInside
            )
          ) {
            continue
          }

          if (!passesMetavariablePatterns(match, rule.metavariablePatterns)) {
            continue
          }

          if (
            !passesMetavariableComparisons(match, rule.metavariableComparisons)
          ) {
            continue
          }

          if (
            this.deserializationFilterNearby(lines, lineNumber - 1, rule)
          ) {
            continue
          }

          // Calculate confidence
          const patternSpecificity = this.calculatePatternSpecificity(
            pattern,
            matchedText
          )
          const patternMatch: PatternMatch = {
            pattern,
            rule,
            match,
            line: lineNumber,
            column: posInLine + 1,
            confidence: patternSpecificity,
            matchedText,
          }

          const confidence = this.calculateMatchConfidence(
            patternMatch,
            context
          )
          if (confidence < 0.3) {
            continue
          }

          patternMatch.confidence = confidence

          // Create issue
          const issue = await this.createIssue(patternMatch, context)
          if (issue) {
            ruleIssues.push(issue)
          }
        }
      }
    }
    for (const [, rule] of multilinePatterns) {
      const ruleIssues = multilineIssues.get(rule)
      if (ruleIssues) issues.push(...ruleIssues)
    }

    // Deduplicate and rank issues
    return this.deduplicateIssues(issues)
  }

  /**
   * Gets language-specific patterns with inheritance support
   *
   * Task 3.1: Language-specific pattern selection
   * Supports pattern inheritance (e.g., TypeScript inherits JavaScript patterns)
   */
  private getLanguagePatterns(language: string): Map<string, CWERule> {
    const normalizedLang = language.toLowerCase()
    const patterns = new Map<string, CWERule>()

    // Add patterns from inherited languages first
    const inheritedLanguages = LANGUAGE_INHERITANCE[normalizedLang] || []
    for (const inheritedLang of inheritedLanguages) {
      const inheritedPatterns = this.patterns.get(inheritedLang)
      if (inheritedPatterns) {
        for (const [cweId, rule] of Array.from(inheritedPatterns)) {
          patterns.set(cweId, rule)
        }
      }
    }

    // Add language-specific patterns (overrides inherited patterns)
    const langPatterns = this.patterns.get(normalizedLang)
    if (langPatterns) {
      for (const [cweId, rule] of Array.from(langPatterns)) {
        patterns.set(cweId, rule)
      }
    }

    return patterns
  }

  /**
   * Adds a custom detection pattern
   *
   * Task 3.3: Syncs with RuleEngine if available
   */
  addPattern(pattern: RegExp, rule: CWERule): void {
    // Add pattern to rule if not already present
    if (!rule.patterns.includes(pattern)) {
      rule.patterns.push(pattern)
    }

    this.customPatterns.set(rule.cweId, rule)

    // Task 3.3: Sync with RuleEngine
    if (this.ruleEngine) {
      const existingRule = this.ruleEngine.getRule(rule.cweId)
      if (existingRule) {
        // Update existing rule with new pattern
        const updatedRule = {
          ...existingRule,
          patterns: [...existingRule.patterns, pattern],
        }
        this.ruleEngine.removeRule(rule.cweId)
        this.ruleEngine.addRule(updatedRule)
      } else {
        // Add new rule to engine
        this.ruleEngine.addRule(rule)
      }
    }
  }

  /**
   * Removes a detection pattern
   *
   * Task 3.3: Syncs with RuleEngine if available
   */
  removePattern(cweId: string): void {
    this.customPatterns.delete(cweId)

    // Also remove from language-specific patterns
    for (const [, patterns] of Array.from(this.patterns)) {
      patterns.delete(cweId)
    }

    // Task 3.3: Sync with RuleEngine
    if (this.ruleEngine) {
      const existingRule = this.ruleEngine.getRule(cweId)
      if (existingRule) {
        this.ruleEngine.removeRule(cweId)
      }
    }
  }

  /**
   * Syncs patterns from RuleEngine
   *
   * Task 3.3: Retrieves and applies rules from RuleEngine
   */
  syncWithRuleEngine(): void {
    if (!this.ruleEngine) {
      return
    }

    // Get all active rules from engine
    const engineRules = this.ruleEngine.getActiveRules()

    // Update local patterns with engine rules
    for (const rule of engineRules) {
      // Determine language for this rule based on sources/sinks
      const language = this.inferLanguageFromRule(rule)

      if (language) {
        let langPatterns = this.patterns.get(language)
        if (!langPatterns) {
          langPatterns = new Map()
          this.patterns.set(language, langPatterns)
        }
        langPatterns.set(rule.cweId, rule)
      }
    }
  }

  /**
   * Infers programming language from rule characteristics
   *
   * Task 3.3: Helper for rule-to-language mapping
   */
  private inferLanguageFromRule(rule: CWERule): string | null {
    // Check sources and sinks for language-specific patterns
    const allTokens = [...rule.sources, ...rule.sinks, ...rule.sanitizers].join(
      ' '
    )

    if (
      allTokens.includes('req.') ||
      allTokens.includes('res.') ||
      allTokens.includes('app.')
    ) {
      return 'javascript'
    }

    if (
      allTokens.includes('request.') ||
      allTokens.includes('HttpResponse') ||
      allTokens.includes('render')
    ) {
      return 'python'
    }

    if (
      allTokens.includes('@') ||
      allTokens.includes('RequestMapping') ||
      allTokens.includes('GetMapping')
    ) {
      return 'java'
    }

    if (allTokens.includes('$_') || allTokens.includes('echo')) {
      return 'php'
    }

    // Default to javascript for generic rules
    return 'javascript'
  }

  /**
   * Gets rule from RuleEngine by CWE ID
   *
   * Task 3.3: Rule retrieval integration
   */
  getRuleFromEngine(cweId: string): CWERule | null {
    if (!this.ruleEngine) {
      return null
    }

    return this.ruleEngine.getRule(cweId)
  }

  /**
   * Updates rule in both PatternAnalyzer and RuleEngine
   *
   * Task 3.3: Bidirectional rule synchronization
   */
  updateRule(cweId: string, updates: Partial<CWERule>): void {
    // Update in custom patterns
    const customRule = this.customPatterns.get(cweId)
    if (customRule) {
      this.customPatterns.set(cweId, { ...customRule, ...updates })
    }

    // Update in language-specific patterns
    for (const [, patterns] of Array.from(this.patterns)) {
      const rule = patterns.get(cweId)
      if (rule) {
        patterns.set(cweId, { ...rule, ...updates })
      }
    }

    // Task 3.3: Update in RuleEngine
    if (this.ruleEngine) {
      const existingRule = this.ruleEngine.getRule(cweId)
      if (existingRule) {
        const updatedRule = { ...existingRule, ...updates }
        this.ruleEngine.removeRule(cweId)
        this.ruleEngine.addRule(updatedRule)
      }
    }
  }

  /**
   * For multiline source→sink patterns, report the sink line (last known sink
   * occurrence in the match) rather than the assignment/source start line.
   */
  private findSinkLineOffsetInMatch(
    matchedText: string,
    _rule: CWERule
  ): number {
    const sinkRe =
      /(?:^|[\W])(?:fs\.)?(?:readFile(?:Sync)?|writeFile(?:Sync)?|createReadStream|unlink(?:Sync)?|sendFile|download)\b|(?:^|[\W])(?:(?:pug|jade|ejs|nunjucks|mustache|handlebars|Handlebars)\.)(?:compile|render|renderString|renderFile)\b|(?:^|[\W])(?:include(?:_once)?|require(?:_once)?|file_get_contents|fopen|readfile)\b|new\s+File(?:InputStream|OutputStream|Reader)?\b|Files\.(?:readAllBytes|readAllLines|readString|write)\b/gi

    let lastIndex = -1
    let m: RegExpExecArray | null
    while ((m = sinkRe.exec(matchedText)) !== null) {
      lastIndex = m.index
    }
    if (lastIndex < 0) return 0

    return matchedText.slice(0, lastIndex).split('\n').length - 1
  }

  /**
   * Checks whether any of a rule's declared sanitizer identifiers appear on
   * the matched line (plain substring, mirroring taint-analyzer.ts's
   * checkSanitization convention).
   */
  private lineContainsSanitizer(line: string, sanitizers: string[]): boolean {
    return sanitizers.some(s => s && line.includes(s))
  }

  /**
   * Java ObjectInputFilter / ValidatingObjectInputStream mitigates CWE-502
   * when it is set on the stream before readObject(), not on the sink line.
   */
  private deserializationFilterNearby(
    lines: string[],
    lineIndex: number,
    rule: CWERule
  ): boolean {
    if (rule.cweId !== 'CWE-502') return false
    const start = Math.max(0, lineIndex - 15)
    const end = Math.min(lines.length, lineIndex + 8)
    const window = lines.slice(start, end).join('\n')
    return /ObjectInputFilter|setObjectInputFilter|ValidatingObjectInputStream/.test(
      window
    )
  }

  /**
   * Finds all matches of a pattern in a line with context-aware boundary detection
   *
   * Task 3.1: Enhanced pattern matching with boundary detection
   */
  private findMatches(
    line: string,
    pattern: RegExp,
    lineNumber: number,
    rule: CWERule
  ): PatternMatch[] {
    const matches: PatternMatch[] = []
    const globalPattern = this.getGlobalPattern(pattern)
    let match: RegExpExecArray | null

    while ((match = globalPattern.exec(line)) !== null) {
      const matchedText = match[0]

      // Context-aware boundary detection
      // Skip matches that are part of comments or strings (basic heuristic)
      // Pack rules may opt into string matches (hardcoded secrets).
      if (
        this.isInComment(line, match.index) ||
        (!rule.matchInStrings &&
          this.isInStringLiteral(line, match.index, matchedText))
      ) {
        continue
      }

      // Skip ambient declarations / typed signatures (e.g. declare function exec(...))
      if (!isCallSiteMatch(line, match.index)) {
        continue
      }

      // Calculate initial confidence based on pattern specificity
      const patternSpecificity = this.calculatePatternSpecificity(
        pattern,
        matchedText
      )

      matches.push({
        pattern,
        rule,
        match,
        line: lineNumber,
        column: match.index + 1,
        confidence: patternSpecificity,
        matchedText,
      })
    }

    return matches
  }

  /**
   * Checks if a match position is within a comment
   *
   * Task 3.1: Context-aware boundary detection
   *
   * IMPORTANT: Be careful not to filter out:
   * - URLs containing // (like http://example.com)
   * - Regex patterns containing //
   * - Hash characters inside strings
   */
  private isInComment(line: string, position: number): boolean {
    // Check for single-line comments, but NOT URLs like http:// or regex //g
    const beforePosition = line.substring(0, position)

    // Block comment opener on this line (/* ... or /** ...)
    const blockOpen = beforePosition.lastIndexOf('/*')
    if (blockOpen !== -1) {
      const afterOpen = beforePosition.slice(blockOpen + 2)
      const closed = afterOpen.includes('*/')
      const beforeOpen = line.substring(0, blockOpen)
      const singleQuotes = (beforeOpen.match(/'/g) || []).length
      const doubleQuotes = (beforeOpen.match(/"/g) || []).length
      const backticks = (beforeOpen.match(/`/g) || []).length
      if (
        !closed &&
        singleQuotes % 2 === 0 &&
        doubleQuotes % 2 === 0 &&
        backticks % 2 === 0
      ) {
        return true
      }
    }

    // Look for // that's NOT part of a URL scheme (http://, https://, etc.)
    // and NOT inside a string
    const jsCommentMatch = beforePosition.match(/(?<![:\w])\/\/(?![/\w])/)
    if (jsCommentMatch && jsCommentMatch.index !== undefined) {
      // Verify the // is not inside a string
      const beforeComment = line.substring(0, jsCommentMatch.index)
      const singleQuotes = (beforeComment.match(/'/g) || []).length
      const doubleQuotes = (beforeComment.match(/"/g) || []).length
      const backticks = (beforeComment.match(/`/g) || []).length

      // If all quote types are balanced (even count), this is a real comment
      if (
        singleQuotes % 2 === 0 &&
        doubleQuotes % 2 === 0 &&
        backticks % 2 === 0
      ) {
        return true
      }
    }

    // Check for hash comments (Python, Ruby, etc.)
    // But not inside strings
    const hashMatch = beforePosition.match(/#/)
    if (hashMatch && hashMatch.index !== undefined) {
      const beforeHash = line.substring(0, hashMatch.index)
      const singleQuotes = (beforeHash.match(/'/g) || []).length
      const doubleQuotes = (beforeHash.match(/"/g) || []).length

      // If all quote types are balanced, this is a real comment
      if (singleQuotes % 2 === 0 && doubleQuotes % 2 === 0) {
        return true
      }
    }

    return false
  }

  /**
   * Checks if a match position is within a SAFE string literal (not a vulnerability sink)
   *
   * Task 3.1: Context-aware boundary detection
   *
   * IMPORTANT: We do NOT filter matches in template literals (backticks) because
   * template literals are common injection sinks where user input is interpolated.
   * Example: `SELECT * FROM users WHERE id = ${userId}` is a SQL injection.
   *
   * We also do NOT filter matches that contain dangerous patterns like ${...} or + concatenation
   * inside string literals, as these are often the actual vulnerabilities.
   */
  private isInStringLiteral(
    line: string,
    position: number,
    matchedText: string
  ): boolean {
    const beforeMatch = line.substring(0, position)

    // NEVER filter template literal content - they are injection sinks
    const backticksBefore = (beforeMatch.match(/`/g) || []).length
    const inBacktick = backticksBefore % 2 === 1
    if (inBacktick) {
      return false // Template literals should be scanned for vulnerabilities
    }

    // NEVER filter if the match contains interpolation or concatenation
    // These are the vulnerability patterns we're looking for
    if (
      matchedText.includes('${') ||
      matchedText.includes("' +") ||
      matchedText.includes("+ '") ||
      matchedText.includes('" +') ||
      matchedText.includes('+ "') ||
      matchedText.includes('req.') ||
      matchedText.includes('request.')
    ) {
      return false
    }

    // Only filter matches that are entirely within simple string literals
    // (single or double quotes) AND don't contain dangerous patterns
    const singleQuotesBefore = (beforeMatch.match(/'/g) || []).length
    const doubleQuotesBefore = (beforeMatch.match(/"/g) || []).length

    const inSingleQuote = singleQuotesBefore % 2 === 1
    const inDoubleQuote = doubleQuotesBefore % 2 === 1

    // Only return true (skip) if in a simple string without dangerous content
    return inSingleQuote || inDoubleQuote
  }

  /**
   * Calculates pattern specificity score
   *
   * Task 3.1: Pattern confidence scoring
   * More specific patterns get higher confidence scores
   */
  private calculatePatternSpecificity(
    pattern: RegExp,
    matchedText: string
  ): number {
    let specificity = 0.5 // Base specificity

    // Longer patterns are more specific
    const patternLength = pattern.source.length
    if (patternLength > 50) {
      specificity += 0.2
    } else if (patternLength > 30) {
      specificity += 0.1
    }

    // Patterns with word boundaries are more specific
    if (pattern.source.includes('\\b')) {
      specificity += 0.1
    }

    // Patterns with specific function names are more specific
    if (/\w+\s*\(/.test(pattern.source)) {
      specificity += 0.1
    }

    // Longer matches indicate more specific patterns
    if (matchedText.length > 40) {
      specificity += 0.1
    }

    return Math.min(specificity, 1.0)
  }

  /**
   * Calculates comprehensive confidence score for a pattern match
   *
   * Task 3.1: Pattern confidence scoring
   * Combines multiple factors to determine match confidence
   */
  private calculateMatchConfidence(
    match: PatternMatch,
    context: AnalysisContext
  ): number {
    const factors: ConfidenceFactors = {
      patternSpecificity: match.confidence, // Already calculated
      contextMatch: this.calculateContextMatch(match, context),
      frameworkAlignment: this.calculateFrameworkAlignment(match, context),
      dataFlowConfirmation: this.calculateDataFlowConfirmation(match, context),
      taintConfirmation: this.calculateTaintConfirmation(match, context),
    }

    // Weighted average of confidence factors
    const weights = {
      patternSpecificity: 0.3,
      contextMatch: 0.2,
      frameworkAlignment: 0.15,
      dataFlowConfirmation: 0.2,
      taintConfirmation: 0.15,
    }

    const confidence =
      factors.patternSpecificity * weights.patternSpecificity +
      factors.contextMatch * weights.contextMatch +
      factors.frameworkAlignment * weights.frameworkAlignment +
      factors.dataFlowConfirmation * weights.dataFlowConfirmation +
      factors.taintConfirmation * weights.taintConfirmation

    const floored = this.applyHighSignalConfidenceFloor(
      match,
      context,
      confidence
    )
    return Math.min(Math.max(floored, 0), 1)
  }

  /**
   * High-certainty sinks (e.g. ObjectInputStream / pickle) should not report
   * ~50% when the match itself is deterministic — especially with request/
   * body/Base64 sources visible in the same file.
   */
  private applyHighSignalConfidenceFloor(
    match: PatternMatch,
    context: AnalysisContext,
    confidence: number
  ): number {
    const cwe = match.rule.cweId

    // Prisma / ORM mass-assignment with explicit client spread is high-signal.
    if (cwe === 'CWE-915') {
      const hit = match.matchedText
      if (
        /\.(?:create|update|insert|upsert|values)\s*\(/i.test(hit) &&
        /\.\.\.\s*(?:req\.body|body|input|payload|data)\b/i.test(hit)
      ) {
        return Math.max(confidence, 0.85)
      }
      return confidence
    }

    if (cwe !== 'CWE-502' && cwe !== 'CWE-89' && cwe !== 'CWE-78') {
      return confidence
    }

    const text = `${match.matchedText}\n${context.code?.slice(0, 4000) || ''}`
    const hasTrustedSink =
      /ObjectInputStream|readObject|pickle\.loads|unserialize|executeQuery|child_process|\.exec\s*\(/i.test(
        match.matchedText
      ) || /ObjectInputStream|readObject|pickle\.loads|unserialize/i.test(text)

    if (!hasTrustedSink) return confidence

    const hasUntrustedSource =
      /@RequestBody|request\.get|req\.(?:body|query|params)|Base64\.getDecoder|getInputStream|\$_(?:GET|POST|REQUEST)/i.test(
        text
      )

    if (cwe === 'CWE-502') {
      // ObjectInputStream / pickle / unserialize matches are high-signal by
      // themselves, but a proven taint path is scored at 0.9. Stay under that
      // so the source→sink finding stays the root-cause anchor and keeps its
      // dataFlow evidence when both hit the same statement group.
      return Math.min(
        Math.max(confidence, hasUntrustedSource ? 0.85 : 0.8),
        0.85
      )
    }
    if (hasUntrustedSource) {
      return Math.max(confidence, 0.85)
    }
    return confidence
  }

  /**
   * Calculates context match score
   */
  private calculateContextMatch(
    match: PatternMatch,
    _context: AnalysisContext
  ): number {
    // Detect execution context from match
    const detectedContext = this.detectExecutionContext(match, _context)

    if (!detectedContext) {
      return 0.5 // Neutral if context cannot be determined
    }

    // Check if the rule category aligns with the detected context
    const { rule } = match
    const contextAlignments: Record<string, string[]> = {
      injection: [
        'html_content',
        'html_attribute',
        'javascript',
        'sql',
        'shell',
      ],
      file: ['file_path'],
      authentication: ['javascript', 'sql'],
    }

    const expectedContexts = contextAlignments[rule.category] || []
    return expectedContexts.includes(detectedContext) ? 0.9 : 0.6
  }

  /**
   * Calculates framework alignment score
   */
  private calculateFrameworkAlignment(
    match: PatternMatch,
    context: AnalysisContext
  ): number {
    if (!context.framework) {
      return 0.5 // Neutral if no framework detected
    }

    const { rule } = match
    const frameworkName = context.framework.name

    // Check if rule sources/sinks align with framework
    const frameworkPatterns: Record<string, string[]> = {
      express: ['req.', 'res.', 'app.'],
      django: ['request.', 'HttpResponse', 'render'],
      flask: ['request.', 'render_template'],
      spring: ['@RequestMapping', '@GetMapping', '@PostMapping'],
    }

    const expectedPatterns = frameworkPatterns[frameworkName] || []
    const hasFrameworkPattern = expectedPatterns.some(pattern =>
      match.matchedText.includes(pattern)
    )

    return hasFrameworkPattern ? 0.9 : 0.5
  }

  /**
   * Calculates data flow confirmation score
   */
  private calculateDataFlowConfirmation(
    _match: PatternMatch,
    context: AnalysisContext
  ): number {
    if (!context.dataFlow) {
      return 0.5 // Neutral if no data flow analysis available
    }

    // Check if there's data flow evidence supporting this match
    // This would require checking if variables in the match are in the data flow graph
    // For now, return a moderate score if data flow is available
    return 0.7
  }

  /**
   * Calculates taint confirmation score
   */
  private calculateTaintConfirmation(
    _match: PatternMatch,
    context: AnalysisContext
  ): number {
    if (!context.taintFlow || context.taintFlow.length === 0) {
      return 0.5 // Neutral if no taint analysis available
    }

    // Check if there's taint flow evidence supporting this match
    // This would require checking if the match location is part of a taint flow
    // For now, return a moderate score if taint flows exist
    return 0.7
  }

  /**
   * Gets the rule associated with a pattern
   */
  private getRuleForPattern(pattern: RegExp): CWERule {
    // Search in custom patterns first
    for (const [, rule] of Array.from(this.customPatterns)) {
      if (rule.patterns.some(p => p.source === pattern.source)) {
        return rule
      }
    }

    // Search in language-specific patterns
    for (const [, patterns] of Array.from(this.patterns)) {
      for (const [, rule] of Array.from(patterns)) {
        if (rule.patterns.some(p => p.source === pattern.source)) {
          return rule
        }
      }
    }

    // Return a default rule if not found
    return {
      cweId: 'CWE-000',
      name: 'Unknown Pattern',
      category: 'injection',
      sources: [],
      sinks: [],
      sanitizers: [],
      patterns: [pattern],
      severity: 'medium',
      enabled: true,
    }
  }

  /**
   * Creates a security issue from a pattern match
   *
   * Task 3.1: Enhanced issue creation with confidence scoring
   * Task 3.2: Severity calculation based on context
   */
  private async createIssue(
    match: PatternMatch,
    context: AnalysisContext
  ): Promise<EnhancedSecurityIssue | null> {
    const { rule, line, column, confidence } = match

    const { shouldSuppressSafeTwin } = await import(
      '../utils/safe-twin-suppressions'
    )
    const twin = shouldSuppressSafeTwin({
      code: context.code,
      line,
      cweId: rule.cweId,
      type: rule.name,
      matchedText: match.matchedText,
      language: context.language,
      extraCode: context.crossFileCorpus,
    })
    if (twin.suppress) {
      return null
    }

    try {
      const { shouldSuppressTypeAware } = await import(
        '../utils/type-aware-suppressions'
      )
      const filePath =
        (typeof context.metadata?.filePath === 'string' &&
          context.metadata.filePath) ||
        (typeof context.metadata?.fileName === 'string' &&
          context.metadata.fileName) ||
        undefined
      const typed = shouldSuppressTypeAware({
        code: context.code,
        filePath,
        line,
        column,
        cweId: rule.cweId,
        type: rule.name,
        matchedText: match.matchedText,
        language: context.language,
      })
      if (typed.suppress) {
        return null
      }
    } catch {
      // Fail-open if type-aware path throws
    }

    // Detect execution context
    const executionContext = this.detectExecutionContext(match, context)

    // Calculate context-aware severity
    const severity = this.calculateContextAwareSeverity(
      rule,
      executionContext,
      context
    )

    // Get context-specific recommendation
    const recommendation = this.getContextualRecommendation(
      rule,
      executionContext
    )

    const lines = context.code.split('\n')
    const vulnerableLine = lines[line - 1] || match.matchedText || ''
    const { applyPackFix } = await import('../rules/packs/pack-fix')
    const captures =
      match.captures && Object.keys(match.captures).length > 0
        ? match.captures
        : undefined
    const packFix = applyPackFix({
      rule: {
        fix: rule.fix,
        fixRegex: rule.fixRegex,
        autofix: rule.autofix,
      },
      vulnerableLine,
      matchedText: match.matchedText,
      captures,
    })

    return {
      type: rule.name,
      severity,
      line,
      column,
      description:
        rule.description || `Potential ${rule.name} vulnerability detected`,
      // The matched source text, not the rule's regex definition — callers
      // (report rendering, cross-detector secret dedup fingerprinting) need
      // the actual code that triggered the finding.
      pattern: match.matchedText,
      codeSnippet: match.matchedText,
      cweId: rule.cweId,
      ruleId: rule.ruleId,
      recommendation,
      fix: packFix?.fixedCode,
      autofix: packFix?.autoApplicable,
      tags: packFix?.fixedCode ? ['pack-fix'] : undefined,
      context: executionContext,
      confidence,
      framework: context.framework?.name,
      falsePositiveLikelihood: 1 - confidence,
      detectionSources: ['pattern'],
    }
  }

  /**
   * Calculates severity based on execution context and other factors
   *
   * Task 3.2: Severity calculation based on context
   * Adjusts severity based on:
   * - Execution context (e.g., script context is more severe for XSS)
   * - Framework security features
   * - Taint flow evidence
   * - Data flow complexity
   *
   * Note: If severity override is configured, it takes precedence
   */
  private calculateContextAwareSeverity(
    rule: CWERule,
    executionContext: ExecutionContext | undefined,
    analysisContext: AnalysisContext
  ): Severity {
    let baseSeverity = rule.severity

    // Check if there's a severity override in configuration
    if (analysisContext.configuration?.severityOverrides?.[rule.cweId]) {
      // Severity override takes precedence - return it directly
      return analysisContext.configuration.severityOverrides[rule.cweId]
    }

    let severityScore = this.severityToScore(baseSeverity)

    // Adjust based on execution context
    if (executionContext) {
      const contextAdjustment = this.getContextSeverityAdjustment(
        rule.category,
        executionContext
      )
      severityScore += contextAdjustment
    }

    // Increase severity if taint flow is confirmed
    if (analysisContext.taintFlow && analysisContext.taintFlow.length > 0) {
      const relevantTaintFlow = analysisContext.taintFlow.find(
        flow =>
          flow.sink.location.line === analysisContext.code.split('\n').length
      )
      if (relevantTaintFlow && !relevantTaintFlow.sanitized) {
        severityScore += 1 // Increase by one level
      }
    }

    // Decrease severity if framework has built-in protections
    if (analysisContext.framework) {
      const hasProtection = this.frameworkHasProtection(
        analysisContext.framework.name,
        rule.category
      )
      if (hasProtection) {
        severityScore -= 0.5 // Slight decrease
      }
    }

    // Convert score back to severity
    return this.scoreToSeverity(severityScore)
  }

  /**
   * Converts severity to numeric score for calculation
   */
  private severityToScore(severity: Severity): number {
    const scores: Record<Severity, number> = {
      critical: 4,
      high: 3,
      medium: 2,
      low: 1,
    }
    return scores[severity]
  }

  /**
   * Converts numeric score back to severity
   */
  private scoreToSeverity(score: number): Severity {
    if (score >= 3.5) return 'critical'
    if (score >= 2.5) return 'high'
    if (score >= 1.5) return 'medium'
    return 'low'
  }

  /**
   * Gets severity adjustment based on context
   *
   * Task 3.2: Context-aware severity adjustment
   */
  private getContextSeverityAdjustment(
    category: string,
    context: ExecutionContext
  ): number {
    // Context-specific severity adjustments
    const adjustments: Record<
      string,
      Partial<Record<ExecutionContext, number>>
    > = {
      injection: {
        html_content: 0,
        html_attribute: 0.5, // Slightly more severe (harder to exploit but possible)
        javascript: 1, // Much more severe (direct code execution)
        sql: 1, // Critical (data breach potential)
        shell: 1, // Critical (system compromise)
        file_path: 0.5,
        url: 0,
        json: -0.5, // Less severe (limited impact)
        serialization: 1, // Critical (RCE potential)
        ldap: 1, // Critical (directory access)
        nosql: 1, // Critical (data breach)
        template: 1, // Critical (SSTI)
        http: 0.5,
        xml: 0.5,
        log: 0,
        ruby: 1, // Critical (code execution)
      },
    }

    const categoryAdjustments = adjustments[category]
    if (!categoryAdjustments) return 0

    return categoryAdjustments[context] || 0
  }

  /**
   * Checks if framework has built-in protection for a vulnerability category
   */
  private frameworkHasProtection(
    frameworkName: string,
    category: string
  ): boolean {
    const protections: Record<string, string[]> = {
      express: ['authentication'], // Has passport.js integration
      django: ['injection', 'authentication'], // Has ORM and auth system
      spring: ['injection', 'authentication'], // Has JPA and Spring Security
      rails: ['injection', 'authentication'], // Has ActiveRecord and Devise
    }

    const frameworkProtections = protections[frameworkName] || []
    return frameworkProtections.includes(category)
  }

  /**
   * Gets context-specific recommendation
   *
   * Task 3.1: Context-aware recommendations
   */
  private getContextualRecommendation(
    rule: CWERule,
    context?: ExecutionContext
  ): string {
    // Use rule's recommendation if available
    if (rule.recommendation) {
      return rule.recommendation
    }

    // Provide context-specific recommendations
    if (context) {
      const contextRecommendations: Partial<Record<ExecutionContext, string>> =
        {
          html_content:
            'Use HTML entity encoding (e.g., htmlspecialchars, escapeHtml, textContent)',
          html_attribute:
            'Use HTML attribute encoding and validate against whitelist',
          javascript: 'Use JSON.stringify() or JavaScript string escaping',
          sql: 'Use parameterized queries or prepared statements',
          shell:
            'Use shell argument escaping (e.g., escapeshellarg, shlex.quote)',
          file_path:
            'Validate against whitelist and use path.resolve() or realpath()',
          url: 'Use encodeURIComponent() or URL encoding',
          json: 'Use JSON.stringify() for safe serialization',
          serialization:
            'Use safe deserialization libraries with type validation',
          ldap: 'Use LDAP escaping functions and parameterized queries',
          nosql: 'Use parameterized queries and input validation',
          template:
            'Use sandboxed template engines and avoid user-controlled templates',
          http: 'Validate and sanitize HTTP headers and parameters',
          xml: 'Disable external entity processing and use safe XML parsers',
          log: 'Sanitize log inputs to prevent log injection',
          ruby: 'Avoid eval() and use safe alternatives',
        }

      const contextRec = contextRecommendations[context]
      if (contextRec) {
        return contextRec
      }
    }

    // Fall back to category-based recommendation
    return this.getDefaultRecommendation(rule)
  }

  /**
   * Detects the execution context of a match
   */
  private detectExecutionContext(
    match: PatternMatch,
    context: AnalysisContext
  ): ExecutionContext | undefined {
    const sourceLine =
      (context.code || '').split('\n')[Math.max(0, match.line - 1)] || ''
    const matchText = `${match.match[0]}\n${sourceLine}`.toLowerCase()

    // HTML context detection
    if (
      matchText.includes('innerhtml') ||
      matchText.includes('outerhtml') ||
      matchText.includes('document.write')
    ) {
      return 'html_content'
    }

    // SQL context detection
    if (
      matchText.includes('query') ||
      matchText.includes('execute') ||
      matchText.includes('sql')
    ) {
      return 'sql'
    }

    // Shell context detection
    if (
      matchText.includes('exec') ||
      matchText.includes('spawn') ||
      matchText.includes('system')
    ) {
      return 'shell'
    }

    // JavaScript context detection
    if (matchText.includes('eval') || matchText.includes('function(')) {
      return 'javascript'
    }

    // URL context detection
    if (matchText.includes('url') || matchText.includes('href')) {
      return 'url'
    }

    return undefined
  }

  /**
   * Gets default recommendation for a rule
   */
  private getDefaultRecommendation(rule: CWERule): string {
    switch (rule.category) {
      case 'injection':
        return 'Use parameterized queries or proper input validation and sanitization'
      case 'authentication':
        return 'Implement proper authentication and session management'
      case 'configuration':
        return 'Review and secure configuration settings'
      case 'file':
        return 'Validate and sanitize file paths, use allowlists'
      case 'data_exposure':
        return 'Implement proper access controls and data encryption'
      case 'cryptography':
        return 'Use strong, modern cryptographic algorithms and proper key management'
      case 'access_control':
        return 'Implement proper authorization checks'
      default:
        return 'Review code for security vulnerabilities'
    }
  }

  /**
   * Pack / CWERule language allowlist (empty = all languages).
   */
  private ruleMatchesLanguage(rule: CWERule, language: string): boolean {
    if (!rule.languages || rule.languages.length === 0) return true
    if (rule.languages.includes('*')) return true
    const norm = language.toLowerCase()
    const allowed = new Set(rule.languages.map(l => l.toLowerCase()))
    if (allowed.has(norm)) return true
    if (norm === 'typescript' || norm === 'tsx' || norm === 'jsx') {
      if (allowed.has('javascript') || allowed.has('typescript')) return true
    }
    return false
  }

  /** P5c: pattern-not exclusions against matched text or source line. */
  private isMatchSuppressedByPatternNot(
    matchedText: string,
    lineText: string,
    patternNot: RegExp[]
  ): boolean {
    for (const n of patternNot) {
      n.lastIndex = 0
      if (n.test(matchedText)) return true
      n.lastIndex = 0
      if (n.test(lineText)) return true
    }
    return false
  }

  /**
   * Filters patterns based on configuration
   */
  private filterEnabledPatterns(
    patterns: Map<string, CWERule>,
    configuration: AnalysisContext['configuration']
  ): Map<string, CWERule> {
    const filtered = new Map<string, CWERule>()

    // Handle undefined or incomplete configuration
    const disabledCWEs = configuration?.disabledCWEs || []
    const enabledCWEs = configuration?.enabledCWEs || []
    const severityOverrides = configuration?.severityOverrides || {}

    for (const [key, rule] of Array.from(patterns)) {
      // Skip if explicitly disabled (by CWE or pack rule id)
      if (
        disabledCWEs.includes(rule.cweId) ||
        (rule.ruleId && disabledCWEs.includes(rule.ruleId)) ||
        disabledCWEs.includes(key)
      ) {
        continue
      }

      // Include if explicitly enabled or if enabledCWEs is empty (all enabled)
      if (
        enabledCWEs.length === 0 ||
        enabledCWEs.includes(rule.cweId) ||
        (rule.ruleId && enabledCWEs.includes(rule.ruleId)) ||
        enabledCWEs.includes(key)
      ) {
        // Apply severity overrides
        const overriddenRule = { ...rule }
        if (severityOverrides[rule.cweId]) {
          overriddenRule.severity = severityOverrides[rule.cweId]
        }

        filtered.set(key, overriddenRule)
      }
    }

    return filtered
  }

  /**
   * Deduplicates issues that are essentially the same
   *
   * Task 3.2: Multi-pattern deduplication logic
   * Handles cases where multiple patterns detect the same vulnerability
   */
  private deduplicateIssues(
    issues: EnhancedSecurityIssue[]
  ): EnhancedSecurityIssue[] {
    const issueGroups = new Map<string, EnhancedSecurityIssue[]>()

    // Group issues by location and CWE/type — overlapping patterns that hit
    // the same statement (different columns) must collapse to one finding.
    for (const issue of issues) {
      const key = `${issue.line}-${issue.cweId || issue.type}`

      if (!issueGroups.has(key)) {
        issueGroups.set(key, [])
      }
      issueGroups.get(key)!.push(issue)
    }

    const deduplicated: EnhancedSecurityIssue[] = []

    // For each group, select the best issue
    for (const [, group] of Array.from(issueGroups)) {
      if (group.length === 1) {
        deduplicated.push(group[0])
      } else {
        // Multiple patterns detected the same issue
        // Select the one with highest confidence
        const bestIssue = this.selectBestIssue(group)
        deduplicated.push(bestIssue)
      }
    }

    // Sort by severity and line number
    return deduplicated.sort((a, b) => {
      const severityOrder: Record<Severity, number> = {
        critical: 0,
        high: 1,
        medium: 2,
        low: 3,
      }

      const severityDiff = severityOrder[a.severity] - severityOrder[b.severity]
      if (severityDiff !== 0) return severityDiff

      return a.line - b.line
    })
  }

  /**
   * Selects the best issue from a group of similar issues
   *
   * Task 3.2: Multi-pattern deduplication logic
   * Prioritizes issues based on confidence, severity, and specificity
   */
  private selectBestIssue(
    issues: EnhancedSecurityIssue[]
  ): EnhancedSecurityIssue {
    // Sort by priority: confidence, severity, then specificity
    const sorted = issues.sort((a, b) => {
      // Higher confidence wins
      const confidenceDiff = (b.confidence || 0) - (a.confidence || 0)
      if (Math.abs(confidenceDiff) > 0.1) return confidenceDiff

      // Higher severity wins
      const severityOrder: Record<Severity, number> = {
        critical: 0,
        high: 1,
        medium: 2,
        low: 3,
      }
      const severityDiff = severityOrder[a.severity] - severityOrder[b.severity]
      if (severityDiff !== 0) return severityDiff

      // More specific CWE ID wins (lower number is often more specific)
      const aCweNum = parseInt(a.cweId?.replace('CWE-', '') || '9999')
      const bCweNum = parseInt(b.cweId?.replace('CWE-', '') || '9999')
      return aCweNum - bCweNum
    })

    // Merge information from all issues
    const bestIssue = { ...sorted[0] }

    // Combine recommendations if they differ
    const uniqueRecommendations = new Set(issues.map(i => i.recommendation))
    if (uniqueRecommendations.size > 1) {
      bestIssue.recommendation = Array.from(uniqueRecommendations).join(' OR ')
    }

    // Add note about multiple detections
    if (issues.length > 1) {
      bestIssue.description += ` (Detected by ${issues.length} patterns)`
    }

    return bestIssue
  }

  /**
   * Initializes default detection patterns for common vulnerabilities
   */
  private initializeDefaultPatterns(): void {
    // JavaScript/TypeScript patterns
    const jsPatterns = new Map<string, CWERule>()

    // CWE-79: XSS via innerHTML
    jsPatterns.set('CWE-79', {
      cweId: 'CWE-79',
      name: 'Cross-Site Scripting (XSS)',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.params'],
      sinks: ['innerHTML', 'outerHTML', 'document.write'],
      sanitizers: ['DOMPurify.sanitize', 'escape', 'encodeHTML'],
      patterns: [
        /\.innerHTML\s*=\s*[^;]+/g,
        /\.outerHTML\s*=\s*[^;]+/g,
        /document\.write\([^)]*\)/g,
        /dangerouslySetInnerHTML/g,
      ],
      severity: 'high',
      enabled: true,
      description: 'Potential XSS vulnerability through DOM manipulation',
      recommendation:
        'Use textContent instead of innerHTML, or sanitize user input with DOMPurify',
    })

    // CWE-89: SQL Injection
    jsPatterns.set('CWE-89', {
      cweId: 'CWE-89',
      name: 'SQL Injection',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.params'],
      sinks: ['query', 'execute', 'raw'],
      sanitizers: ['escape', 'sanitize'],
      patterns: [
        /query\s*\([^)]*\$\{/g,
        /execute\s*\([^)]*\$\{/g,
        /query\s*\([^)]*\+/g,
        /execute\s*\([^)]*\+/g,
        /\.raw\s*\([^)]*\$\{/g,
      ],
      patternNot: [
        /\bsql(?:<[^>]+>)?\s*`/,
        /\bneon\s*(?:\(|`)/,
        /\bpostgres\s*(?:\(|`)/,
      ],
      severity: 'critical',
      enabled: true,
      description: 'Potential SQL injection through string concatenation',
      recommendation: 'Use parameterized queries or prepared statements',
    })

    // CWE-78: OS Command Injection
    jsPatterns.set('CWE-78', {
      cweId: 'CWE-78',
      name: 'OS Command Injection',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.params'],
      sinks: ['exec', 'spawn', 'execSync'],
      sanitizers: ['escape', 'sanitize'],
      patterns: [
        /(?<![.\w])(?:exec|spawn)\s*\([^)]*\$\{/g,
        /(?<![.\w])(?:execSync|spawnSync)\s*\([^)]*\$\{/g,
        /(?<![.\w])(?:exec|spawn)\s*\([^)]*\+/g,
        /child_process\.(?:exec|execSync|spawn)\s*\([^)]*(?:\+|\$\{)/g,
        /(?<![.\w])(?:exec|execSync)\s*\(\s*[A-Za-z_$][\w$]*\s*[,)]/gi,
        /(?:const|let|var)\s+(\w+)\s*=\s*`[^`]*\$\{[^}]+\}[^`]*`[\s\S]{0,500}(?<![.\w])(?:exec|execSync)\s*\(\s*\1\b/gim,
        /`[^`]*\$\{[^}]+\}[^`]*`[\s\S]{0,300}(?<![.\w])(?:exec|execSync)\s*\(/gim,
      ],
      patternNot: [
        /(?:RegExp|regex|tokenizer|lexer|parser)\b/gi,
        /new\s+RegExp/gi,
        /(?:^|[^\w])(?:re|rx|tokenRe|pattern)\.exec\s*\(/gi,
      ],
      severity: 'critical',
      enabled: true,
      description: 'Potential OS command injection',
      recommendation:
        'Avoid executing shell commands with user input, use allowlists',
    })

    // CWE-95: Code Injection (eval)
    jsPatterns.set('CWE-95', {
      cweId: 'CWE-95',
      name: 'Code Injection',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.params'],
      sinks: ['eval', 'Function', 'setTimeout', 'setInterval'],
      sanitizers: [],
      patterns: [
        /eval\s*\(/g,
        /new\s+Function\s*\(/g,
        /setTimeout\s*\(\s*['"`]/g,
        /setInterval\s*\(\s*['"`]/g,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Potential code injection through eval or Function constructor',
      recommendation:
        'Avoid using eval, use JSON.parse for data or safer alternatives',
    })

    // CWE-22: Path Traversal
    jsPatterns.set('CWE-22', {
      cweId: 'CWE-22',
      name: 'Path Traversal',
      category: 'file',
      sources: ['req.body', 'req.query', 'req.params'],
      sinks: ['readFile', 'writeFile', 'unlink', 'download'],
      sanitizers: ['path.basename', 'startsWith'],
      patterns: [
        /readFile\s*\([^)]*\.\./g,
        /writeFile\s*\([^)]*\.\./g,
        /readFile\s*\([^)]*\$\{/g,
        /writeFile\s*\([^)]*\$\{/g,
        /path\.join\s*\([^)]*req\.(?:query|params|body)\.[^)]*\)/gi,
        /res\.download\s*\([^)]*req\./gi,
        /fs\.(?:readFile|writeFile|existsSync)\s*\([^)]*req\./gi,
        // Bare join + readFileSync (common after `const { join } = require('path')`)
        /(?:^|[^\w.])(?:readFileSync|readFile)\s*\(\s*(?:path\.)?join\s*\(\s*[^,)]+\s*,\s*[A-Za-z_$][\w$]*/gi,
        /fs\.(?:readFileSync|readFile)\s*\(\s*(?:path\.)?join\s*\(\s*[^,)]+\s*,\s*[A-Za-z_$][\w$]*/gi,
      ],
      severity: 'critical',
      enabled: true,
      description: 'Potential path traversal vulnerability',
      recommendation:
        'Validate and sanitize file paths; use path.basename or resolve + startsWith allowlist checks (path.join alone is not safe)',
    })

    // =========================================================================
    // ADDITIONAL INJECTION VULNERABILITIES
    // =========================================================================

    // CWE-90: LDAP Injection
    jsPatterns.set('CWE-90', {
      cweId: 'CWE-90',
      name: 'LDAP Injection',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.params'],
      sinks: ['ldap.search', 'ldap.bind', 'ldapjs.search'],
      sanitizers: ['ldap.escape', 'escapeLDAPFilter'],
      patterns: [
        /ldap\.search\s*\(\s*`[^`]*\$\{/gi,
        /ldap\.search\s*\([^)]*\+/gi,
        /ldap\.bind\s*\([^)]*req\./gi,
        /filter\s*:\s*`[^`]*\$\{[^}]*req\./gi,
        /\(cn=\s*\$\{/gi,
        /\(uid=\s*\$\{/gi,
      ],
      severity: 'critical',
      enabled: true,
      description: 'LDAP injection through unsanitized user input',
      recommendation:
        'Use LDAP filter escaping functions. Validate input against allowlist.',
    })

    // CWE-91: XML/XPath Injection
    jsPatterns.set('CWE-91', {
      cweId: 'CWE-91',
      name: 'XPath Injection',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.params'],
      sinks: ['xpath.select', 'XPathEvaluator', 'evaluate'],
      sanitizers: ['escapeXPath'],
      patterns: [
        /xpath\.select\s*\(\s*`[^`]*\$\{/gi,
        /XPathEvaluator\s*\(\s*\)\.evaluate\s*\([^)]*req\./gi,
        /\/\/user\[.*\$\{/gi,
        /xpath\s*\(\s*`[^`]*\$\{/gi,
        /\.evaluate\s*\(\s*`[^`]*\$\{/gi,
      ],
      severity: 'critical',
      enabled: true,
      description: 'XPath injection through unsanitized user input',
      recommendation:
        'Use parameterized XPath queries or escape special characters.',
    })

    // CWE-943: NoSQL Injection
    jsPatterns.set('CWE-943', {
      cweId: 'CWE-943',
      name: 'NoSQL Injection',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.params'],
      sinks: [
        'find',
        'findOne',
        'aggregate',
        'updateOne',
        'deleteOne',
        'update',
        'updateMany',
        'deleteMany',
        'remove',
        'replaceOne',
      ],
      sanitizers: ['mongo-sanitize', 'sanitize'],
      patterns: [
        /\.find\s*\(\s*\{[^}]*:\s*req\./gi,
        /\.findOne\s*\(\s*\{[^}]*:\s*req\./gi,
        /\$where\s*:\s*req\./gi,
        /\$where\s*:\s*`/gi,
        /JSON\.parse\s*\(\s*req\./gi,
        /Model\.find\s*\(\s*req\.body\s*\)/gi,
        /collection\.find\s*\(\s*req\.body\s*\)/gi,
        /\{\s*\$regex\s*:\s*req\./gi,
        /\{\s*\$expr\s*:\s*req\./gi,
        // Mongo write APIs (update/updateOne/deleteOne/remove/replaceOne)
        // called with a filter object whose value comes straight from a
        // request field — same shape as the find/findOne patterns above but
        // for write methods, and multiline-capable ([\s\S], bounded to avoid
        // catastrophic backtracking) since real call sites commonly wrap the
        // filter object onto its own line, e.g.:
        //   db.reviewsCollection.update(
        //     { _id: req.body.id },
        //     { $set: { message: req.body.message } })
        /\.(?:update|updateOne|updateMany|deleteOne|deleteMany|remove|replaceOne)\s*\([\s\S]{0,200}?\{[\s\S]{0,150}?:\s*req\.(?:body|query|params)\b/gi,
      ],
      severity: 'critical',
      enabled: true,
      description: 'NoSQL injection through unsanitized user input',
      recommendation:
        'Use mongo-sanitize to remove $ operators. Validate input structure.',
    })

    // CWE-94: Code Injection (vm module)
    jsPatterns.set('CWE-94', {
      cweId: 'CWE-94',
      name: 'Code Injection',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.params'],
      sinks: ['vm.runInNewContext', 'vm.runInThisContext', 'vm.Script'],
      sanitizers: ['vm2', 'sandbox'],
      patterns: [
        /vm\.runInNewContext\s*\([^)]*req\./gi,
        /vm\.runInThisContext\s*\([^)]*req\./gi,
        /vm\.runInContext\s*\([^)]*req\./gi,
        /new\s+vm\.Script\s*\([^)]*req\./gi,
        /vm\.compileFunction\s*\([^)]*req\./gi,
        /global\[\s*req\./gi,
        /window\[\s*req\./gi,
        /this\[\s*req\./gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Code injection through vm module or dynamic property access',
      recommendation:
        'Avoid vm module with user input. Use vm2 for sandboxing. Never use dynamic property access with user input.',
    })

    // CWE-918: Server-Side Request Forgery (SSRF)
    jsPatterns.set('CWE-918', {
      cweId: 'CWE-918',
      name: 'Server-Side Request Forgery (SSRF)',
      category: 'network',
      sources: ['req.body', 'req.query', 'req.params'],
      sinks: ['axios', 'fetch', 'request', 'http.get', 'https.get'],
      sanitizers: ['URL validation', 'allowlist'],
      patterns: [
        /axios\.(get|post|put|delete|patch)\s*\([^)]*req\./gi,
        /axios\s*\(\s*\{[^}]*url\s*:\s*req\./gi,
        /fetch\s*\([^)]*req\./gi,
        /fetch\s*\(\s*`[^`]*\$\{/gi,
        /request\s*\([^)]*req\./gi,
        /request\s*\(\s*\{[^}]*url\s*:\s*req\./gi,
        /http\.get\s*\([^)]*req\./gi,
        /https\.get\s*\([^)]*req\./gi,
        /got\s*\([^)]*req\./gi,
        /node-fetch\s*\([^)]*req\./gi,
        /superagent\.(get|post)\s*\([^)]*req\./gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'SSRF allows attackers to make requests to internal services',
      recommendation:
        'Validate URLs against allowlist. Block internal IP ranges (127.0.0.1, 10.x, 172.16-31.x, 192.168.x). Use URL parser.',
    })

    // =========================================================================
    // AUTHENTICATION & AUTHORIZATION VULNERABILITIES
    // =========================================================================

    // CWE-798: Hardcoded Credentials
    jsPatterns.set('CWE-798', {
      cweId: 'CWE-798',
      name: 'Hardcoded Credentials',
      category: 'authentication',
      sources: [],
      sinks: [],
      sanitizers: ['env', 'config', 'secrets'],
      matchInStrings: true,
      patterns: [
        /const\s+\w*(PASSWORD|PASS|PWD|SECRET|KEY|TOKEN|API_KEY|APIKEY)\s*=\s*['"`][^'"`]{4,}['"`]/gi,
        /let\s+\w*(PASSWORD|PASS|PWD|SECRET|KEY|TOKEN|API_KEY)\s*=\s*['"`][^'"`]{4,}['"`]/gi,
        // Multiline const SECRET_KEY =\n  '...'
        /(?:const|let|var)\s+\w*(?:PASSWORD|PASS|PWD|SECRET|KEY|TOKEN|API_KEY|APIKEY)\w*\s*=\s*\r?\n\s*['"`][^'"`]{4,}['"`]/gim,
        /password\s*[:=]\s*['"`][^'"`]{4,}['"`]/gi,
        /apiKey\s*[:=]\s*['"`][^'"`]{8,}['"`]/gi,
        /jwt[_-]?secret\s*[:=]\s*['"`][^'"`]+['"`]/gi,
        /auth[_-]?token\s*[:=]\s*['"`][^'"`]{10,}['"`]/gi,
        /Bearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+/gi,
        // Supabase / JWT service_role secrets (often multiline assignments)
        /['"`]eyJ[A-Za-z0-9_-]*\.[^'"`]*service[_-]?role[^'"`]*['"`]/gi,
        /service[_-]?role['"`]\s*,\s*['"`]eyJ[A-Za-z0-9._-]+['"`]/gi,
        /sk-[A-Za-z0-9]{16,}/gi,
        /ghp_[A-Za-z0-9]{36}/gi,
        /AKIA[A-Z0-9]{16}/gi,
      ],
      severity: 'high',
      enabled: true,
      description: 'Hardcoded credentials expose secrets in source code',
      recommendation:
        'Use environment variables or secure secrets management (AWS Secrets Manager, HashiCorp Vault).',
    })

    // CWE-327: Use of Broken Cryptographic Algorithm
    jsPatterns.set('CWE-327', {
      cweId: 'CWE-327',
      name: 'Weak Cryptographic Algorithm',
      category: 'cryptography',
      sources: [],
      sinks: ['createHash', 'createCipher', 'createDecipher'],
      sanitizers: ['sha256', 'sha512', 'aes-256-gcm'],
      patterns: [
        /createHash\s*\(\s*['"`]md5['"`]\s*\)/gi,
        /createHash\s*\(\s*['"`]sha1['"`]\s*\)/gi,
        /createCipher\s*\(\s*['"`]des['"`]/gi,
        /createCipher\s*\(\s*['"`]rc4['"`]/gi,
        /createCipher\s*\(\s*['"`]des-ede['"`]/gi,
        /createCipher\s*\(\s*['"`]aes-128-ecb['"`]/gi,
        /algorithm\s*[:=]\s*['"`]sha1['"`]/gi,
        /algorithm\s*[:=]\s*['"`]md5['"`]/gi,
        /\.digest\s*\(\s*['"`]hex['"`]\s*\)[\s\S]{0,50}password/gim,
      ],
      severity: 'high',
      enabled: true,
      description: 'Weak cryptographic algorithms are vulnerable to attacks',
      recommendation:
        'Use SHA-256/SHA-512 for hashing. Use AES-256-GCM for encryption. Use bcrypt/argon2 for passwords.',
    })

    // CWE-338: Weak PRNG
    jsPatterns.set('CWE-338', {
      cweId: 'CWE-338',
      name: 'Use of Weak PRNG',
      category: 'cryptography',
      sources: [],
      sinks: ['Math.random'],
      sanitizers: ['crypto.randomBytes', 'crypto.randomUUID'],
      patterns: [
        /Math\.random\s*\(\s*\)[\s\S]{0,50}(?:token|secret|password|key|id|session|uuid)/gim,
        /Math\.random\s*\(\s*\)\.toString\s*\(\s*36\s*\)/gi,
        /Math\.floor\s*\(\s*Math\.random\s*\(\s*\)/gi,
        /Date\.now\s*\(\s*\)[\s\S]{0,30}(?:seed|random|token)/gim,
      ],
      severity: 'medium',
      enabled: true,
      description: 'Math.random() is not cryptographically secure',
      recommendation:
        'Use crypto.randomBytes() or crypto.randomUUID() for security-sensitive values.',
    })

    // CWE-352: Cross-Site Request Forgery (CSRF)
    jsPatterns.set('CWE-352', {
      cweId: 'CWE-352',
      name: 'Cross-Site Request Forgery (CSRF)',
      category: 'authentication',
      sources: ['req.body'],
      sinks: ['app.post', 'app.put', 'app.delete', 'router.post'],
      sanitizers: ['csrf', 'csurf', '_csrf'],
      patterns: [
        /app\.post\s*\(\s*['"`][^'"`]+['"`]\s*,\s*(?!.*csrf)/gi,
        /app\.put\s*\(\s*['"`][^'"`]+['"`]\s*,\s*(?!.*csrf)/gi,
        /app\.delete\s*\(\s*['"`][^'"`]+['"`]\s*,\s*(?!.*csrf)/gi,
        /router\.post\s*\(\s*['"`][^'"`]+['"`]\s*,\s*(?!.*csrf)/gi,
        /sameSite\s*:\s*['"`]none['"`]/gi,
      ],
      severity: 'medium',
      enabled: true,
      description: 'State-changing operations without CSRF protection',
      recommendation:
        'Use csurf middleware. Set SameSite cookie attribute to Strict or Lax.',
    })

    // CWE-613: Insufficient Session Expiration
    jsPatterns.set('CWE-613', {
      cweId: 'CWE-613',
      name: 'Insufficient Session Expiration',
      category: 'session',
      sources: [],
      sinks: ['session', 'cookie'],
      sanitizers: [],
      patterns: [
        /maxAge\s*:\s*(?:365|730|3600000000|31536000000)/gi,
        /expiresIn\s*:\s*['"`](?:365d|1y|730d|never)['"`]/gi,
        /cookie\s*:\s*\{[^}]*maxAge\s*:\s*\d{10,}/gi,
        /session\s*\(\s*\{(?![^}]*rolling)[^}]*\}\s*\)/gi,
      ],
      severity: 'medium',
      enabled: true,
      description: 'Sessions that never expire or have excessive lifetime',
      recommendation:
        'Set reasonable session expiration (15-30 minutes for sensitive apps). Implement session rotation.',
    })

    // CWE-614: Sensitive Cookie Without Secure Attribute
    jsPatterns.set('CWE-614', {
      cweId: 'CWE-614',
      name: 'Cookie Without Secure Attribute',
      category: 'session',
      sources: [],
      sinks: ['res.cookie', 'cookies.set'],
      sanitizers: [],
      patterns: [
        /res\.cookie\s*\([^)]*\{(?![^}]*secure\s*:\s*true)[^}]*\}/gi,
        /cookie\s*:\s*\{(?![^}]*secure\s*:\s*true)[^}]*\}/gi,
        /secure\s*:\s*false/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Sensitive cookies without Secure attribute can be sent over HTTP',
      recommendation: 'Set secure: true for all cookies in production.',
    })

    // CWE-1004: Sensitive Cookie Without HttpOnly
    jsPatterns.set('CWE-1004', {
      cweId: 'CWE-1004',
      name: 'Cookie Without HttpOnly Attribute',
      category: 'session',
      sources: [],
      sinks: ['res.cookie', 'cookies.set'],
      sanitizers: [],
      patterns: [
        /res\.cookie\s*\([^)]*\{(?![^}]*httpOnly\s*:\s*true)[^}]*\}/gi,
        /cookie\s*:\s*\{(?![^}]*httpOnly\s*:\s*true)[^}]*\}/gi,
        /httpOnly\s*:\s*false/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Cookies without HttpOnly can be accessed via JavaScript (XSS risk)',
      recommendation:
        'Set httpOnly: true for session and authentication cookies.',
    })

    // CWE-862: Missing Authorization
    jsPatterns.set('CWE-862', {
      cweId: 'CWE-862',
      name: 'Missing Authorization',
      category: 'authorization',
      sources: ['req.user', 'req.session'],
      sinks: ['app.post', 'app.put', 'app.delete', 'router.post'],
      sanitizers: ['authorize', 'requireAuth', 'isAuthenticated'],
      patterns: [
        /app\.(post|put|delete|patch)\s*\(\s*['"`]\/admin/gi,
        /router\.(post|put|delete|patch)\s*\(\s*['"`]\/admin/gi,
        /app\.(post|put|delete)\s*\(\s*['"`][^'"`]+['"`]\s*,\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{(?![^}]*(?:req\.user|isAuth|authorize|permission))/gi,
      ],
      severity: 'high',
      enabled: true,
      description: 'Admin or sensitive routes without authorization checks',
      recommendation:
        'Add authentication middleware to all sensitive routes. Implement role-based access control.',
    })

    // =========================================================================
    // NODE.JS SPECIFIC VULNERABILITIES
    // =========================================================================

    // CWE-1321: Prototype Pollution
    jsPatterns.set('CWE-1321', {
      cweId: 'CWE-1321',
      name: 'Prototype Pollution',
      category: 'injection',
      sources: ['req.body', 'req.query', 'JSON.parse'],
      sinks: ['Object.assign', 'merge', 'extend', 'defaultsDeep'],
      sanitizers: ['Object.create(null)', 'Map', 'hasOwnProperty'],
      patterns: [
        // Direct pollution via Object.assign/spread
        /Object\.assign\s*\(\s*\{\s*\}\s*,\s*req\./gi,
        /Object\.assign\s*\(\s*target\s*,\s*req\./gi,
        /\{\.\.\.req\.body\}/gi,
        /\{\.\.\.req\.query\}/gi,

        // Lodash merge functions
        /_\.merge\s*\([^)]*req\./gi,
        /_\.defaultsDeep\s*\([^)]*req\./gi,
        /_\.extend\s*\([^)]*req\./gi,
        /deepmerge\s*\([^)]*req\./gi,

        // Dynamic property assignment
        /\[\s*req\.\w+\s*\]\s*=/gi,
        /obj\[\s*key\s*\]\s*=\s*value/gi,
        /target\[\s*key\s*\]\s*=\s*source\[\s*key\s*\]/gi,

        // Dangerous property access
        /__proto__/gi,
        /constructor\.prototype/gi,

        // for...in without hasOwnProperty check (ENHANCED)
        // Pattern 1: Basic for...in loop without hasOwnProperty
        /for\s*\(\s*(?:let|const|var)\s+key\s+in\s+source\s*\)/gi,

        // Pattern 2: for...in on req object without protection
        /for\s*\(\s*(?:let|const|var)\s+\w+\s+in\s+req\.(?:body|query|params)\s*\)/gi,

        // Pattern 3: target[key] = source[key] pattern (common in merge functions)
        /target\[\s*key\s*\]\s*=\s*source\[\s*key\s*\]/gi,

        // Pattern 4: Deep merge function definition
        /function\s+deep[Mm]erge\s*\(/gi,

        // Pattern 5: for...in with property assignment (single line)
        /for\s*\([^)]*\s+in\s+[^)]+\)[^{]*\{[^\n]*\[\s*\w+\s*\]\s*=/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Prototype pollution can lead to DoS or RCE via Object.prototype manipulation',
      recommendation:
        'Use Object.create(null) for dictionaries. Always use hasOwnProperty() in for...in loops. Block __proto__, constructor, and prototype keys. Use Map instead of plain objects. Validate object keys against allowlist.',
    })

    // CWE-400: ReDoS (Regular Expression DoS)
    jsPatterns.set('CWE-400', {
      cweId: 'CWE-400',
      name: 'Regular Expression DoS (ReDoS)',
      category: 'dos',
      sources: ['req.body', 'req.query'],
      sinks: ['RegExp', 'match', 'test', 'replace'],
      sanitizers: ['re2', 'safe-regex'],
      patterns: [
        /new\s+RegExp\s*\([^)]*req\./gi,
        /\.match\s*\(\s*new\s+RegExp\s*\([^)]*req\./gi,
        /\.test\s*\(\s*new\s+RegExp\s*\([^)]*req\./gi,
        /new\s+RegExp\s*\(\s*[A-Za-z_$][\w$]*\s*(?:,|\))/gi,
        /\([^)]+\)\+\)\+/g,
        /\(\.\*\)\+/g,
        /\(a\+\)\+/g,
        /\(\[a-z\]\+\)\+/gi,
      ],
      severity: 'medium',
      enabled: true,
      description: 'Vulnerable regular expressions can cause CPU exhaustion',
      recommendation:
        'Use re2 library for untrusted input. Avoid nested quantifiers. Use safe-regex to validate patterns.',
    })

    // CWE-295: Improper Certificate Validation
    jsPatterns.set('CWE-295', {
      cweId: 'CWE-295',
      name: 'Improper Certificate Validation',
      category: 'network',
      sources: [],
      sinks: ['https.request', 'axios', 'fetch'],
      sanitizers: [],
      patterns: [
        /rejectUnauthorized\s*:\s*false/gi,
        /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"`]0['"`]/gi,
        /process\.env\.NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"`]0['"`]/gi,
        /strictSSL\s*:\s*false/gi,
        /insecure\s*:\s*true/gi,
        /checkServerIdentity\s*:\s*\(\s*\)\s*=>\s*(?:true|undefined|\{\s*\})/gi,
      ],
      severity: 'high',
      enabled: true,
      description: 'Disabling TLS certificate validation enables MITM attacks',
      recommendation:
        'Never disable certificate validation in production. Use proper CA certificates.',
    })

    // CWE-319: Cleartext Transmission
    jsPatterns.set('CWE-319', {
      cweId: 'CWE-319',
      name: 'Cleartext Transmission of Sensitive Data',
      category: 'network',
      sources: [],
      sinks: ['http.request', 'fetch', 'axios'],
      sanitizers: ['https'],
      patterns: [
        /http:\/\/[^/]*(?:login|auth|password|token|secret|api\/v)/gi,
        /fetch\s*\(\s*['"`]http:\/\//gi,
        /axios\.(get|post)\s*\(\s*['"`]http:\/\//gi,
        /request\s*\(\s*['"`]http:\/\//gi,
        /url\s*:\s*['"`]http:\/\//gi,
      ],
      severity: 'high',
      enabled: true,
      description: 'Sensitive data transmitted over unencrypted HTTP',
      recommendation:
        'Always use HTTPS for sensitive data. Implement HSTS headers.',
    })

    // CWE-117: Log Injection
    jsPatterns.set('CWE-117', {
      cweId: 'CWE-117',
      name: 'Log Injection',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.params', 'req.headers'],
      sinks: ['console.log', 'logger.info', 'logger.error', 'fs.appendFile'],
      sanitizers: ['escape', 'sanitize'],
      patterns: [
        /console\.log\s*\([^)]*req\./gi,
        /console\.log\s*\(\s*`[^`]*\$\{[^}]*req\./gi,
        /logger\.(info|warn|error|debug)\s*\([^)]*req\./gi,
        /winston\.(info|warn|error)\s*\([^)]*req\./gi,
        /fs\.appendFile\s*\([^)]*req\./gi,
        /log\s*\+=\s*req\./gi,
      ],
      severity: 'medium',
      enabled: true,
      description: 'User input in logs can enable log forging/injection',
      recommendation:
        'Sanitize log output. Remove newlines and control characters. Use structured logging.',
    })

    // CWE-434: Unrestricted File Upload
    jsPatterns.set('CWE-434', {
      cweId: 'CWE-434',
      name: 'Unrestricted File Upload',
      category: 'file',
      sources: ['req.file', 'req.files'],
      sinks: ['multer', 'formidable', 'busboy'],
      sanitizers: ['fileFilter', 'mimetype', 'extension'],
      patterns: [
        /multer\s*\(\s*\{(?![^}]*fileFilter)[^}]*\}\s*\)/gi,
        /multer\s*\(\s*\{\s*dest\s*:/gi,
        /multer\s*\((?![^)]*(?:fileFilter|limits))[\s\S]*\)/gi,
        /req\.file\.originalname/gi,
        /req\.files\[\d+\]\.originalname/gi,
        /path\.extname\s*\(\s*req\.file/gi,
        /\.mv\s*\([^)]*req\.(?:file|files)/gi,
        /\.mv\s*\([^)]*\)/gi,
        /path\.join\s*\([^)]*uploads[^)]*req\.(?:file|files)[^)]*\)/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'File upload without proper validation of type, size, or content',
      recommendation:
        'Validate file type using magic bytes. Limit file size. Store with random names. Never execute uploaded files.',
    })

    // CWE-770: Resource Allocation Without Limits
    jsPatterns.set('CWE-770', {
      cweId: 'CWE-770',
      name: 'Resource Allocation Without Limits',
      category: 'dos',
      sources: ['req.body'],
      sinks: ['express.json', 'body-parser'],
      sanitizers: ['limit'],
      patterns: [
        /express\.json\s*\(\s*\)/gi,
        /express\.json\s*\(\s*\{(?![^}]*limit)[^}]*\}\s*\)/gi,
        /bodyParser\.json\s*\(\s*\)/gi,
        /bodyParser\.json\s*\(\s*\{(?![^}]*limit)[^}]*\}\s*\)/gi,
        /limit\s*:\s*['"`]\d+[gG][bB]['"`]/gi,
        /limit\s*:\s*['"`]1[0-9][0-9]+[mM][bB]['"`]/gi,
      ],
      severity: 'medium',
      enabled: true,
      description: 'Missing or excessive limits on request body size',
      recommendation:
        'Set reasonable body size limits (e.g., 100kb for JSON). Implement rate limiting.',
    })

    // CWE-16: Security Misconfiguration (CORS)
    jsPatterns.set('CWE-16', {
      cweId: 'CWE-16',
      name: 'Security Misconfiguration',
      category: 'configuration',
      sources: [],
      sinks: ['cors', 'Access-Control-Allow-Origin'],
      sanitizers: [],
      patterns: [
        /Access-Control-Allow-Origin['"]\s*,\s*['"`]\*['"`]/gi,
        /origin\s*:\s*(?:true|\*|['"`]\*['"`])/gi,
        /cors\s*\(\s*\)/gi,
        /cors\s*\(\s*\{\s*origin\s*:\s*true\s*\}\s*\)/gi,
        /credentials\s*:\s*true[\s\S]{0,50}origin\s*:\s*\*/gi,
      ],
      severity: 'medium',
      enabled: true,
      description: 'Overly permissive CORS configuration',
      recommendation:
        'Specify allowed origins explicitly. Never use * with credentials. Validate Origin header.',
    })

    // CWE-1336: Server-Side Template Injection (SSTI)
    jsPatterns.set('CWE-1336', {
      cweId: 'CWE-1336',
      name: 'Server-Side Template Injection (SSTI)',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.params', 'template', 'data'],
      sinks: ['render', 'compile', 'template', 'engine'],
      sanitizers: ['escape', 'sanitize', 'sandbox'],
      patterns: [
        // Direct req into engines
        /mustache\.render\s*\([^)]*req\./gi,
        /handlebars\.compile\s*\([^)]*req\./gi,
        /(?:Handlebars|handlebars)\.compile\s*\([^)]*req\./gi,
        /\.compile\s*\([^)]*req\.(?:body|query|params)/gi,
        /ejs\.(?:render|compile)\s*\([^)]*req\./gi,
        /pug\.(?:render|compile|renderFile)\s*\([^)]*req\./gi,
        /jade\.(?:render|compile)\s*\([^)]*req\./gi,
        /nunjucks\.renderString\s*\([^)]*req\./gi,
        // Variable template source (often multi-hop from req)
        /ejs\.(?:render|compile)\s*\(\s*\w+\s*[,)]/gi,
        /pug\.(?:render|compile)\s*\(\s*\w+\s*[,)]/gi,
        /jade\.(?:render|compile)\s*\(\s*\w+\s*[,)]/gi,
        /(?:Handlebars|handlebars)\.compile\s*\(\s*\w+\s*[,)]/gi,
        /nunjucks\.renderString\s*\(\s*\w+\s*[,)]/gi,
        /mustache\.render\s*\(\s*\w+\s*[,)]/gi,
        // Source → interpolate → compile (sink-anchored)
        /(?:const|let|var)\s+\w+\s*=\s*req\.(?:query|body|params)[\s\S]{0,400}(?:pug|jade|ejs)\.(?:compile|render)\s*\(/gi,
        /(?:const|let|var)\s+\w+\s*=\s*`[\s\S]*?\$\{[\s\S]*?\}[\s\S]*?`[\s\S]{0,200}(?:pug|jade|ejs)\.(?:compile|render)\s*\(/gi,
        /\.render\s*\(\s*req\.(?:body|query|params)/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Server-side template injection — user-controlled template source can execute code',
      recommendation:
        'Never compile/render user input as a template. Use static templates and pass locals with escaping enabled.',
    })

    this.patterns.set('javascript', jsPatterns)
    this.patterns.set('typescript', jsPatterns)

    // Python patterns
    const pythonPatterns = new Map<string, CWERule>()

    // CWE-89: SQL Injection (Python)
    pythonPatterns.set('CWE-89', {
      cweId: 'CWE-89',
      name: 'SQL Injection',
      category: 'injection',
      sources: ['request.args', 'request.form', 'request.json'],
      sinks: ['execute', 'raw'],
      sanitizers: ['escape'],
      patterns: [
        /execute\s*\(\s*f?['"][^'"]*\{[^}]+\}[^'"]*['"]\s*\)/g,
        /execute\s*\(\s*['"][^'"]*%s[^'"]*['"]\s*%\s*\(/g,
        // String concatenation into execute (common Django/Flask anti-pattern)
        /execute\s*\(\s*[^)]*\+/g,
        /execute\s*\(\s*['"][^'"]*['"]\s*\+/g,
      ],
      severity: 'critical',
      enabled: true,
      description: 'Potential SQL injection in Python code',
      recommendation: 'Use parameterized queries with placeholders',
    })

    // CWE-78: OS Command Injection (Python)
    pythonPatterns.set('CWE-78', {
      cweId: 'CWE-78',
      name: 'OS Command Injection',
      category: 'injection',
      sources: ['request.args', 'request.form', 'request.json'],
      sinks: ['os.system', 'subprocess.call', 'subprocess.run'],
      sanitizers: ['shlex.quote'],
      patterns: [
        /os\.system\s*\(\s*f?['"][^'"]*\{[^}]+\}[^'"]*['"]\s*\)/g,
        /os\.system\s*\(\s*[^)]*\+/g,
        /subprocess\.(call|run|Popen)\s*\(\s*f?['"][^'"]*\{[^}]+\}[^'"]*['"]/g,
        /subprocess\.(call|run|Popen)\s*\([^)]*shell\s*=\s*True/g,
      ],
      severity: 'critical',
      enabled: true,
      description: 'Potential OS command injection in Python code',
      recommendation: 'Use subprocess with list arguments, avoid shell=True',
    })

    // CWE-502: Deserialization of Untrusted Data (Python)
    pythonPatterns.set('CWE-502', {
      cweId: 'CWE-502',
      name: 'Insecure Deserialization',
      category: 'injection',
      sources: ['request.args', 'request.form', 'request.json', 'request.data'],
      sinks: ['pickle.loads', 'pickle.load', 'yaml.load', 'yaml.unsafe_load'],
      sanitizers: ['yaml.safe_load'],
      patterns: [
        /pickle\.loads?\s*\(/g,
        /yaml\.load\s*\([^,)]*,\s*Loader\s*=\s*yaml\.Loader\s*\)/g,
        /yaml\.unsafe_load\s*\(/g,
        /yaml\.load\s*\([^,)]*\)(?!\s*,\s*Loader\s*=\s*yaml\.SafeLoader)/g,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Unsafe deserialization can lead to arbitrary code execution',
      recommendation:
        'Use yaml.safe_load() instead of yaml.load(), avoid pickle with untrusted data, use JSON for data serialization',
    })

    this.patterns.set('python', pythonPatterns)

    // =========================================================================
    // JAVA PATTERNS
    // =========================================================================
    const javaPatterns = new Map<string, CWERule>()

    // CWE-89: SQL Injection (Java)
    javaPatterns.set('CWE-89', {
      cweId: 'CWE-89',
      name: 'SQL Injection',
      category: 'injection',
      sources: ['request.getParameter', 'request.getHeader', 'getQueryString'],
      sinks: [
        'executeQuery',
        'executeUpdate',
        'executeBatch',
        'execute',
        'addBatch',
        'prepareStatement',
      ],
      sanitizers: ['PreparedStatement', 'setString', 'setInt'],
      patterns: [
        // String concatenation in SQL
        /Statement\s*\w*\s*=.*createStatement[\s\S]{0,100}executeQuery\s*\(\s*["'][^"']*["']\s*\+/gi,
        /executeQuery\s*\(\s*["'][^"']*["']\s*\+/gi,
        /executeUpdate\s*\(\s*["'][^"']*["']\s*\+/gi,
        /execute\s*\(\s*["'][^"']*["']\s*\+/gi,
        /addBatch\s*\(\s*["'][^"']*["']\s*\+/gi,
        /prepareStatement\s*\(\s*["'][^"']*["']\s*\+/gi,
        // String.format in SQL
        /String\.format\s*\(\s*["'](?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*,/gi,
        // StringBuilder for SQL
        /StringBuilder[\s\S]{0,100}(?:SELECT|INSERT|UPDATE|DELETE)[\s\S]{0,100}\.append\s*\(/gi,
      ],
      severity: 'critical',
      enabled: true,
      description: 'SQL injection via string concatenation in Java',
      recommendation: 'Use PreparedStatement with parameterized queries',
    })

    // CWE-79: XSS (Java) — Juliet sinks write `+ data` (any source), not only getParameter
    javaPatterns.set('CWE-79', {
      cweId: 'CWE-79',
      name: 'Cross-Site Scripting (XSS)',
      category: 'injection',
      sources: [
        'request.getParameter',
        'request.getHeader',
        'getQueryString',
        'getCookies',
        'readLine',
      ],
      sinks: [
        'getWriter',
        'println',
        'print',
        'write',
        'out.print',
        'sendError',
      ],
      sanitizers: [
        'escapeHtml',
        'ESAPI.encoder',
        'HtmlUtils.htmlEscape',
        'Encode.forHtml',
      ],
      patterns: [
        /(?:response\.)?getWriter\s*\(\s*\)\s*\.(?:print|println|write)\s*\([^;]*\+/gi,
        /(?:response\.)?sendError\s*\(\s*[^,]+,\s*[^)]*\+/gi,
        /getWriter\s*\(\s*\)\.(?:print|println|write)\s*\([^)]*request\.getParameter/gi,
        /out\.(?:print|println|write)\s*\([^)]*request\.getParameter/gi,
        /response\.getWriter\s*\(\s*\)[\s\S]{0,50}request\.getParameter/gi,
        /<%=\s*request\.getParameter\s*\(/gi,
        /PrintWriter[\s\S]{0,100}\.(?:print|println)\s*\([^)]*request\./gi,
        /"<[^>]*>"\s*\+\s*request\.getParameter/gi,
        /"<[^>]*>"\s*\+\s*\w+\.getParameter/gi,
        // CWE-182: replaceAll script tags is not a real sanitizer
        /getWriter\s*\(\s*\)\s*\.println\s*\([^;]*replaceAll\s*\(\s*"\(<script>\)"/gi,
      ],
      severity: 'high',
      enabled: true,
      description: 'XSS vulnerability through unescaped output in Java',
      recommendation:
        'Use OWASP Java Encoder, ESAPI, or HtmlUtils.htmlEscape() to encode output',
    })

    // CWE-90: LDAP Injection (Java)
    javaPatterns.set('CWE-90', {
      cweId: 'CWE-90',
      name: 'LDAP Injection',
      category: 'injection',
      sources: [
        'request.getParameter',
        'readLine',
        'getCookies',
        'System.getenv',
      ],
      sinks: ['search', 'DirContext', 'InitialDirContext'],
      sanitizers: ['LdapEncoder.filterEncode', 'encodeForLDAP'],
      patterns: [
        /\.search\s*\(\s*[^,]*,\s*[^)]*\+/gi,
        /String\s+\w+\s*=\s*"\(\w+=[^"]*"\s*\+\s*\w+/gi,
        /"\(\w+=[^"]*"\s*\+\s*\w+\s*\+\s*"\)"/gi,
      ],
      severity: 'critical',
      enabled: true,
      description: 'LDAP injection via concatenated search filter in Java',
      recommendation:
        'Escape LDAP filter metacharacters before building the filter string',
    })

    // CWE-22: Path Traversal (Java)
    javaPatterns.set('CWE-22', {
      cweId: 'CWE-22',
      name: 'Path Traversal',
      category: 'file',
      sources: ['request.getParameter', 'request.getHeader', 'getServletPath'],
      sinks: ['FileInputStream', 'FileReader', 'File', 'Files.readAllBytes'],
      sanitizers: ['getCanonicalPath', 'normalize', 'startsWith'],
      patterns: [
        // FileInputStream with user input
        /new\s+FileInputStream\s*\([^)]*request\.getParameter/gi,
        /new\s+FileInputStream\s*\([^)]*\+/gi,
        // FileReader with user input
        /new\s+FileReader\s*\([^)]*request\.getParameter/gi,
        /new\s+FileReader\s*\([^)]*\+/gi,
        // File constructor with user input
        /new\s+File\s*\([^)]*request\.getParameter/gi,
        /new\s+File\s*\([^)]*\+[^)]*request\./gi,
        // Files.readAllBytes with Paths.get and user input
        /Files\.readAllBytes\s*\(\s*Paths\.get\s*\([^)]*request\./gi,
        /Files\.readAllLines\s*\(\s*Paths\.get\s*\([^)]*request\./gi,
        // BufferedReader with FileReader and user input
        /new\s+BufferedReader\s*\(\s*new\s+FileReader\s*\([^)]*request\./gi,
        // Resource loading with user input
        /getResourceAsStream\s*\([^)]*request\.getParameter/gi,
        /getResource\s*\([^)]*request\.getParameter/gi,
      ],
      severity: 'critical',
      enabled: true,
      description: 'Path traversal through user-controlled file path in Java',
      recommendation:
        'Use File.getCanonicalPath() and validate path starts with allowed base directory',
    })

    // CWE-502: Deserialization (Java)
    javaPatterns.set('CWE-502', {
      cweId: 'CWE-502',
      name: 'Insecure Deserialization',
      category: 'injection',
      sources: ['ObjectInputStream', 'XMLDecoder', 'readObject'],
      sinks: ['readObject', 'readUnshared', 'XMLDecoder.readObject'],
      sanitizers: ['ValidatingObjectInputStream', 'ObjectInputFilter'],
      patterns: [
        // ObjectInputStream.readObject without validation
        /new\s+ObjectInputStream\s*\([^)]*\)[\s\S]{0,100}\.readObject\s*\(/gi,
        /ObjectInputStream[\s\S]{0,50}\.readObject\s*\(/gi,
        // XMLDecoder from input stream
        /new\s+XMLDecoder\s*\([^)]*(?:InputStream|request)/gi,
        /XMLDecoder[\s\S]{0,50}\.readObject\s*\(/gi,
        // readUnshared
        /\.readUnshared\s*\(\s*\)/gi,
        // SnakeYAML unsafe load
        /new\s+Yaml\s*\(\s*\)\.load\s*\(/gi,
        /yaml\.load\s*\([^)]*request/gi,
        // XStream without security configuration
        /XStream[\s\S]{0,100}\.fromXML\s*\([^)]*request/gi,
        /new\s+XStream\s*\(\s*\)\.fromXML/gi,
        // JNDI lookup with user input
        /InitialContext[\s\S]{0,100}\.lookup\s*\([^)]*request/gi,
        /Context[\s\S]{0,50}\.lookup\s*\([^)]*\+/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Insecure deserialization can lead to remote code execution in Java',
      recommendation:
        'Use ObjectInputFilter (Java 9+), or ValidatingObjectInputStream from Apache Commons. Avoid deserializing untrusted data.',
    })

    // CWE-78: Command Injection (Java)
    javaPatterns.set('CWE-78', {
      cweId: 'CWE-78',
      name: 'OS Command Injection',
      category: 'injection',
      sources: ['request.getParameter', 'request.getHeader'],
      sinks: ['Runtime.exec', 'ProcessBuilder'],
      sanitizers: ['sanitize', 'allowlist'],
      patterns: [
        // Runtime.exec with string concatenation
        /Runtime\.getRuntime\s*\(\s*\)\.exec\s*\([^)]*\+/gi,
        /Runtime\.getRuntime\s*\(\s*\)\.exec\s*\([^)]*request\./gi,
        // ProcessBuilder with user input
        /new\s+ProcessBuilder\s*\([^)]*request\.getParameter/gi,
        /ProcessBuilder[\s\S]{0,100}\.command\s*\([^)]*\+/gi,
      ],
      severity: 'critical',
      enabled: true,
      description: 'OS command injection in Java',
      recommendation:
        'Use ProcessBuilder with array of arguments, validate input against allowlist',
    })

    this.patterns.set('java', javaPatterns)

    // =========================================================================
    // C/C++ PATTERNS
    // =========================================================================
    const cPatterns = new Map<string, CWERule>()

    // CWE-120: Buffer Overflow
    cPatterns.set('CWE-120', {
      cweId: 'CWE-120',
      name: 'Buffer Overflow',
      category: 'memory',
      sources: ['argv', 'stdin', 'recv', 'read', 'fgets', 'scanf', 'getenv'],
      sinks: ['strcpy', 'strcat', 'sprintf', 'gets', 'memcpy'],
      sanitizers: ['strncpy', 'strncat', 'snprintf', 'memcpy_s'],
      patterns: [
        // Unsafe string functions
        /\bstrcpy\s*\(/gi,
        /\bstrcat\s*\(/gi,
        /\bsprintf\s*\(/gi,
        /\bgets\s*\(/gi,
        /\bvsprintf\s*\(/gi,
        /\bwcscpy\s*\(/gi,
        /\bwcscat\s*\(/gi,
        // scanf with %s without width limit
        /\bscanf\s*\([^)]*%s[^)]*\)/gi,
        /\bsscanf\s*\([^)]*%s[^)]*\)/gi,
        /\bfscanf\s*\([^)]*%s[^)]*\)/gi,
        // memcpy with user-controlled size
        /\bmemcpy\s*\([^,]+,\s*[^,]+,\s*(?:argc|argv|strlen)/gi,
        // Fixed-size buffer followed by unsafe copy
        /char\s+\w+\s*\[\s*\d+\s*\]\s*;[\s\S]{0,100}(?:strcpy|strcat|sprintf|gets)\s*\(/gim,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Buffer copy without size validation - may cause buffer overflow',
      recommendation:
        'Use bounded functions: strncpy(), strncat(), snprintf(). Use fgets() instead of gets().',
    })

    // CWE-134: Format String Vulnerability
    cPatterns.set('CWE-134', {
      cweId: 'CWE-134',
      name: 'Format String Vulnerability',
      category: 'memory',
      sources: ['argv', 'stdin', 'recv', 'read', 'getenv', 'fgets'],
      sinks: ['printf', 'fprintf', 'sprintf', 'snprintf', 'syslog'],
      sanitizers: [],
      patterns: [
        // printf with user-controlled format string
        /\bprintf\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        /\bprintf\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        // fprintf with user-controlled format string
        /\bfprintf\s*\(\s*\w+\s*,\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        /\bfprintf\s*\(\s*\w+\s*,\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        // sprintf/snprintf with user-controlled format
        /\bsprintf\s*\(\s*\w+\s*,\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        /\bsnprintf\s*\([^,]+,\s*[^,]+,\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        // syslog with user-controlled format
        /\bsyslog\s*\(\s*\w+\s*,\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        // Format string from argv or user input
        /(?:argv|input|buffer|buf|str|user)\s*\[[^\]]*\][\s\S]{0,50}printf\s*\(/gim,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'User-controlled format string may allow arbitrary memory read/write',
      recommendation:
        'Always use a constant format string. Use printf("%s", user_input) instead of printf(user_input).',
    })

    // CWE-416: Use After Free
    cPatterns.set('CWE-416', {
      cweId: 'CWE-416',
      name: 'Use After Free',
      category: 'memory',
      sources: [],
      sinks: [],
      sanitizers: ['= NULL', 'nullptr'],
      patterns: [
        // free() followed by use of same pointer
        /\bfree\s*\(\s*(\w+)\s*\)\s*;[\s\S]{0,100}\1\s*(?:\[|\->|\.|\+|-|=(?!=))/gim,
        // delete followed by use
        /\bdelete\s+(\w+)\s*;[\s\S]{0,100}\1\s*(?:\[|\->|\.)/gim,
        /\bdelete\s*\[\s*\]\s*(\w+)\s*;[\s\S]{0,100}\1\s*(?:\[|\->|\.)/gim,
        // Double free pattern
        /\bfree\s*\(\s*(\w+)\s*\)\s*;[\s\S]{0,200}\bfree\s*\(\s*\1\s*\)/gim,
        // free followed by return of same value
        /\bfree\s*\(\s*(\w+)\s*\)\s*;[\s\S]{0,50}return\s+\1\s*;/gim,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Memory accessed after being freed - may cause crash or code execution',
      recommendation:
        'Set pointer to NULL immediately after free(). Use smart pointers in C++.',
    })

    // CWE-190: Integer Overflow
    cPatterns.set('CWE-190', {
      cweId: 'CWE-190',
      name: 'Integer Overflow',
      category: 'memory',
      sources: ['argv', 'stdin', 'scanf', 'atoi', 'strtol', 'recv'],
      sinks: ['malloc', 'calloc', 'realloc', 'array index'],
      sanitizers: ['safe_add', 'safe_multiply', '__builtin_add_overflow'],
      patterns: [
        // Multiplication before malloc
        /malloc\s*\(\s*\w+\s*\*\s*\w+\s*\)/gi,
        /calloc\s*\(\s*\w+\s*\*\s*\w+\s*,/gi,
        // Size calculation overflow
        /sizeof\s*\([^)]+\)\s*\*\s*(?:argc|argv|\w+len|count|num|size)/gi,
        // atoi/strtol followed by allocation
        /(?:atoi|atol|strtol|strtoul)\s*\([^)]+\)[\s\S]{0,50}(?:malloc|calloc|realloc)/gim,
        // Integer addition in size
        /malloc\s*\(\s*\w+\s*\+\s*\w+\s*\)/gi,
        // Size from user input used in allocation
        /(?:scanf|fscanf|sscanf)\s*\([^)]+\)[\s\S]{0,100}(?:malloc|calloc)/gim,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Integer overflow may lead to buffer overflow or unexpected behavior',
      recommendation:
        'Use safe integer arithmetic. Check for overflow before operations. Use size_t for sizes.',
    })

    // CWE-676: Use of Dangerous Functions
    cPatterns.set('CWE-676', {
      cweId: 'CWE-676',
      name: 'Use of Potentially Dangerous Function',
      category: 'memory',
      sources: [],
      sinks: [],
      sanitizers: [],
      patterns: [
        // Banned functions
        /\bgets\s*\(/gi,
        /\bsprintf\s*\(/gi,
        /\bvsprintf\s*\(/gi,
        /\bstrcpy\s*\(/gi,
        /\bstrcat\s*\(/gi,
        /\bwcscpy\s*\(/gi,
        /\bwcscat\s*\(/gi,
        // Deprecated functions
        /\bgetwd\s*\(/gi,
        /\bgetpass\s*\(/gi,
        /\bgetpw\s*\(/gi,
        /\bcuserid\s*\(/gi,
        // Functions without error checking
        /\b(?:atoi|atol|atoll|atof)\s*\(/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Use of banned or dangerous function that is known to be unsafe',
      recommendation:
        'Replace gets() with fgets(). Use strncpy/strncat/snprintf. Use strtol/strtod for number parsing.',
    })

    // CWE-78: Command Injection (C/C++)
    cPatterns.set('CWE-78', {
      cweId: 'CWE-78',
      name: 'OS Command Injection',
      category: 'injection',
      sources: ['argv', 'stdin', 'getenv', 'recv'],
      sinks: ['system', 'popen', 'execl', 'execv', 'execle', 'execve'],
      sanitizers: ['sanitize', 'allowlist'],
      patterns: [
        // system() with variable
        /\bsystem\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        // system() with sprintf'd buffer
        /sprintf\s*\([^)]+\)\s*;[\s\S]{0,50}\bsystem\s*\(/gim,
        // popen with variable
        /\bpopen\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        // exec family without hardcoded path
        /\bexecl\s*\(\s*(?!["']\/)[^)]+\)/gi,
        /\bexecv\s*\(\s*(?!["']\/)[^)]+\)/gi,
        /\bexeclp\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        /\bexecvp\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        // Windows functions
        /\bShellExecute\w*\s*\([^)]*(?!["'])[a-zA-Z_]\w*[^)]*\)/gi,
        /\bWinExec\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        /\bCreateProcess\w*\s*\([^,]*,\s*(?!NULL|["'])[a-zA-Z_]\w*\s*,/gi,
      ],
      severity: 'critical',
      enabled: true,
      description: 'OS command injection in C/C++',
      recommendation:
        'Avoid system(). Use execve() with validated arguments. Never pass user input to shell commands.',
    })

    // CWE-22: Path Traversal (C/C++)
    cPatterns.set('CWE-22', {
      cweId: 'CWE-22',
      name: 'Path Traversal',
      category: 'file',
      sources: ['argv', 'stdin', 'getenv', 'recv'],
      sinks: ['fopen', 'open', 'opendir', 'stat'],
      sanitizers: ['realpath', 'basename'],
      patterns: [
        // fopen with user-controlled path
        /\bfopen\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        // open with user-controlled path
        /\bopen\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        // Path concatenation followed by fopen
        /(?:strcat|sprintf|snprintf)\s*\([^)]*\)\s*;[\s\S]{0,100}(?:fopen|open)\s*\(/gim,
        // opendir with variable
        /\bopendir\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        // stat with user input
        /\bstat\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        // Checking for .. in path (but not properly)
        /strstr\s*\([^,]+,\s*["']\.\.["']\s*\)[\s\S]{0,50}(?:fopen|open)/gim,
      ],
      severity: 'critical',
      enabled: true,
      description: 'Path traversal through user-controlled file path in C/C++',
      recommendation:
        'Use realpath() and validate path starts with allowed base directory. Check for ".." sequences.',
    })

    // CWE-122: Heap-based Buffer Overflow
    cPatterns.set('CWE-122', {
      cweId: 'CWE-122',
      name: 'Heap-based Buffer Overflow',
      category: 'memory',
      sources: ['malloc', 'calloc', 'realloc', 'new', 'argv', 'stdin', 'recv'],
      sinks: ['strcpy', 'strcat', 'memcpy', 'memmove', 'sprintf'],
      sanitizers: ['strncpy', 'strncat', 'snprintf', 'memcpy_s'],
      patterns: [
        // malloc followed by strcpy without size check
        /(\w+)\s*=\s*malloc\s*\(\s*(\w+|\d+)\s*\)\s*;[\s\S]{0,100}strcpy\s*\(\s*\1\s*,/gim,
        // malloc followed by memcpy with different size
        /(\w+)\s*=\s*malloc\s*\(\s*(\w+|\d+)\s*\)\s*;[\s\S]{0,100}memcpy\s*\(\s*\1\s*,[^,]+,\s*(?!\2\s*\))/gim,
        // new[] followed by unsafe copy
        /(\w+)\s*=\s*new\s+\w+\s*\[\s*(\w+|\d+)\s*\]\s*;[\s\S]{0,100}(?:strcpy|strcat|memcpy)\s*\(\s*\1\s*,/gim,
        // strncpy with strlen instead of buffer size
        /strncpy\s*\(\s*\w+\s*,\s*\w+\s*,\s*strlen\s*\(/gi,
        // realloc to smaller size followed by use
        /realloc\s*\([^,]+,\s*\w+\s*-/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Heap buffer may overflow due to copy size exceeding allocation',
      recommendation:
        'Track allocated buffer sizes. Always validate copy size <= allocated size.',
    })

    // CWE-457: Use of Uninitialized Variable
    cPatterns.set('CWE-457', {
      cweId: 'CWE-457',
      name: 'Use of Uninitialized Variable',
      category: 'memory',
      sources: [],
      sinks: [],
      sanitizers: ['= 0', '= NULL', 'memset', 'calloc'],
      patterns: [
        // Local variable used before initialization
        /(?:int|char|float|double|long)\s+(\w+)\s*;[\s\S]{0,30}(?:if|while|printf|return)\s*\([^)]*\1/gim,
        // Pointer used before assignment
        /(?:int|char|void)\s*\*\s*(\w+)\s*;[\s\S]{0,30}\*\s*\1/gim,
        // Stack buffer without zeroing
        /char\s+(\w+)\s*\[\s*\d+\s*\]\s*;(?!\s*(?:memset|memcpy|strcpy|sprintf|\1\s*\[0\]\s*=))/gim,
        // Return of uninitialized variable
        /(?:int|char\s*\*|void\s*\*)\s+\w+\s*\([^)]*\)\s*\{\s*(?:int|char|void)\s*\*?\s*(\w+)\s*;[\s\S]{0,100}return\s+\1\s*;/gim,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Variable used before initialization may contain garbage values',
      recommendation:
        'Initialize all variables at declaration. Use memset() for buffers. Use calloc() instead of malloc().',
    })

    this.patterns.set('c', cPatterns)
    this.patterns.set('cpp', cPatterns)
    this.patterns.set('c++', cPatterns)

    // =========================================================================
    // ENHANCED NODE.JS PATTERNS (Path Traversal & Deserialization)
    // =========================================================================
    const enhancedJsPatterns = this.patterns.get('javascript') || new Map()

    // Enhanced CWE-22: Path Traversal (Node.js)
    enhancedJsPatterns.set('CWE-22', {
      cweId: 'CWE-22',
      name: 'Path Traversal',
      category: 'file',
      sources: ['req.body', 'req.query', 'req.params', 'process.argv'],
      sinks: [
        'readFile',
        'writeFile',
        'unlink',
        'readFileSync',
        'createReadStream',
      ],
      sanitizers: ['path.basename', 'startsWith'],
      patterns: [
        // fs.readFile with user input
        /fs\.readFile(?:Sync)?\s*\([^)]*(?:req\.(?:query|body|params)|process\.argv)/gi,
        /fs\.readFile(?:Sync)?\s*\([^)]*\$\{/gi,
        /fs\.readFile(?:Sync)?\s*\([^)]*\+/gi,
        // fs.writeFile with user input
        /fs\.writeFile(?:Sync)?\s*\([^)]*(?:req\.(?:query|body|params))/gi,
        // createReadStream with user input
        /createReadStream\s*\([^)]*(?:req\.(?:query|body|params))/gi,
        // path.join without validation (doesn't prevent traversal)
        /path\.join\s*\([^)]*,\s*(?:req\.(?:query|body|params))/gi,
        // Bare join + readFileSync (destructured imports)
        /(?:^|[^\w.])(?:readFileSync|readFile)\s*\(\s*(?:path\.)?join\s*\(\s*[^,)]+\s*,\s*[A-Za-z_$][\w$]*/gi,
        /fs\.(?:readFileSync|readFile)\s*\(\s*(?:path\.)?join\s*\(\s*[^,)]+\s*,\s*[A-Za-z_$][\w$]*/gi,
        // Express sendFile
        /res\.sendFile\s*\([^)]*(?:req\.(?:query|body|params))/gi,
        // Express download
        /res\.download\s*\([^)]*(?:req\.(?:query|body|params))/gi,
        // require with user input (rare but dangerous)
        /require\s*\([^)]*(?:req\.(?:query|body|params))/gi,
        // Template literal file paths
        /fs\.\w+\s*\(\s*`[^`]*\$\{/gi,
      ],
      severity: 'critical',
      enabled: true,
      description: 'Path traversal vulnerability in Node.js file operations',
      recommendation:
        'Use path.resolve() then validate with startsWith(baseDir), or path.basename(). Never treat path.join alone as safe.',
    })

    // Enhanced CWE-502: Deserialization (Node.js)
    enhancedJsPatterns.set('CWE-502', {
      cweId: 'CWE-502',
      name: 'Insecure Deserialization',
      category: 'injection',
      sources: ['req.body', 'req.query', 'Buffer', 'WebSocket.message'],
      sinks: ['unserialize', 'eval', 'Function', 'deserialize'],
      sanitizers: ['JSON.parse', 'validate'],
      patterns: [
        // node-serialize unserialize
        /(?:serialize|node-serialize)\.unserialize\s*\(/gi,
        /unserialize\s*\([^)]*(?:req\.(?:body|query)|Buffer)/gi,
        // js-yaml unsafe load
        /yaml\.load\s*\([^)]*(?:req\.|Buffer)/gi,
        /yaml\.loadAll\s*\([^)]*(?:req\.|Buffer)/gi,
        // eval with request data
        /eval\s*\([^)]*(?:req\.(?:body|query))/gi,
        // Function constructor with user data
        /new\s+Function\s*\([^)]*(?:req\.(?:body|query))/gi,
        // vm.runInContext with user data
        /vm\.run(?:InContext|InNewContext|InThisContext)\s*\([^)]*(?:req\.)/gi,
        // JSON.parse without validation (less severe but worth noting)
        /JSON\.parse\s*\([^)]*req\.body\s*\)/gi,
        // Buffer deserialization
        /Buffer\.from\s*\([^)]*req\.(?:body|query)/gi,
        // Protocol buffers with untrusted data
        /\.decode\s*\([^)]*req\.(?:body|query)/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Insecure deserialization can lead to remote code execution in Node.js',
      recommendation:
        'Avoid unserialize() and similar functions. Use JSON.parse() with schema validation. Never deserialize untrusted data.',
    })

    this.patterns.set('javascript', enhancedJsPatterns)
    this.patterns.set('typescript', enhancedJsPatterns)

    // =========================================================================
    // ENHANCED PYTHON PATTERNS (XSS)
    // =========================================================================
    const enhancedPythonPatterns = this.patterns.get('python') || new Map()

    // Enhanced CWE-79: XSS (Python)
    enhancedPythonPatterns.set('CWE-79', {
      cweId: 'CWE-79',
      name: 'Cross-Site Scripting (XSS)',
      category: 'injection',
      sources: [
        'request.args',
        'request.form',
        'request.json',
        'request.values',
      ],
      sinks: ['render_template_string', 'Markup', 'make_response', 'Response'],
      sanitizers: ['escape', 'bleach.clean', 'MarkupSafe'],
      patterns: [
        // Flask render_template_string with user input
        /render_template_string\s*\([^)]*(?:request\.(?:args|form|json)|f['"])/gi,
        // Jinja2 Markup without escaping
        /Markup\s*\([^)]*(?:request\.(?:args|form|json)|f['"])/gi,
        // make_response with HTML
        /make_response\s*\([^)]*<[^>]*>[^)]*(?:request\.|format\()/gi,
        // Django mark_safe with user input
        /mark_safe\s*\([^)]*(?:request\.(?:GET|POST)|format\()/gi,
        // Flask Response with HTML content type
        /Response\s*\([^)]*request\.(?:args|form)[^)]*content_type\s*=\s*['"]text\/html/gi,
        // String concatenation in HTML response
        /['"]<[^>]*>['"]\s*\+\s*(?:request\.|str\()/gi,
        // f-string HTML with user input
        /f['"]<[^>]*>\s*\{[^}]*request\./gi,
        // Django HttpResponse with unsanitized input
        /HttpResponse\s*\([^)]*request\.(?:GET|POST)/gi,
        /HttpResponse\s*\(\s*['"][^'"]*<[^'"]*['"]\s*\+/gi,
        // HTML built by concatenation, then rendered (variable, not request.*)
        /['"][^'"]*<[a-zA-Z][^'"]*['"]\s*\+/gi,
        /render_template_string\s*\(\s*[A-Za-z_][\w]*\s*\)/gi,
        // Template context with unsanitized data (Django)
        /render\s*\([^)]*\{[^}]*['"]:\s*request\.(?:GET|POST)/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'XSS vulnerability through unescaped output in Python web frameworks',
      recommendation:
        'Use template auto-escaping (enabled by default in Jinja2/Django). Use escape() or bleach.clean() for manual escaping.',
    })

    this.patterns.set('python', enhancedPythonPatterns)

    // =========================================================================
    // MISSING PATTERNS - PHASE 1: CRITICAL VULNERABILITIES
    // =========================================================================

    // CWE-1321: Prototype Pollution (JavaScript/TypeScript)
    jsPatterns.set('CWE-1321', {
      cweId: 'CWE-1321',
      name: 'Prototype Pollution',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.params', 'JSON.parse'],
      sinks: [
        'Object.assign',
        'Object.defineProperty',
        'lodash.merge',
        'merge',
      ],
      sanitizers: ['Object.create(null)', 'Object.freeze', 'validation'],
      patterns: [
        // Object.assign with user input - direct
        /Object\.assign\s*\([^)]*(?:req\.(?:body|query|params))/gi,
        /Object\.assign\s*\([^)]*JSON\.parse/gi,
        // Object.assign with variables from req.body (common pattern)
        /req\.body\.\w+[^;]*;\s*(?:[^;]*;\s*)*Object\.assign/gim,
        /const\s+\w+\s*=\s*req\.body\.\w+[^;]*;[\s\S]{0,200}Object\.assign\s*\([^)]*\w+/gim,
        // Bracket notation with user-controlled key
        /\[\s*(?:req\.(?:body|query|params)|JSON\.parse)[^\]]*\]\s*=/gi,
        /\[\s*req\.body\.\w+\s*\]\s*=/gi,
        // obj[key] = value where key comes from req.body
        /const\s+key\s*=\s*req\.body\.\w+[\s\S]{0,100}\[\s*key\s*\]\s*=/gim,
        // __proto__ pollution
        /__proto__\s*[:=]/gi,
        /\['__proto__'\]/gi,
        /\["__proto__"\]/gi,
        /\[`__proto__`\]/gi,
        // constructor pollution
        /\['constructor'\]\s*\[/gi,
        /\.constructor\s*\[\s*(?:req\.)/gi,
        // prototype pollution
        /\['prototype'\]\s*\[/gi,
        /\.prototype\s*\[\s*(?:req\.)/gi,
        // Lodash merge with user input
        /(?:_|lodash)\.merge\s*\([^)]*(?:req\.(?:body|query|params))/gi,
        /(?:_|lodash)\.defaultsDeep\s*\([^)]*(?:req\.(?:body|query|params))/gi,
        // jQuery extend
        /\$\.extend\s*\(true[^)]*(?:req\.(?:body|query|params))/gi,
        // Dynamic property assignment with user input
        /\[([^\]]*(?:req\.|JSON\.parse)[^\]]*)\]\s*=/gi,
        // Object spread with JSON.parse
        /\{\s*\.\.\.(?:JSON\.parse|req\.(?:body|query|params))/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Prototype pollution allows attackers to inject properties into Object.prototype',
      recommendation:
        'Validate object keys before merging. Use Object.create(null) for dictionaries. Freeze Object.prototype. Use schema validation libraries like Joi or Ajv.',
    })

    // Enhanced CWE-94: VM Sandbox Escape
    const existingCWE94 = jsPatterns.get('CWE-94')
    if (existingCWE94) {
      existingCWE94.patterns.push(
        // VM with exposed require/process/global (multiline aware)
        /vm\.runInNewContext\s*\([^{]*\{[\s\S]{0,200}(?:require|process|global|Buffer)\s*:/gim,
        /vm\.runInContext\s*\([^{]*\{[\s\S]{0,200}(?:require|process|global|Buffer)\s*:/gim,
        // VM with this exposure
        /vm\.runInNewContext\s*\([^{]*\{\s*this\s*:/gi,
        // Dangerous VM context properties
        /runInNewContext\s*\([^{]*\{[\s\S]{0,200}(?:constructor|__proto__|prototype)\s*:/gim,
        // VM2 misuse
        /new\s+VM\s*\(\s*\{[^}]*sandbox\s*:[^}]*(?:require|process)/gi,
        // Short-form pattern for common case
        /vm\.runInNewContext\s*\([^,]+,\s*\{[\s\S]{0,300}\brequire\b/gim,
        /vm\.runInNewContext\s*\([^,]+,\s*\{[\s\S]{0,300}\bprocess\b/gim
      )
      existingCWE94.recommendation =
        'Never expose require, process, global, or Buffer in VM contexts. Use vm2 library with strict sandbox. Validate all code before execution. Prefer alternative sandboxing solutions like isolated-vm.'
    }

    // =========================================================================
    // MISSING PATTERNS - PHASE 2: SECURITY CONFIGURATION
    // =========================================================================

    // CWE-942: Overly Permissive CORS
    jsPatterns.set('CWE-942', {
      cweId: 'CWE-942',
      name: 'Overly Permissive CORS',
      category: 'configuration',
      sources: [],
      sinks: ['res.header', 'res.setHeader', 'cors()'],
      sanitizers: ['origin whitelist', 'CORS middleware with options'],
      patterns: [
        // Access-Control-Allow-Origin: * (with quotes)
        /res\.header\s*\(\s*['"]Access-Control-Allow-Origin['"],\s*['"]\*['"]\s*\)/gi,
        /res\.setHeader\s*\(\s*['"]Access-Control-Allow-Origin['"],\s*['"]\*['"]\s*\)/gi,
        // Access-Control-Allow-Headers: *
        /res\.header\s*\(\s*['"]Access-Control-Allow-Headers['"],\s*['"]\*['"]\s*\)/gi,
        /res\.setHeader\s*\(\s*['"]Access-Control-Allow-Headers['"],\s*['"]\*['"]\s*\)/gi,
        // Access-Control-Allow-Methods: *
        /res\.header\s*\(\s*['"]Access-Control-Allow-Methods['"],\s*['"]\*['"]\s*\)/gi,
        /res\.setHeader\s*\(\s*['"]Access-Control-Allow-Methods['"],\s*['"]\*['"]\s*\)/gi,
        // response.header (alternative)
        /response\.header\s*\(\s*['"]Access-Control-Allow-(?:Origin|Headers|Methods)['"],\s*['"]\*['"]\s*\)/gi,
        // In object notation
        /['"]Access-Control-Allow-Origin['"]\s*:\s*['"]\*['"]/gi,
        /['"]Access-Control-Allow-Headers['"]\s*:\s*['"]\*['"]/gi,
        /['"]Access-Control-Allow-Methods['"]\s*:\s*['"]\*['"]/gi,
        // CORS middleware without origin restriction
        /app\.use\s*\(\s*cors\s*\(\s*\)\s*\)/gi,
        /cors\s*\(\s*\{[^}]*origin\s*:\s*['"]\*['"]/gi,
        // Express CORS with credentials and *
        /cors\s*\(\s*\{[^}]*credentials\s*:\s*true[^}]*origin\s*:\s*['"]\*/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Overly permissive CORS configuration allows any origin to access resources',
      recommendation:
        'Specify exact allowed origins instead of wildcard (*). Use CORS middleware with origin whitelist. Never combine credentials: true with origin: "*".',
    })

    // CWE-614: Cookie without Secure Flag
    jsPatterns.set('CWE-614', {
      cweId: 'CWE-614',
      name: 'Cookie without Secure Flag',
      category: 'configuration',
      sources: [],
      sinks: ['res.cookie', 'set-cookie'],
      sanitizers: ['secure: true'],
      patterns: [
        // res.cookie with secure: false (explicit)
        /res\.cookie\s*\([^{]*\{[\s\S]{0,200}secure\s*:\s*false/gim,
        // Set-Cookie header without Secure
        /(?:res\.|response\.)(?:header|setHeader)\s*\(\s*['"]Set-Cookie['"]\s*,[^;]*(?!Secure)/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Cookie transmitted over HTTP without Secure flag can be intercepted',
      recommendation:
        'Always set secure: true for cookies containing sensitive data. Use HTTPS in production.',
    })

    // CWE-1004: Cookie without HttpOnly Flag
    jsPatterns.set('CWE-1004', {
      cweId: 'CWE-1004',
      name: 'Cookie without HttpOnly Flag',
      category: 'configuration',
      sources: [],
      sinks: ['res.cookie', 'set-cookie'],
      sanitizers: ['httpOnly: true'],
      patterns: [
        // res.cookie with httpOnly: false (explicit)
        /res\.cookie\s*\([^{]*\{[\s\S]{0,200}httpOnly\s*:\s*false/gim,
        // Set-Cookie without HttpOnly
        /(?:res\.|response\.)(?:header|setHeader)\s*\(\s*['"]Set-Cookie['"]\s*,[^;]*(?!HttpOnly)/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Cookie accessible via JavaScript can be stolen through XSS attacks',
      recommendation:
        'Set httpOnly: true for session cookies to prevent JavaScript access. Especially important for authentication tokens.',
    })

    // CWE-539: Persistent Cookie with Sensitive Information
    jsPatterns.set('CWE-539', {
      cweId: 'CWE-539',
      name: 'Excessive Cookie Persistence',
      category: 'configuration',
      sources: [],
      sinks: ['res.cookie', 'maxAge', 'expires'],
      sanitizers: ['short maxAge', 'session cookies'],
      patterns: [
        // Cookie with maxAge > 30 days (in milliseconds)
        /res\.cookie\s*\([^)]*maxAge\s*:\s*(?:[3-9]\d{9}|\d{10,})/gi,
        // Cookie with 1 year maxAge
        /res\.cookie\s*\([^)]*maxAge\s*:\s*365\s*\*/gi,
        // Cookie with very long duration
        /maxAge\s*:\s*\d+\s*\*\s*24\s*\*\s*60\s*\*\s*60\s*\*\s*1000/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Long-lived cookies increase risk of session fixation and hijacking',
      recommendation:
        'Use short-lived session cookies (1-24 hours). Implement session rotation. For "remember me" features, use separate tokens with rotation.',
    })

    // CWE-1275: Sensitive Cookie Without SameSite Attribute
    jsPatterns.set('CWE-1275', {
      cweId: 'CWE-1275',
      name: 'Cookie without SameSite Attribute',
      category: 'configuration',
      sources: [],
      sinks: ['res.cookie', 'set-cookie'],
      sanitizers: ['sameSite: "strict"', 'sameSite: "lax"'],
      patterns: [
        // res.cookie without sameSite
        /res\.cookie\s*\([^)]*\{(?:(?!sameSite)[^}])*\}/gi,
        // Set-Cookie without SameSite
        /(?:res\.|response\.)(?:header|setHeader)\s*\(\s*['"]Set-Cookie['"]\s*,[^;]*(?!SameSite)/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Cookie without SameSite attribute vulnerable to CSRF attacks',
      recommendation:
        'Set sameSite: "strict" or "lax" for all cookies. Use "strict" for sensitive operations.',
    })

    // =========================================================================
    // MISSING PATTERNS - PHASE 3: DoS & TLS
    // =========================================================================

    // CWE-835: Infinite Loop
    jsPatterns.set('CWE-835', {
      cweId: 'CWE-835',
      name: 'Infinite Loop Risk',
      category: 'dos',
      sources: [],
      sinks: ['while', 'for'],
      sanitizers: ['break', 'timeout', 'counter'],
      patterns: [
        // while (true) without break
        /while\s*\(\s*true\s*\)\s*\{(?:(?!break)[^}]){50,}\}/gi,
        // for (;;) without break
        /for\s*\(\s*;\s*;\s*\)\s*\{(?:(?!break)[^}]){50,}\}/gi,
        // while with counter moving away from condition
        /while\s*\(\s*(\w+)\s*>=\s*0\s*\)[^{]*\{[^}]*\1\s*\+\+/gi,
        /while\s*\(\s*(\w+)\s*<=\s*\w+\s*\)[^{]*\{[^}]*\1\s*--/gi,
        // Infinite recursion
        /function\s+(\w+)\s*\([^)]*\)\s*\{[\s\S]{0,100}\1\s*\(/gim,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Infinite loop or unbounded recursion can cause denial of service',
      recommendation:
        'Add explicit loop counters and maximum iteration limits. Use setTimeout for recursive operations. Implement circuit breakers.',
    })

    // CWE-757: Weak or Deprecated TLS Protocol
    jsPatterns.set('CWE-757', {
      cweId: 'CWE-757',
      name: 'Deprecated TLS Protocol',
      category: 'cryptography',
      sources: [],
      sinks: ['secureProtocol', 'minVersion', 'maxVersion'],
      sanitizers: ['TLSv1.2', 'TLSv1.3'],
      patterns: [
        // TLS 1.0
        /secureProtocol\s*:\s*['"]TLSv1_method['"]/gi,
        /secureProtocol\s*:\s*['"]SSLv23_method['"]/gi,
        // SSL v2/v3
        /secureProtocol\s*:\s*['"]SSLv[23]_method['"]/gi,
        // minVersion set to TLS 1.0 or 1.1
        /minVersion\s*:\s*['"]TLSv1['"]/gi,
        /minVersion\s*:\s*['"]TLSv1\.1['"]/gi,
        // Python ssl.PROTOCOL_TLSv1
        /ssl\.PROTOCOL_TLSv1\b/gi,
        /ssl\.PROTOCOL_SSLv[23]/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Deprecated TLS protocols (< TLS 1.2) are vulnerable to attacks',
      recommendation:
        'Use TLS 1.2 or 1.3 minimum. Set minVersion: "TLSv1.2" or secureProtocol: "TLSv1_2_method". Disable SSL v2/v3 and TLS 1.0/1.1.',
    })

    // CWE-799: Missing Rate Limiting
    jsPatterns.set('CWE-799', {
      cweId: 'CWE-799',
      name: 'Missing Rate Limiting',
      category: 'authentication',
      sources: [],
      sinks: ['app.post', 'router.post', 'route handler'],
      sanitizers: [
        'express-rate-limit',
        'express-slow-down',
        'rate-limiter-flexible',
      ],
      patterns: [
        // Authentication endpoints without rate limiting
        /app\.post\s*\(\s*['"]\/(?:login|signin|auth|authenticate)['"]/gi,
        /router\.post\s*\(\s*['"]\/(?:login|signin|auth|authenticate)['"]/gi,
        // Password reset without rate limiting
        /app\.post\s*\(\s*['"]\/(?:password-reset|forgot-password|reset)['"]/gi,
        /router\.post\s*\(\s*['"]\/(?:password-reset|forgot-password|reset)['"]/gi,
        // Registration without rate limiting
        /app\.post\s*\(\s*['"]\/(?:register|signup|sign-up)['"]/gi,
        // 2FA/OTP endpoints
        /app\.post\s*\(\s*['"]\/(?:verify|2fa|otp|mfa)['"]/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Authentication endpoints without rate limiting vulnerable to brute force attacks',
      recommendation:
        'Implement rate limiting using express-rate-limit or similar. Use sliding window algorithm. Set stricter limits for authentication endpoints (e.g., 5 attempts per 15 minutes).',
    })

    // CWE-287: direct password equality is not authentication
    jsPatterns.set('CWE-287', {
      cweId: 'CWE-287',
      name: 'Improper Authentication',
      category: 'authentication',
      sources: ['req.body', 'password'],
      sinks: ['password ===', '== password'],
      sanitizers: ['bcrypt.compare', 'timingSafeEqual', 'crypto.timingSafeEqual'],
      patterns: [
        /\.password\s*===?\s*[A-Za-z_$][\w$]*/g,
        /\bpassword\s*===?\s*(?:req\.|user\b)/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Password compared with equality instead of a password-hash verifier',
      recommendation:
        'Compare password hashes with bcrypt.compare or crypto.timingSafeEqual. Never use == or === on raw passwords.',
    })

    this.patterns.set('javascript', jsPatterns)
    this.patterns.set('typescript', jsPatterns)

    const phpPatterns = new Map<string, CWERule>()
    phpPatterns.set('CWE-79', {
      cweId: 'CWE-79',
      name: 'Cross-Site Scripting (XSS)',
      category: 'injection',
      sources: ['$_GET', '$_POST', '$_REQUEST'],
      sinks: ['echo', 'print'],
      sanitizers: ['htmlspecialchars', 'htmlentities'],
      patterns: [
        /echo\s+["'][^"']*<[^"']*["']\s*\./gi,
        /print\s+["'][^"']*<[^"']*["']\s*\./gi,
      ],
      severity: 'high',
      enabled: true,
      description: 'Unescaped PHP output of HTML with concatenated input',
      recommendation:
        'Escape output with htmlspecialchars($value, ENT_QUOTES, "UTF-8") before echoing HTML.',
    })
    this.patterns.set('php', phpPatterns)
  }
}
