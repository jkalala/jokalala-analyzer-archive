/**
 * LLM Enhancement Layer Tests
 *
 * Tests for Stage 2 of the two-stage architecture.
 * Covers LLM providers, post-processing, pre-filtering, and graceful degradation.
 */

import { LLMEnhancementLayer } from '../llm/llm-enhancement-layer'
import { LLMPostProcessor } from '../llm/post-processor'
import { FastLLMPreFilter } from '../llm/pre-filter'
import { OpenAIProvider } from '../llm/providers/openai-provider'
import { OllamaProvider } from '../llm/providers/ollama-provider'
import {
  DEFAULT_LLM_CONFIG,
  DEFAULT_PREFILTER_CONFIG,
  LLMPostProcessorConfig,
  ILLMProvider,
} from '../llm/types'
import { EnhancedSecurityIssue } from '../types'

// Mock LLM Provider for testing
class MockLLMProvider implements ILLMProvider {
  name = 'mock'
  private responses: Map<string, string> = new Map()

  setResponse(promptContains: string, response: string): void {
    this.responses.set(promptContains, response)
  }

  async complete(prompt: string): Promise<string> {
    // Find matching response
    for (const [key, response] of this.responses.entries()) {
      if (prompt.includes(key)) {
        return response
      }
    }

    // Default response
    return JSON.stringify({
      confidence: 75,
      isVulnerable: true,
      explanation: 'Mock analysis result',
      reasoning: ['Mock reasoning'],
      remediation: 'Mock remediation',
    })
  }

  async isAvailable(): Promise<boolean> {
    return true
  }
}

describe('LLMEnhancementLayer', () => {
  describe('Initialization', () => {
    it('should initialize with default config', () => {
      const layer = new LLMEnhancementLayer(DEFAULT_LLM_CONFIG)
      expect(layer).toBeDefined()
      expect(layer.hasPreFilter()).toBe(false)
    })

    it('should initialize with pre-filter enabled', () => {
      const layer = new LLMEnhancementLayer(DEFAULT_LLM_CONFIG, {
        ...DEFAULT_PREFILTER_CONFIG,
        enabled: true,
      })
      expect(layer).toBeDefined()
    })

    it('should track statistics', () => {
      const layer = new LLMEnhancementLayer(DEFAULT_LLM_CONFIG)
      const stats = layer.getStats()

      expect(stats.candidatesAnalyzed).toBe(0)
      expect(stats.suppressed).toBe(0)
      expect(stats.averageConfidence).toBe(0)
    })

    it('should reset statistics', () => {
      const layer = new LLMEnhancementLayer(DEFAULT_LLM_CONFIG)
      layer.resetStats()
      const stats = layer.getStats()

      expect(stats.candidatesAnalyzed).toBe(0)
    })
  })

  describe('Graceful Degradation', () => {
    it('should return Stage 1 results when LLM disabled', async () => {
      const layer = new LLMEnhancementLayer({
        ...DEFAULT_LLM_CONFIG,
        enabled: false,
      })

      const mockCandidates = {
        securityIssues: [createMockIssue()],
        syntaxErrors: [],
        qualityMetrics: createMockMetrics(),
        styleViolations: [],
        complexityWarnings: [],
        dataFlow: { nodes: new Map(), edges: [] },
        metadata: { analysisTime: 100, configuration: {} as any },
      }

      const result = await layer.enhance(mockCandidates, 'test code', {
        language: 'javascript',
      })

      expect(result.metadata?.llmEnhanced).toBe(false)
      expect(result.securityIssues[0]).toMatchObject(
        mockCandidates.securityIssues[0]
      )
      expect(result.securityIssues[0].mlEnhanced).toBe(false)
    })

    it('should handle LLM errors gracefully', async () => {
      const layer = new LLMEnhancementLayer({
        ...DEFAULT_LLM_CONFIG,
        enabled: true,
        provider: 'openai',
        apiKey: 'invalid-key',
      })

      const mockCandidates = {
        securityIssues: [createMockIssue()],
        syntaxErrors: [],
        qualityMetrics: createMockMetrics(),
        styleViolations: [],
        complexityWarnings: [],
        dataFlow: { nodes: new Map(), edges: [] },
        metadata: { analysisTime: 100, configuration: {} as any },
      }

      // Should not throw, should return Stage 1 results
      const result = await layer.enhance(mockCandidates, 'test code', {
        language: 'javascript',
      })

      expect(result.securityIssues).toBeDefined()
    })
  })
})

describe('LLMPostProcessor', () => {
  let mockProvider: MockLLMProvider
  let postProcessor: LLMPostProcessor

  beforeEach(() => {
    mockProvider = new MockLLMProvider()
    postProcessor = new LLMPostProcessor(
      {
        ...DEFAULT_LLM_CONFIG,
        enabled: true,
        confidenceThreshold: 30,
      },
      mockProvider
    )
  })

  describe('Confidence Scoring', () => {
    it('should parse high confidence response', async () => {
      mockProvider.setResponse(
        'SQL',
        JSON.stringify({
          confidence: 95,
          isVulnerable: true,
          explanation: 'Clear SQL injection vulnerability',
          reasoning: ['User input in query', 'No parameterization'],
          remediation: 'Use prepared statements',
        })
      )

      const issues = [
        createMockIssue({ type: 'sql_injection', cweId: 'CWE-89' }),
      ]

      const results = await postProcessor.enhanceFindings(
        issues,
        "SELECT * FROM users WHERE id = ' + userId",
        {
          language: 'javascript',
        }
      )

      expect(results.length).toBe(1)
      expect(results[0].mlConfidence).toBe(95)
      expect(results[0].shouldSuppress).toBe(false)
    })

    it('should suppress low confidence findings', async () => {
      mockProvider.setResponse(
        'test',
        JSON.stringify({
          confidence: 15,
          isVulnerable: false,
          explanation: 'Likely false positive',
          reasoning: ['Input is sanitized'],
        })
      )

      const issues = [createMockIssue()]

      const results = await postProcessor.enhanceFindings(issues, 'test code', {
        language: 'javascript',
      })

      expect(results.length).toBe(1)
      expect(results[0].mlConfidence).toBe(15)
      expect(results[0].shouldSuppress).toBe(true)
    })

    it('should adjust severity based on confidence', async () => {
      mockProvider.setResponse(
        'test',
        JSON.stringify({
          confidence: 40,
          isVulnerable: true,
          explanation: 'Possible vulnerability',
          reasoning: ['Uncertain context'],
        })
      )

      const issues = [createMockIssue({ severity: 'critical' })]

      const results = await postProcessor.enhanceFindings(issues, 'test code', {
        language: 'javascript',
      })

      expect(results[0].adjustedSeverity).not.toBe('critical')
    })
  })

  describe('Response Parsing', () => {
    it('should handle malformed JSON response', async () => {
      mockProvider.setResponse('test', 'Not valid JSON')

      const issues = [createMockIssue()]

      const results = await postProcessor.enhanceFindings(issues, 'test code', {
        language: 'javascript',
      })

      // Should fall back to Stage-1's own confidence (mock issue has no
      // explicit confidence, so the 0.5 default -> 50 on the 0-100 scale)
      // rather than fabricating a fixed "vulnerable at 70%" verdict.
      expect(results.length).toBe(1)
      expect(results[0].mlConfidence).toBe(50)
    })

    it('should recover JSON preceded by prose and fenced with a bare ``` block', async () => {
      mockProvider.setResponse(
        'test',
        'Here is my analysis:\n```\n{"confidence": 88, "isVulnerable": true, "explanation": "test", "reasoning": []}\n```\nLet me know if you need more detail.'
      )

      const issues = [createMockIssue()]

      const results = await postProcessor.enhanceFindings(issues, 'test code', {
        language: 'javascript',
      })

      expect(results[0].mlConfidence).toBe(88)
    })

    it('should recover JSON containing raw newlines inside string values', async () => {
      mockProvider.setResponse(
        'test',
        '{"confidence": 65, "isVulnerable": true, "explanation": "Line one\nLine two", "reasoning": ["a\nb"]}'
      )

      const issues = [createMockIssue()]

      const results = await postProcessor.enhanceFindings(issues, 'test code', {
        language: 'javascript',
      })

      expect(results[0].mlConfidence).toBe(65)
    })

    it('should handle JSON wrapped in markdown', async () => {
      mockProvider.setResponse(
        'test',
        '```json\n{"confidence": 80, "isVulnerable": true, "explanation": "test", "reasoning": []}\n```'
      )

      const issues = [createMockIssue()]

      const results = await postProcessor.enhanceFindings(issues, 'test code', {
        language: 'javascript',
      })

      expect(results[0].mlConfidence).toBe(80)
    })
  })

  describe('Caching', () => {
    it('should cache responses for identical code', async () => {
      const issues = [createMockIssue()]

      // First call
      await postProcessor.enhanceFindings(issues, 'identical code', {
        language: 'javascript',
      })

      // Second call with same code
      await postProcessor.enhanceFindings(issues, 'identical code', {
        language: 'javascript',
      })

      expect(postProcessor.getCacheSize()).toBeGreaterThan(0)
    })

    it('should clear cache', () => {
      postProcessor.clearCache()
      expect(postProcessor.getCacheSize()).toBe(0)
    })
  })
})

describe('FastLLMPreFilter', () => {
  let mockProvider: MockLLMProvider
  let preFilter: FastLLMPreFilter

  beforeEach(() => {
    mockProvider = new MockLLMProvider()
    preFilter = new FastLLMPreFilter(
      {
        ...DEFAULT_PREFILTER_CONFIG,
        enabled: true,
        maxLatencyMs: 200,
      },
      mockProvider
    )
  })

  describe('Safe Code Detection', () => {
    it('should mark safe code as safe', async () => {
      mockProvider.setResponse('', 'SAFE: No security issues detected')

      const result = await preFilter.filter(
        'const sum = (a, b) => a + b;',
        'javascript'
      )

      expect(result.isSafe).toBe(true)
      expect(result.shouldAnalyze).toBe(false)
    })

    it('should mark suspicious code for analysis', async () => {
      mockProvider.setResponse(
        '',
        'SUSPICIOUS: SQL query with string concatenation'
      )

      const result = await preFilter.filter(
        'db.query("SELECT * FROM users WHERE id = " + userId)',
        'javascript'
      )

      expect(result.isSafe).toBe(false)
      expect(result.shouldAnalyze).toBe(true)
    })
  })

  describe('Large Diff Handling', () => {
    it('should analyze large diffs without pre-filtering', async () => {
      const largeDiff = 'const x = 1;\n'.repeat(600)

      const result = await preFilter.filter(largeDiff, 'javascript')

      expect(result.shouldAnalyze).toBe(true)
      expect(result.reason).toContain('too large')
    })
  })

  describe('Statistics', () => {
    it('should track statistics', async () => {
      mockProvider.setResponse('', 'SAFE: Clean code')

      await preFilter.filter('const a = 1;', 'javascript')
      await preFilter.filter('const b = 2;', 'javascript')

      const stats = preFilter.getStats()

      expect(stats.diffsAnalyzed).toBe(2)
      expect(stats.diffsSkipped).toBe(2)
      expect(stats.skipRate).toBe(1)
    })

    it('should calculate performance metrics', async () => {
      mockProvider.setResponse('', 'SAFE: Clean')

      await preFilter.filter('const a = 1;', 'javascript')

      const performance = preFilter.isPerformingWell()

      expect(performance.withinLatencyTarget).toBeDefined()
      expect(performance.withinSkipRateTarget).toBeDefined()
    })
  })

  describe('Error Handling', () => {
    it('should proceed with analysis on error', async () => {
      const errorProvider: ILLMProvider = {
        name: 'error',
        complete: async () => {
          throw new Error('Provider unavailable')
        },
        isAvailable: async () => false,
      }

      const errorPreFilter = new FastLLMPreFilter(
        { ...DEFAULT_PREFILTER_CONFIG, enabled: true },
        errorProvider
      )

      const result = await errorPreFilter.filter('test code', 'javascript')

      expect(result.shouldAnalyze).toBe(true)
      expect(result.reason).toContain('error')
    })
  })
})

describe('LLM Providers', () => {
  describe('OpenAIProvider', () => {
    it('should be instantiable', () => {
      const provider = new OpenAIProvider({
        endpoint: 'https://api.openai.com/v1',
        apiKey: 'test-key',
        model: 'gpt-4',
      })

      expect(provider.name).toBe('openai')
      expect(provider.getModel()).toBe('gpt-4')
    })

    it('should allow model changes', () => {
      const provider = new OpenAIProvider({
        endpoint: 'https://api.openai.com/v1',
        apiKey: 'test-key',
        model: 'gpt-4',
      })

      provider.setModel('gpt-3.5-turbo')
      expect(provider.getModel()).toBe('gpt-3.5-turbo')
    })
  })

  describe('OllamaProvider', () => {
    it('should be instantiable', () => {
      const provider = new OllamaProvider({
        endpoint: 'http://localhost:11434',
        model: 'deepseek-coder:6.7b',
      })

      expect(provider.name).toBe('ollama')
      expect(provider.getModel()).toBe('deepseek-coder:6.7b')
    })
  })
})

// Helper functions
function createMockIssue(
  overrides?: Partial<EnhancedSecurityIssue>
): EnhancedSecurityIssue {
  return {
    type: 'test_vulnerability',
    severity: 'high',
    line: 1,
    column: 1,
    description: 'Test vulnerability',
    pattern: 'test pattern',
    cweId: 'CWE-000',
    recommendation: 'Fix the issue',
    ...overrides,
  }
}

function createMockMetrics() {
  return {
    linesOfCode: 10,
    nonEmptyLines: 8,
    commentLines: 2,
    cyclomaticComplexity: 1,
    cognitiveComplexity: 1,
    maxNestingDepth: 1,
    functionCount: 1,
    averageFunctionLength: 5,
    maintainabilityIndex: 80,
  }
}
