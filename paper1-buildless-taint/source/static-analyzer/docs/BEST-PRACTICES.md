# Best Practices Guide

This guide provides recommendations for getting the best results from the Static Analyzer.

## Configuration Best Practices

### 1. Environment-Specific Configuration

**Development:**

```typescript
const devConfig: LLMConfig = {
  enabled: false, // Fast iteration without API costs
  gracefulDegradation: true,
}
```

**CI/CD Pipeline:**

```typescript
const ciConfig: LLMConfig = {
  enabled: true,
  provider: 'openai',
  model: 'gpt-3.5-turbo', // Faster, cheaper
  confidenceThreshold: 80, // Higher = fewer false positives
  timeout: 10000, // Short timeout for CI
  gracefulDegradation: true,
}
```

**Security Audit:**

```typescript
const auditConfig: LLMConfig = {
  enabled: true,
  provider: 'openai',
  model: 'gpt-4-turbo-preview', // Best quality
  confidenceThreshold: 50, // Lower = catch more issues
  timeout: 120000, // Allow thorough analysis
  gracefulDegradation: false, // Fail if LLM unavailable
}
```

### 2. Confidence Threshold Tuning

| Use Case        | Threshold | Rationale                   |
| --------------- | --------- | --------------------------- |
| Security Audit  | 50-60     | Catch all potential issues  |
| Code Review     | 65-75     | Balance quality and noise   |
| CI/CD Gate      | 80-90     | Only high-confidence issues |
| Automated Fixes | 95+       | Very high confidence only   |

```typescript
// Example: Adjust threshold based on severity
function getThresholdForSeverity(severity: string): number {
  switch (severity) {
    case 'critical':
      return 60 // Lower threshold for critical
    case 'high':
      return 70
    case 'medium':
      return 80
    case 'low':
      return 90
    default:
      return 85
  }
}
```

### 3. Pre-Filter Optimization

Enable pre-filtering for cost savings:

```typescript
const config = {
  preFilter: {
    enabled: true,
    maxLatencyMs: 200,
    skipThreshold: 0.95,
    model: 'gpt-3.5-turbo', // Use faster model for pre-filter
  },
}
```

**Expected Results:**

- 95-98% of false positives filtered in pre-filter
- 95% reduction in LLM API costs
- Sub-200ms latency per assessment

## Usage Patterns

### 1. Batch Processing

For analyzing multiple files, batch efficiently:

```typescript
async function analyzeProject(files: string[]): Promise<Report> {
  const engine = new DeterministicEngine({ enableDataFlow: true })
  const llmLayer = new LLMEnhancementLayer(config)
  await llmLayer.initialize()

  const results: EnhancedSecurityIssue[] = []

  // Process files in parallel batches
  const batchSize = 5
  for (let i = 0; i < files.length; i += batchSize) {
    const batch = files.slice(i, i + batchSize)

    const batchResults = await Promise.all(
      batch.map(async file => {
        const code = await readFile(file)
        const candidates = await engine.analyze(code, file)
        return llmLayer.enhance(candidates)
      })
    )

    batchResults.forEach(r => results.push(...r.vulnerabilities))
  }

  await llmLayer.shutdown()
  return generateReport(results)
}
```

### 2. Incremental Analysis

For large codebases, analyze only changed files:

```typescript
async function analyzeChanges(changedFiles: string[]): Promise<Report> {
  // Only analyze files that changed
  const relevantFiles = changedFiles.filter(
    f =>
      f.endsWith('.js') ||
      f.endsWith('.ts') ||
      f.endsWith('.jsx') ||
      f.endsWith('.tsx')
  )

  if (relevantFiles.length === 0) {
    return { vulnerabilities: [], message: 'No relevant files changed' }
  }

  return analyzeProject(relevantFiles)
}
```

### 3. Progressive Analysis

Start with fast analysis, then enhance as needed:

```typescript
async function progressiveAnalysis(code: string, filename: string) {
  const engine = new DeterministicEngine({
    enableDataFlow: false, // Start without expensive features
    enableTaint: false,
  })

  // Quick pass
  let candidates = await engine.analyze(code, filename)

  // If issues found, do deeper analysis
  if (candidates.vulnerabilities.length > 0) {
    const deepEngine = new DeterministicEngine({
      enableDataFlow: true,
      enableTaint: true,
    })
    candidates = await deepEngine.analyze(code, filename)
  }

  // Only use LLM if needed
  if (candidates.vulnerabilities.length > 0) {
    const llmLayer = new LLMEnhancementLayer(config)
    await llmLayer.initialize()
    const enhanced = await llmLayer.enhance(candidates)
    await llmLayer.shutdown()
    return enhanced.vulnerabilities
  }

  return []
}
```

## Performance Optimization

### 1. Caching

Cache analysis results for unchanged files:

```typescript
import { createHash } from 'crypto'

const resultCache = new Map<string, EnhancedSecurityIssue[]>()

function getCacheKey(code: string, config: any): string {
  const hash = createHash('sha256')
  hash.update(code)
  hash.update(JSON.stringify(config))
  return hash.digest('hex')
}

async function analyzeWithCache(code: string, filename: string) {
  const cacheKey = getCacheKey(code, config)

  if (resultCache.has(cacheKey)) {
    return resultCache.get(cacheKey)!
  }

  const result = await analyze(code, filename)
  resultCache.set(cacheKey, result)

  return result
}
```

### 2. Parallel Processing

Use workers for CPU-intensive analysis:

```typescript
import { Worker, isMainThread, parentPort, workerData } from 'worker_threads'

if (isMainThread) {
  async function analyzeInWorker(code: string, filename: string) {
    return new Promise((resolve, reject) => {
      const worker = new Worker(__filename, {
        workerData: { code, filename },
      })
      worker.on('message', resolve)
      worker.on('error', reject)
    })
  }
} else {
  // Worker thread
  const { code, filename } = workerData
  const engine = new DeterministicEngine({})
  engine.analyze(code, filename).then(result => {
    parentPort?.postMessage(result)
  })
}
```

### 3. Memory Management

For large codebases, manage memory carefully:

```typescript
async function analyzeWithMemoryManagement(files: string[]) {
  const results: EnhancedSecurityIssue[] = []

  // Process in small batches to limit memory
  const batchSize = 10
  for (let i = 0; i < files.length; i += batchSize) {
    const batch = files.slice(i, i + batchSize)

    for (const file of batch) {
      const code = await readFile(file)
      const result = await analyze(code, file)
      results.push(...result)
    }

    // Allow garbage collection between batches
    await new Promise(resolve => setImmediate(resolve))

    // Log progress
    console.log(
      `Processed ${Math.min(i + batchSize, files.length)}/${files.length} files`
    )
  }

  return results
}
```

## Security Considerations

### 1. API Key Management

Never hardcode API keys:

```typescript
// ❌ Bad
const config = {
  apiKey: 'sk-1234567890abcdef',
}

// ✅ Good
const config = {
  apiKey: process.env.OPENAI_API_KEY,
}

// ✅ Better - Validate presence
const apiKey = process.env.OPENAI_API_KEY
if (!apiKey && config.enabled) {
  throw new Error('OPENAI_API_KEY is required when LLM is enabled')
}
```

### 2. Code Privacy

When using cloud LLM providers, consider:

```typescript
// For sensitive code, use local models
const config: LLMConfig = {
  provider: process.env.SENSITIVE_REPO ? 'ollama' : 'openai',
  model: process.env.SENSITIVE_REPO ? 'codellama:13b' : 'gpt-4',
}
```

### 3. Rate Limiting

Implement rate limiting for API calls:

```typescript
import Bottleneck from 'bottleneck'

const limiter = new Bottleneck({
  maxConcurrent: 5,
  minTime: 100, // 100ms between requests
})

async function rateLimitedAnalyze(code: string, filename: string) {
  return limiter.schedule(() => analyze(code, filename))
}
```

## Reporting Best Practices

### 1. Structured Output

Generate machine-readable reports:

```typescript
interface SecurityReport {
  summary: {
    totalVulnerabilities: number
    bySeverity: Record<string, number>
    byCWE: Record<string, number>
  }
  vulnerabilities: EnhancedSecurityIssue[]
  metadata: {
    analyzedAt: string
    analyzerVersion: string
    filesAnalyzed: number
    llmEnabled: boolean
  }
}

function generateReport(
  vulnerabilities: EnhancedSecurityIssue[]
): SecurityReport {
  return {
    summary: {
      totalVulnerabilities: vulnerabilities.length,
      bySeverity: groupBy(vulnerabilities, 'severity'),
      byCWE: groupBy(vulnerabilities, 'cweId'),
    },
    vulnerabilities,
    metadata: {
      analyzedAt: new Date().toISOString(),
      analyzerVersion: '2.0.0',
      filesAnalyzed: 0, // Set appropriately
      llmEnabled: true,
    },
  }
}
```

### 2. SARIF Output

For CI/CD integration, output SARIF format:

```typescript
function toSARIF(vulnerabilities: EnhancedSecurityIssue[]): SARIFLog {
  return {
    $schema:
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Static Analyzer',
            version: '2.0.0',
            rules: getRules(vulnerabilities),
          },
        },
        results: vulnerabilities.map(v => ({
          ruleId: v.ruleId,
          level: severityToLevel(v.severity),
          message: { text: v.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: v.file },
                region: {
                  startLine: v.line,
                  startColumn: v.column,
                },
              },
            },
          ],
        })),
      },
    ],
  }
}
```

## Feedback Loop

### 1. Collecting Feedback

Track false positive/negative reports:

```typescript
import { FeedbackSystem } from './feedback-system'

const feedback = new FeedbackSystem()

// When user marks as false positive
async function reportFalsePositive(
  issue: EnhancedSecurityIssue,
  reason: string
) {
  await feedback.submit({
    issueId: issue.ruleId,
    cweId: issue.cweId,
    feedbackType: 'false_positive',
    reason,
    codeSnippet: issue.code,
  })
}

// Analyze feedback to improve thresholds
async function analyzePatterns() {
  const patterns = await feedback.analyzePatterns()
  console.log('Common false positive patterns:', patterns.falsePositives)
  console.log(
    'Suggested threshold adjustments:',
    patterns.thresholdRecommendations
  )
}
```

### 2. Threshold Adjustment

Use feedback to tune thresholds:

```typescript
async function getOptimalThreshold(cweId: string): Promise<number> {
  const feedback = new FeedbackSystem()
  const stats = await feedback.getStatsForCWE(cweId)

  // If many false positives, increase threshold
  if (stats.falsePositiveRate > 0.3) {
    return 85
  }

  // If many false negatives, decrease threshold
  if (stats.falseNegativeRate > 0.1) {
    return 60
  }

  return 70 // Default
}
```

## Common Pitfalls

### 1. Over-Reliance on LLM

Don't skip deterministic analysis:

```typescript
// ❌ Bad - Skipping Stage 1
const result = await llmOnlyAnalyze(code)

// ✅ Good - Always use two-stage
const candidates = await deterministicEngine.analyze(code, filename)
const enhanced = await llmLayer.enhance(candidates)
```

### 2. Ignoring Graceful Degradation

Always handle LLM failures:

```typescript
// ❌ Bad - Crash on LLM failure
const enhanced = await llmLayer.enhance(candidates)
if (!enhanced) throw new Error('LLM failed')

// ✅ Good - Graceful degradation
const config = { gracefulDegradation: true }
const llmLayer = new LLMEnhancementLayer(config)
const enhanced = await llmLayer.enhance(candidates)
// Works even if LLM is unavailable
```

### 3. Not Validating Input

Always validate code input:

```typescript
// ❌ Bad - No validation
await engine.analyze(userInput, filename)

// ✅ Good - Validate first
if (typeof code !== 'string' || code.length > 1000000) {
  throw new Error('Invalid input')
}
await engine.analyze(code, filename)
```

### 4. Blocking on Large Files

Handle large files gracefully:

```typescript
const MAX_FILE_SIZE = 500000 // 500KB

async function analyzeSafely(code: string, filename: string) {
  if (code.length > MAX_FILE_SIZE) {
    console.warn(`File ${filename} too large, using quick analysis`)
    return quickAnalysis(code, filename)
  }

  return fullAnalysis(code, filename)
}
```

## Checklist

Before deploying:

- [ ] API keys stored securely (env vars, secrets manager)
- [ ] Graceful degradation enabled
- [ ] Appropriate confidence thresholds set
- [ ] Rate limiting configured
- [ ] Caching implemented for repeated analysis
- [ ] Memory usage bounded for large codebases
- [ ] Timeout values appropriate for environment
- [ ] Error handling covers all failure modes
- [ ] Reports in consumable format (SARIF, JSON)
- [ ] Feedback mechanism in place
- [ ] Monitoring and alerting configured
