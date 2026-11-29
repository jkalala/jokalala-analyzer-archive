# Migration Guide

This guide helps you migrate from the legacy ML-based analyzer to the new two-stage hybrid architecture.

## Overview of Changes

### Old Architecture (Deprecated)
```
Code → ML Models → Security Issues
```

### New Architecture
```
Code → Deterministic Engine → LLM Enhancement → Enhanced Security Issues
```

## Key Differences

| Aspect | Old (Legacy ML) | New (Hybrid) |
|--------|-----------------|--------------|
| Primary Analysis | ML Models | Deterministic Rules |
| False Positive Handling | Model retraining | LLM Post-processing |
| Reliability | Depends on model | Always works |
| Explainability | Low (black box) | High (reasoning chains) |
| Performance | Variable | Consistent (<5s) |
| CVE Context | None | RAG-based retrieval |
| Customization | Requires retraining | Configuration-based |

## Migration Steps

### Step 1: Update Imports

**Before:**
```typescript
import { MLAnalyzer } from './ml-analyzer'
import { NeuralNetwork } from './neural-network'
import { predict } from './ml-predictor'
```

**After:**
```typescript
import { DeterministicEngine } from './core'
import { LLMEnhancementLayer } from './llm'
```

### Step 2: Replace Analyzer Initialization

**Before:**
```typescript
const analyzer = new MLAnalyzer({
  modelPath: './models/vulnerability-detector.onnx',
  threshold: 0.7,
})
await analyzer.loadModel()
```

**After:**
```typescript
// Stage 1: Deterministic (always runs)
const deterministicEngine = new DeterministicEngine({
  enableDataFlow: true,
  enableTaint: true,
  enableFrameworkDetection: true,
})

// Stage 2: LLM Enhancement (optional)
const llmLayer = new LLMEnhancementLayer({
  enabled: true,
  provider: 'openai',
  model: 'gpt-4-turbo-preview',
  apiKey: process.env.OPENAI_API_KEY,
  confidenceThreshold: 70,
  gracefulDegradation: true,
})
await llmLayer.initialize()
```

### Step 3: Update Analysis Calls

**Before:**
```typescript
const results = await analyzer.analyze(code, filename)
// results: SecurityIssue[]
```

**After:**
```typescript
// Two-stage analysis
const candidates = await deterministicEngine.analyze(code, filename)
const enhanced = await llmLayer.enhance(candidates)

// Access results
const results = enhanced.vulnerabilities
// results: EnhancedSecurityIssue[]
```

### Step 4: Update Result Handling

**Before:**
```typescript
interface SecurityIssue {
  type: string
  severity: string
  line: number
  message: string
  confidence: number
}

results.forEach(issue => {
  console.log(`${issue.type} at line ${issue.line}`)
})
```

**After:**
```typescript
interface EnhancedSecurityIssue {
  cweId: string              // CWE identifier
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  line: number
  column: number
  message: string
  confidence: number
  code: string               // Code snippet
  ruleId: string

  // New fields from LLM enhancement
  mlEnhanced?: boolean       // Was LLM used?
  mlConfidence?: number      // LLM confidence (0-100)
  mlExplanation?: string     // Human-readable explanation
  mlReasoning?: string[]     // Reasoning chain
  cveReferences?: string[]   // Related CVEs
  remediation?: string       // Fix suggestion
}

results.forEach(issue => {
  console.log(`${issue.cweId} at line ${issue.line}`)
  if (issue.mlEnhanced) {
    console.log(`  LLM Confidence: ${issue.mlConfidence}%`)
    console.log(`  Explanation: ${issue.mlExplanation}`)
    console.log(`  Remediation: ${issue.remediation}`)
  }
})
```

### Step 5: Update Configuration Files

**Before (.mlconfig.json):**
```json
{
  "model": "vulnerability-detector-v2",
  "threshold": 0.7,
  "batchSize": 32,
  "useGPU": true
}
```

**After (llm-config.json):**
```json
{
  "enabled": true,
  "provider": "openai",
  "model": "gpt-4-turbo-preview",
  "confidenceThreshold": 70,
  "gracefulDegradation": true,
  "preFilter": {
    "enabled": true,
    "maxLatencyMs": 200
  },
  "cveRetriever": {
    "enabled": true,
    "topK": 3
  }
}
```

### Step 6: Update Tests

**Before:**
```typescript
describe('ML Analyzer', () => {
  it('should detect SQL injection', async () => {
    const result = await mlAnalyzer.analyze(sqlInjectionCode)
    expect(result.some(r => r.type === 'sql_injection')).toBe(true)
  })
})
```

**After:**
```typescript
describe('Static Analyzer', () => {
  let engine: DeterministicEngine
  let llmLayer: LLMEnhancementLayer

  beforeAll(async () => {
    engine = new DeterministicEngine({ enableDataFlow: true })
    llmLayer = new LLMEnhancementLayer({
      enabled: false,  // Disable LLM in tests
      gracefulDegradation: true,
    })
    await llmLayer.initialize()
  })

  it('should detect SQL injection', async () => {
    const candidates = await engine.analyze(sqlInjectionCode, 'test.js')
    const result = await llmLayer.enhance(candidates)

    expect(result.vulnerabilities.some(v => v.cweId === 'CWE-89')).toBe(true)
  })
})
```

## API Mapping

### Old ML Methods → New Methods

| Old Method | New Method |
|------------|------------|
| `analyzer.analyze(code)` | `engine.analyze(code, filename)` |
| `analyzer.loadModel()` | `llmLayer.initialize()` |
| `analyzer.predict(features)` | `llmLayer.enhance(candidates)` |
| `analyzer.setThreshold(t)` | `config.confidenceThreshold = t` |
| `analyzer.getModelInfo()` | `llmLayer.getStats()` |
| `analyzer.batchAnalyze(files)` | Loop with `engine.analyze()` + `llmLayer.enhance()` |

### Old Types → New Types

| Old Type | New Type |
|----------|----------|
| `VulnerabilityType` | `CWEId` (string, e.g., 'CWE-89') |
| `PredictionResult` | `EnhancedSecurityIssue` |
| `ModelConfig` | `LLMConfig` |
| `FeatureVector` | `CandidateVulnerabilities` |

## Feature Mapping

### Severity Levels

**Old (5 levels):**
```typescript
type OldSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL'
```

**New (5 levels, lowercase):**
```typescript
type NewSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info'
```

### Vulnerability Types → CWE IDs

| Old Type | CWE ID | Description |
|----------|--------|-------------|
| `sql_injection` | `CWE-89` | SQL Injection |
| `xss` | `CWE-79` | Cross-Site Scripting |
| `command_injection` | `CWE-78` | OS Command Injection |
| `path_traversal` | `CWE-22` | Path Traversal |
| `hardcoded_secret` | `CWE-798` | Hardcoded Credentials |
| `weak_crypto` | `CWE-327` | Weak Cryptography |
| `deserialization` | `CWE-502` | Deserialization |
| `xxe` | `CWE-611` | XXE |
| `ssrf` | `CWE-918` | Server-Side Request Forgery |
| `code_injection` | `CWE-94` | Code Injection |

## Handling Deprecated Features

### Model Files

The new architecture doesn't use model files. Remove:
- `*.onnx` model files
- `*.pkl` serialized models
- `*.h5` Keras models
- `models/` directory

### Training Pipeline

The training pipeline is no longer needed. Remove:
- Training scripts
- Feature extraction code
- Dataset management
- Model versioning

### GPU Dependencies

No GPU required for the new architecture. Remove:
- CUDA dependencies
- TensorFlow/PyTorch
- ONNX Runtime GPU

Keep only if using local Ollama with GPU acceleration.

## Rollback Plan

If migration issues occur, maintain backward compatibility:

```typescript
import { DeterministicEngine } from './core'
import { LLMEnhancementLayer } from './llm'
// Keep legacy import available during transition
import { MLAnalyzer } from './legacy-ml' // Deprecated

class HybridAnalyzer {
  private deterministicEngine: DeterministicEngine
  private llmLayer: LLMEnhancementLayer
  private legacyAnalyzer?: MLAnalyzer
  private useLegacy: boolean

  constructor(config: { useLegacy?: boolean }) {
    this.useLegacy = config.useLegacy || false

    if (this.useLegacy) {
      console.warn('Using deprecated ML analyzer. Please migrate.')
      this.legacyAnalyzer = new MLAnalyzer()
    } else {
      this.deterministicEngine = new DeterministicEngine({})
      this.llmLayer = new LLMEnhancementLayer({
        enabled: true,
        gracefulDegradation: true,
      })
    }
  }

  async analyze(code: string, filename: string) {
    if (this.useLegacy && this.legacyAnalyzer) {
      return this.legacyAnalyzer.analyze(code)
    }

    const candidates = await this.deterministicEngine.analyze(code, filename)
    const enhanced = await this.llmLayer.enhance(candidates)
    return enhanced.vulnerabilities
  }
}
```

## Timeline

### Phase 1: Parallel Running (Week 1-2)
- Run both old and new analyzers
- Compare results
- Identify discrepancies

### Phase 2: Gradual Migration (Week 3-4)
- Switch primary analyzer to new architecture
- Keep legacy as fallback
- Monitor for issues

### Phase 3: Legacy Deprecation (Week 5-6)
- Remove legacy analyzer calls
- Archive legacy code
- Update all documentation

### Phase 4: Cleanup (Week 7+)
- Remove legacy dependencies
- Clean up model files
- Optimize configuration

## Support

If you encounter issues during migration:

1. Check the [Architecture Guide](./ARCHITECTURE.md)
2. Review [LLM Configuration](./LLM-CONFIGURATION.md)
3. Consult [Best Practices](./BEST-PRACTICES.md)
4. Open an issue with migration-related tag

## Deprecation Notices

The following are deprecated and will be removed:

```typescript
// DEPRECATED - Do not use
import { MLAnalyzer } from './legacy-ml'          // Use DeterministicEngine
import { NeuralNetworkPredictor } from './legacy-ml'  // Use LLMEnhancementLayer
import { FeatureExtractor } from './legacy-ml'    // Built into DeterministicEngine
import { ModelLoader } from './legacy-ml'         // Not needed
```

All legacy-ml imports will show deprecation warnings. Plan to remove by next major version.
