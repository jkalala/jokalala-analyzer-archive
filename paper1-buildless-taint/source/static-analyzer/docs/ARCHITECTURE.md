# Static Analyzer Architecture

## Overview

The Static Analyzer implements a **two-stage hybrid architecture** that combines deterministic analysis with optional LLM enhancement to achieve both high recall and precision in vulnerability detection.

```
┌─────────────────────────────────────────────────────────────────┐
│                    Source Code Input                             │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                 STAGE 1: Deterministic Engine                    │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐                │
│  │   Pattern   │ │  Data Flow  │ │    Taint    │                │
│  │  Analyzer   │ │  Analyzer   │ │  Analyzer   │                │
│  └──────┬──────┘ └──────┬──────┘ └──────┬──────┘                │
│         │               │               │                        │
│         └───────────────┼───────────────┘                        │
│                         ▼                                        │
│              ┌─────────────────┐                                │
│              │   Aggregator    │  → High Recall (90-95%)        │
│              └────────┬────────┘                                │
└───────────────────────┼─────────────────────────────────────────┘
                        │
                        ▼
              Candidate Vulnerabilities
                        │
                        ▼
┌─────────────────────────────────────────────────────────────────┐
│              STAGE 2: LLM Enhancement Layer                      │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐                │
│  │ Pre-Filter  │→│   RAG/CVE   │→│    Post     │                │
│  │  (<200ms)   │ │  Retrieval  │ │  Processor  │                │
│  └─────────────┘ └─────────────┘ └─────────────┘                │
│                                                                  │
│  → False Positive Reduction (30-50%)                            │
│  → Enhanced Context & Remediation                                │
└───────────────────────────────────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────────┐
│               Enhanced Security Report                           │
│  - Confidence scores (0-100)                                     │
│  - CVE references                                                │
│  - Remediation guidance                                          │
│  - Reasoning explanation                                         │
└─────────────────────────────────────────────────────────────────┘
```

## Stage 1: Deterministic Engine

The deterministic engine provides fast, reliable, and reproducible vulnerability detection. It **always runs** regardless of LLM availability.

### Components

#### 1. Pattern Analyzer (`core/pattern-analyzer.ts`)
- Regex-based vulnerability pattern matching
- 300+ patterns for common vulnerability types
- Language-specific pattern sets
- CWE mapping for each pattern

#### 2. Data Flow Analyzer (`core/data-flow-analyzer.ts`)
- Tracks data flow from sources to sinks
- Identifies tainted data paths
- Inter-procedural analysis support
- Call graph construction

#### 3. Taint Analyzer (`core/taint-analyzer.ts`)
- Source/sink tracking
- Sanitizer recognition
- Propagation rules
- Context-sensitive analysis

#### 4. Context Analyzer (`core/context-analyzer.ts`)
- Code context extraction
- Surrounding code analysis
- Variable scope tracking
- Function boundary detection

#### 5. Sanitizer Recognizer (`core/sanitizer-recognizer.ts`)
- Identifies sanitization functions
- Framework-specific sanitizers
- Custom sanitizer detection
- Reduces false positives

#### 6. Framework Detector (`core/framework-detector.ts`)
- Detects web frameworks (Express, Django, Rails, etc.)
- Identifies security middleware
- Framework-specific vulnerability patterns
- ORM and database library detection

#### 7. AST Analyzer (`core/ast-analyzer.ts`)
- Abstract Syntax Tree parsing
- Language-specific AST handling
- Node traversal and analysis
- Syntax-aware pattern matching

#### 8. Vulnerability Aggregator (`core/vulnerability-aggregator.ts`)
- Combines results from all analyzers
- Deduplication logic
- Confidence scoring
- Severity assignment

### Configuration

```typescript
interface DeterministicEngineConfig {
  enableDataFlow: boolean      // Enable data flow analysis
  enableTaint: boolean         // Enable taint tracking
  enableFrameworkDetection: boolean  // Detect frameworks
  patternSet?: 'minimal' | 'standard' | 'comprehensive'
  customPatterns?: VulnerabilityPattern[]
}
```

### Output: Candidate Vulnerabilities

```typescript
interface CandidateVulnerabilities {
  vulnerabilities: EnhancedSecurityIssue[]
  frameworkInfo: FrameworkInfo
  sanitizers: SanitizerInfo[]
  metadata: {
    analysisTime: number
    totalCandidates: number
    language: string
  }
}
```

## Stage 2: LLM Enhancement Layer

The LLM layer is **optional** and enhances deterministic findings with AI-powered analysis. It gracefully degrades when unavailable.

### Components

#### 1. Fast Pre-Filter (`llm/pre-filter.ts`)
- Ultra-fast LLM assessment (<200ms)
- Binary SAFE/SUSPICIOUS classification
- 98% skip rate target for obvious false positives
- Reduces LLM costs significantly

#### 2. CVE RAG System (`llm/rag/`)
- Vector database for CVE embeddings
- Similar CVE retrieval for context
- Supports ChromaDB, Pinecone, Qdrant
- In-memory fallback for development

#### 3. LLM Post-Processor (`llm/post-processor.ts`)
- Deep vulnerability assessment
- Confidence scoring (0-100)
- Reasoning chain generation
- Remediation suggestions
- CVE reference injection

### LLM Providers

#### OpenAI Provider (`llm/providers/openai-provider.ts`)
- GPT-4, GPT-3.5 support
- DeepSeek API compatibility
- Rate limiting and retry logic
- Streaming support

#### Ollama Provider (`llm/providers/ollama-provider.ts`)
- Local LLM inference
- Model management (pull, list)
- CodeLlama, Mistral, Llama2 support
- No external API calls

### Configuration

```typescript
interface LLMConfig {
  enabled: boolean
  provider: 'openai' | 'ollama' | 'anthropic'
  model: string
  apiKey?: string
  endpoint?: string
  maxTokens: number
  temperature: number
  confidenceThreshold: number  // Auto-suppress below this
  gracefulDegradation: boolean
  timeout: number
  retryAttempts: number
}
```

### Graceful Degradation

When LLM is unavailable:
1. Pre-filter returns all candidates as SUSPICIOUS
2. Post-processor returns deterministic findings unchanged
3. No CVE references injected
4. Warning logged but no errors thrown
5. Analysis continues with Stage 1 results only

## Data Flow

### Input Processing

```typescript
// 1. Code enters the system
const code = readFile('vulnerable.js')

// 2. Stage 1: Deterministic analysis
const engine = new DeterministicEngine(config)
const candidates = await engine.analyze(code, 'vulnerable.js')

// 3. Stage 2: LLM enhancement (if enabled)
const llmLayer = new LLMEnhancementLayer(llmConfig)
const enhanced = await llmLayer.enhance(candidates)

// 4. Return final results
return enhanced.vulnerabilities
```

### Vulnerability Lifecycle

```
Source Code
    │
    ▼
[Pattern Match] → Initial Detection (High Recall)
    │
    ▼
[Data Flow] → Taint Path Verification
    │
    ▼
[Sanitizer Check] → False Positive Reduction
    │
    ▼
[Framework Context] → Framework-Specific Checks
    │
    ▼
[Aggregation] → Candidate Vulnerabilities
    │
    ▼
[Pre-Filter] → Quick LLM Assessment (SAFE/SUSPICIOUS)
    │
    ▼
[RAG Retrieval] → Similar CVE Context
    │
    ▼
[Post-Process] → Deep Assessment + Confidence Score
    │
    ▼
Enhanced Security Issue
```

## Supported Vulnerability Types

| CWE | Name | Detection Method |
|-----|------|------------------|
| CWE-89 | SQL Injection | Pattern + Data Flow |
| CWE-79 | Cross-Site Scripting (XSS) | Pattern + Taint |
| CWE-78 | Command Injection | Pattern + Data Flow |
| CWE-22 | Path Traversal | Pattern + Data Flow |
| CWE-798 | Hardcoded Credentials | Pattern |
| CWE-327 | Weak Cryptography | Pattern |
| CWE-502 | Deserialization | Pattern |
| CWE-611 | XXE | Pattern |
| CWE-918 | SSRF | Pattern + Data Flow |
| CWE-94 | Code Injection | Pattern + Data Flow |

## Performance Characteristics

| Metric | Target | Stage |
|--------|--------|-------|
| Analysis Time (1000 lines) | < 5s | Stage 1 |
| Pre-Filter Latency | < 200ms | Stage 2 |
| Full Pipeline (with LLM) | < 30s | Both |
| Memory Usage | < 100MB growth | Both |
| Recall | 90-95% | Stage 1 |
| False Positive Reduction | 30-50% | Stage 2 |

## Extension Points

### Custom Pattern Sets
```typescript
engine.addPattern({
  id: 'custom-vuln-001',
  pattern: /myUnsafeFunction\(/,
  cweId: 'CWE-xxx',
  severity: 'high',
  message: 'Custom vulnerability detected'
})
```

### Custom LLM Providers
```typescript
class CustomProvider extends BaseLLMProvider {
  async generateResponse(request: LLMRequest): Promise<LLMResponse> {
    // Custom implementation
  }
}
```

### Custom Sanitizers
```typescript
sanitizerRecognizer.addSanitizer({
  name: 'myCustomSanitizer',
  sanitizes: ['CWE-79', 'CWE-89'],
  pattern: /myCustomSanitizer\(/
})
```

## File Structure

```
lib/services/static-analyzer/
├── core/                          # Stage 1: Deterministic Engine
│   ├── index.ts                   # Public exports
│   ├── deterministic-engine.ts    # Main orchestrator
│   ├── pattern-analyzer.ts        # Regex patterns
│   ├── data-flow-analyzer.ts      # Data flow tracking
│   ├── taint-analyzer.ts          # Taint analysis
│   ├── context-analyzer.ts        # Code context
│   ├── sanitizer-recognizer.ts    # Sanitizer detection
│   ├── framework-detector.ts      # Framework detection
│   ├── vulnerability-aggregator.ts # Result aggregation
│   └── ast-analyzer.ts            # AST parsing
├── llm/                           # Stage 2: LLM Enhancement
│   ├── index.ts                   # Public exports
│   ├── types.ts                   # TypeScript types
│   ├── llm-enhancement-layer.ts   # Main orchestrator
│   ├── post-processor.ts          # Deep assessment
│   ├── pre-filter.ts              # Fast pre-filter
│   ├── providers/                 # LLM providers
│   │   ├── base-provider.ts
│   │   ├── openai-provider.ts
│   │   └── ollama-provider.ts
│   └── rag/                       # RAG components
│       ├── vector-db.ts           # Vector database
│       └── cve-retriever.ts       # CVE retrieval
├── feedback-system.ts             # User feedback collection
├── types.ts                       # Shared types
├── interfaces.ts                  # Shared interfaces
└── docs/                          # Documentation
    ├── ARCHITECTURE.md            # This file
    ├── LLM-CONFIGURATION.md       # LLM setup guide
    ├── MIGRATION-GUIDE.md         # Migration instructions
    └── BEST-PRACTICES.md          # Usage guidelines
```
