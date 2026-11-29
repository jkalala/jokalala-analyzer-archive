# LLM Configuration Guide

This guide covers the configuration of the LLM Enhancement Layer for the Static Analyzer.

## Quick Start

### 1. OpenAI (Recommended for Production)

```typescript
import { LLMEnhancementLayer } from './llm'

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

### 2. Ollama (Recommended for Local/Offline)

```typescript
const llmLayer = new LLMEnhancementLayer({
  enabled: true,
  provider: 'ollama',
  model: 'codellama:13b',
  endpoint: 'http://localhost:11434',
  confidenceThreshold: 70,
  gracefulDegradation: true,
})

await llmLayer.initialize()
```

### 3. Disabled (Deterministic Only)

```typescript
const llmLayer = new LLMEnhancementLayer({
  enabled: false,
  gracefulDegradation: true,
})
```

## Full Configuration Reference

```typescript
interface LLMConfig {
  // Core Settings
  enabled: boolean              // Enable/disable LLM enhancement
  provider: 'openai' | 'ollama' | 'anthropic'
  model: string                 // Model identifier

  // API Configuration
  apiKey?: string               // API key (OpenAI, Anthropic)
  endpoint?: string             // Custom endpoint URL

  // Generation Parameters
  maxTokens: number             // Max response tokens (default: 2048)
  temperature: number           // Response randomness (default: 0.1)

  // Quality Control
  confidenceThreshold: number   // Auto-suppress below (0-100, default: 70)

  // Reliability
  gracefulDegradation: boolean  // Continue without LLM if unavailable
  timeout: number               // Request timeout in ms (default: 30000)
  retryAttempts: number         // Number of retries (default: 3)
  retryDelayMs: number          // Base delay between retries (default: 1000)
}
```

## Provider-Specific Configuration

### OpenAI

```typescript
const config: LLMConfig = {
  enabled: true,
  provider: 'openai',
  model: 'gpt-4-turbo-preview',  // or 'gpt-4', 'gpt-3.5-turbo'
  apiKey: process.env.OPENAI_API_KEY,
  maxTokens: 2048,
  temperature: 0.1,             // Low for consistent results
  confidenceThreshold: 70,
  gracefulDegradation: true,
  timeout: 60000,               // 60 seconds for complex analysis
  retryAttempts: 3,
}
```

**Supported Models:**

- `gpt-4-turbo-preview` - Best quality, recommended
- `gpt-4` - High quality, slower
- `gpt-3.5-turbo` - Faster, lower cost, acceptable quality

**Cost Optimization:**

- Use `gpt-3.5-turbo` for pre-filtering
- Use `gpt-4` only for post-processing
- Enable pre-filter to reduce API calls by 98%

### DeepSeek (OpenAI-Compatible)

```typescript
const config: LLMConfig = {
  enabled: true,
  provider: 'openai',           // Use OpenAI provider
  model: 'deepseek-coder',
  apiKey: process.env.DEEPSEEK_API_KEY,
  endpoint: 'https://api.deepseek.com/v1',
  maxTokens: 2048,
  temperature: 0.1,
  confidenceThreshold: 70,
  gracefulDegradation: true,
}
```

### Ollama (Local)

```typescript
const config: LLMConfig = {
  enabled: true,
  provider: 'ollama',
  model: 'codellama:13b',
  endpoint: 'http://localhost:11434',
  maxTokens: 2048,
  temperature: 0.1,
  confidenceThreshold: 65,      // May need lower threshold for local models
  gracefulDegradation: true,
  timeout: 120000,              // Local models may be slower
}
```

**Recommended Models:**

- `codellama:13b` - Best for code analysis
- `codellama:7b` - Faster, lower memory
- `mistral:7b` - Good general performance
- `llama2:13b` - Alternative option

**Setup Ollama:**

```bash
# Install Ollama
curl -fsSL https://ollama.com/install.sh | sh

# Pull recommended model
ollama pull codellama:13b

# Verify it's running
curl http://localhost:11434/api/tags
```

## Pre-Filter Configuration

The pre-filter provides ultra-fast assessment (<200ms) to skip obvious false positives.

```typescript
interface PreFilterConfig {
  enabled: boolean              // Enable pre-filtering
  maxLatencyMs: number          // Max acceptable latency (default: 200)
  skipThreshold: number         // Confidence to skip (default: 0.95)
  model?: string                // Override model for pre-filter
}
```

**Example:**

```typescript
const preFilterConfig: PreFilterConfig = {
  enabled: true,
  maxLatencyMs: 200,
  skipThreshold: 0.95,
  model: 'gpt-3.5-turbo',       // Faster model for pre-filter
}
```

## CVE RAG Configuration

Configure the CVE retrieval-augmented generation system:

```typescript
interface CVERetrieverConfig {
  enabled: boolean
  vectorDBProvider: 'chromadb' | 'pinecone' | 'qdrant' | 'memory'
  vectorDBEndpoint?: string
  vectorDBApiKey?: string
  embeddingModel: 'openai' | 'local'
  embeddingApiKey?: string
  topK: number                  // Number of similar CVEs to retrieve
  similarityThreshold: number   // Minimum similarity score (0-1)
}
```

**Example with ChromaDB:**

```typescript
const cveConfig: CVERetrieverConfig = {
  enabled: true,
  vectorDBProvider: 'chromadb',
  vectorDBEndpoint: 'http://localhost:8000',
  embeddingModel: 'openai',
  embeddingApiKey: process.env.OPENAI_API_KEY,
  topK: 3,
  similarityThreshold: 0.7,
}
```

**Example with In-Memory (Development):**

```typescript
const cveConfig: CVERetrieverConfig = {
  enabled: true,
  vectorDBProvider: 'memory',
  embeddingModel: 'local',
  topK: 3,
  similarityThreshold: 0.5,
}
```

## Environment Variables

Set these environment variables for configuration:

```bash
# OpenAI Configuration
OPENAI_API_KEY=sk-your-api-key

# DeepSeek Configuration
DEEPSEEK_API_KEY=sk-your-deepseek-key
DEEPSEEK_API_URL=https://api.deepseek.com/v1

# Ollama Configuration
OLLAMA_ENDPOINT=http://localhost:11434

# ChromaDB Configuration
CHROMADB_ENDPOINT=http://localhost:8000

# Feature Flags
LLM_ENABLED=true
LLM_PROVIDER=openai
LLM_MODEL=gpt-4-turbo-preview
LLM_CONFIDENCE_THRESHOLD=70
LLM_GRACEFUL_DEGRADATION=true
```

## Configuration by Use Case

### CI/CD Pipeline (Speed Priority)

```typescript
const ciConfig: LLMConfig = {
  enabled: true,
  provider: 'openai',
  model: 'gpt-3.5-turbo',       // Faster model
  apiKey: process.env.OPENAI_API_KEY,
  maxTokens: 1024,
  temperature: 0,
  confidenceThreshold: 80,      // Higher threshold = fewer results
  gracefulDegradation: true,
  timeout: 10000,               // Short timeout
  retryAttempts: 1,
}
```

### Security Audit (Quality Priority)

```typescript
const auditConfig: LLMConfig = {
  enabled: true,
  provider: 'openai',
  model: 'gpt-4-turbo-preview', // Best model
  apiKey: process.env.OPENAI_API_KEY,
  maxTokens: 4096,
  temperature: 0.1,
  confidenceThreshold: 50,      // Lower threshold = more results
  gracefulDegradation: false,   // Fail if LLM unavailable
  timeout: 120000,              // Long timeout
  retryAttempts: 5,
}
```

### Offline/Air-Gapped Environment

```typescript
const offlineConfig: LLMConfig = {
  enabled: true,
  provider: 'ollama',
  model: 'codellama:13b',
  endpoint: 'http://localhost:11434',
  maxTokens: 2048,
  temperature: 0.1,
  confidenceThreshold: 60,
  gracefulDegradation: true,
  timeout: 180000,              // Local models can be slow
}
```

### Development/Testing

```typescript
const devConfig: LLMConfig = {
  enabled: false,               // Disable for faster tests
  gracefulDegradation: true,
}

// Or with mock responses:
const mockConfig: LLMConfig = {
  enabled: true,
  provider: 'mock',             // Use mock provider
  gracefulDegradation: true,
}
```

## Troubleshooting

### LLM Not Responding

1. Check API key is valid
2. Verify endpoint is accessible
3. Increase timeout value
4. Check rate limits

```typescript
// Test connectivity
const provider = new OpenAIProvider(config)
const isHealthy = await provider.healthCheck()
console.log('Provider healthy:', isHealthy)
```

### High Latency

1. Use faster model (gpt-3.5-turbo)
2. Enable pre-filter to reduce calls
3. Reduce maxTokens
4. Use local Ollama for latency-sensitive environments

### Low Quality Results

1. Use better model (gpt-4)
2. Increase temperature slightly (0.2-0.3)
3. Lower confidenceThreshold
4. Enable CVE RAG for context

### High Costs

1. Enable pre-filter (98% call reduction)
2. Use gpt-3.5-turbo for pre-filter
3. Cache responses
4. Increase confidenceThreshold

## Metrics and Monitoring

Access LLM statistics:

```typescript
const stats = llmLayer.getStats()
console.log({
  totalRequests: stats.totalRequests,
  successRate: stats.successRate,
  averageLatency: stats.averageLatencyMs,
  tokenUsage: stats.totalTokens,
  cacheHitRate: stats.cacheHitRate,
})
```

Pre-filter statistics:

```typescript
const preFilterStats = llmLayer.getPreFilterStats()
console.log({
  totalAssessed: preFilterStats.totalAssessed,
  safeSkipped: preFilterStats.safeSkipped,
  skipRate: preFilterStats.safeSkipped / preFilterStats.totalAssessed,
  averageLatency: preFilterStats.averageLatencyMs,
})
```
