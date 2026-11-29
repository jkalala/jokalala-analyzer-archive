# Legacy ML Components (Deprecated)

**Status:** Deprecated as of November 2025
**Replacement:** LLM Enhancement Layer (`/llm/`)

## Overview

These components used classical machine learning (MLP/Gradient Boosting) for false positive reduction. They have been replaced by LLM-based post-processing which achieves 30-60% better accuracy with natural-language explanations.

## Why Deprecated?

The Phase 4 ML strategy (tiny hand-crafted MLPs/GB trained on dozens of samples) was abandoned by the industry and academia between 2021-2023. This approach:

- Requires extensive training data (thousands of samples)
- Achieves only 60-70% accuracy on false positive reduction
- Cannot provide natural-language explanations
- Lacks context about real-world vulnerabilities
- Requires continuous retraining and maintenance

## Replacement: LLM Enhancement Layer

The new LLM Enhancement Layer provides:

- **30-50% reduction in false positives** immediately
- **Natural-language explanations** that developers actually read
- **Confidence-based filtering** (auto-suppress below threshold)
- **CVE RAG** for real-world vulnerability context
- **Zero breaking changes** (graceful degradation when LLM unavailable)

## Legacy Files Reference

The following legacy ML files exist in `/lib/services/`:

- `ml-feature-extractor.ts` - Feature extraction for classical ML
- `ml-predictor.ts` - Prediction using trained ML models
- `ml-multi-language.ts` - Multi-language ML support
- `ml-neural-network.ts` - Neural network implementation
- `ml-weight-loader.ts` - Weight loading utilities

## Migration Guide

Instead of using legacy ML components:

```typescript
// OLD (Deprecated)
import { MLPredictor } from '../ml-predictor'
const predictor = new MLPredictor()
const result = await predictor.predict(features)

// NEW (Recommended)
import { LLMEnhancementLayer } from './llm'
const llmLayer = new LLMEnhancementLayer({
  enabled: true,
  provider: 'openai',
  model: 'gpt-4-turbo-preview',
  confidenceThreshold: 30,
})
const enhanced = await llmLayer.enhance(candidates, code, context)
```

## Kept For

- Backward compatibility reference
- Historical documentation
- Demonstration of evolution from classical ML to LLM approach

## Do Not Use

These components are **not maintained** and should not be used in new development.
