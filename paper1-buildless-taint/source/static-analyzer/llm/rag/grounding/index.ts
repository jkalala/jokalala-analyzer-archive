export {
  emitRagTelemetry,
  getRagTelemetrySnapshot,
  resetRagTelemetry,
} from './telemetry'
export type { RagTelemetryEvent, RagTelemetrySnapshot } from './telemetry'

export {
  FailOpenVectorIndex,
  InMemoryVectorIndex,
  createVectorIndex,
  httpVectorIndex,
  rerankByExploit,
  retrievalBlocksCi,
  runFailOpen,
  scanWithRetrieval,
  vectorQueryTimeoutMs,
  DEFAULT_VECTOR_QUERY_TIMEOUT_MS,
} from './vector-index'
export type {
  VectorFilter,
  VectorHit,
  VectorIndex,
  VectorProvider,
} from './vector-index'

export {
  CVE_ID_PATTERN,
  SYNTHETIC_CONFIDENCE_CAP,
  isRealCveId,
  parseJudgeSchema,
  settleCveCitation,
  syntheticFallbackSignal,
} from './citation'
export type {
  CitationSettlement,
  FallbackSignal,
  JudgeModelOutput,
} from './citation'

export {
  UNTRUSTED_DATA_RULE,
  advisoryMustNotSuppress,
  applyAdvisoryContext,
  echoesUntrustedInstruction,
  escapeXml,
  wrapAdvisory,
  wrapCveRecord,
  wrapUntrustedCode,
} from './prompt-isolation'

export { groundJudgeOutput } from './judge'
export type { GroundedJudgeVerdict } from './judge'

export {
  extractEmbeddingWindow,
  embeddingWindowForIssue,
  taintSlice,
} from './embedding-window'
export type {
  EmbeddingWindowOptions,
  LooseTaintFlow,
  TaintSlice,
} from './embedding-window'

export { classifyScopedRescan, rescanTaintGraph } from './rescan'
export {
  classifyNeighborDelta,
  discoverImportNeighbors,
  normalizeRepoPath,
  selectTaintNeighbors,
} from './taint-scope'
export type { CorpusFile, ImportNeighbor, NeighborIssue } from './taint-scope'
export type {
  RescanClassification,
  RescanStatus,
  ScopedFile,
  ScopedSink,
} from './rescan'

export {
  groundPatchToProject,
  runRemediationLadder,
  sourceParses,
} from './remediation-ladder'
export type {
  LadderFix,
  RemediationLadderInput,
  RemediationLadderResult,
} from './remediation-ladder'

export {
  cveNeighborContext,
  formatGroundingSection,
  mergeNeighborDiffs,
  projectSymbolChunks,
} from './project-symbols'
export type { CveNeighborSource } from './project-symbols'

export {
  MUTATED_RECALL_AT_5_BASELINE,
  buildGoldenRetrievalSet,
  recallAtK,
  searchCorpus,
} from './retrieval-benchmark'
export type {
  CorpusDoc,
  RetrievalCase,
  RetrievalCategory,
} from './retrieval-benchmark'
