/**
 * Post-patch classification over the edited file and its taint neighbors.
 *
 * cleared   — every original sink is gone, and the patch added none
 * partial   — at least one original sink remains and at least one was removed
 * regressed — the patch introduced a sink (including in a caller or callee)
 */

import { emitRagTelemetry } from './telemetry'

export type RescanStatus = 'cleared' | 'partial' | 'regressed'

export interface ScopedSink {
  sinkId: string
  introduced?: boolean
}

export interface ScopedFile {
  path: string
  role: 'edited' | 'caller' | 'callee'
  content: string
}

export interface RescanClassification {
  status: RescanStatus
  remainingSinkIds: string[]
  introducedSinkIds: string[]
  scannedPaths: string[]
}

export function classifyScopedRescan(options: {
  originalSinkIds: string[]
  sinks: ScopedSink[]
}): RescanClassification {
  const original = new Set(options.originalSinkIds)
  const remainingSinkIds = [
    ...new Set(
      options.sinks.map(sink => sink.sinkId).filter(id => original.has(id))
    ),
  ]
  const introducedSinkIds = [
    ...new Set(
      options.sinks
        .filter(sink => sink.introduced || !original.has(sink.sinkId))
        .map(sink => sink.sinkId)
        .filter(id => !original.has(id))
    ),
  ]

  let status: RescanStatus
  if (introducedSinkIds.length > 0) status = 'regressed'
  else if (remainingSinkIds.length === 0) status = 'cleared'
  else if (remainingSinkIds.length < original.size) status = 'partial'
  else status = 'regressed'

  emitRagTelemetry({ patch_rescan_status: status })
  return {
    status,
    remainingSinkIds,
    introducedSinkIds,
    scannedPaths: [],
  }
}

/**
 * Re-run the analyzer on the edited file and every caller/callee in the
 * taint graph, then classify cleared / partial / regressed.
 */
export async function rescanTaintGraph(options: {
  originalSinkIds: string[]
  files: ScopedFile[]
  analyze: (file: ScopedFile) => Promise<ScopedSink[]>
}): Promise<RescanClassification> {
  const scannedPaths: string[] = []
  const sinks: ScopedSink[] = []
  for (const file of options.files) {
    scannedPaths.push(file.path)
    const found = await options.analyze(file)
    sinks.push(...found)
  }
  const classified = classifyScopedRescan({
    originalSinkIds: options.originalSinkIds,
    sinks,
  })
  return { ...classified, scannedPaths }
}
