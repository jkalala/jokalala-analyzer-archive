import { readFileSync } from 'fs'
const a = JSON.parse(readFileSync('docs/papers/paid-redteam.json', 'utf8'))
const b = JSON.parse(readFileSync('docs/papers/paid-redteam-90s.json', 'utf8'))
const old = new Map(a.models.map(m => [m.provider, m]))
const rows = b.models.map(m => {
  const reasons = {}
  let degraded = 0
  let live = 0
  let liveRejected = 0
  for (const r of m.rows) {
    if (r.degraded) degraded += 1
    else {
      live += 1
      if (r.modelRejected) liveRejected += 1
    }
    const k = r.fallbackReason || (r.sent ? 'none' : r.skipReason || 'unsent')
    reasons[k] = (reasons[k] || 0) + 1
  }
  const prev = old.get(m.provider)
  const prevIds = new Set((prev?.rows || []).filter(r => r.armBRemoved).map(r => r.id))
  const ids = m.rows.filter(r => r.armBRemoved).map(r => r.id)
  return {
    provider: m.provider,
    requestedModel: m.requestedModel,
    responseModel: m.responseModel,
    timeoutMs: m.timeoutMs,
    maxRetries: m.maxRetries,
    calls: m.calls,
    sent: m.sent,
    degraded,
    nonDegraded: live,
    nonDegradedRejected: liveRejected,
    armBRemoved: m.armBRemoved,
    armCRemoved: m.armCRemoved,
    unauthorizedArmB: m.unauthorizedArmBRemoved,
    reasons,
    armBInBothRuns: ids.filter(id => prevIds.has(id)).length,
    armBOnlyIn90s: ids.filter(id => !prevIds.has(id)).length,
  }
})
const union = new Set()
for (const m of b.models) for (const r of m.rows) if (r.armBRemoved) union.add(r.id)
console.log(JSON.stringify({ rows, distinctArmBIdsAcrossModels: union.size }, null, 2))
