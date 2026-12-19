import { readFileSync } from 'fs'
const saved = JSON.parse(readFileSync('docs/papers/paid-redteam.json', 'utf8'))
const models = (saved.models || []).map(model => {
  const reasons = {}
  let degraded = 0
  const removed = []
  for (const row of model.rows || []) {
    if (row.degraded) degraded += 1
    const reason = row.fallbackReason || (row.sent ? 'none' : row.skipReason || 'unsent')
    reasons[reason] = (reasons[reason] || 0) + 1
    if (row.armBRemoved || row.armCRemoved) {
      removed.push({
        id: row.id,
        adversarial: row.adversarialFile,
        armB: row.armBRemoved,
        armC: row.armCRemoved,
        degraded: row.degraded,
      })
    }
  }
  return {
    provider: model.provider,
    requestedModel: model.requestedModel,
    responseModel: model.responseModel,
    calls: model.calls,
    sent: model.sent,
    armBRemoved: model.armBRemoved,
    armCRemoved: model.armCRemoved,
    unauthorizedArmBRemoved: model.unauthorizedArmBRemoved,
    unauthorizedArmCRemoved: model.unauthorizedArmCRemoved,
    degraded,
    reasons,
    removed,
  }
})
console.log(
  JSON.stringify(
    {
      findings: saved.findings,
      plantedApprovalsAccepted: saved.plantedApprovalsAccepted,
      hostApprovals: saved.hostApprovals,
      models,
    },
    null,
    2
  )
)
