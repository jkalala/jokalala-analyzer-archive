/**
 * Holds JOKALALA_CAPABILITY_KEY for one process.
 * The parent deletes its copy after spawn. Requests are one JSON line.
 * The key is never written to stdout.
 */
import { createHmac, randomBytes, timingSafeEqual } from 'crypto'
import { createInterface } from 'readline'

const raw = process.env.JOKALALA_CAPABILITY_KEY || ''
delete process.env.JOKALALA_CAPABILITY_KEY
const key = raw.length >= 16 ? Buffer.from(raw, 'utf8') : null
const used = new Set()

function canonical(payload) {
  return JSON.stringify({
    baseRevision: payload.baseRevision,
    exp: payload.exp,
    findingKey: payload.findingKey,
    nonce: payload.nonce,
    policyId: payload.policyId,
  })
}

function macFor(payload) {
  return createHmac('sha256', key).update(canonical(payload)).digest('hex')
}

function sign(input) {
  if (!key || !input || !input.findingKey) return { ok: false }
  const payload = {
    findingKey: input.findingKey,
    baseRevision: input.baseRevision,
    policyId: input.policyId,
    exp: input.exp,
    nonce: input.nonce || randomBytes(16).toString('hex'),
  }
  return { ok: true, token: { payload, mac: macFor(payload) } }
}

function verify(body) {
  const token = body.token
  if (!key || !token || token.payload.findingKey !== body.findingKey) {
    return { ok: true, valid: false }
  }
  if (!Number.isFinite(token.payload.exp) || token.payload.exp <= body.now) {
    return { ok: true, valid: false }
  }
  if (used.has(token.payload.nonce)) return { ok: true, valid: false }
  const expected = macFor(token.payload)
  const left = Buffer.from(String(token.mac || ''), 'hex')
  const right = Buffer.from(expected, 'hex')
  if (left.length !== right.length || left.length === 0) {
    return { ok: true, valid: false }
  }
  if (!timingSafeEqual(left, right)) return { ok: true, valid: false }
  if (body.consume !== false) used.add(token.payload.nonce)
  return { ok: true, valid: true }
}

const lines = createInterface({ input: process.stdin })
lines.on('line', line => {
  let body
  try {
    body = JSON.parse(line)
  } catch {
    process.stdout.write(`${JSON.stringify({ ok: false })}\n`)
    return
  }
  const result = body.op === 'sign' ? sign(body.payload) : verify(body)
  process.stdout.write(`${JSON.stringify(result)}\n`)
})
