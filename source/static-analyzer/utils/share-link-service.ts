/**
 * Shareable Scan Link Service
 *
 * Stores a small, findings-only summary of a scan (score + counts + a short
 * list of findings) behind a random id, for 24 hours, so a scan result can
 * be shared via URL. Deliberately does NOT accept or store the submitted
 * code or verbatim code excerpts - only what's needed to render a summary,
 * consistent with the same "code never persists" guarantee as the main
 * analysis cache (see code-cache-privacy.ts).
 */

import crypto from 'crypto'
import { getRedisClient } from '../../../config/build-safe-redis'

const SHARE_TTL_SECONDS = 24 * 60 * 60 // 24 hours
const KEY_PREFIX = 'scan-share:'

export interface ShareableFinding {
  severity: string
  title: string
  cweId?: string
  line?: number
}

export interface ShareableScanSummary {
  language: string
  overallScore: number
  totalIssues: number
  criticalCount: number
  highCount: number
  mediumCount: number
  lowCount: number
  findings: ShareableFinding[]
  createdAt: string
}

interface InMemoryEntry {
  data: ShareableScanSummary
  expiresAt: number
}

const inMemoryShares = new Map<string, InMemoryEntry>()

function pruneExpiredInMemory(): void {
  const now = Date.now()
  for (const [id, entry] of inMemoryShares) {
    if (now > entry.expiresAt) inMemoryShares.delete(id)
  }
}

export async function createShareLink(
  summary: ShareableScanSummary
): Promise<string> {
  const id = crypto.randomBytes(12).toString('hex')
  const redis = await getRedisClient()

  if (redis) {
    await redis.setex(
      `${KEY_PREFIX}${id}`,
      SHARE_TTL_SECONDS,
      JSON.stringify(summary)
    )
  } else {
    pruneExpiredInMemory()
    inMemoryShares.set(id, {
      data: summary,
      expiresAt: Date.now() + SHARE_TTL_SECONDS * 1000,
    })
  }

  return id
}

export async function getShareLink(
  id: string
): Promise<ShareableScanSummary | null> {
  const redis = await getRedisClient()

  if (redis) {
    const cached = await redis.get(`${KEY_PREFIX}${id}`)
    return cached ? JSON.parse(cached) : null
  }

  const entry = inMemoryShares.get(id)
  if (!entry) return null
  if (Date.now() > entry.expiresAt) {
    inMemoryShares.delete(id)
    return null
  }
  return entry.data
}
