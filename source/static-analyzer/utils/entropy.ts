/**
 * Shannon entropy utilities for high-entropy secret detection.
 *
 * Ported from packages/vscode-code-analysis/src/core/secrets-detector.ts's
 * EntropyCalculator, fixing a bug where the charset-normalized value was
 * computed but never returned.
 */

const HEX_CHARSET = '0123456789abcdefABCDEF'
const BASE64_CHARSET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/='
const ALPHANUMERIC_CHARSET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'

export type EntropyCharset = 'hex' | 'base64' | 'alphanumeric'

export interface EntropyResult {
  /** Raw Shannon entropy, bits/char (unbounded, ceiling ~log2(charsetSize)) */
  bits: number
  /** bits / log2(charsetSize) — 0..1 randomness score, charset-aware */
  normalized: number
  charset: EntropyCharset
}

/** Detect the likely charset of a string for entropy normalization. */
export function detectCharset(str: string): {
  name: EntropyCharset
  chars: string
} {
  const hasNonHex = /[^0-9a-fA-F]/.test(str)
  if (!hasNonHex) return { name: 'hex', chars: HEX_CHARSET }
  const hasNonBase64 = /[^A-Za-z0-9+/=]/.test(str)
  if (!hasNonBase64) return { name: 'base64', chars: BASE64_CHARSET }
  return { name: 'alphanumeric', chars: ALPHANUMERIC_CHARSET }
}

/** Calculate Shannon entropy of a string, charset-aware. */
export function calculateEntropy(
  str: string,
  charsetOverride?: string
): EntropyResult {
  const detected = detectCharset(str)
  const effectiveCharset = charsetOverride || detected.chars

  const charFrequency = new Map<string, number>()
  for (const char of str) {
    charFrequency.set(char, (charFrequency.get(char) || 0) + 1)
  }

  let bits = 0
  const len = str.length
  for (const count of charFrequency.values()) {
    const probability = count / len
    bits -= probability * Math.log2(probability)
  }

  const normalized = bits / Math.log2(effectiveCharset.length || 2)

  return { bits, normalized, charset: detected.name }
}

/** Check if a string has suspicious entropy for a secret. */
export function hasSuspiciousEntropy(
  str: string,
  minEntropy = 3.5,
  maxEntropy = 6.0
): boolean {
  const { bits } = calculateEntropy(str)
  return bits >= minEntropy && bits <= maxEntropy
}
