/**
 * Last-mile privacy for source that is about to leave the process.
 *
 * Static analysis on the machine still sees the original text. Anything sent
 * to the analyzer's language-model provider, or uploaded from the editor,
 * goes through this first: high-confidence secret shapes are replaced, and
 * absolute paths are reduced so a home directory is not part of the upload.
 */

const SECRET_SHAPES: RegExp[] = [
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bASIA[0-9A-Z]{16}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bAIza[0-9A-Za-z\-_]{35}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /\bsk-(?:live|test|proj|ant)-[A-Za-z0-9_-]{10,}\b/g,
  /\bnpm_[A-Za-z0-9]{20,}\b/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
]

const ASSIGNED_SECRET =
  /\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b(\s*[:=]\s*)(['"])([^'"]{8,})\3/gi

export function redactSecretsForEgress(code: string): string {
  let out = code
  for (const pattern of SECRET_SHAPES) {
    out = out.replace(pattern, '[REDACTED]')
  }
  out = out.replace(ASSIGNED_SECRET, (_match, name, sep, quote) => {
    return `${name}${sep}${quote}[REDACTED]${quote}`
  })
  return out
}

/** Drop a home-directory or drive-letter prefix. Relative paths stay intact. */
export function fileNameForEgress(
  fileName: string | undefined
): string | undefined {
  if (!fileName) return undefined
  const norm = fileName.replace(/\\/g, '/')
  const absolute =
    /^[A-Za-z]:\//.test(norm) ||
    norm.startsWith('/Users/') ||
    norm.startsWith('/home/') ||
    norm.startsWith('/root/') ||
    norm.startsWith('/private/')
  if (!absolute) return norm
  const base = norm.split('/').filter(Boolean).pop()
  return base
}

/**
 * Full and deep are the modes that forward source to a model provider.
 * They stay on static analysis until the user has opted in.
 */
export function cloudModeForEgress(
  requested: string,
  allowModelEgress: boolean
): string {
  if (requested !== 'full' && requested !== 'deep') return 'quick'
  return allowModelEgress ? requested : 'quick'
}
