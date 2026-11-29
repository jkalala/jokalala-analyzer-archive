/**
 * Detect ambient / signature lines so call-site regex rules don't fire on them.
 */

/** True when a source line is a TypeScript/JS declaration or type-only signature. */
export function isDeclarationOrSignatureLine(line: string): boolean {
  const t = line.trim()
  if (!t) return false
  if (/^\/\//.test(t) || /^\/\*|\*$/.test(t)) return false
  if (
    /^import\s/.test(t) ||
    /^export\s+type\s/.test(t) ||
    /^type\s+\w/.test(t)
  ) {
    return true
  }
  if (/^interface\s+\w/.test(t) || /^enum\s+\w/.test(t)) return true
  // Ambient / overload signatures
  if (/^(?:export\s+)?declare\s+/.test(t)) return true
  if (
    /^(?:export\s+)?(?:async\s+)?function\s+\w+\s*[<(]/.test(t) &&
    /:\s*[\w<{["']/.test(t) &&
    !/\{\s*$/.test(t)
  ) {
    // `function foo(x: string): void` without body on same line — signature-ish
    // but real one-liners with body exist; prefer declare-only for safety.
  }
  // Method / property signatures in interfaces often end with `;`
  if (
    /^\w.+\):\s*[\w<|{["'].*;\s*$/.test(t) &&
    !/\b(?:await|return|throw)\b/.test(t)
  ) {
    // too aggressive — skip
  }
  return false
}

/**
 * True when a regex match at column looks like a call-site, not a declare/signature.
 * E.g. reject `declare function exec(cmd: string)` for pattern `exec(`.
 */
export function isCallSiteMatch(line: string, matchIndex: number): boolean {
  if (isDeclarationOrSignatureLine(line)) return false
  const before = line.slice(0, matchIndex)
  if (
    /\bdeclare\s+(?:function|const|var|let|class|module|namespace)\s*$/.test(
      before.trimEnd()
    ) ||
    /\bdeclare\s+(?:function|const|var|let|class)\s+\w*$/.test(before)
  ) {
    return false
  }
  // `function exec(` definition with typed params — if line has `declare` anywhere before match
  if (/\bdeclare\b/.test(before)) return false
  // Prototype / type-only: `exec(cmd: string): void` without call keyword context
  const after = line.slice(matchIndex)
  // Call sites look like exec(expr) — declaration looks like exec(name: Type)
  if (
    /^(?:exec|execSync|spawn|spawnSync|eval|Function)\s*\(\s*[A-Za-z_$][\w$]*\s*:/.test(
      after
    )
  ) {
    return false
  }
  return true
}
