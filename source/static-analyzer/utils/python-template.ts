/**
 * Minimal Django/Jinja2 template scanner for the Python flow pass.
 *
 * Answers one question: which context variables does this template render WITHOUT HTML escaping?
 *   - `{{ x|safe }}` / `|safeseq` (Django) and `|safe` (Jinja2), unless an escape filter follows
 *   - anything inside `{% autoescape off %}` / `{% autoescape false %}` blocks
 *   - a variable placed bare (outside a string literal) inside a `<script>` block: autoescaping
 *     only encodes HTML metacharacters, which does nothing for a JS statement position
 *
 * It does not evaluate templates; it reports the root variable name of each such output so the
 * flow pass can check whether the view put attacker data under that key.
 */

export type UnsafeWhy = 'safe-filter' | 'autoescape-off' | 'script-context'

export interface UnsafeOutput {
  /** root variable name (`user` for `{{ user.name|safe }}`) */
  name: string
  /** 1-based line of the tag */
  line: number
  why: UnsafeWhy
}

export interface TemplateInfo {
  unsafe: UnsafeOutput[]
  /** names from `{% extends %}` / `{% include %}` (resolved by the caller) */
  refs: string[]
}

const ESCAPERS = new Set([
  'escape',
  'force_escape',
  'e',
  'escapejs',
  'urlencode',
  'tojson',
  'json_script',
  'striptags',
])
const SAFE_FILTERS = new Set(['safe', 'safeseq'])

/** Root identifier of a template expression, or null for literals / complex expressions. */
function rootName(expr: string): string | null {
  const m = /^\s*([A-Za-z_][\w]*)/.exec(expr)
  return m ? m[1] : null
}

function filtersOf(inner: string): string[] {
  // split on top-level `|` (outside quotes/parens)
  const parts: string[] = []
  let cur = ''
  let quote: string | null = null
  let depth = 0
  for (const c of inner) {
    if (quote) {
      cur += c
      if (c === quote) quote = null
      continue
    }
    if (c === '"' || c === "'") {
      quote = c
      cur += c
    } else if (c === '(' || c === '[') {
      depth++
      cur += c
    } else if (c === ')' || c === ']') {
      depth--
      cur += c
    } else if (c === '|' && depth === 0) {
      parts.push(cur)
      cur = ''
    } else cur += c
  }
  parts.push(cur)
  return parts.slice(1).map(f =>
    f
      .trim()
      .split(/[:(\s]/)[0]
      .toLowerCase()
  )
}

/** True when `before` (the text on the current JS line before a tag) ends inside a string literal. */
function insideJsString(before: string): boolean {
  let quote: string | null = null
  for (let i = 0; i < before.length; i++) {
    const c = before[i]
    if (quote) {
      if (c === '\\') i++
      else if (c === quote) quote = null
    } else if (c === '"' || c === "'" || c === '`') quote = c
    else if (c === '/' && before[i + 1] === '/') return false // line comment: stop, treat as code
  }
  return quote !== null
}

export function analyzeTemplate(text: string): TemplateInfo {
  const unsafe: UnsafeOutput[] = []
  const refs: string[] = []
  const lineAt = (idx: number): number => {
    let n = 1
    for (let i = 0; i < idx; i++) if (text.charCodeAt(i) === 10) n++
    return n
  }

  // Script regions (outer HTML only; templates rarely nest them)
  const scriptRanges: Array<[number, number]> = []
  for (const m of text.matchAll(/<script\b[^>]*>/gi)) {
    if (/\bsrc\s*=/i.test(m[0]) && !/\{\{/.test(m[0])) continue
    const start = m.index! + m[0].length
    const end = text.toLowerCase().indexOf('</script', start)
    scriptRanges.push([start, end < 0 ? text.length : end])
  }
  const inScript = (idx: number): [number, number] | null =>
    scriptRanges.find(([a, b]) => idx >= a && idx < b) ?? null

  /** one entry per open `{% autoescape %}`: true = off. The innermost block wins. */
  const escapeStack: boolean[] = []
  let verbatim = false
  const tagRe = /\{#[\s\S]*?#\}|\{%-?([\s\S]*?)-?%\}|\{\{-?([\s\S]*?)-?\}\}/g
  let skipComment = false
  for (const m of text.matchAll(tagRe)) {
    const idx = m.index!
    if (m[0].startsWith('{#')) continue
    if (m[1] !== undefined) {
      const tag = m[1].trim()
      const word = tag.split(/\s+/)[0]
      if (verbatim) {
        if (word === 'endverbatim' || word === 'endraw') verbatim = false
        continue
      }
      if (skipComment) {
        if (word === 'endcomment') skipComment = false
        continue
      }
      if (word === 'verbatim' || word === 'raw') verbatim = true
      else if (word === 'comment') skipComment = true
      else if (word === 'autoescape')
        escapeStack.push(/^autoescape\s+(off|false)\b/i.test(tag))
      else if (word === 'endautoescape') escapeStack.pop()
      else if (word === 'extends' || word === 'include') {
        const r = /^\w+\s+['"]([^'"]+)['"]/.exec(tag)
        if (r) refs.push(r[1])
      }
      continue
    }
    if (verbatim || skipComment) continue
    const inner = m[2]
    const name = rootName(inner)
    if (!name) continue
    const filters = filtersOf(inner)
    // last "escaping decision" in the filter chain wins
    let safe = false
    for (const f of filters) {
      if (SAFE_FILTERS.has(f)) safe = true
      else if (ESCAPERS.has(f)) safe = false
    }
    const escapedByFilter = filters.some(f => ESCAPERS.has(f)) && !safe
    const line = lineAt(idx)
    if (safe) unsafe.push({ name, line, why: 'safe-filter' })
    else if (
      escapeStack.length > 0 &&
      escapeStack[escapeStack.length - 1] &&
      !escapedByFilter
    )
      unsafe.push({ name, line, why: 'autoescape-off' })
    else if (!escapedByFilter) {
      const range = inScript(idx)
      if (range) {
        const lineStart = text.lastIndexOf('\n', idx - 1) + 1
        const before = text.slice(Math.max(lineStart, range[0]), idx)
        if (!insideJsString(before))
          unsafe.push({ name, line, why: 'script-context' })
      }
    }
  }
  return { unsafe, refs }
}

/** Template names a Python source renders with a literal name (Django, Flask, Jinja2). */
export function collectTemplateNames(code: string): string[] {
  const out = new Set<string>()
  const patterns = [
    /\brender\s*\(\s*(?:request|self\.request|req)\s*,\s*['"]([^'"{}]+)['"]/g,
    /\brender_to_string\s*\(\s*['"]([^'"{}]+)['"]/g,
    /\brender_template\s*\(\s*['"]([^'"{}]+)['"]/g,
    /\bTemplateResponse\s*\(\s*[\w.]+\s*,\s*['"]([^'"{}]+)['"]/g,
    /\bget_template\s*\(\s*['"]([^'"{}]+)['"]/g,
    /\btemplate_name\s*=\s*['"]([^'"{}]+)['"]/g,
  ]
  for (const re of patterns) for (const m of code.matchAll(re)) out.add(m[1])
  return [...out]
}
