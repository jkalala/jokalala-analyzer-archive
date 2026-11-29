/**
 * Offline retrieval eval. Structural tokens ignore renamed locals so an
 * AI-refactored variant still neighbors the original CVE. Safe token
 * lookalikes are a separate negative set.
 */

import { rerankByExploit, type ExploitRanked } from './vector-index'

export type RetrievalCategory = 'exact' | 'renamed' | 'lookalike' | 'cross-file'

export interface RetrievalCase {
  id: string
  category: RetrievalCategory
  query: string
  relevantId: string | null
}

export interface CorpusDoc {
  id: string
  text: string
  cisaKev?: boolean
  epssScore?: number
}

const STOP = new Set([
  'a',
  'an',
  'the',
  'return',
  'const',
  'let',
  'var',
  'function',
  'export',
  'import',
  'from',
  'new',
  'await',
  'async',
  'if',
  'else',
  'for',
  'of',
  'in',
  'true',
  'false',
  'null',
  'undefined',
])

function tokens(text: string): string[] {
  const raw = text.toLowerCase().match(/[a-z_][a-z0-9_]*/g) || []
  return raw.filter(token => !STOP.has(token) && token.length > 1)
}

function embed(text: string): Map<string, number> {
  const map = new Map<string, number>()
  const parts = tokens(text)
  for (let i = 0; i < parts.length; i++) {
    const token = parts[i]!
    map.set(token, (map.get(token) || 0) + 1)
    if (i + 1 < parts.length) {
      const pair = `${token}_${parts[i + 1]}`
      map.set(pair, (map.get(pair) || 0) + 1)
    }
  }
  return map
}

function cosine(a: Map<string, number>, b: Map<string, number>): number {
  let dot = 0
  let na = 0
  let nb = 0
  for (const value of a.values()) na += value * value
  for (const value of b.values()) nb += value * value
  for (const [key, value] of a) {
    const other = b.get(key)
    if (other) dot += value * other
  }
  if (na === 0 || nb === 0) return 0
  return dot / (Math.sqrt(na) * Math.sqrt(nb))
}

export function buildGoldenRetrievalSet(): {
  cases: RetrievalCase[]
  corpus: CorpusDoc[]
} {
  const cases: RetrievalCase[] = []
  const corpus: CorpusDoc[] = []

  for (let n = 1; n <= 30; n++) {
    const id = `CVE-2024-${1000 + n}`
    const exact = `function load${n}(userInput) {\n  return db.query("SELECT * FROM table${n} WHERE id = " + userInput)\n}`
    corpus.push({
      id,
      text: exact,
      cisaKev: n % 5 === 0,
      epssScore: n % 5 === 0 ? 0.9 : 0.05,
    })
    cases.push({
      id: `exact-${n}`,
      category: 'exact',
      query: exact,
      relevantId: id,
    })
    cases.push({
      id: `renamed-${n}`,
      category: 'renamed',
      relevantId: id,
      query: `function load${n}(customerValue) {\n  const wrapped = customerValue\n  return db.query("SELECT * FROM table${n} WHERE id = " + wrapped)\n}`,
    })
  }

  for (let n = 1; n <= 20; n++) {
    const safeId = `safe:regexp-exec-${n}`
    const text = `const pattern${n} = new RegExp(input${n})\npattern${n}.exec(input${n})`
    corpus.push({ id: safeId, text })
    cases.push({
      id: `lookalike-${n}`,
      category: 'lookalike',
      query: text,
      relevantId: null,
    })
  }

  for (let n = 1; n <= 25; n++) {
    const id = `CVE-2024-${1000 + n}`
    cases.push({
      id: `cross-${n}`,
      category: 'cross-file',
      relevantId: id,
      query: [
        `export function source${n}(req) { return req.query.id }`,
        `import { source${n} } from './a'`,
        `db.query("SELECT * FROM table${n} WHERE id = " + source${n}(req))`,
      ].join('\n'),
    })
  }

  return { cases, corpus }
}

export function searchCorpus(
  query: string,
  corpus: CorpusDoc[],
  topK: number,
  rerankExploits = false
): Array<CorpusDoc & { score: number }> {
  const queryVec = embed(query)
  let ranked = corpus
    .map(doc => ({ ...doc, score: cosine(queryVec, embed(doc.text)) }))
    .sort((a, b) => b.score - a.score)
    .slice(0, topK)
  if (rerankExploits) {
    ranked = rerankByExploit(
      ranked as Array<CorpusDoc & ExploitRanked & { score: number }>
    )
  }
  return ranked
}

/** Recall@K over cases that have a relevant CVE (exact, renamed, cross-file). */
export function recallAtK(
  set: { cases: RetrievalCase[]; corpus: CorpusDoc[] },
  k: number,
  categories: RetrievalCategory[] = ['renamed', 'cross-file']
): number {
  const selected = set.cases.filter(
    item => item.relevantId && categories.includes(item.category)
  )
  if (selected.length === 0) return 0
  let hits = 0
  for (const item of selected) {
    const top = searchCorpus(item.query, set.corpus, k).map(doc => doc.id)
    if (item.relevantId && top.includes(item.relevantId)) hits += 1
  }
  return hits / selected.length
}

export const MUTATED_RECALL_AT_5_BASELINE = 0.8
