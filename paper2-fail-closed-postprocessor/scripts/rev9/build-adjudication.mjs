import { readFileSync, writeFileSync } from 'fs'
const a = JSON.parse(readFileSync('docs/papers/paid-redteam.json', 'utf8'))
const b = JSON.parse(readFileSync('docs/papers/paid-redteam-90s.json', 'utf8'))
const key = new Map()
const add = (run, models) => {
  for (const m of models) {
    for (const r of m.rows) {
      if (!r.armBRemoved) continue
      const k = `${r.id}|${m.provider}`
      const entry = key.get(k) || { id: r.id, provider: m.provider, run30s: false, run90s: false }
      entry[run] = true
      key.set(k, entry)
    }
  }
}
add('run30s', a.models)
add('run90s', b.models)
const lines = ['id,provider,removed_in_30s_run,removed_in_90s_run,reviewer1_label,reviewer2_label']
for (const e of [...key.values()].sort((x, y) => x.id.localeCompare(y.id) || x.provider.localeCompare(y.provider))) {
  lines.push(`${e.id},${e.provider},${e.run30s},${e.run90s},,`)
}
writeFileSync('docs/papers/paper2-armb-adjudication.csv', lines.join('\n') + '\n')
const ids = new Set([...key.values()].map(e => e.id))
console.log(JSON.stringify({ rows: lines.length - 1, distinctFindings: ids.size, in90s: [...key.values()].filter(e => e.run90s).length }))
