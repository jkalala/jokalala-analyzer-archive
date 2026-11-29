/**
 * `.properties` resolver for Java sources.
 *
 * Many Java programs pick an algorithm, URL or path from a properties file:
 *
 *     Properties p = new Properties();
 *     p.load(getClass().getClassLoader().getResourceAsStream("app.properties"));
 *     String alg = p.getProperty("hashAlg", "SHA-256");
 *     MessageDigest.getInstance(alg);
 *
 * The Java file only shows the fallback literal; the value that actually runs
 * lives in the resource. When the resource is available (project scans, or a
 * resource next to the source), this rewrites each `p.getProperty("k"[, d])`
 * whose key the file defines into the literal `"value"`, so every downstream
 * detector sees the configured value instead of the fallback. When the resource
 * is not available the code is returned unchanged, so single-file results are
 * exactly what they were.
 *
 * The rewrite stays on the line it started on (line numbers are preserved).
 */

/** Parse java.util.Properties text: `k=v`, `k:v`, `k v`, comments, `\` continuations. */
export function parseJavaProperties(text: string): Map<string, string> {
  const out = new Map<string, string>()
  const lines = text.split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i]!.replace(/^\s+/, '')
    if (!line || line[0] === '#' || line[0] === '!') continue
    while (/(?:^|[^\\])(?:\\\\)*\\$/.test(line) && i + 1 < lines.length) {
      line = line.slice(0, -1) + lines[++i]!.replace(/^\s+/, '')
    }
    const m = /^((?:\\.|[^=:\s\\])+)\s*[=:\s]\s*(.*)$/.exec(line)
    if (m) out.set(m[1]!.replace(/\\(.)/g, '$1'), m[2]!.trimEnd())
    else out.set(line.replace(/\\(.)/g, '$1'), '')
  }
  return out
}

const LOAD_RE =
  /\b([A-Za-z_$][\w$]*)\s*\.\s*load\s*\(\s*[^;]*?(?:getResourceAsStream|FileInputStream|FileReader|Paths\.get|new\s+File)\s*\(\s*"([^"]+\.properties)"/g

const q = (s: string): string =>
  `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`

/**
 * @param resources path (or bare file name) -> file text, for the `.properties`
 *                  files the project ships. Matched by file name.
 */
export function resolveJavaProperties(
  code: string,
  resources: ReadonlyMap<string, string> | Record<string, string> | undefined
): string {
  if (!resources || !/\.properties\b/.test(code)) return code
  const entries =
    resources instanceof Map
      ? [...resources]
      : Object.entries(resources as Record<string, string>)
  if (!entries.length) return code
  const byName = new Map<string, Map<string, string>>()
  for (const [p, text] of entries) {
    if (!/\.properties$/i.test(p)) continue
    byName.set(p.split(/[\\/]/).pop()!, parseJavaProperties(text))
  }
  if (!byName.size) return code

  // variable -> its properties, from `v.load(...getResourceAsStream("x.properties"))`
  const vars = new Map<string, Map<string, string>>()
  let m: RegExpExecArray | null
  const re = new RegExp(LOAD_RE)
  while ((m = re.exec(code)) !== null) {
    const props = byName.get(m[2]!.split(/[\\/]/).pop()!)
    if (props) vars.set(m[1]!, props)
  }
  if (!vars.size) return code

  let out = code
  for (const [name, props] of vars) {
    const call = new RegExp(
      `\\b${name.replace(/\$/g, '\\$')}\\s*\\.\\s*getProperty\\s*\\(\\s*"([^"]+)"\\s*(?:,\\s*(?:"(?:[^"\\\\]|\\\\.)*"|[\\w.]+)\\s*)?\\)`,
      'g'
    )
    out = out.replace(call, (whole, key: string) => {
      const v = props.get(key)
      if (v === undefined) return whole
      // keep the original line count: the replacement is a single-line literal
      return q(v) + whole.replace(/[^\n]/g, '').replace(/\n/g, '\n')
    })
  }
  return out
}
