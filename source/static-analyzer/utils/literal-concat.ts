/**
 * Detects string-literal-only concatenation such as
 *
 *   jdbcTemplate.query(
 *       "SELECT a, b " +
 *       "FROM t WHERE x = ?", ...)
 *
 * Splitting a long constant SQL string across lines with `+` is ordinary
 * style, not injection: no variable contributes to the query text, so there is
 * nothing an attacker can influence. Injection rules that key on `"..." +`
 * use this to skip constant-only chains.
 */

/** Index just past a string literal starting at `i`, or -1 if not a literal. */
function skipStringLiteral(code: string, i: number): number {
  if (code.startsWith('"""', i)) {
    // Java text block
    const end = code.indexOf('"""', i + 3)
    return end === -1 ? -1 : end + 3
  }
  if (code[i] !== '"') return -1
  let j = i + 1
  while (j < code.length) {
    const ch = code[j]
    if (ch === '\\') {
      j += 2
      continue
    }
    if (ch === '"') return j + 1
    if (ch === '\n') return -1 // unterminated on this line: not a plain literal
    j++
  }
  return -1
}

function skipSpace(code: string, i: number): number {
  while (i < code.length && /\s/.test(code[i])) i++
  return i
}

/**
 * True when the expression whose first string literal is the first quote at or
 * after `matchStart` is a concatenation of string literals only, i.e. it ends
 * (at `,` `)` `;`) without any non-literal operand.
 *
 * Conservative: returns false whenever the quote is not the first thing after
 * an opening parenthesis (so `query(sql + "x")` is never treated as constant).
 */
export function isLiteralOnlyConcat(code: string, matchStart: number): boolean {
  const quote = code.indexOf('"', matchStart)
  if (quote === -1) return false

  const prefix = code.slice(matchStart, quote)
  if (prefix.trim() !== '' && !/\(\s*$/.test(prefix)) return false

  let i = quote
  let literals = 0
  for (;;) {
    const end = skipStringLiteral(code, i)
    if (end === -1) return false
    literals++
    i = skipSpace(code, end)
    const next = code[i]
    if (next === '+') {
      i = skipSpace(code, i + 1)
      continue
    }
    // Expression ended cleanly after at least one `+`.
    return literals > 1 && (next === ',' || next === ')' || next === ';')
  }
}
