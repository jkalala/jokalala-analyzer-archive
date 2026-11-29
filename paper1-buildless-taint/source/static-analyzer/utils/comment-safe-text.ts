/**
 * Blank comments while preserving offsets so regex/taint line numbers
 * stay aligned with the original source. String/template literals are kept.
 */

import { scanString } from './python-syntax'

/**
 * Python: blank `# ...` comments only. The C-style scanner below is wrong for
 * Python in two ways — it never sees `#`, and it treats floor division
 * (`a // b`) as a line comment, blanking the rest of the line. Strings
 * (including triple-quoted and nested-quote f-strings) are kept intact.
 */
function blankOutPythonComments(code: string): string {
  const out = code.split('')
  let i = 0
  while (i < code.length) {
    const c = code[i]
    if (c === '#') {
      while (i < code.length && code[i] !== '\n' && code[i] !== '\r') {
        out[i] = ' '
        i++
      }
      continue
    }
    const quoted = c === '"' || c === "'"
    const prefixed =
      /[rRbBuUfF]/.test(c) &&
      !/[\w]/.test(code[i - 1] || ' ') &&
      /^[rRbBuUfF]{1,2}['"]/.test(code.slice(i, i + 3))
    if (quoted || prefixed) {
      i = scanString(code, i).end
      continue
    }
    i++
  }
  return out.join('')
}

/**
 * Replace comment characters with spaces (newlines preserved) so pattern
 * matchers cannot fire on comment text. Pass `language` for non-C-style
 * comment syntax (currently Python).
 */
export function blankOutComments(code: string, language?: string): string {
  if (language === 'python') return blankOutPythonComments(code)
  const out = code.split('')
  let i = 0
  let state: 'code' | 'sq' | 'dq' | 'bt' | 'line' | 'block' = 'code'

  while (i < code.length) {
    const c = code[i]
    const n = code[i + 1]

    if (state === 'code') {
      if (c === "'") {
        state = 'sq'
        i++
        continue
      }
      if (c === '"') {
        state = 'dq'
        i++
        continue
      }
      if (c === '`') {
        state = 'bt'
        i++
        continue
      }
      if (c === '/' && n === '/') {
        const prev = i > 0 ? code[i - 1] : ''
        if (prev !== ':' && prev !== '/') {
          state = 'line'
          out[i] = ' '
          out[i + 1] = ' '
          i += 2
          continue
        }
      }
      if (c === '/' && n === '*') {
        state = 'block'
        out[i] = ' '
        out[i + 1] = ' '
        i += 2
        continue
      }
      i++
      continue
    }

    if (state === 'line') {
      if (c === '\n' || c === '\r') {
        state = 'code'
        i++
        continue
      }
      out[i] = ' '
      i++
      continue
    }

    if (state === 'block') {
      if (c === '*' && n === '/') {
        out[i] = ' '
        out[i + 1] = ' '
        i += 2
        state = 'code'
        continue
      }
      out[i] = c === '\n' || c === '\r' ? c : ' '
      i++
      continue
    }

    if (state === 'sq' || state === 'dq') {
      if (c === '\\') {
        i += 2
        continue
      }
      if ((state === 'sq' && c === "'") || (state === 'dq' && c === '"')) {
        state = 'code'
      }
      i++
      continue
    }

    if (state === 'bt') {
      if (c === '\\') {
        i += 2
        continue
      }
      if (c === '`') {
        state = 'code'
        i++
        continue
      }
      if (c === '$' && n === '{') {
        i += 2
        let depth = 1
        while (i < code.length && depth > 0) {
          const ch = code[i]
          if (ch === '{') depth++
          else if (ch === '}') depth--
          i++
        }
        continue
      }
      i++
      continue
    }

    i++
  }

  return out.join('')
}

/**
 * True when absolute UTF-16 offset lies inside a // or /* comment.
 */
export function isAbsoluteOffsetInComment(
  code: string,
  offset: number
): boolean {
  if (offset < 0 || offset >= code.length) return false
  let i = 0
  let state: 'code' | 'sq' | 'dq' | 'bt' | 'line' | 'block' = 'code'
  while (i < code.length) {
    const c = code[i]
    const n = code[i + 1]
    const at = i === offset

    if (state === 'code') {
      if (at) return false
      if (c === "'") {
        state = 'sq'
        i++
        continue
      }
      if (c === '"') {
        state = 'dq'
        i++
        continue
      }
      if (c === '`') {
        state = 'bt'
        i++
        continue
      }
      if (c === '/' && n === '/') {
        const prev = i > 0 ? code[i - 1] : ''
        if (prev !== ':' && prev !== '/') {
          state = 'line'
          if (offset === i || offset === i + 1) return true
          i += 2
          continue
        }
      }
      if (c === '/' && n === '*') {
        state = 'block'
        if (offset === i || offset === i + 1) return true
        i += 2
        continue
      }
      i++
      continue
    }

    if (state === 'line') {
      if (at) return true
      if (c === '\n' || c === '\r') {
        state = 'code'
        i++
        continue
      }
      i++
      continue
    }

    if (state === 'block') {
      if (at) return true
      if (c === '*' && n === '/') {
        if (offset === i || offset === i + 1) return true
        i += 2
        state = 'code'
        continue
      }
      i++
      continue
    }

    if (state === 'sq' || state === 'dq') {
      if (at) return false
      if (c === '\\') {
        i += 2
        continue
      }
      if ((state === 'sq' && c === "'") || (state === 'dq' && c === '"')) {
        state = 'code'
      }
      i++
      continue
    }

    if (state === 'bt') {
      if (at) return false
      if (c === '\\') {
        i += 2
        continue
      }
      if (c === '`') {
        state = 'code'
        i++
        continue
      }
      if (c === '$' && n === '{') {
        i += 2
        let depth = 1
        while (i < code.length && depth > 0) {
          if (i === offset) return false
          const ch = code[i]
          if (ch === '{') depth++
          else if (ch === '}') depth--
          i++
        }
        continue
      }
      i++
      continue
    }

    i++
  }
  return false
}

/** 1-based line + 0-based column → absolute offset */
export function offsetAt(
  code: string,
  line1Based: number,
  column0Based: number
): number {
  const lines = code.split('\n')
  let offset = 0
  for (let i = 0; i < line1Based - 1 && i < lines.length; i++) {
    offset += lines[i].length + 1
  }
  return offset + Math.max(0, column0Based)
}

export function isLineColumnInComment(
  code: string,
  line1Based: number,
  column0Based: number
): boolean {
  return isAbsoluteOffsetInComment(
    code,
    offsetAt(code, line1Based, column0Based)
  )
}
