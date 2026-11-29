/**
 * Vendored tree-sitter JS/WASM runtime for static analysis.
 *
 * npm `web-tree-sitter@0.20.x` cannot parse `tree-sitter-ruby.wasm` (external
 * scanner needs C exports the 0.20 core does not provide →
 * `Cannot read properties of undefined (reading 'apply')`).
 *
 * Loads `./web-tree-sitter-runtime.cjs`, which requires the VS Code–compatible
 * UMD under `../wasm/` and attaches `Language` for `Parser.Language.load`.
 *
 * IMPORTANT: do not use `createRequire(...)` with a dynamic path here.
 * Next/webpack cannot statically analyze it and leaves a broken stub
 * (`module.createRequire failed parsing argument` → `(void 0) is not a
 * function` while collecting page data). Load lazily via Node's real
 * `require` instead.
 */

import type WebTreeSitter from 'web-tree-sitter'

type ParserCtor = typeof WebTreeSitter

function nativeRequire(): NodeRequire {
  const g = globalThis as typeof globalThis & {
    __non_webpack_require__?: NodeRequire
  }
  if (typeof g.__non_webpack_require__ === 'function') {
    return g.__non_webpack_require__
  }
  // Webpack cannot rewrite eval('require') — keeps Node's require at runtime.
  return eval('require') as NodeRequire
}

function loadParser(): ParserCtor {
  const req = nativeRequire()
  const path = req('path') as typeof import('path')
  const abs = path.join(
    process.cwd(),
    'lib/services/static-analyzer/utils/web-tree-sitter-runtime.cjs'
  )
  return req(abs) as ParserCtor
}

let cached: ParserCtor | null = null

function getParser(): ParserCtor {
  if (!cached) {
    cached = loadParser()
  }
  return cached
}

/**
 * Lazy Proxy so importing this module during `next build` page-data
 * collection does not execute Module._compile(tree-sitter.js) until
 * something actually parses code.
 */
const ParserProxy = new Proxy(function TreeSitterParserProxy() {} as object, {
  construct(_target, args) {
    const P = getParser() as unknown as new (...a: unknown[]) => unknown
    return new P(...args) as object
  },
  get(_target, prop) {
    if (prop === 'then') return undefined
    const P = getParser() as unknown as Record<string | symbol, unknown>
    const value = P[prop]
    if (typeof value === 'function') {
      // Language is a constructor with static methods (Language.load).
      // Binding the function drops those statics, so Parser.Language.load
      // becomes undefined and every Java/Python parse falls back to regex.
      const ownsStatic = Object.getOwnPropertyNames(value).some(
        key => key !== 'length' && key !== 'name' && key !== 'prototype'
      )
      if (ownsStatic) return value
      return (value as (...a: unknown[]) => unknown).bind(P)
    }
    return value
  },
}) as unknown as ParserCtor

export default ParserProxy
