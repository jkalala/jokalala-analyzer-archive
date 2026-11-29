'use strict'

/**
 * CJS bridge that loads vendored tree-sitter via Node's native Module._compile
 * so Jest cannot strip/shadow `require` inside the UMD factory.
 */
const fs = require('fs')
const path = require('path')
const Module = require('module')

const runtimePath = path.join(__dirname, '..', 'wasm', 'tree-sitter.js')
const source = fs.readFileSync(runtimePath, 'utf8')

const m = new Module(runtimePath, module)
m.filename = runtimePath
m.paths = Module._nodeModulePaths(path.dirname(runtimePath))
m._compile(source, runtimePath)

const TS = m.exports
const Parser = TS.Parser
Parser.Language = TS.Language

module.exports = Parser
module.exports.default = Parser
module.exports.Language = TS.Language
