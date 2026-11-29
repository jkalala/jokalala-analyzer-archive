/**
 * Example usage of Taint Analyzer
 */

import { TaintAnalyzer } from '../core/taint-analyzer'
import { DataFlowGraph, DEFAULT_ANALYZER_CONFIG } from '../types'

// Create analyzer instance
const analyzer = new TaintAnalyzer(DEFAULT_ANALYZER_CONFIG)

// Example 1: Simple SQL Injection Detection
const sqlCode = `
  const userId = req.query.id;
  const query = "SELECT * FROM users WHERE id = " + userId;
  db.query(query);
`

console.log('=== SQL Injection Example ===')
const sqlSources = analyzer.identifySources(sqlCode, 'javascript')
console.log('Sources found:', sqlSources.length)
sqlSources.forEach(s =>
  console.log(`  - ${s.variable} (${s.type}) at line ${s.location.line}`)
)

const sqlSinks = analyzer.identifySinks(sqlCode, 'javascript')
console.log('Sinks found:', sqlSinks.length)
sqlSinks.forEach(s =>
  console.log(`  - ${s.function} (${s.type}) at line ${s.location.line}`)
)

// Create a simple data flow graph
const sqlFlowGraph: DataFlowGraph = {
  nodes: new Map([
    [
      'req.query',
      {
        variable: 'req.query',
        location: { line: 2, column: 1 },
        type: 'source',
      },
    ],
    [
      'userId',
      {
        variable: 'userId',
        location: { line: 2, column: 1 },
        type: 'assignment',
      },
    ],
    [
      'query',
      {
        variable: 'query',
        location: { line: 3, column: 1 },
        type: 'assignment',
      },
    ],
  ]),
  edges: [
    {
      from: 'req.query',
      to: 'userId',
      operation: 'assign',
      location: { line: 2, column: 1 },
    },
    {
      from: 'userId',
      to: 'query',
      operation: 'concat',
      location: { line: 3, column: 1 },
    },
  ],
}

const sqlTainted = analyzer.propagateTaint(sqlSources, sqlFlowGraph)
console.log('Tainted variables:', Array.from(sqlTainted.keys()))

const sqlFlows = analyzer.findTaintFlows(
  sqlTainted,
  sqlSinks,
  sqlCode,
  'javascript'
)
console.log('Flows found:', sqlFlows.length)
sqlFlows.forEach(f => {
  console.log(`\nFlow: ${f.source.variable} -> ${f.sink.function}`)
  console.log(`  Confidence: ${(f.confidence * 100).toFixed(1)}%`)
  console.log(`  Sanitized: ${f.sanitized}`)
})

// Example 2: XSS Detection
const xssCode = `
  const input = req.body.data;
  element.innerHTML = input;
`

console.log('\n=== XSS Example ===')
const xssSources = analyzer.identifySources(xssCode, 'javascript')
console.log('Sources found:', xssSources.length)

const xssSinks = analyzer.identifySinks(xssCode, 'javascript')
console.log('Sinks found:', xssSinks.length)

const xssFlowGraph: DataFlowGraph = {
  nodes: new Map([
    [
      'req.body',
      {
        variable: 'req.body',
        location: { line: 2, column: 1 },
        type: 'source',
      },
    ],
    [
      'input',
      {
        variable: 'input',
        location: { line: 2, column: 1 },
        type: 'assignment',
      },
    ],
  ]),
  edges: [
    {
      from: 'req.body',
      to: 'input',
      operation: 'assign',
      location: { line: 2, column: 1 },
    },
  ],
}

const xssTainted = analyzer.propagateTaint(xssSources, xssFlowGraph)
console.log('Tainted variables:', Array.from(xssTainted.keys()))

const xssFlows = analyzer.findTaintFlows(
  xssTainted,
  xssSinks,
  xssCode,
  'javascript'
)
console.log('Flows found:', xssFlows.length)
