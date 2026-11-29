/**
 * Data Flow Analyzer Example
 *
 * Demonstrates how to use the Data Flow Analyzer to track data flow
 * through code and identify taint propagation paths.
 */

import { DataFlowAnalyzer } from '../core/data-flow-analyzer'

async function demonstrateDataFlowAnalysis() {
  console.log('=== Data Flow Analyzer Example ===\n')

  const analyzer = new DataFlowAnalyzer()

  // Example 1: Simple variable tracking
  console.log('Example 1: Variable Declaration and Assignment Tracking')
  const code1 = `
    const userInput = req.query.name;
    const sanitized = escapeHtml(userInput);
    const message = "Hello " + sanitized;
    res.send(message);
  `

  const graph1 = await analyzer.analyze(code1, 'javascript')
  console.log('Nodes:', graph1.nodes.size)
  console.log('Edges:', graph1.edges.length)
  console.log('Variables tracked:', Array.from(graph1.nodes.keys()).join(', '))
  console.log()

  // Example 2: Taint tracking
  console.log('Example 2: Taint Flow Detection')
  const code2 = `
    const username = req.body.username;
    const query = "SELECT * FROM users WHERE name = '" + username + "'";
    db.execute(query);
  `

  const graph2 = await analyzer.analyze(code2, 'javascript')
  const flows = analyzer.trackTaint(
    graph2,
    ['username'],
    ['query', 'db.execute']
  )

  console.log('Taint flows found:', flows.length)
  flows.forEach((flow, index) => {
    console.log(`\nFlow ${index + 1}:`)
    console.log(
      '  Source:',
      flow.source.variable,
      'at line',
      flow.source.location.line
    )
    console.log(
      '  Sink:',
      flow.sink.function,
      'at line',
      flow.sink.location.line
    )
    console.log('  Path length:', flow.path.length)
    console.log('  Sanitized:', flow.sanitized)
    console.log('  Confidence:', flow.confidence)
  })
  console.log()

  // Example 3: Function call tracking
  console.log('Example 3: Function Call Tracking')
  const code3 = `
    function processData(input) {
      const cleaned = sanitize(input);
      return cleaned;
    }

    const userInput = req.query.data;
    const result = processData(userInput);
    res.send(result);
  `

  const graph3 = await analyzer.analyze(code3, 'javascript')
  console.log(
    'Function calls tracked:',
    graph3.edges.filter(e => e.operation === 'call').length
  )
  console.log(
    'Function declarations:',
    Array.from(graph3.nodes.values())
      .filter(n => n.metadata?.nodeType === 'function')
      .map(n => n.variable)
      .join(', ')
  )
  console.log()

  // Example 4: Control flow tracking
  console.log('Example 4: Control Flow Tracking')
  const code4 = `
    const userRole = req.user.role;
    if (userRole === 'admin') {
      const data = db.getAllUsers();
      res.send(data);
    }
  `

  const graph4 = await analyzer.analyze(code4, 'javascript')
  const controlFlowNodes = Array.from(graph4.nodes.values()).filter(
    n => n.metadata?.usedInControlFlow
  )

  console.log('Variables used in control flow:', controlFlowNodes.length)
  controlFlowNodes.forEach(node => {
    console.log(
      `  - ${node.variable} at line ${node.metadata?.controlFlowLine}`
    )
  })
  console.log()

  // Example 5: String operation tracking
  console.log('Example 5: String Concatenation Tracking')
  const code5 = `
    const firstName = req.body.firstName;
    const lastName = req.body.lastName;
    const fullName = firstName + " " + lastName;
    const greeting = \`Hello, \${fullName}!\`;
    res.send(greeting);
  `

  const graph5 = await analyzer.analyze(code5, 'javascript')
  const concatEdges = graph5.edges.filter(e => e.operation === 'concat')

  console.log('Concatenation operations:', concatEdges.length)
  concatEdges.forEach(edge => {
    console.log(`  ${edge.from} -> ${edge.to}`)
  })
  console.log()

  // Example 6: Multi-language support
  console.log('Example 6: Python Code Analysis')
  const pythonCode = `
def process_user_input(request):
    user_input = request.GET['name']
    query = f"SELECT * FROM users WHERE name = '{user_input}'"
    cursor.execute(query)
  `

  const pythonGraph = await analyzer.analyze(pythonCode, 'python')
  console.log('Python nodes:', pythonGraph.nodes.size)
  console.log('Python edges:', pythonGraph.edges.length)
  console.log()

  // Example 7: Sanitization detection
  console.log('Example 7: Sanitization Detection')
  const code7 = `
    const userInput = req.query.comment;
    const sanitized = escapeHtml(userInput);
    res.send(sanitized);
  `

  const graph7 = await analyzer.analyze(code7, 'javascript')
  const flows7 = analyzer.trackTaint(graph7, ['userInput'], ['res.send'])

  const sanitizers = [
    {
      function: 'escapeHtml',
      protectsAgainst: ['xss'],
      effectiveness: 'full' as const,
      contexts: ['html_content' as const],
    },
  ]

  flows7.forEach((flow, index) => {
    const sanitizer = analyzer.checkSanitization(flow, sanitizers)
    console.log(`Flow ${index + 1}:`)
    console.log(
      '  Sanitizer detected:',
      sanitizer ? sanitizer.function : 'None'
    )
    console.log('  Effectiveness:', sanitizer?.effectiveness || 'N/A')
  })
  console.log()
}

// Run the example
if (require.main === module) {
  demonstrateDataFlowAnalysis().catch(console.error)
}

export { demonstrateDataFlowAnalysis }
