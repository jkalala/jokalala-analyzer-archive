/**
 * TypeScript AST census of calls that can shrink a collection.
 * This is not a whole-program call graph. Rust scan.rs is outside this parse.
 */

import { readFileSync, readdirSync, statSync } from 'fs'
import path from 'path'
import ts from 'typescript'

export interface MediationHit {
  file: string
  line: number
  kind: 'mediated' | 'model-shaped' | 'stage1-deterministic' | 'other-mutation'
  text: string
}

const MUTATORS = new Set(['filter', 'splice', 'pop', 'shift', 'delete'])

function walk(dir: string, out: string[]): void {
  for (const name of readdirSync(dir)) {
    if (
      name === 'node_modules' ||
      name === '__tests__' ||
      name === 'examples'
    ) {
      continue
    }
    const full = path.join(dir, name)
    const info = statSync(full)
    if (info.isDirectory()) walk(full, out)
    else if (name.endsWith('.ts') && !name.endsWith('.test.ts')) out.push(full)
  }
}

function lineOf(source: ts.SourceFile, node: ts.Node): number {
  return source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1
}

export function scanMediationTree(root: string): MediationHit[] {
  const files: string[] = []
  walk(root, files)
  const hits: MediationHit[] = []
  for (const file of files) {
    const text = readFileSync(file, 'utf8')
    const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true)
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const callee = node.expression
        const name = ts.isPropertyAccessExpression(callee)
          ? callee.name.text
          : ts.isIdentifier(callee)
            ? callee.text
            : ''
        const interesting =
          MUTATORS.has(name) ||
          name === 'retainUnlessDropped' ||
          name === 'mayDropFinding' ||
          name === 'drop'
        if (interesting) {
          const snippet = text
            .slice(node.getStart(source), node.getEnd())
            .replace(/\s+/g, ' ')
            .slice(0, 180)
          const fn = ts.findAncestor(node, ts.isFunctionLike)
          const fnText = fn ? text.slice(fn.getStart(source), fn.getEnd()) : ''
          const mentionsFindings =
            snippet.includes('securityIssues') ||
            snippet.includes('shouldSuppress') ||
            snippet.includes('isVulnerable') ||
            snippet.includes('modelRejected') ||
            snippet.includes('finding')
          const isGateCall =
            name === 'retainUnlessDropped' ||
            name === 'mayDropFinding' ||
            (name === 'drop' &&
              (snippet.includes('findingKey') ||
                snippet.includes('capability')))
          const mediated =
            isGateCall ||
            fnText.includes('retainUnlessDropped') ||
            fnText.includes('mayDropFinding')
          const stage1 =
            snippet.includes('shouldSuppressSafeTwin') ||
            snippet.includes('shouldSuppressTypeAware') ||
            snippet.includes('shouldSuppressInjection')
          const modelShaped =
            !mediated &&
            !stage1 &&
            (snippet.includes('shouldSuppress') ||
              snippet.includes('isVulnerable') ||
              snippet.includes('modelRejected'))
          if (mediated || modelShaped || stage1 || mentionsFindings) {
            hits.push({
              file: path.relative(root, file).replace(/\\/g, '/'),
              line: lineOf(source, node),
              kind: mediated
                ? 'mediated'
                : stage1
                  ? 'stage1-deterministic'
                  : modelShaped
                    ? 'model-shaped'
                    : 'other-mutation',
              text: snippet,
            })
          }
        }
      }
      ts.forEachChild(node, visit)
    }
    visit(source)
  }
  return hits
}
