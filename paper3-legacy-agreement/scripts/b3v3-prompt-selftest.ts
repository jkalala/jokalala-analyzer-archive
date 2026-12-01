import { readFile } from 'fs/promises'
import path from 'path'
import { getSpecializedPrompt } from '../../../lib/ai/specialized-prompts'
import { cobolContextBuilder } from '../../../lib/enterprise/cobol/context-builder'
import { CobolParser } from '../../../lib/enterprise/cobol/parser'

const forbidden = ['CobolDecimal', 'CobolInteger', 'CobolString', 'CobolTable']
async function main() {
  const source = await readFile(
  path.resolve('benchmarks/paper3-legacy-migration/corpus/L1-cobol/L1-COB-01.cbl'),
  'utf8'
)
const program = new CobolParser().parse(source, 'L1-COB-01.cbl')
const dictionary = cobolContextBuilder.build(program, { jdkTypes: true }).dataDictionary
const prompt = getSpecializedPrompt('cobol', 'java', undefined, undefined, true)?.systemPrompt ?? ''
const leaked = forbidden.filter(name => dictionary.includes(name) || prompt.includes(name))
if (leaked.length > 0) throw new Error(`jdk prompt still names ${leaked.join(', ')}`)
if (!dictionary.includes('BigDecimal') || !prompt.includes('java.util.List')) {
  throw new Error('jdk mapping missing')
}
const shipped = getSpecializedPrompt('cobol', 'java')?.systemPrompt ?? ''
if (!shipped.includes('CobolDecimal')) throw new Error('default prompt changed')
  console.log('b3v3 prompt ok')
}

main()
