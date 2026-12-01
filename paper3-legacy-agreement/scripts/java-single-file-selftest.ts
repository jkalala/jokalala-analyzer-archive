import { enforceSingleCompilationUnit } from '../../../lib/ai/java-single-file'

const comment = enforceSingleCompilationUnit('public class A {\n  void m() {\n  /**\n')
if (!comment.includes('*/')) throw new Error(`comment not closed:\n${comment}`)

const two = enforceSingleCompilationUnit(
  'public class A { void a() {} }\npublic class B { void b() {} }\n'
)
const publics = two.split('\n').filter(line => /^public class /.test(line))
if (publics.length !== 1) throw new Error(`two public classes:\n${two}`)
if (!two.includes('static class B')) throw new Error(`B was not nested:\n${two}`)

const dup = enforceSingleCompilationUnit(
  'public class A { int x; }\npublic class A { int y; }\n'
)
if ((dup.match(/class A/g) || []).length !== 1) throw new Error(`duplicate kept:\n${dup}`)

const only = enforceSingleCompilationUnit('public class Only { int x; }\n')
if (!only.includes('class Only') || only.includes('static class')) {
  throw new Error(`single class changed:\n${only}`)
}

console.log('guard ok')
