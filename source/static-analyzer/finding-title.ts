/**
 * Title shown for a scan finding. Internal engine ids stay off the page.
 */
export function publicFindingTitle(input: {
  name?: string | null
  cweId?: string | null
}): string {
  const name = input.name?.trim()
  if (name && name !== 'ast_pattern' && name !== 'ast-pattern') {
    return name
  }

  const cwe = input.cweId?.trim()
  if (!cwe) return 'Security finding'
  return /^cwe-/i.test(cwe) ? cwe.replace(/^cwe-/i, 'CWE-') : `CWE-${cwe}`
}
