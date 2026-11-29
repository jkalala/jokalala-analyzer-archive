/**
 * Bundled FP suppression + sanitizer corpus for fail-open RAG.
 * Seeded from precision-gate classifiers so Stage-2 has context even offline.
 */

import type { FpCorpusRecord } from './types'

export function getBundledFpCorpus(): FpCorpusRecord[] {
  return [
    {
      id: 'fp-cwe95-ml-eval',
      cweId: 'CWE-95',
      language: 'python',
      kind: 'fp_suppression',
      text: 'ML framework .eval() sets train/eval mode (torch.nn.Module), not language eval()',
      fingerprints: ['model.eval()', 'self.model.eval', 'net.eval()', 'torch'],
    },
    {
      id: 'fp-cwe22-window-open',
      cweId: 'CWE-22',
      language: 'javascript',
      kind: 'fp_suppression',
      text: 'window.open / IndexedDB / XHR .open are not filesystem path sinks',
      fingerprints: ['window.open', 'indexedDB.open', 'xhr.open'],
    },
    {
      id: 'fp-cwe22-tempfile',
      cweId: 'CWE-22',
      language: 'python',
      kind: 'fp_suppression',
      text: 'System tempfile handles (NamedTemporaryFile, mkdtemp) are not user-path traversal',
      fingerprints: ['NamedTemporaryFile', 'mkdtemp', 'tempfile'],
    },
    {
      id: 'fp-cwe22-literal-join',
      cweId: 'CWE-22',
      language: 'javascript',
      kind: 'fp_suppression',
      text: 'path.join(__dirname, static literal) with no user params is not traversal',
      fingerprints: ['path.join(__dirname', 'path.join(process.cwd()'],
    },
    {
      id: 'fp-cwe918-env-url',
      cweId: 'CWE-918',
      language: 'javascript',
      kind: 'fp_suppression',
      text: 'Outbound URL from process.env / fixed base host is configuration, not host-controlled SSRF',
      fingerprints: ['process.env', 'BACKEND_URL', 'API_BASE'],
    },
    {
      id: 'fp-cwe79-chart-style',
      cweId: 'CWE-79',
      language: 'typescript',
      framework: 'react',
      kind: 'fp_suppression',
      text: 'shadcn/ui ChartStyle CSS variables from developer config are not XSS sinks',
      fingerprints: ['ChartStyle', 'ChartContainer', '--color-'],
    },
    {
      id: 'fp-cwe330-ui-random',
      cweId: 'CWE-330',
      language: 'javascript',
      kind: 'fp_suppression',
      text: 'Math.random in UI layout / mock / demo is not a cryptographic token',
      fingerprints: ['Math.random', 'components/', '.demo.', 'mock'],
    },
    {
      id: 'san-path-basename',
      cweId: 'CWE-22',
      kind: 'sanitizer',
      text: 'escape',
      fingerprints: ['path.basename', 'sanitizePath', 'realpath'],
    },
    {
      id: 'san-dompurify',
      cweId: 'CWE-79',
      kind: 'sanitizer',
      text: 'escape',
      fingerprints: ['DOMPurify.sanitize', 'sanitizeHtml'],
    },
    {
      id: 'san-zod-parse',
      cweId: 'CWE-915',
      kind: 'sanitizer',
      text: 'allowlist',
      fingerprints: ['zod.parse', 'pick(', 'omit(', 'allowlist'],
    },
    {
      id: 'san-sql-param',
      cweId: 'CWE-89',
      kind: 'sanitizer',
      text: 'type_check',
      fingerprints: ['$1', 'prepared', 'bind(', 'prisma.'],
    },
    {
      id: 'san-ssrf-allowlist',
      cweId: 'CWE-918',
      kind: 'sanitizer',
      text: 'allowlist',
      fingerprints: ['URL.canParse', 'allowedHosts', 'isPrivateIP'],
    },
  ]
}
