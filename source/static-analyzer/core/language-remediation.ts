/**
 * Language-aware remediation text for context-detected findings.
 *
 * The generic context templates (context-analyzer.ts) are written around JavaScript
 * examples (mysql2, DOMPurify, encodeURIComponent, path.resolve, JSON.stringify). Showing
 * those on a Java finding tells the developer nothing they can paste. This module returns
 * guidance in the scanned file's own language, and for languages without a table the
 * generic templates are filtered so no other language's snippet is shown.
 */

import type { ExecutionContext } from '../types'

export type RemediationLanguage =
  | 'java'
  | 'python'
  | 'javascript'
  | 'csharp'
  | 'php'
  | 'go'
  | 'ruby'

export interface LanguageRemediation {
  recommendation: string
  libraries: string[]
  examples: string[]
}

const ALIASES: Record<string, RemediationLanguage> = {
  java: 'java',
  python: 'python',
  py: 'python',
  javascript: 'javascript',
  typescript: 'javascript',
  js: 'javascript',
  ts: 'javascript',
  jsx: 'javascript',
  tsx: 'javascript',
  csharp: 'csharp',
  'c#': 'csharp',
  cs: 'csharp',
  php: 'php',
  go: 'go',
  golang: 'go',
  ruby: 'ruby',
  rb: 'ruby',
}

/** Map a language id / file language to a remediation language; undefined when unknown. */
export function normalizeRemediationLanguage(
  language: string | undefined
): RemediationLanguage | undefined {
  if (!language) return undefined
  return ALIASES[language.trim().toLowerCase()]
}

const JAVA: Partial<Record<ExecutionContext, LanguageRemediation>> = {
  sql: {
    recommendation:
      'Use parameterized queries so user input is bound, never concatenated into the SQL text: PreparedStatement for JDBC, ? or named parameters with JdbcTemplate / NamedParameterJdbcTemplate, or named parameters in JPA/Hibernate. Prefer Spring Data derived queries where possible.',
    libraries: [
      'PreparedStatement (JDBC)',
      'JdbcTemplate / NamedParameterJdbcTemplate (Spring)',
      'Hibernate / JPA named parameters',
    ],
    examples: [
      '// Java (JDBC)\nString sql = "SELECT * FROM users WHERE id = ?";\ntry (PreparedStatement ps = conn.prepareStatement(sql)) {\n  ps.setLong(1, userId);\n  try (ResultSet rs = ps.executeQuery()) { /* ... */ }\n}',
      '// Java (Spring)\njdbcTemplate.query("SELECT * FROM users WHERE id = ?", rowMapper, userId);',
    ],
  },
  html_content: {
    recommendation:
      'HTML-encode untrusted data before it is written into a response: OWASP Java Encoder Encode.forHtml(), Spring HtmlUtils.htmlEscape(), or a template engine that escapes by default (Thymeleaf th:text, JSP c:out). Do not print raw request data with getWriter().print() or sendError().',
    libraries: [
      'OWASP Java Encoder (Encode.forHtml)',
      'Spring HtmlUtils.htmlEscape',
      'Thymeleaf th:text (auto-escaping)',
    ],
    examples: [
      '// Java\nimport org.owasp.encoder.Encode;\nresponse.getWriter().print(Encode.forHtml(userInput));',
    ],
  },
  html_attribute: {
    recommendation:
      'Encode untrusted data for the HTML attribute context with Encode.forHtmlAttribute() and validate URLs placed in href/src against an allowlist of schemes and hosts. Add a Content Security Policy.',
    libraries: ['OWASP Java Encoder (Encode.forHtmlAttribute)'],
    examples: [
      '// Java\nString safe = Encode.forHtmlAttribute(userInput);\nwriter.print("<input value=\\"" + safe + "\\">");',
    ],
  },
  javascript: {
    recommendation:
      'Do not build script text from request data. When a value must reach a script, encode it with Encode.forJavaScript() (or serialize it as JSON with Jackson) and set a strict Content Security Policy.',
    libraries: [
      'OWASP Java Encoder (Encode.forJavaScript)',
      'Jackson ObjectMapper',
    ],
    examples: [
      '// Java\nString safe = Encode.forJavaScript(userInput);\nwriter.print("<script>var v = \'" + safe + "\';</script>");',
    ],
  },
  shell: {
    recommendation:
      'Avoid the shell. Pass the program and each argument as separate list elements to ProcessBuilder (never one concatenated string to Runtime.exec), and validate every argument against a strict allowlist.',
    libraries: ['ProcessBuilder (Java)', 'Apache Commons Exec CommandLine'],
    examples: [
      '// Java\nProcessBuilder pb = new ProcessBuilder("ls", "-la", validatedDir);\npb.redirectErrorStream(true);\nProcess p = pb.start();',
    ],
  },
  file_path: {
    recommendation:
      'Resolve the user-supplied name against a fixed base directory, normalize it, and require the result to stay inside that directory before opening it. Reject ".." segments and absolute paths.',
    libraries: [
      'java.nio.file.Path.normalize()',
      'File.getCanonicalPath()',
      'Spring StringUtils.cleanPath',
    ],
    examples: [
      '// Java\nPath base = Paths.get("/safe/directory").toRealPath();\nPath target = base.resolve(userInput).normalize();\nif (!target.startsWith(base)) {\n  throw new SecurityException("Invalid path");\n}',
    ],
  },
  url: {
    recommendation:
      'Encode untrusted URL components with URLEncoder.encode(value, StandardCharsets.UTF_8) or UriComponentsBuilder, and validate redirect or request targets against an allowlist of hosts. Never let user input choose the scheme or host.',
    libraries: [
      'URLEncoder (Java)',
      'Spring UriComponentsBuilder',
      'java.net.URI (parse and validate the host)',
    ],
    examples: [
      '// Java\nString safeParam = URLEncoder.encode(userInput, StandardCharsets.UTF_8);\nString url = "https://example.com/search?q=" + safeParam;',
    ],
  },
  json: {
    recommendation:
      'Bind JSON to a typed class with Jackson and validate the result (Bean Validation); do not enable polymorphic default typing for untrusted input.',
    libraries: ['Jackson ObjectMapper', 'Jakarta Bean Validation'],
    examples: [
      '// Java\nMyDto dto = objectMapper.readValue(userInput, MyDto.class);\nvalidator.validate(dto);',
    ],
  },
}

const PYTHON: Partial<Record<ExecutionContext, LanguageRemediation>> = {
  sql: {
    recommendation:
      'Use parameterized queries so user input is bound, never formatted into the SQL string. Use the DB-API placeholder style of your driver, or an ORM with bound parameters.',
    libraries: ['DB-API parameter binding', 'SQLAlchemy bound parameters'],
    examples: [
      '# Python (psycopg2)\ncursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
    ],
  },
  html_content: {
    recommendation:
      'Escape untrusted data before writing it into HTML: use the template engine with autoescape enabled (Jinja2) or markupsafe.escape().',
    libraries: ['markupsafe.escape', 'Jinja2 autoescape'],
    examples: [
      '# Python\nfrom markupsafe import escape\noutput = escape(user_input)',
    ],
  },
  shell: {
    recommendation:
      'Avoid the shell: pass the command as a list to subprocess.run (shell=False) and validate arguments against an allowlist.',
    libraries: ['subprocess (list arguments)', 'shlex.quote'],
    examples: [
      "# Python\nimport subprocess\nsubprocess.run(['ls', '-la', user_input], check=True)",
    ],
  },
  file_path: {
    recommendation:
      'Resolve the path against a fixed base directory and verify the resolved path is still inside it.',
    libraries: ['pathlib.Path.resolve', 'os.path.realpath'],
    examples: [
      "# Python\nfrom pathlib import Path\nbase = Path('/safe/directory').resolve()\ntarget = (base / user_input).resolve()\nif base not in target.parents:\n    raise ValueError('Invalid path')",
    ],
  },
  url: {
    recommendation:
      'Quote untrusted URL components and validate redirect or request targets against an allowlist of hosts.',
    libraries: ['urllib.parse.quote'],
    examples: [
      '# Python\nfrom urllib.parse import quote\nurl = f"https://example.com/search?q={quote(user_input)}"',
    ],
  },
}

const TABLES: Partial<
  Record<
    RemediationLanguage,
    Partial<Record<ExecutionContext, LanguageRemediation>>
  >
> = { java: JAVA, python: PYTHON }

/** Hand-written guidance for (context, language), or null when there is no table entry. */
export function languageRemediation(
  context: ExecutionContext,
  language: RemediationLanguage
): LanguageRemediation | null {
  return TABLES[language]?.[context] ?? null
}

const EXAMPLE_LABEL: Record<RemediationLanguage, RegExp> = {
  java: /^(?:\/\/|#)\s*java\b/i,
  python: /^(?:\/\/|#)\s*python\b/i,
  javascript: /^(?:\/\/|#)\s*(?:javascript|node)/i,
  csharp: /^(?:\/\/|#)\s*(?:c#|\.net)/i,
  php: /^(?:\/\/|#)\s*php\b/i,
  go: /^(?:\/\/|#)\s*go\b/i,
  ruby: /^(?:\/\/|#)\s*ruby\b/i,
}

const LIBRARY_LABEL: Record<RemediationLanguage, RegExp> = {
  java: /\bjava\b|owasp java encoder/i,
  python: /\bpython\b/i,
  javascript: /javascript|node\.js|\bnpm\b|\bajv\b/i,
  csharp: /\.net|c#/i,
  php: /\bphp\b/i,
  go: /\bgo\b/i,
  ruby: /\bruby\b/i,
}

/**
 * For a language without a hand-written table: keep only the generic template's libraries
 * and examples that belong to that language (or are language-neutral), so a Go finding never
 * shows a Node.js snippet. Nothing matching means nothing shown.
 */
export function filterGenericForLanguage(
  libraries: string[],
  examples: string[],
  language: RemediationLanguage
): { libraries: string[]; examples: string[] } {
  return {
    libraries: libraries.filter(
      l => LIBRARY_LABEL[language].test(l) || /all languages/i.test(l)
    ),
    examples: examples.filter(e => EXAMPLE_LABEL[language].test(e.trimStart())),
  }
}

/** Sentences in the generic templates that only make sense in JavaScript. */
const JS_ONLY_SENTENCE =
  /textContent|innerHTML|encodeURIComponent|path\.resolve|JSON\.stringify|JSON\.parse|\beval\(|\bFunction\(|setTimeout|setInterval/

/**
 * The generic template text mixes in JavaScript-only advice ("Use textContent instead of
 * innerHTML", "Use path.resolve()"). For any other language drop those sentences so the
 * guidance stays true; the rest of the sentence-level advice is language-neutral.
 */
export function neutralizeGenericText(
  text: string,
  language: RemediationLanguage
): string {
  if (language === 'javascript') return text
  const sentences = text.match(/[^.!?]+[.!?]+(?:\s+|$)|[^.!?]+$/g) ?? [text]
  const kept = sentences.filter(s => !JS_ONLY_SENTENCE.test(s))
  return (kept.length > 0 ? kept : sentences).join('').trim()
}

/** CWE-117 (log forging): log-sanitization guidance only, never a SQL or HTML template. */
export function logForgingRemediation(language: string | undefined): string {
  const lang = normalizeRemediationLanguage(language)
  if (lang === 'java') {
    return 'Strip or escape CR/LF (\\r, \\n) and other control characters before logging user-controlled values, e.g. input.replaceAll("[\\r\\n\\t]", "_") or OWASP Java Encoder Encode.forJava(input); or log through a structured (JSON) layout that encodes values. Pass values as parameterized arguments (logger.info("user={}", value)) instead of concatenating them.'
  }
  if (lang === 'python') {
    return 'Strip or escape CR/LF and control characters before logging user-controlled values (e.g. value.replace("\\r", "_").replace("\\n", "_")), or use structured JSON logging. Pass values as logging arguments (logger.info("user=%s", value)) instead of f-strings.'
  }
  if (lang === 'javascript') {
    return 'Strip or escape CR/LF and control characters before logging user-controlled values (e.g. String(value).replace(/[\\r\\n]/g, "_")), or use a structured JSON logger (pino, winston) that encodes values.'
  }
  return 'Strip or escape CR/LF (\\r, \\n) and control characters before logging user-controlled values, or use structured (JSON) logging that encodes values. Never log raw user input directly.'
}
