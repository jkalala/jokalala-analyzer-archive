/**
 * Generic SSRF (CWE-918) taint patterns for any Node.js / TypeScript codebase.
 *
 * Trusted taint: process.env, static literals, module-level URL constants.
 * User taint: HTTP request objects, searchParams, webhook/callback fields.
 */

/** Operator-controlled URL base — any env var or static internal origin. */
export const TRUSTED_SSRF_BASE_PATTERNS: RegExp[] = [
  /process\.env\.\w+/,
  /process\.env\[['"`][^'"`]+['"`]\]/,
  /(?:const|let|var)\s+\w*(?:URL|Url|URI|BASE|HOST|Endpoint|ORIGIN)\w*\s*=\s*process\.env/,
  /['"`]https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?['"`]/,
  /new\s+URL\s*\(\s*['"`][^'"`]+['"`]\s*,\s*(?:process\.env|\w*(?:URL|BASE|HOST))/,
]

/** Request / client-supplied inputs that may reach a URL. */
export const USER_SSRF_INPUT_PATTERNS: RegExp[] = [
  /req\.(?:query|body|params|headers|cookies)\b/,
  /request\.(?:query|body|params|args|form|json|GET|POST|META|FILES)\b/,
  /ctx\.(?:query|params|request)\b/,
  /searchParams\.(?:get|entries|has|forEach)\b/,
  /nextUrl\.searchParams\b/,
  /URLSearchParams\s*\(/,
  /(?:webhook|callback|redirect|target|remote|proxy|forward|destination|notify)[Uu]rl\b/,
  /\$\{req\./,
  /\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/,
  /\$\{body\./,
  /\$\{params\./,
  /\$\{query\./,
  /\$\{searchParams/,
  /\$\{input\./,
]

export const WEBHOOK_SSRF_PATTERNS: RegExp[] = [
  /(?:webhook|callback|hook|notify|redirect|target|remote|proxy|forward|destination)[Uu]rl\b/i,
  /req\.(?:body|query|params)\.\w*(?:url|webhook|callback|redirect|target)/i,
  /request\.(?:body|query|params|form|json)\.\w*(?:url|webhook|callback)/i,
]

export const PATH_TRAVERSAL_SSRF_PATTERNS: RegExp[] = [
  /\.\./,
  /%2e%2e/i,
  /\/\/[^/\s'"]/,
]

/** User input controls destination host or scheme. */
export const HOST_CONTROL_SSRF_PATTERNS: RegExp[] = [
  /\bfetch\s*\(\s*(?:req\.|request\.|body\.|params\.|query\.|ctx\.)/,
  /(?:axios|fetch|got|superagent|undici|request|http|https)\.(?:get|post|put|delete|patch|head|request|stream|pipeline)?\s*\(\s*(?:req\.|request\.|body\.|params\.|query\.)/,
  /(?:axios|fetch|got|request)\.(?:get|post|put|delete|patch|head)?\s*\(\s*\w*(?:[Uu]rl|URL|Uri|URI)\s*[,)]/,
  /(?:superagent|undici)\.(?:get|post|put|delete|patch|head|request)?\s*\(\s*\w*(?:[Uu]rl|URL|Uri|URI)\s*[,)]/,
  /new\s+URL\s*\(\s*(?:req\.|request\.|body\.|params\.|query\.|ctx\.|\w*[Uu]rl\w*)\s*[,)]/,
  /https?\.(?:get|request)\s*\(\s*\{[^}]*(?:host|hostname)\s*:\s*(?:parsed|req\.|request\.|body\.|params\.|query\.|\w+)/,
  /fetch\s*\(\s*`(?:https?:)?\/\/[^`]*\$\{(?!process\.env)/,
  /file_get_contents\s*\(\s*\$_(?:GET|POST|REQUEST)/,
  /(?:curl_setopt|fopen|readfile)\s*\([^)]*\$_(?:GET|POST|REQUEST)/,
]

/** Generic URL/path validation before outbound requests. */
export const URL_SANITIZER_SSRF_PATTERNS: RegExp[] = [
  /sanitize(?:Path|Url|URL|Uri|URI)\s*\(/,
  /validate(?:Url|URL|Uri|URI|Host|Hostname|Redirect)\s*\(/,
  /isAllowed(?:Host|Url|URL|Domain|Origin)\s*\(/,
  /assert(?:Safe|Valid|Allowed)(?:Url|URL|Host|Hostname)?\s*\(/,
  /(?:allowed|allowlist|whitelist|safe)(?:Hosts|Urls|URLs|Domains|Origins|Paths)\b/i,
  /block(?:Private|Internal|LinkLocal)(?:Networks|Ips|Hosts)?\s*\(/i,
  /filter(?:Url|URL|Host)\s*\(/i,
  /(?:hostname|host|origin)\s*\.(?:startsWith|includes|endsWith)\s*\(/,
  /new\s+URL\s*\(\s*[^,)]+,\s*(?:process\.env|\w*(?:URL|BASE|HOST|ORIGIN))/,
]

export const OUTBOUND_HTTP_SINK =
  /\b(?:fetch|axios\.(?:get|post|put|delete|patch|head)|got\.(?:get|post|put|delete|patch|head)|superagent\.(?:get|post|put|delete|patch|head)|undici\.(?:request|fetch|stream|pipeline)|request(?:\.(?:get|post))?|https?\.(?:get|request))\s*\(/

export function hasTrustedBaseUrl(text: string): boolean {
  return TRUSTED_SSRF_BASE_PATTERNS.some(p => p.test(text))
}

export function hasUserControlledInput(text: string): boolean {
  return USER_SSRF_INPUT_PATTERNS.some(p => p.test(text))
}

export function hasUrlSanitization(text: string): boolean {
  return URL_SANITIZER_SSRF_PATTERNS.some(p => p.test(text))
}

export function userControlsHostOrScheme(text: string): boolean {
  if (HOST_CONTROL_SSRF_PATTERNS.some(p => p.test(text))) {
    return true
  }
  if (
    /(?:hostname|host)\s*:\s*(?:parsed\.(?:hostname|host)|\w+\.hostname)/.test(
      text
    ) &&
    /(?:req\.|request\.|body\.|params\.|query\.|\w*[Uu]rl)/.test(text)
  ) {
    return true
  }
  return false
}

export function userControlsPathOrQueryOnly(text: string): boolean {
  if (!hasUserControlledInput(text)) return false
  if (userControlsHostOrScheme(text)) return false
  return (
    hasTrustedBaseUrl(text) ||
    /path\.join\s*\(/.test(text) ||
    /\/\$\{/.test(text) ||
    /\+\s*(?:req\.|request\.|params\.|query\.)/.test(text)
  )
}

/** Env/static base URL fetch with no user taint in the destination. */
export function isEnvConfiguredOutboundRequest(text: string): boolean {
  if (!OUTBOUND_HTTP_SINK.test(text)) return false
  if (hasUserControlledInput(text) && userControlsHostOrScheme(text)) {
    return false
  }
  if (userControlsHostOrScheme(text)) return false
  if (hasUserControlledInput(text)) {
    // User path/query on trusted base — not config-only
    if (
      /req\.(?:query|body|params)|request\.(?:query|body|params|args|form)|searchParams|nextUrl\.searchParams/.test(
        text
      )
    ) {
      return false
    }
  }
  return (
    hasTrustedBaseUrl(text) ||
    /fetch\s*\(\s*['"`]\/(?!\/)/.test(text) ||
    (/\b(?:const|let|var)\s+\w*(?:URL|Url|BASE|HOST)\w*/.test(text) &&
      !hasUserControlledInput(text))
  )
}

export function hasWebhookSsrfVector(text: string): boolean {
  return (
    WEBHOOK_SSRF_PATTERNS.some(p => p.test(text)) &&
    OUTBOUND_HTTP_SINK.test(text)
  )
}

export function hasPathTraversalBypassRisk(text: string): boolean {
  if (!hasUserControlledInput(text)) return false
  if (hasUrlSanitization(text)) return false
  if (PATH_TRAVERSAL_SSRF_PATTERNS.some(p => p.test(text))) return true
  return (
    hasTrustedBaseUrl(text) &&
    /(?:path|endpoint|segment|route|slug|id)\b/i.test(text) &&
    !hasUrlSanitization(text)
  )
}
