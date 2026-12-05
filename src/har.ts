import { mergeJsonSchemas, schemaFromJsonText } from "./schema.js"
import type { EndpointAnalysis, HarAnalysis, JsonSchema } from "./types.js"

interface HarHeader {
  name?: string
  value?: string
}

interface HarRequest {
  method?: string
  url?: string
  headers?: HarHeader[]
  postData?: {
    mimeType?: string
    text?: string
  }
}

interface HarResponse {
  status?: number
  headers?: HarHeader[]
  content?: {
    mimeType?: string
    text?: string
    encoding?: string
  }
}

interface HarEntry {
  startedDateTime?: string
  request?: HarRequest
  response?: HarResponse
}

interface EndpointAggregate {
  endpoint: EndpointAnalysis
  responseMap: Map<string, { status: number; contentType: string; schema?: JsonSchema; count: number }>
}

const SENSITIVE_QUERY_KEY = /(?:token|secret|password|passwd|api[-_]?key|access[-_]?key|session|signature|sig|auth|code)/i

function headerValue(headers: HarHeader[] | undefined, name: string): string | undefined {
  const lower = name.toLowerCase()
  return headers?.find((header) => header.name?.toLowerCase() === lower)?.value
}

function normalizeContentType(value: string | undefined): string {
  return (value ?? "").split(";")[0].trim().toLowerCase()
}

function singularize(word: string): string {
  if (word.endsWith("ies") && word.length > 3) return `${word.slice(0, -3)}y`
  if (word.endsWith("s") && word.length > 1) return word.slice(0, -1)
  return word
}

function identifierPart(segment: string): string {
  const cleaned = segment.replace(/[^a-zA-Z0-9]+/g, " ").trim()
  if (!cleaned) return "param"
  const [first = "", ...rest] = cleaned.split(/\s+/)
  return first.toLowerCase() + rest.map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase()).join("")
}

function dynamicSegmentKind(segment: string, credentialContext = false): "integer" | "uuid" | "objectId" | "opaque" | undefined {
  if (/^\d+$/.test(segment)) return "integer"
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(segment)) return "uuid"
  if (/^[0-9a-f]{24}$/i.test(segment)) return "objectId"
  if (/^(?:sk[-_]|ghp_|gho_|ghu_|github_pat_|glpat-|xox[baprs]-|AKIA|AIza|eyJ)/.test(segment)) return "opaque"
  if (segment.length >= 20 && /^[A-Za-z0-9_.%-]+$/.test(segment) && /[A-Za-z]/.test(segment) && (/[\d_%.-]/.test(segment) || segment.length >= 24)) return "opaque"
  if (segment.length >= 20 && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(segment)) return "opaque"
  if (credentialContext && segment.length >= 8 && /^[A-Za-z0-9_.-]+$/.test(segment) && !STATIC_CREDENTIAL_ROUTES.has(segment.toLowerCase())) return "opaque"
  return undefined
}

const STATIC_CREDENTIAL_ROUTES = new Set(["login", "logout", "register", "signup", "signin", "callback", "verify", "confirm", "reset", "password", "activate", "invite", "auth", "oauth", "sso", "authorize", "userinfo", "jwks", "certs", "device", "introspect", "revoke"])

function isCredentialContext(segment: string): boolean {
  return /(?:token|secret|reset|verify|confirm|activate|auth|session|invite|password|magic|credential|api[-_]?key)/i.test(segment)
}

function uniqueParamName(base: string, used: Set<string>): string {
  let name = base || "param"
  if (!name.endsWith("Id") && name !== "uuid" && name !== "token") name += "Id"
  if (!used.has(name)) {
    used.add(name)
    return name
  }
  let index = 2
  while (used.has(`${name}${index}`)) index++
  const unique = `${name}${index}`
  used.add(unique)
  return unique
}

export function normalizePathTemplate(pathname: string): { pathTemplate: string; params: Array<{ name: string; type: "string" | "integer"; in: "path" }> } {
  const segments = pathname.split("/").filter((segment) => segment.length > 0)
  const used = new Set<string>()
  const params: Array<{ name: string; type: "string" | "integer"; in: "path" }> = []
  const rendered = segments.map((segment, index) => {
    const credentialContext = index > 0 && isCredentialContext(segments[index - 1])
    const kind = dynamicSegmentKind(segment, credentialContext)
    if (!kind) return segment

    let base = "param"
    for (let cursor = index - 1; cursor >= 0; cursor--) {
      if (!dynamicSegmentKind(segments[cursor]) && /^[a-z][a-z0-9_-]{0,31}$/.test(segments[cursor])) {
        base = identifierPart(singularize(segments[cursor]))
        break
      }
    }
    const name = uniqueParamName(base, used)
    params.push({ name, type: kind === "integer" ? "integer" : "string", in: "path" })
    return `{${name}}`
  })
  let pathTemplate = `/${rendered.join("/")}`
  if (pathname.length > 1 && pathname.endsWith("/") && !pathTemplate.endsWith("/")) pathTemplate += "/"
  return { pathTemplate, params }
}

function pascalCase(value: string): string {
  const parts = value.replace(/[{}]/g, " ").split(/[^a-zA-Z0-9]+/).filter(Boolean)
  return parts.map((part) => part.charAt(0).toUpperCase() + part.slice(1)).join("")
}

export function operationIdFor(method: string, pathTemplate: string): string {
  const pathPart = pathTemplate === "/" ? "Root" : pascalCase(pathTemplate)
  return `${method.toLowerCase()}${pathPart || "Root"}`
}

function isValidHttpStatus(status: number): boolean {
  return Number.isInteger(status) && status >= 100 && status <= 599
}

function authSignals(headers: HarHeader[] | undefined): string[] {
  const names = new Set((headers ?? []).map((header) => header.name?.toLowerCase() ?? ""))
  const signals: string[] = []
  if (names.has("authorization")) {
    const value = headerValue(headers, "authorization") ?? ""
    if (/^bearer\s/i.test(value)) signals.push("bearer")
    else if (/^basic\s/i.test(value)) signals.push("basic")
    else signals.push("authorization-header")
  }
  if (names.has("cookie")) signals.push("cookie")
  if ([...names].some((name) => /(?:api[-_]?key|x-api-key|token)/.test(name))) signals.push("api-key-header")
  return [...new Set(signals)].sort()
}

function mergeSchema(existing: JsonSchema | undefined, next: JsonSchema | undefined): JsonSchema | undefined {
  if (!existing) return next
  if (!next) return existing
  return mergeJsonSchemas(existing, next)
}

function createEndpoint(url: URL, method: string, pathInfo: ReturnType<typeof normalizePathTemplate>): EndpointAnalysis {
  const pathTemplate = pathInfo.pathTemplate || "/"
  return {
    id: `${method} ${url.host}${pathTemplate}`,
    host: url.host,
    origin: url.origin,
    method,
    pathTemplate,
    operationId: operationIdFor(method, pathTemplate),
    count: 0,
    statuses: [],
    queryKeys: [],
    sensitiveQueryKeys: [],
    pathParams: pathInfo.params,
    authSignals: [],
    requestContentTypes: [],
    responses: [],
    observedInCode: false,
    codeReferences: [],
  }
}

export function analyzeHarEntries(entries: HarEntry[], sourceName = "trace.har"): HarAnalysis {
  const endpoints = new Map<string, EndpointAggregate>()
  let skippedEntries = 0

  for (const entry of entries) {
    const method = entry.request?.method?.toUpperCase()
    const rawUrl = entry.request?.url
    if (!method || !/^[A-Z0-9!#$%&'*+.^_`|~-]+$/.test(method) || !rawUrl) {
      skippedEntries++
      continue
    }

    let url: URL
    try {
      url = new URL(rawUrl)
    } catch {
      skippedEntries++
      continue
    }

    const pathInfo = normalizePathTemplate(url.pathname)
    const key = `${method} ${url.host}${pathInfo.pathTemplate}`
    let aggregate = endpoints.get(key)
    if (!aggregate) {
      aggregate = { endpoint: createEndpoint(url, method, pathInfo), responseMap: new Map() }
      endpoints.set(key, aggregate)
    }

    const endpoint = aggregate.endpoint
    for (let index = 0; index < endpoint.pathParams.length; index++) {
      if (endpoint.pathParams[index]?.type !== pathInfo.params[index]?.type) endpoint.pathParams[index].type = "string"
    }
    endpoint.count++
    if (entry.startedDateTime) {
      if (!endpoint.firstSeen || entry.startedDateTime < endpoint.firstSeen) endpoint.firstSeen = entry.startedDateTime
      if (!endpoint.lastSeen || entry.startedDateTime > endpoint.lastSeen) endpoint.lastSeen = entry.startedDateTime
    }

    const status = entry.response?.status
    if (typeof status === "number" && isValidHttpStatus(status) && !endpoint.statuses.includes(status)) endpoint.statuses.push(status)

    for (const keyName of new Set([...url.searchParams.keys()])) {
      if (!endpoint.queryKeys.includes(keyName)) endpoint.queryKeys.push(keyName)
      if (SENSITIVE_QUERY_KEY.test(keyName) && !endpoint.sensitiveQueryKeys.includes(keyName)) endpoint.sensitiveQueryKeys.push(keyName)
    }

    for (const signal of authSignals(entry.request?.headers)) {
      if (!endpoint.authSignals.includes(signal)) endpoint.authSignals.push(signal)
    }

    const requestMime = normalizeContentType(entry.request?.postData?.mimeType)
    if (requestMime && !endpoint.requestContentTypes.includes(requestMime)) endpoint.requestContentTypes.push(requestMime)
    const requestSchema = schemaFromJsonText(entry.request?.postData?.text, requestMime)
    endpoint.requestSchema = mergeSchema(endpoint.requestSchema, requestSchema)

    if (typeof status === "number" && isValidHttpStatus(status)) {
      const responseMime = normalizeContentType(entry.response?.content?.mimeType ?? headerValue(entry.response?.headers, "content-type"))
      const content = entry.response?.content
      const responseSchema = content?.encoding === "base64" ? undefined : schemaFromJsonText(content?.text, responseMime)
      const responseKey = `${status}:${responseMime || "unknown"}`
      const existing = aggregate.responseMap.get(responseKey)
      if (existing) {
        existing.count++
        existing.schema = mergeSchema(existing.schema, responseSchema)
      } else {
        aggregate.responseMap.set(responseKey, { status, contentType: responseMime || "unknown", schema: responseSchema, count: 1 })
      }
    }
  }

  const analyzed = [...endpoints.values()].map((aggregate) => {
    aggregate.endpoint.statuses.sort((a, b) => a - b)
    aggregate.endpoint.queryKeys.sort()
    aggregate.endpoint.sensitiveQueryKeys.sort()
    aggregate.endpoint.requestContentTypes.sort()
    aggregate.endpoint.responses = [...aggregate.responseMap.values()].sort((a, b) => a.status - b.status || a.contentType.localeCompare(b.contentType))
    return aggregate.endpoint
  }).sort((a, b) => a.host.localeCompare(b.host) || a.pathTemplate.localeCompare(b.pathTemplate) || a.method.localeCompare(b.method))

  return {
    sourceName,
    totalEntries: entries.length,
    skippedEntries,
    hosts: [...new Set(analyzed.map((endpoint) => endpoint.host))].sort(),
    endpoints: analyzed,
  }
}

export function parseHar(jsonText: string, sourceName = "trace.har"): HarAnalysis {
  let parsed: unknown
  try {
    parsed = JSON.parse(jsonText)
  } catch (error) {
    throw new Error(`Invalid HAR JSON: ${error instanceof Error ? error.message : String(error)}`)
  }

  const entries = (parsed as { log?: { entries?: unknown } })?.log?.entries
  if (!Array.isArray(entries)) throw new Error("Invalid HAR: expected log.entries to be an array")
  return analyzeHarEntries(entries as HarEntry[], sourceName)
}
