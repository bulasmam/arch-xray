import fs from "node:fs"
import path from "node:path"
import { normalizePathTemplate, operationIdFor } from "./har.js"
import type { CodebaseAnalysis, EndpointAnalysis, HarAnalysis, StaticRouteAnalysis } from "./types.js"

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", "coverage", ".next", ".turbo", "vendor", "target", "__pycache__"])
const MAX_FILES = 5000
const MAX_FILE_BYTES = 512 * 1024
const STATIC_ANALYSIS_HOST = "local-service"
const STATIC_ANALYSIS_ORIGIN = "http://localhost"

const LANGUAGE_BY_EXT: Record<string, string> = {
  ".ts": "TypeScript",
  ".tsx": "TypeScript",
  ".js": "JavaScript",
  ".jsx": "JavaScript",
  ".mjs": "JavaScript",
  ".cjs": "JavaScript",
  ".go": "Go",
  ".py": "Python",
  ".rb": "Ruby",
  ".php": "PHP",
  ".java": "Java",
  ".kt": "Kotlin",
  ".rs": "Rust",
  ".cs": "C#",
  ".swift": "Swift",
}

function isSourceFile(filePath: string): boolean {
  return path.extname(filePath).toLowerCase() in LANGUAGE_BY_EXT
}

function lineNumberFor(text: string, index: number): number {
  return text.slice(0, index).split("\n").length
}

function stripUrlPunctuation(value: string): string {
  return value.replace(/[.,;:!?\])}]+$/g, "")
}

function detectFrameworks(root: string): string[] {
  const frameworks = new Set<string>()

  const packageJsonPath = path.join(root, "package.json")
  if (fs.existsSync(packageJsonPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(packageJsonPath, "utf8")) as {
        dependencies?: Record<string, string>
        devDependencies?: Record<string, string>
      }
      const deps = new Set([...Object.keys(pkg.dependencies ?? {}), ...Object.keys(pkg.devDependencies ?? {})])
      const known: Array<[string, string]> = [
        ["next", "Next.js"],
        ["react", "React"],
        ["vue", "Vue"],
        ["@angular/core", "Angular"],
        ["express", "Express"],
        ["fastify", "Fastify"],
        ["nestjs", "NestJS"],
        ["@nestjs/core", "NestJS"],
        ["axios", "Axios"],
        ["openapi-fetch", "openapi-fetch"],
      ]
      for (const [dep, label] of known) if (deps.has(dep)) frameworks.add(label)
    } catch {
      // Invalid package.json should not stop scanning.
    }
  }

  const goModPath = path.join(root, "go.mod")
  if (fs.existsSync(goModPath)) {
    const goMod = fs.readFileSync(goModPath, "utf8")
    frameworks.add("Go module")
    if (goMod.includes("github.com/gin-gonic/gin")) frameworks.add("Gin")
    if (goMod.includes("github.com/gorilla/mux")) frameworks.add("Gorilla mux")
  }

  const requirementsPath = path.join(root, "requirements.txt")
  if (fs.existsSync(requirementsPath)) {
    const requirements = fs.readFileSync(requirementsPath, "utf8").toLowerCase()
    if (requirements.includes("fastapi")) frameworks.add("FastAPI")
    if (requirements.includes("django")) frameworks.add("Django")
    if (requirements.includes("flask")) frameworks.add("Flask")
  }

  const pyprojectPath = path.join(root, "pyproject.toml")
  if (fs.existsSync(pyprojectPath)) {
    const pyproject = fs.readFileSync(pyprojectPath, "utf8").toLowerCase()
    if (pyproject.includes("fastapi")) frameworks.add("FastAPI")
    if (pyproject.includes("django")) frameworks.add("Django")
    if (pyproject.includes("flask")) frameworks.add("Flask")
  }

  return [...frameworks].sort()
}

function identifierPart(segment: string): string {
  const cleaned = segment.replace(/[^a-zA-Z0-9]+/g, " ").trim()
  if (!cleaned) return "param"
  const [first = "", ...rest] = cleaned.split(/\s+/)
  return first.charAt(0).toLowerCase() + first.slice(1) + rest.map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase()).join("")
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

function looksNumericConstraint(value: string): boolean {
  return /(?:int|integer|number|\[0-9\]|\\d)/i.test(value)
}

export function normalizeFrameworkPath(rawPath: string): { pathTemplate: string; params: StaticRouteAnalysis["params"] } {
  const cleanPath = (rawPath.split("?")[0] || "/").trim() || "/"
  const trailingSlash = cleanPath.length > 1 && cleanPath.endsWith("/")
  const params: StaticRouteAnalysis["params"] = []
  const used = new Set<string>()
  const rendered = cleanPath.split("/").filter(Boolean).map((segment) => {
    let name: string | undefined
    let constraint = ""

    if (segment.startsWith(":")) {
      const body = segment.slice(1)
      const match = /^([A-Za-z_][A-Za-z0-9_]*)/.exec(body)
      name = match?.[1]
      constraint = name ? body.slice(name.length) : body
    } else if (segment.startsWith("<") && segment.endsWith(">")) {
      const inner = segment.slice(1, -1)
      const parts = inner.split(":")
      name = parts.length > 1 ? parts[1] : parts[0]
      constraint = parts.length > 1 ? parts[0] : ""
    } else if (segment.startsWith("{") && segment.endsWith("}")) {
      const inner = segment.slice(1, -1)
      const parts = inner.split(":")
      name = parts[0]
      constraint = parts.slice(1).join(":")
    } else if (segment.startsWith("[") && segment.endsWith("]")) {
      name = segment.slice(1, -1).replace(/^\.{3}/, "")
      constraint = "string"
    } else if (segment === "*" || segment.startsWith("*")) {
      name = segment.length > 1 ? segment.slice(1) : "wildcard"
      constraint = "string"
    }

    if (!name) return segment
    const unique = uniqueParamName(identifierPart(name), used)
    params.push({ name: unique, type: looksNumericConstraint(constraint) ? "integer" : "string", in: "path" })
    return `{${unique}}`
  })

  let pathTemplate = `/${rendered.join("/")}`
  if (trailingSlash && !pathTemplate.endsWith("/")) pathTemplate += "/"
  return { pathTemplate, params }
}

function joinRoutePaths(prefix: string | undefined, child: string | undefined): string {
  const parts = [prefix ?? "", child ?? ""].map((part) => part.replace(/^\/+|\/+$/g, "")).filter(Boolean)
  return `/${parts.join("/")}`
}

function looksLikeNodeServerFile(text: string): boolean {
  return /(?:express\s*\(|express\.Router\s*\(|\bRouter\s*\(|fastify\s*\()/.test(text)
    || /(?:from\s*|require\()\s*["'](?:express|fastify)["']/.test(text)
}

function extractNextAppRoutes(text: string, relativeFile: string): StaticRouteAnalysis[] {
  const parts = relativeFile.split(/[\\/]/)
  const fileName = parts[parts.length - 1] ?? ""
  if (!/^route\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(fileName)) return []
  const appIndex = parts.lastIndexOf("app")
  if (appIndex < 0) return []

  const routeSegments = parts.slice(appIndex + 1, -1).filter((segment) => !/^\(.+\)$/.test(segment))
  const rawPath = `/${routeSegments.join("/")}`
  const methods = new Set<string>()
  for (const match of text.matchAll(/\bexport\s+(?:async\s+)?(?:function\s+|const\s+)?(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/g)) {
    methods.add(match[1])
  }

  const normalized = normalizeFrameworkPath(rawPath)
  return [...methods].sort().map((method) => ({
    method,
    pathTemplate: normalized.pathTemplate,
    params: normalized.params,
    file: relativeFile,
    line: 1,
    framework: "Next.js route handler",
  }))
}

function extractStaticRoutes(text: string, ext: string, relativeFile: string): StaticRouteAnalysis[] {
  const routes: StaticRouteAnalysis[] = []
  const addRoute = (method: string, rawPath: string, index: number, framework: string): void => {
    if (!rawPath) return
    const normalized = normalizeFrameworkPath(rawPath.startsWith("/") ? rawPath : `/${rawPath}`)
    routes.push({
      method: method.toUpperCase(),
      pathTemplate: normalized.pathTemplate,
      params: normalized.params,
      file: relativeFile,
      line: lineNumberFor(text, index),
      framework,
    })
  }

  if ([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"].includes(ext)) {
    routes.push(...extractNextAppRoutes(text, relativeFile))

    if (looksLikeNodeServerFile(text)) {
      const framework = /fastify\s*\(|["']fastify["']/.test(text) ? "Fastify" : "Express"
      for (const match of text.matchAll(/\b(?:app|router|server|fastify)\.(get|post|put|patch|delete|head|options)\(\s*["'`]([^"'`]+)["'`]/gi)) {
        addRoute(match[1], match[2], match.index ?? 0, framework)
      }
    }

    if (text.includes("@Controller")) {
      const controller = /@Controller\s*\(\s*(?:["'`]([^"'`]*)["'`])?\s*\)/.exec(text)
      const prefix = controller?.[1]
      for (const match of text.matchAll(/@(Get|Post|Put|Patch|Delete|Head|Options)\s*\(\s*(?:["'`]([^"'`]*)["'`])?\s*\)/g)) {
        addRoute(match[1], joinRoutePaths(prefix, match[2]), match.index ?? 0, "NestJS")
      }
    }
  }

  if (ext === ".py") {
    const framework = /fastapi/i.test(text) ? "FastAPI" : /flask/i.test(text) ? "Flask" : "Python router"
    for (const match of text.matchAll(/@(?:app|router|api|bp)\.(get|post|put|patch|delete|head|options)\(\s*["']([^"']+)["']/gi)) {
      addRoute(match[1], match[2], match.index ?? 0, framework)
    }
    for (const match of text.matchAll(/@(?:app|router|api|bp)\.route\(\s*["']([^"']+)["']([^)]*)\)/gi)) {
      const methodsMatch = /methods\s*=\s*\[([^\]]+)\]/i.exec(match[2] ?? "")
      const methods = methodsMatch
        ? [...methodsMatch[1].matchAll(/["']([A-Z]+)["']/gi)].map((method) => method[1])
        : ["GET"]
      for (const method of methods) addRoute(method, match[1], match.index ?? 0, framework)
    }
  }

  if (ext === ".go") {
    for (const match of text.matchAll(/\b(?:\w+\.)?(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\(\s*"([^"]+)"/g)) {
      addRoute(match[1], match[2], match.index ?? 0, "Go router")
    }
  }

  return routes
}

export function scanCodebase(root: string): CodebaseAnalysis {
  const absoluteRoot = path.resolve(root)
  const analysis: CodebaseAnalysis = {
    root: absoluteRoot,
    scannedFiles: 0,
    skippedFiles: 0,
    languages: {},
    frameworks: detectFrameworks(absoluteRoot),
    envUsageFiles: 0,
    absoluteUrls: [],
    relativeCalls: [],
    staticRoutes: [],
  }

  if (!fs.existsSync(absoluteRoot) || !fs.statSync(absoluteRoot).isDirectory()) {
    throw new Error(`Codebase path is not a directory: ${root}`)
  }

  const visit = (dir: string): void => {
    if (analysis.scannedFiles >= MAX_FILES) return
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (analysis.scannedFiles >= MAX_FILES) return
      const fullPath = path.join(dir, entry.name)
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) visit(fullPath)
        continue
      }
      if (!entry.isFile() || !isSourceFile(entry.name)) continue

      const stat = fs.statSync(fullPath)
      if (stat.size > MAX_FILE_BYTES) {
        analysis.skippedFiles++
        continue
      }

      analysis.scannedFiles++
      const ext = path.extname(entry.name).toLowerCase()
      const language = LANGUAGE_BY_EXT[ext]
      analysis.languages[language] = (analysis.languages[language] ?? 0) + 1

      const text = fs.readFileSync(fullPath, "utf8")
      const relativeFile = path.relative(absoluteRoot, fullPath) || entry.name
      if (/process\.env\.|os\.Getenv\(|os\.environ/.test(text)) analysis.envUsageFiles++
      analysis.staticRoutes.push(...extractStaticRoutes(text, ext, relativeFile))

      for (const match of text.matchAll(/https?:\/\/[^\s"'`<>\\)]+/g)) {
        const rawUrl = stripUrlPunctuation(match[0])
        try {
          const parsed = new URL(rawUrl)
          const pathInfo = normalizePathTemplate(parsed.pathname)
          analysis.absoluteUrls.push({
            host: parsed.host,
            pathTemplate: pathInfo.pathTemplate,
            file: relativeFile,
            line: lineNumberFor(text, match.index ?? 0),
          })
        } catch {
          // Ignore partially typed URLs in source.
        }
      }

      for (const match of text.matchAll(/fetch\(\s*["'`](\/[^"'`]*)["'`]/g)) {
        const rawPath = match[1].split("?")[0]
        analysis.relativeCalls.push({
          method: "FETCH",
          path: normalizePathTemplate(rawPath).pathTemplate,
          file: relativeFile,
          line: lineNumberFor(text, match.index ?? 0),
        })
      }

      for (const match of text.matchAll(/(?:axios|api|client)\.(get|post|put|patch|delete|head|options)\(\s*["'`]([^"'`]+)["'`]/gi)) {
        const rawPath = match[2]
        if (/^https?:\/\//i.test(rawPath)) continue
        const callPath = rawPath.split("?")[0]
        analysis.relativeCalls.push({
          method: match[1].toUpperCase(),
          path: normalizePathTemplate(callPath.startsWith("/") ? callPath : `/${callPath}`).pathTemplate,
          file: relativeFile,
          line: lineNumberFor(text, match.index ?? 0),
        })
      }
    }
  }

  visit(absoluteRoot)
  analysis.absoluteUrls.sort((a, b) => a.host.localeCompare(b.host) || a.pathTemplate.localeCompare(b.pathTemplate) || a.file.localeCompare(b.file) || a.line - b.line)
  analysis.relativeCalls.sort((a, b) => a.path.localeCompare(b.path) || a.file.localeCompare(b.file) || a.line - b.line)
  analysis.staticRoutes.sort((a, b) => a.pathTemplate.localeCompare(b.pathTemplate) || a.method.localeCompare(b.method) || a.file.localeCompare(b.file) || a.line - b.line)
  return analysis
}

export function correlateCodebase(endpoints: Array<{ host: string; method: string; pathTemplate: string; observedInCode: boolean; codeReferences: string[] }>, codebase: CodebaseAnalysis | undefined): void {
  if (!codebase) return
  const byHostPath = new Map(endpoints.map((endpoint) => [`${endpoint.host}${endpoint.pathTemplate}`, endpoint]))
  const byPath = new Map(endpoints.map((endpoint) => [endpoint.pathTemplate, endpoint]))

  const mark = (endpoint: { observedInCode: boolean; codeReferences: string[] }, reference: string): void => {
    endpoint.observedInCode = true
    if (!endpoint.codeReferences.includes(reference) && endpoint.codeReferences.length < 8) endpoint.codeReferences.push(reference)
  }

  for (const url of codebase.absoluteUrls) {
    const endpoint = byHostPath.get(`${url.host}${url.pathTemplate}`)
    if (endpoint) mark(endpoint, `${url.file}:${url.line}`)
  }

  for (const call of codebase.relativeCalls) {
    const normalized = normalizePathTemplate(call.path.startsWith("/") ? call.path : `/${call.path}`).pathTemplate
    const endpoint = byPath.get(normalized)
    if (endpoint) mark(endpoint, `${call.file}:${call.line}`)
  }

  for (const route of codebase.staticRoutes) {
    const endpoint = byPath.get(route.pathTemplate)
    if (endpoint && endpoint.method === route.method) mark(endpoint, `${route.file}:${route.line}`)
  }
}

export function analysisFromCodebase(codebase: CodebaseAnalysis): HarAnalysis {
  const grouped = new Map<string, StaticRouteAnalysis[]>()
  for (const route of codebase.staticRoutes) {
    const key = `${route.method} ${route.pathTemplate}`
    const existing = grouped.get(key)
    if (existing) existing.push(route)
    else grouped.set(key, [route])
  }

  const endpoints: EndpointAnalysis[] = [...grouped.entries()].map(([key, routes]) => {
    const [method, pathTemplate] = key.split(" ", 2)
    return {
      id: `${method} ${STATIC_ANALYSIS_HOST}${pathTemplate}`,
      host: STATIC_ANALYSIS_HOST,
      origin: STATIC_ANALYSIS_ORIGIN,
      method,
      pathTemplate,
      operationId: operationIdFor(method, pathTemplate),
      count: routes.length,
      statuses: [],
      queryKeys: [],
      sensitiveQueryKeys: [],
      pathParams: routes[0].params,
      authSignals: [],
      requestContentTypes: [],
      responses: [],
      observedInCode: true,
      codeReferences: [...new Set(routes.map((route) => `${route.file}:${route.line}`))].slice(0, 8),
    }
  })

  return {
    sourceName: codebase.root,
    totalEntries: codebase.staticRoutes.length,
    skippedEntries: 0,
    hosts: endpoints.length > 0 ? [STATIC_ANALYSIS_HOST] : [],
    endpoints,
    analysisKind: "code",
  }
}
