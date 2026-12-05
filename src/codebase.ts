import fs from "node:fs"
import path from "node:path"
import { normalizePathTemplate } from "./har.js"
import type { CodebaseAnalysis } from "./types.js"

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", "coverage", ".next", ".turbo", "vendor", "target", "__pycache__"])
const MAX_FILES = 5000
const MAX_FILE_BYTES = 512 * 1024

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

  return [...frameworks].sort()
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
  return analysis
}

export function correlateCodebase(endpoints: Array<{ host: string; pathTemplate: string; observedInCode: boolean; codeReferences: string[] }>, codebase: CodebaseAnalysis | undefined): void {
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
}
