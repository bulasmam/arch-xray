#!/usr/bin/env node
import fs from "node:fs"
import path from "node:path"
import { analysisFromCodebase, correlateCodebase, scanCodebase } from "./codebase.js"
import { writeGeneratedArtifacts } from "./generate.js"
import { parseHar } from "./har.js"

const VERSION = "0.2.0"

const HELP = `arch-xray — clean-room architecture extraction

Usage:
  arch-xray scan [--har <trace.har>] [--code <dir>] [--out <dir>] [--name <project>]
  arch-xray demo [--out <dir>]
  arch-xray version

Options:
  --har <path>   Browser HAR capture with log.entries
  --code <dir>   Local codebase to correlate, or scan standalone for static API routes
  --out <dir>    Output directory (default: arch-xray-out)
  --name <name>  Project/API display name (default: inferred from output directory)
  --help         Show this help

Outputs:
  topology.mmd   Mermaid system topology
  openapi/       OpenAPI 3.1 documents per host
  sdk/           TypeScript clients per host
  AGENTS.md      Agent-safe architecture brief with no raw secrets or payload values
`

interface ParsedArgs {
  command: string
  values: Map<string, string>
  flags: Set<string>
}

function parseArgs(argv: string[]): ParsedArgs {
  const [command = "help", ...rest] = argv
  const values = new Map<string, string>()
  const flags = new Set<string>()
  for (let index = 0; index < rest.length; index++) {
    const arg = rest[index]
    if (!arg.startsWith("--")) continue
    const key = arg.slice(2)
    if (index + 1 < rest.length && !rest[index + 1].startsWith("--")) {
      values.set(key, rest[index + 1])
      index++
    } else {
      flags.add(key)
    }
  }
  return { command, values, flags }
}

function projectName(outDir: string): string {
  return path.basename(path.resolve(outDir)).replace(/^arch-xray-out$/, "arch-xray-project")
}

function sampleHar(): string {
  return JSON.stringify({
    log: {
      version: "1.2",
      creator: { name: "arch-xray demo", version: VERSION },
      entries: [
        {
          startedDateTime: "2026-01-01T00:00:00.000Z",
          request: {
            method: "GET",
            url: "https://api.example.com/users?include=profile",
            headers: [{ name: "authorization", value: "Bearer redacted" }],
          },
          response: {
            status: 200,
            headers: [{ name: "content-type", value: "application/json" }],
            content: { mimeType: "application/json", text: JSON.stringify({ users: [{ id: 1, name: "Ada", createdAt: "2026-01-01T00:00:00Z" }] }) },
          },
        },
        {
          startedDateTime: "2026-01-01T00:00:01.000Z",
          request: {
            method: "POST",
            url: "https://api.example.com/users/42/events",
            headers: [{ name: "authorization", value: "Bearer redacted" }, { name: "content-type", value: "application/json" }],
            postData: { mimeType: "application/json", text: JSON.stringify({ type: "login", metadata: { browser: "demo" } }) },
          },
          response: {
            status: 201,
            headers: [{ name: "content-type", value: "application/json" }],
            content: { mimeType: "application/json", text: JSON.stringify({ id: "evt_123", accepted: true }) },
          },
        },
        {
          startedDateTime: "2026-01-01T00:00:02.000Z",
          request: {
            method: "GET",
            url: "https://cdn.example.com/assets/app.js",
            headers: [],
          },
          response: {
            status: 200,
            headers: [{ name: "content-type", value: "text/javascript" }],
            content: { mimeType: "text/javascript", text: "console.log('demo')" },
          },
        },
      ],
    },
  }, null, 2)
}

export function runScan(options: { harPath?: string; codePath?: string; outDir: string; name: string }): { files: string[]; endpointCount: number; hostCount: number } {
  const codebase = options.codePath ? scanCodebase(options.codePath) : undefined
  let analysis
  if (options.harPath) {
    const harText = fs.readFileSync(options.harPath, "utf8")
    analysis = parseHar(harText, path.basename(options.harPath))
    correlateCodebase(analysis.endpoints, codebase)
  } else {
    if (!codebase) throw new Error("scan requires --har <trace.har>, --code <dir>, or both")
    analysis = analysisFromCodebase(codebase)
  }
  return writeGeneratedArtifacts(analysis, codebase, options.outDir, options.name)
}

function runDemo(outDir: string): void {
  const demoDir = path.join(outDir, "demo-input")
  fs.mkdirSync(demoDir, { recursive: true })
  const harPath = path.join(demoDir, "demo.har")
  fs.writeFileSync(harPath, sampleHar())
  const result = runScan({ harPath, outDir: path.join(outDir, "generated"), name: "arch-xray demo" })
  console.log(`Generated demo architecture in ${path.join(outDir, "generated")}`)
  console.log(`${result.endpointCount} endpoints across ${result.hostCount} hosts`)
  console.log(`Open ${path.join(outDir, "generated", "AGENTS.md")} for the agent-safe brief.`)
}

export function main(argv = process.argv.slice(2)): number {
  const args = parseArgs(argv)
  if (args.flags.has("help") || args.command === "help" || args.command === "--help" || args.command === "-h") {
    console.log(HELP)
    return 0
  }
  if (args.command === "version" || args.command === "--version" || args.command === "-v") {
    console.log(`arch-xray ${VERSION}`)
    return 0
  }
  if (args.command === "demo") {
    const outDir = args.values.get("out") ?? "arch-xray-demo"
    runDemo(outDir)
    return 0
  }
  if (args.command !== "scan") {
    console.error(`Unknown command: ${args.command}\n\n${HELP}`)
    return 1
  }

  const harPath = args.values.get("har")
  const codePath = args.values.get("code")
  if (!harPath && !codePath) {
    console.error("scan requires --har <trace.har>, --code <dir>, or both")
    return 1
  }
  const outDir = args.values.get("out") ?? "arch-xray-out"
  const result = runScan({
    harPath,
    codePath,
    outDir,
    name: args.values.get("name") ?? projectName(outDir),
  })
  console.log(`Generated ${result.files.length} files: ${result.endpointCount} endpoints across ${result.hostCount} hosts`)
  console.log(`Output: ${path.resolve(outDir)}`)
  return 0
}

try {
  process.exitCode = main()
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error))
  process.exitCode = 1
}
