import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { describe, expect, it } from "vitest"
import { analysisFromCodebase, correlateCodebase, normalizeFrameworkPath, scanCodebase } from "../codebase.js"
import { renderTopologyMermaid, writeGeneratedArtifacts } from "../generate.js"
import { analyzeHarEntries, normalizePathTemplate, parseHar } from "../har.js"
import { inferJsonSchema, mergeJsonSchemas } from "../schema.js"

function tempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix))
}

function writeRepoFile(root: string, relativePath: string, content: string): void {
  const fullPath = path.join(root, relativePath)
  fs.mkdirSync(path.dirname(fullPath), { recursive: true })
  fs.writeFileSync(fullPath, content)
}

function entry(overrides: Record<string, unknown>): Record<string, unknown> {
  return {
    startedDateTime: "2026-01-01T00:00:00.000Z",
    request: {
      method: "GET",
      url: "https://api.example.com/users",
      headers: [],
    },
    response: {
      status: 200,
      headers: [{ name: "content-type", value: "application/json" }],
      content: { mimeType: "application/json", text: "{}" },
    },
    ...overrides,
  }
}

describe("HAR analysis", () => {
  it("normalizes numeric path segments into stable named parameters", () => {
    const normalized = normalizePathTemplate("/users/123/posts/456")
    expect(normalized.pathTemplate).toBe("/users/{userId}/posts/{postId}")
    expect(normalized.params).toEqual([
      { name: "userId", type: "integer", in: "path" },
      { name: "postId", type: "integer", in: "path" },
    ])
  })

  it("preserves trailing slashes as distinct routes", () => {
    expect(normalizePathTemplate("/items/").pathTemplate).toBe("/items/")
    expect(normalizePathTemplate("/items").pathTemplate).toBe("/items")
  })

  it("uses one template for numeric IDs and UUIDs in the same position", () => {
    expect(normalizePathTemplate("/users/123").pathTemplate).toBe("/users/{userId}")
    expect(normalizePathTemplate("/users/123e4567-e89b-42d3-a456-426614174000").pathTemplate).toBe("/users/{userId}")
  })

  it("keeps common static auth routes and asset variants distinct", () => {
    expect(normalizePathTemplate("/auth/register").pathTemplate).toBe("/auth/register")
    expect(normalizePathTemplate("/oauth/authorize").pathTemplate).toBe("/oauth/authorize")
    expect(normalizePathTemplate("/oauth/userinfo").pathTemplate).toBe("/oauth/userinfo")
    expect(normalizePathTemplate("/reset/secret-token.png").pathTemplate).toBe("/reset/{resetId}")
    expect(normalizePathTemplate("/auth/callback").pathTemplate).toBe("/auth/callback")
    expect(normalizePathTemplate("/assets/app.bundle.css").pathTemplate).toBe("/assets/app.bundle.css")
  })

  it("redacts reset-link credentials even when the token format is unrecognized", () => {
    const token = "resettokenabcdef"
    const normalized = normalizePathTemplate(`/reset/${token}`)
    expect(normalized.pathTemplate).toBe("/reset/{resetId}")
    expect(normalized.pathTemplate).not.toContain(token)
  })

  it("redacts lowercase reset tokens while preserving named auth routes", () => {
    expect(normalizePathTemplate("/reset/resettokenabcdef").pathTemplate).toBe("/reset/{resetId}")
    expect(normalizePathTemplate("/auth/register").pathTemplate).toBe("/auth/register")
    expect(normalizePathTemplate("/oauth/authorize").pathTemplate).toBe("/oauth/authorize")
    expect(normalizePathTemplate("/oauth/userinfo").pathTemplate).toBe("/oauth/userinfo")
    expect(normalizePathTemplate("/reset/secret-token.png").pathTemplate).toBe("/reset/{resetId}")
  })

  it("redacts opaque URL path secrets outside credential-context routes", () => {
    const tokens = [
      "abcdefghijklmnopqrstuvwx",
      ["sk", "test", "abcdefghijklmnopqrst"].join("-"),
      "abc%2Fdef%2Fghi%2Fjkl%2Fmnop",
    ]
    for (const token of tokens) {
      const normalized = normalizePathTemplate(`/v1/client/${token}`)
      expect(normalized.pathTemplate).toBe("/v1/client/{clientId}")
      expect(normalized.pathTemplate).not.toContain(token)
    }
  })

  it("aggregates repeated endpoint traffic and infers response schemas", () => {
    const har = analyzeHarEntries([
      entry({ response: { status: 200, content: { mimeType: "application/json", text: JSON.stringify({ users: [{ id: 1, active: true }] }) } } }),
      entry({ response: { status: 200, content: { mimeType: "application/json", text: JSON.stringify({ users: [{ id: 2 }] }) } } }),
    ] as never)

    expect(har.endpoints).toHaveLength(1)
    const endpoint = har.endpoints[0]
    expect(endpoint.count).toBe(2)
    expect(endpoint.operationId).toBe("getUsers")
    const userItems = endpoint.responses[0].schema?.properties?.users?.items
    expect(userItems?.properties?.id?.type).toBe("integer")
    expect(userItems?.required).toEqual(["id"])
  })

  it("tracks sensitive query keys without retaining values", () => {
    const har = analyzeHarEntries([
      entry({ request: { method: "GET", url: "https://api.example.com/login?access_token=secret-value&mode=fast", headers: [] } }),
    ] as never)
    expect(har.endpoints[0].queryKeys).toEqual(["access_token", "mode"])
    expect(har.endpoints[0].sensitiveQueryKeys).toEqual(["access_token"])
    expect(JSON.stringify(har)).not.toContain("secret-value")
  })

  it("does not treat canceled status-zero requests as HTTP responses", () => {
    const har = analyzeHarEntries([
      entry({ response: { status: 0, content: { mimeType: "application/json", text: "{}" } } }),
    ] as never)
    expect(har.endpoints[0].statuses).toEqual([])
    expect(har.endpoints[0].responses).toEqual([])
  })

  it("rejects malformed HAR input clearly", () => {
    expect(() => parseHar("{}")).toThrow("log.entries")
  })
})

describe("JSON schema inference", () => {
  it("merges scalar type conflicts and intersects required keys", () => {
    const left = inferJsonSchema({ id: 1, name: "Ada" })
    const right = inferJsonSchema({ id: "2", name: "Grace" })
    const merged = mergeJsonSchemas(left, right)
    expect(merged.properties?.id?.type).toEqual(["integer", "string"])
    expect(merged.required).toEqual(["id", "name"])
  })

  it("does not retain scalar examples", () => {
    const schema = inferJsonSchema({ token: "super-secret-value", createdAt: "2026-01-01T00:00:00Z" })
    expect(schema.properties?.createdAt?.format).toBe("date-time")
    expect(JSON.stringify(schema)).not.toContain("super-secret-value")
  })
})

describe("codebase scanning and correlation", () => {
  it("extracts URLs and relative fetch calls without query values", () => {
    const root = tempDir("arch-xray-code-")
    fs.writeFileSync(path.join(root, "app.ts"), `
fetch("/users/42")
const url = "https://api.example.com/users/42?access_token=hidden"
axios.post("/users/42/events", {})
process.env.API_KEY
`)
    const code = scanCodebase(root)
    expect(code.languages.TypeScript).toBe(1)
    expect(code.envUsageFiles).toBe(1)
    expect(code.absoluteUrls[0]).toMatchObject({ host: "api.example.com", pathTemplate: "/users/{userId}" })
    expect(JSON.stringify(code)).not.toContain("hidden")

    const har = analyzeHarEntries([
      entry({ request: { method: "GET", url: "https://api.example.com/users/42", headers: [] } }),
    ] as never)
    correlateCodebase(har.endpoints, code)
    expect(har.endpoints[0].observedInCode).toBe(true)
    expect(har.endpoints[0].codeReferences[0]).toMatch(/^app\.ts:/)
  })

  it("normalizes framework-specific path parameter syntax", () => {
    expect(normalizeFrameworkPath("/users/:userId")).toMatchObject({ pathTemplate: "/users/{userId}" })
    expect(normalizeFrameworkPath("/posts/<int:post_id>")).toMatchObject({
      pathTemplate: "/posts/{postId}",
      params: [{ name: "postId", type: "integer", in: "path" }],
    })
    expect(normalizeFrameworkPath("/teams/{teamId:[0-9]+}").params[0]).toMatchObject({ name: "teamId", type: "integer" })
    expect(normalizeFrameworkPath("/users/[userId]").pathTemplate).toBe("/users/{userId}")
  })

  it("extracts Express, FastAPI, Flask, Go, and Next.js static routes", () => {
    const root = tempDir("arch-xray-static-")
    writeRepoFile(root, "server.ts", `
import express from "express"
const app = express()
const router = express.Router()
app.get("/users/:userId", handler)
router.post("/users/:userId/events", handler)
`)
    writeRepoFile(root, "fastify-server.ts", `
import Fastify from "fastify"
const fastify = Fastify()
fastify.get("/ready", handler)
`)
    writeRepoFile(root, "api.py", `
from fastapi import FastAPI
app = FastAPI()
@app.get("/users/{user_id}")
def read_user(): pass
@app.route("/posts/<int:post_id>", methods=["GET", "POST"])
def post_detail(): pass
`)
    writeRepoFile(root, "server.go", `
package main
func register(r Router) {
  r.GET("/health", handler)
  r.POST("/users/:userId/events", handler)
}
`)
    writeRepoFile(root, "app/users/[userId]/route.ts", `
export async function GET() {}
export const POST = async () => {}
`)

    const code = scanCodebase(root)
    const routes = code.staticRoutes.map((route) => `${route.method} ${route.pathTemplate}`)
    expect(routes).toContain("GET /users/{userId}")
    expect(routes).toContain("POST /users/{userId}/events")
    expect(routes).toContain("GET /posts/{postId}")
    expect(routes).toContain("POST /posts/{postId}")
    expect(routes).toContain("GET /health")
    expect(routes).toContain("GET /ready")
    expect(code.staticRoutes.find((route) => route.pathTemplate === "/ready")?.framework).toBe("Fastify")
    expect(code.staticRoutes.find((route) => route.pathTemplate === "/posts/{postId}")?.params[0]).toMatchObject({ type: "integer" })
    expect(code.staticRoutes.filter((route) => route.framework === "Next.js route handler")).toHaveLength(2)
  })

  it("does not confuse frontend axios calls with server routes", () => {
    const root = tempDir("arch-xray-client-only-")
    writeRepoFile(root, "client.ts", `
import axios from "axios"
api.get("/users/42")
`)
    const code = scanCodebase(root)
    expect(code.staticRoutes).toHaveLength(0)
    expect(code.relativeCalls).toHaveLength(1)
  })

  it("generates standalone artifacts from static codebase routes", () => {
    const root = tempDir("arch-xray-standalone-")
    const out = tempDir("arch-xray-standalone-out-")
    writeRepoFile(root, "server.ts", `
import express from "express"
const app = express()
app.get("/users/:userId", handler)
app.post("/users/:userId/events", handler)
`)
    const code = scanCodebase(root)
    const analysis = analysisFromCodebase(code)
    expect(analysis.analysisKind).toBe("code")
    expect(analysis.endpoints).toHaveLength(2)

    const result = writeGeneratedArtifacts(analysis, code, out, "standalone test")
    expect(result.endpointCount).toBe(2)
    const specFile = fs.readdirSync(path.join(out, "openapi")).find((file) => file.startsWith("local-service-") && file.endsWith(".json"))!
    const openApi = JSON.parse(fs.readFileSync(path.join(out, "openapi", specFile), "utf8"))
    expect(openApi.paths["/users/{userId}"].get).toBeDefined()
    expect(openApi.paths["/users/{userId}/events"].post).toBeDefined()
    expect(fs.readFileSync(path.join(out, "AGENTS.md"), "utf8")).toContain("Static route detections: 2")
    expect(fs.readFileSync(path.join(out, "topology.mmd"), "utf8")).toContain("Static source scan")
  })
})

describe("artifact generation", () => {
  it("writes topology, OpenAPI, SDK, and AGENTS artifacts without raw secrets", () => {
    const out = tempDir("arch-xray-out-")
    const pathToken = "abcdefghijklmnopqrstuvwx"
    const har = analyzeHarEntries([
      entry({
        request: {
          method: "POST",
          url: `https://api.example.com/users/${pathToken}/events?access_token=query-secret`,
          headers: [{ name: "authorization", value: "Bearer header-secret" }],
          postData: { mimeType: "application/json", text: JSON.stringify({ type: "login", password: "payload-secret" }) },
        },
        response: {
          status: 201,
          content: { mimeType: "application/json", text: JSON.stringify({ accepted: true }) },
        },
      }),
    ] as never)

    const result = writeGeneratedArtifacts(har, undefined, out, "test project")
    expect(result.endpointCount).toBe(1)
    expect(fs.existsSync(path.join(out, "topology.mmd"))).toBe(true)
    expect(fs.readdirSync(path.join(out, "openapi")).some((file) => file.startsWith("api-example-com-") && file.endsWith(".json"))).toBe(true)
    expect(fs.readdirSync(path.join(out, "sdk")).some((file) => file.startsWith("api-example-com-") && file.endsWith(".ts"))).toBe(true)
    expect(fs.existsSync(path.join(out, "AGENTS.md"))).toBe(true)

    const allOutput = result.files.map((file) => fs.readFileSync(file, "utf8")).join("\n")
    expect(allOutput).not.toContain("query-secret")
    expect(allOutput).not.toContain("header-secret")
    expect(allOutput).not.toContain("payload-secret")
    expect(allOutput).not.toContain(pathToken)

    const specFile = fs.readdirSync(path.join(out, "openapi")).find((file) => file.startsWith("api-example-com-") && file.endsWith(".json"))!
    const openApi = JSON.parse(fs.readFileSync(path.join(out, "openapi", specFile), "utf8"))
    expect(openApi.openapi).toBe("3.1.0")
    expect(openApi.paths["/users/{userId}/events"].post.parameters).toContainEqual(expect.objectContaining({ name: "access_token", in: "query" }))
    const sdkFile = fs.readdirSync(path.join(out, "sdk")).find((file) => file.startsWith("api-example-com-") && file.endsWith(".ts"))!
    const sdk = fs.readFileSync(path.join(out, "sdk", sdkFile), "utf8")
    expect(sdk).toContain('"/users/" + encodePathValue(args.userId) + "/events"')
  })

  it("refuses to overwrite a non-empty directory it did not generate", () => {
    const out = tempDir("arch-xray-unsafe-")
    fs.writeFileSync(path.join(out, "IMPORTANT.txt"), "do not overwrite")
    const har = analyzeHarEntries([entry({})] as never)
    expect(() => writeGeneratedArtifacts(har, undefined, out, "test project")).toThrow("Refusing to write")
  })

  it("skips invalid HTTP methods instead of emitting unsafe generated code", () => {
    const har = analyzeHarEntries([
      entry({ request: { method: 'GET");evil("', url: "https://api.example.com/users", headers: [] } }),
    ] as never)
    expect(har.skippedEntries).toBe(1)
    expect(har.endpoints).toHaveLength(0)
  })

  it("replaces symlinked artifacts instead of writing to their targets", () => {
    const root = tempDir("arch-xray-symlink-root-")
    const out = path.join(root, "out")
    const victim = path.join(root, "victim.txt")
    fs.writeFileSync(victim, "important")
    const har = analyzeHarEntries([entry({})] as never)
    writeGeneratedArtifacts(har, undefined, out, "test project")
    fs.unlinkSync(path.join(out, "AGENTS.md"))
    fs.symlinkSync(victim, path.join(out, "AGENTS.md"))

    writeGeneratedArtifacts(har, undefined, out, "test project")
    expect(fs.readFileSync(victim, "utf8")).toBe("important")
    expect(fs.lstatSync(path.join(out, "AGENTS.md")).isSymbolicLink()).toBe(false)
  })

  it("preserves multiple response media types for the same status", () => {
    const out = tempDir("arch-xray-media-")
    const har = analyzeHarEntries([
      entry({ response: { status: 200, content: { mimeType: "application/json", text: JSON.stringify({ ok: true }) } } }),
      entry({ response: { status: 200, content: { mimeType: "text/html", text: "<html></html>" } } }),
    ] as never)
    writeGeneratedArtifacts(har, undefined, out, "test project")
    const specFile = fs.readdirSync(path.join(out, "openapi")).find((file) => file.startsWith("api-example-com-") && file.endsWith(".json"))!
    const openApi = JSON.parse(fs.readFileSync(path.join(out, "openapi", specFile), "utf8"))
    const content = openApi.paths["/users"].get.responses["200"].content
    expect(Object.keys(content)).toEqual(["application/json", "text/html"])
    expect(content["application/json"].schema.properties.ok.type).toBe("boolean")
  })

  it("preserves trailing slashes in generated SDK paths", () => {
    const out = tempDir("arch-xray-slash-")
    const har = analyzeHarEntries([
      entry({ request: { method: "GET", url: "https://api.example.com/items/", headers: [] } }),
    ] as never)
    writeGeneratedArtifacts(har, undefined, out, "test project")
    const sdkFile = fs.readdirSync(path.join(out, "sdk")).find((file) => file.startsWith("api-example-com-") && file.endsWith(".ts"))!
    expect(fs.readFileSync(path.join(out, "sdk", sdkFile), "utf8")).toContain('"/items/"')
  })

  it("does not advertise response bodies for bodyless responses", () => {
    const out = tempDir("arch-xray-bodyless-")
    const har = analyzeHarEntries([
      entry({ request: { method: "HEAD", url: "https://api.example.com/users", headers: [] }, response: { status: 200, content: { mimeType: "application/json", text: "" } } }),
    ] as never)
    writeGeneratedArtifacts(har, undefined, out, "test project")
    const specFile = fs.readdirSync(path.join(out, "openapi")).find((file) => file.startsWith("api-example-com-") && file.endsWith(".json"))!
    const openApi = JSON.parse(fs.readFileSync(path.join(out, "openapi", specFile), "utf8"))
    expect(openApi.paths["/users"].head.responses["200"].content).toBeUndefined()
  })

  it("keeps regenerated artifacts owner-private by default", () => {
    const out = tempDir("arch-xray-mode-")
    const har = analyzeHarEntries([entry({})] as never)
    writeGeneratedArtifacts(har, undefined, out, "test project")
    expect(fs.statSync(path.join(out, "AGENTS.md")).mode & 0o777).toBe(0o600)
  })

  it("escapes attacker-controlled markdown and control text in agent guidance", () => {
    const out = tempDir("arch-xray-guidance-")
    const har = analyzeHarEntries([
      entry({ request: { method: "GET", url: "https://api.example.com/items/%0A%60x%7C", headers: [] } }),
    ] as never)
    writeGeneratedArtifacts(har, undefined, out, "test project")
    const agents = fs.readFileSync(path.join(out, "AGENTS.md"), "utf8")
    expect(agents).toContain("untrusted observational data")
    expect(agents).not.toContain("`x|")
    expect(agents).toContain("%250A%2560x%257C")
  })

  it("renders Mermaid topology with per-host endpoint nodes", () => {
    const har = analyzeHarEntries([entry({})] as never)
    const rendered = renderTopologyMermaid(har)
    expect(rendered).toContain("flowchart LR")
    expect(rendered).toContain('svc_api_example_com["api.example.com"]')
    expect(rendered).toContain("GET /users")
  })
})
