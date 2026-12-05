# arch-xray

**Clean-room architecture extraction for AI coding agents.**

`arch-xray` turns a browser **HAR capture**, a local codebase, or both into:

- a **Mermaid system topology** diagram,
- **OpenAPI 3.1** documents per observed host,
- a generated **TypeScript SDK** per host,
- and an agent-safe **`AGENTS.md`** architecture brief.

It is designed for the DevPose ecosystem: zero runtime dependencies, local-first analysis, and no raw credentials or payload values in generated artifacts.

## Why?

AI agents are often asked to work against systems whose architecture exists only in a running product, browser traffic, or tribal knowledge. Pasting a raw HAR into a prompt is dangerous: HAR files usually contain cookies, bearer tokens, request bodies, and personal data.

`arch-xray` extracts the useful shape while dropping the dangerous substance:

| Kept | Omitted |
|---|---|
| Hosts, methods, path templates, status codes | Header values, cookies, bearer tokens |
| Query parameter names | Query parameter values |
| JSON structure and field types | JSON scalar examples and payload values |
| Source file/line correlations | Source secrets or environment values |

## Install

```bash
npm install -g @posewalker/arch-xray
```

Or run directly after publishing:

```bash
npx -y @posewalker/arch-xray demo
```

## Usage

Standalone static repository scan:

```bash
arch-xray scan \
  --code /path/to/local/repo \
  --out architecture \
  --name "My Product"
```

HAR + code correlation scan:

```bash
arch-xray scan \
  --har trace.har \
  --code /path/to/local/repo \
  --out architecture \
  --name "My Product"
```

Output layout:

```text
architecture/
├── AGENTS.md             # Agent-safe system brief
├── topology.mmd          # Mermaid diagram source
├── codebase.json         # Optional source-scan summary, when --code is used
├── summary.json          # Machine-readable generation summary
├── openapi/
│   ├── index.json
│   └── api-example-com.json
└── sdk/
    ├── client.ts
    ├── index.ts
    └── api-example-com.ts
```

## Demo

```bash
npm run build
node dist/cli.js demo --out /tmp/arch-xray-demo
```

Then inspect:

```bash
cat /tmp/arch-xray-demo/generated/AGENTS.md
```

## What the extractor infers

### HAR analysis

- Groups entries by host, method, and normalized path template.
- Converts numeric IDs, UUIDs, Mongo-style object IDs, and long opaque path segments into path parameters.
- Tracks observed status codes, content types, query keys, and authentication signal types.
- Infers JSON request/response schemas without retaining scalar examples.
- Skips base64-encoded HAR response bodies rather than guessing.

### Static codebase extraction

When `--code` is supplied without `--har`, `arch-xray` extracts server-side API routes directly from source and generates the same topology/OpenAPI/SDK/AGENTS artifacts. The regex-based static analyzer currently recognizes common route forms in:

- Express and Fastify (`app.get(...)`, `router.post(...)`)
- NestJS decorators (`@Controller`, `@Get`, `@Post`, ...)
- Next.js App Router handlers (`app/**/route.ts` with exported HTTP methods)
- FastAPI and Flask decorators
- Gin-style Go routers (`r.GET(...)`, `router.POST(...)`)

Framework path syntax such as Express `:id`, Flask `<int:id>`, Gorilla/FastAPI `{id}`, and Next.js `[id]` is normalized into OpenAPI path parameters.

### Codebase correlation

When `--code` is supplied, `arch-xray` scans source files for:

- absolute `https://` URL literals,
- relative `fetch("/path")` calls,
- common `axios/api/client.get|post|put|patch|delete(...)` calls,
- languages, frameworks, and environment-variable usage.

Correlated endpoints are marked in `topology.mmd`, `AGENTS.md`, and the generated OpenAPI extension fields.

## Safety model

`arch-xray` is a local analyzer, not a proxy. It does not need network access to the target service. It never intentionally writes these raw values to generated artifacts:

- `Authorization` header values
- cookies
- query parameter values
- request body scalar values
- response body scalar values
- environment variable values

Generated schemas may contain field names because those names are part of the API structure. Review output before sharing it if your field names themselves are sensitive.

## Limitations

This is an observation-driven extractor, not a source of truth:

- Unobserved endpoints are absent.
- Optional fields may be missing if never observed.
- Type inference can merge incompatible payloads conservatively.
- Path parameter inference is heuristic and may treat stable numeric slugs as IDs.
- Static route extraction is regex-based; dynamic router registration, runtime middleware prefixes, and unconventional custom frameworks can be missed.
- Opaque path-secret redaction is conservative but still heuristic; review generated artifacts before sharing if route segment names themselves are sensitive.
- GraphQL/RPC endpoints often need manual operation naming after generation.

## Development

```bash
npm install
npm run build
npm test
```

Requires Node.js 18 or newer. Runtime dependencies: none.

## Ecosystem

- [`mcp-xray`](https://github.com/bulasmam/mcp-xray) — MCP traffic firewall, redactor, and schema token profiler
- [`cache-guard`](https://github.com/bulasmam/cache-guard) — LLM KV-cache prefix diff and waste analyzer
- [`devpose.net`](https://devpose.net) — browser tools for AI developer workflows

## License

MIT
