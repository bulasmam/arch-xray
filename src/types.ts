export type JsonSchemaType = "string" | "number" | "integer" | "boolean" | "object" | "array" | "null"

export interface JsonSchema {
  type?: JsonSchemaType | JsonSchemaType[]
  format?: string
  properties?: Record<string, JsonSchema>
  required?: string[]
  items?: JsonSchema
  additionalProperties?: boolean
}

export interface ResponseSchemaObservation {
  status: number
  contentType: string
  schema?: JsonSchema
  count: number
}

export interface EndpointAnalysis {
  id: string
  host: string
  origin: string
  method: string
  pathTemplate: string
  operationId: string
  count: number
  statuses: number[]
  queryKeys: string[]
  sensitiveQueryKeys: string[]
  pathParams: Array<{ name: string; type: "string" | "integer"; in: "path" }>
  authSignals: string[]
  requestContentTypes: string[]
  requestSchema?: JsonSchema
  responses: ResponseSchemaObservation[]
  firstSeen?: string
  lastSeen?: string
  observedInCode: boolean
  codeReferences: string[]
}

export interface HarAnalysis {
  sourceName: string
  totalEntries: number
  skippedEntries: number
  hosts: string[]
  endpoints: EndpointAnalysis[]
  analysisKind?: "har" | "code"
}

export interface StaticRouteAnalysis {
  method: string
  pathTemplate: string
  params: EndpointAnalysis["pathParams"]
  file: string
  line: number
  framework: string
}

export interface CodebaseAnalysis {
  root: string
  scannedFiles: number
  skippedFiles: number
  languages: Record<string, number>
  frameworks: string[]
  envUsageFiles: number
  absoluteUrls: Array<{ host: string; pathTemplate: string; file: string; line: number }>
  relativeCalls: Array<{ method: string; path: string; file: string; line: number }>
  staticRoutes: StaticRouteAnalysis[]
}

export interface GenerateOptions {
  harPath?: string
  codePath?: string
  outDir: string
  name: string
}

export interface GeneratedArtifacts {
  files: string[]
  endpointCount: number
  hostCount: number
}
