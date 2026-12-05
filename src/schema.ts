import type { JsonSchema, JsonSchemaType } from "./types.js"

const MAX_DEPTH = 6
const MAX_PROPERTIES = 50
const MAX_ARRAY_SAMPLES = 10

function cloneSchema(schema: JsonSchema): JsonSchema {
  return JSON.parse(JSON.stringify(schema)) as JsonSchema
}

function normalizeTypes(type: JsonSchema["type"]): JsonSchemaType[] {
  if (!type) return []
  return Array.isArray(type) ? [...type] : [type]
}

function unionTypes(left: JsonSchema["type"], right: JsonSchema["type"]): JsonSchemaType[] {
  return [...new Set([...normalizeTypes(left), ...normalizeTypes(right)])].sort()
}

function looksLikeDateTime(value: string): boolean {
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})$/.test(value)
}

function looksLikeDate(value: string): boolean {
  return /^\d{4}-\d{2}-\d{2}$/.test(value)
}

function looksLikeUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)
}

export function inferJsonSchema(value: unknown, depth = 0): JsonSchema {
  if (depth >= MAX_DEPTH) return {}
  if (value === null) return { type: "null" }

  if (Array.isArray(value)) {
    let itemSchema: JsonSchema | undefined
    for (const item of value.slice(0, MAX_ARRAY_SAMPLES)) {
      itemSchema = itemSchema ? mergeJsonSchemas(itemSchema, inferJsonSchema(item, depth + 1)) : inferJsonSchema(item, depth + 1)
    }
    return { type: "array", items: itemSchema ?? {} }
  }

  switch (typeof value) {
    case "string": {
      if (looksLikeDateTime(value)) return { type: "string", format: "date-time" }
      if (looksLikeDate(value)) return { type: "string", format: "date" }
      if (looksLikeUuid(value)) return { type: "string", format: "uuid" }
      return { type: "string" }
    }
    case "number":
      return { type: Number.isInteger(value) ? "integer" : "number" }
    case "boolean":
      return { type: "boolean" }
    case "object": {
      const objectValue = value as Record<string, unknown>
      const keys = Object.keys(objectValue).sort()
      const properties: Record<string, JsonSchema> = {}
      const required: string[] = []
      for (const key of keys.slice(0, MAX_PROPERTIES)) {
        properties[key] = inferJsonSchema(objectValue[key], depth + 1)
        required.push(key)
      }
      const schema: JsonSchema = { type: "object", properties, required }
      if (keys.length > MAX_PROPERTIES) schema.additionalProperties = true
      return schema
    }
    default:
      return {}
  }
}

export function mergeJsonSchemas(left: JsonSchema, right: JsonSchema): JsonSchema {
  const merged: JsonSchema = {}
  const leftTypes = normalizeTypes(left.type)
  const rightTypes = normalizeTypes(right.type)
  const types = unionTypes(left.type, right.type)
  if (types.length === 1) merged.type = types[0]
  else if (types.length > 1) merged.type = types

  if (left.format && left.format === right.format) merged.format = left.format

  if (leftTypes.includes("object") && rightTypes.includes("object")) {
    const properties: Record<string, JsonSchema> = {}
    const leftProps = left.properties ?? {}
    const rightProps = right.properties ?? {}
    for (const key of [...new Set([...Object.keys(leftProps), ...Object.keys(rightProps)])].sort()) {
      if (leftProps[key] && rightProps[key]) properties[key] = mergeJsonSchemas(leftProps[key], rightProps[key])
      else properties[key] = cloneSchema(leftProps[key] ?? rightProps[key])
    }
    merged.properties = properties

    const leftRequired = new Set(left.required ?? [])
    const rightRequired = new Set(right.required ?? [])
    merged.required = [...leftRequired].filter((key) => rightRequired.has(key)).sort()
    if (merged.required.length === 0) delete merged.required
    if (left.additionalProperties === true || right.additionalProperties === true) merged.additionalProperties = true
  }

  if (leftTypes.includes("array") && rightTypes.includes("array")) {
    if (left.items && right.items) merged.items = mergeJsonSchemas(left.items, right.items)
    else merged.items = cloneSchema(left.items ?? right.items ?? {})
  }

  return merged
}

export function schemaFromJsonText(text: string | undefined, contentType: string | undefined, maxBytes = 256 * 1024): JsonSchema | undefined {
  if (!text || text.length > maxBytes) return undefined
  const trimmed = text.trim()
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return undefined
  if (contentType && !/json|\+json/i.test(contentType) && !trimmed.startsWith("{") && !trimmed.startsWith("[")) return undefined
  try {
    return inferJsonSchema(JSON.parse(trimmed))
  } catch {
    return undefined
  }
}
