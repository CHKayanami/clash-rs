import { clsx, type ClassValue } from "clsx"
import { twMerge } from "tailwind-merge"

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export function formatPort(port?: number | string) {
  return Number(port) > 0 ? String(port) : undefined
}

export function isIpLiteral(host: string): boolean {
  const normalized = host.trim().replace(/^\[|\]$/g, "")
  if (normalized.includes(":")) {
    return true
  }
  const parts = normalized.split(".")
  return (
    parts.length === 4 &&
    parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255)
  )
}

export function formatEndpoint(host: string, port: number | string): string {
  const trimmed = host.trim()
  if (trimmed.includes(":") && !(trimmed.startsWith("[") && trimmed.endsWith("]"))) {
    return `[${trimmed}]:${port}`
  }
  return `${trimmed}:${port}`
}

const byteFormats = {
  default: { gap: " ", maxUnit: "TB", mbDigits: 2 },
  compact: { gap: "", maxUnit: "GB", mbDigits: 2 },
  total: { gap: " ", maxUnit: "GB", mbDigits: 1 },
  speed: { gap: " ", maxUnit: "MB", mbDigits: 2 },
} as const

function formatByteValue(bytes: number, format: keyof typeof byteFormats): string {
  const { gap, maxUnit, mbDigits } = byteFormats[format]
  if (!Number.isFinite(bytes) || bytes <= 0) return `0${gap}B`
  if (bytes < 1024) {
    const value = Number.isInteger(bytes) ? bytes : Number(bytes.toFixed(1))
    return `${value}${gap}B`
  }
  const kb = bytes / 1024
  if (kb < 1024) return `${kb.toFixed(1)}${gap}KB`
  const mb = kb / 1024
  if (mb < 1024 || maxUnit === "MB") return `${mb.toFixed(mbDigits)}${gap}MB`
  const gb = mb / 1024
  if (gb < 1024 || maxUnit === "GB") return `${gb.toFixed(2)}${gap}GB`
  return `${(gb / 1024).toFixed(2)} TB`
}

export function formatBytes(bytes: number): string {
  return formatByteValue(bytes, "default")
}

export function formatCompactBytes(bytes: number): string {
  return formatByteValue(bytes, "compact")
}

export function formatBytesTotal(bytes: number): string {
  return formatByteValue(bytes, "total")
}

export function formatSpeed(bytes: number): string {
  return `${formatByteValue(bytes, "speed")}/s`
}
