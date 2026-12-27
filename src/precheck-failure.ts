// Attributed checker failure, not a policy verdict (14 §14.4).
import { TextDecoder } from "node:util"

export const MAX_PRECHECK_FAILURE_BYTES = 8 * 1024
const PROTOCOL = "shell-warden.precheck-failure.v1"
const REASONS = ["spawn-failed", "timeout", "nonzero-exit", "signal-exit", "io-error", "cleanup-failed"] as const

export interface PrecheckFailure {
  protocol: typeof PROTOCOL
  invocationId: string
  checkId: string
  reason: typeof REASONS[number]
  message: string
}

function boundedScalars(value: unknown, max: number): value is string {
  if (typeof value !== "string" || value.length === 0) return false
  let count = 0
  for (const scalar of value) {
    // JSON escapes can produce lone surrogates even after strict UTF-8 decoding.
    const cp = scalar.codePointAt(0)!
    if (++count > max || (cp >= 0xd800 && cp <= 0xdfff)) return false
  }
  return true
}

export function parsePrecheckFailure(invocationId: string, stderr: Buffer): PrecheckFailure | undefined {
  if (stderr.length > MAX_PRECHECK_FAILURE_BYTES) return
  let value: unknown
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(stderr))
  } catch {
    return
  }
  if (typeof value !== "object" || value === null || Array.isArray(value) || Object.keys(value).length !== 5) return
  const { protocol, invocationId: echo, checkId, reason, message } = value as Record<string, unknown>
  const knownReason = REASONS.find((known) => known === reason)
  if (protocol !== PROTOCOL || echo !== invocationId || !boundedScalars(echo, 256) ||
      typeof checkId !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(checkId) ||
      knownReason === undefined || !boundedScalars(message, 512)) return
  return { protocol, invocationId: echo, checkId, reason: knownReason, message }
}
