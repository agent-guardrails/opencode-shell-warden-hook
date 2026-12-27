// One-shot checker invoker — docs/spec/shell-warden/02-letter-verdict.md (v2.0).
// One letter in, either a v3 verdict (exit 0) or an attributed precheck
// failure (exit 3) out. Anything else is a checker defect (03 §3.3).

import { spawn } from "node:child_process"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { TextDecoder } from "node:util"
import { MAX_PRECHECK_FAILURE_BYTES, parsePrecheckFailure, type PrecheckFailure } from "./precheck-failure.ts"
import { MAX_VERDICT_BYTES, type Letter, type V3Result } from "./types.ts"
import { parseV3Envelope } from "./verdict-v3.ts"

export interface CheckerOptions {
  command: string[]
  sha256: string | null
  checkTimeoutMs: number
  killGraceMs: number
  maxConcurrentSpawns: number
  log: (level: "debug" | "info" | "warn" | "error", msg: string) => void
}

type CheckerError = { kind: "error"; reason: string }
export type CheckerOutcome =
  | { kind: "verdict"; verdict: V3Result }
  | { kind: "precheck-failure"; failure: PrecheckFailure }
  | CheckerError

// Binary pin (I8): sha256 of checker.command[0]; mismatch = fatal for every spawn.
let pinState: "unverified" | "ok" | "mismatch" | "unreadable" = "unverified"

export function verifyPin(o: CheckerOptions): void {
  if (o.sha256 === null) { pinState = "ok"; return }
  try {
    const digest = createHash("sha256").update(readFileSync(o.command[0] ?? "")).digest("hex")
    pinState = digest === o.sha256 ? "ok" : "mismatch"
  } catch {
    pinState = "unreadable"
  }
  if (pinState !== "ok") o.log("warn", `checker sha256 pin (${pinState}) — every check will degrade`)
}

export class CheckerInvoker {
  private readonly inflight = new Set<() => void>()
  private disposed = false
  private readonly opts: CheckerOptions

  constructor(opts: CheckerOptions) {
    this.opts = opts
  }

  async check(letter: Letter): Promise<CheckerOutcome> {
    if (this.disposed) return { kind: "error", reason: "checker invoker disposed" }
    if (this.inflight.size >= this.opts.maxConcurrentSpawns) return { kind: "error", reason: "spawn budget exceeded (local degrade)" }
    if (pinState === "mismatch" || pinState === "unreadable") return { kind: "error", reason: `checker sha256 pin ${pinState}` }
    return this.runOnce(letter)
  }

  dispose(): void {
    this.disposed = true
    for (const cancel of this.inflight) cancel()
  }

  private runOnce(letter: Letter): Promise<CheckerOutcome> {
    const { command, checkTimeoutMs, killGraceMs, log } = this.opts
    return new Promise<CheckerOutcome>((resolve) => {
      const bin = command[0] ?? ""
      const child = spawn(bin, command.slice(1), {
        env: {},             // I1: empty environment — no PATH, no variables
        stdio: ["pipe", "pipe", "pipe"],
      })

      const output = Buffer.allocUnsafe(MAX_VERDICT_BYTES)
      const stderr = Buffer.allocUnsafe(MAX_PRECHECK_FAILURE_BYTES)
      let retainedBytes = 0
      let stderrBytes = 0
      let stderrOverflow = false
      let settled = false
      let anomaly: CheckerError | undefined
      let deadlineTimer: ReturnType<typeof setTimeout> | undefined
      let killTimer: ReturnType<typeof setTimeout> | undefined
      const done = (o: CheckerOutcome) => {
        if (settled) return
        settled = true
        if (deadlineTimer !== undefined) clearTimeout(deadlineTimer)
        if (killTimer !== undefined) clearTimeout(killTimer)
        this.inflight.delete(cancel)
        resolve(o)
      }
      const terminate = (reason: string) => {
        if (settled || anomaly !== undefined) return
        const failure: CheckerError = { kind: "error", reason }
        anomaly = failure
        // Descendants can outlive the checker and retain its pipe writers.
        // For a failed check, stop reading and track only the direct child.
        child.stdin.destroy()
        child.stdout.destroy()
        child.stderr.destroy()
        if (child.exitCode !== null || child.signalCode !== null) { done(failure); return }
        killTimer = setTimeout(() => {
          child.kill("SIGKILL")
          child.unref()
          done(failure)
        }, killGraceMs)
        child.kill("SIGTERM")
      }

      const cancel = () => terminate("checker check cancelled")
      this.inflight.add(cancel)
      deadlineTimer = setTimeout(() => { terminate("checker timed out") }, checkTimeoutMs)

      child.stdout?.on("data", (chunk: Buffer) => {
        if (anomaly !== undefined) return
        const available = MAX_VERDICT_BYTES - retainedBytes
        if (chunk.length <= available) {
          chunk.copy(output, retainedBytes)
          retainedBytes += chunk.length
          return
        }
        if (available > 0) {
          chunk.copy(output, retainedBytes, 0, available)
          retainedBytes += available
        }
        terminate("verdict exceeds the 64 KiB output bound")
      })

      child.on("error", (err) => {
        if (anomaly !== undefined) {
          log("debug", `checker termination error: ${err.message}`)
          return
        }
        done({ kind: "error", reason: `spawn failure: ${err.message}` })
      })
      child.stdin?.on("error", () => { /* EPIPE on early exit — close handler decides */ })
      child.stderr.on("data", (chunk: Buffer) => {
        const copied = chunk.copy(stderr, stderrBytes, 0, Math.min(chunk.length, stderr.length - stderrBytes))
        stderrBytes += copied
        stderrOverflow ||= copied < chunk.length
      })

      child.stdin?.end(JSON.stringify(letter))

      child.on("exit", () => { if (anomaly !== undefined) done(anomaly) })
      child.on("close", (code) => {
        if (settled || anomaly !== undefined) return
        const diagnostics = stderr.subarray(0, stderrBytes)
        if (code === 3) {
          const failure = retainedBytes === 0 && !stderrOverflow
            ? parsePrecheckFailure(letter.invocation.id, diagnostics)
            : undefined
          done(failure !== undefined
            ? { kind: "precheck-failure", failure }
            : { kind: "error", reason: "invalid checker precheck failure (exit 3)" })
          return
        }
        if (stderrBytes > 0) {
          let diagnostic: string
          try {
            // Replacement decoding can expand the retained 8 KiB beyond the
            // 16 KiB rendered-log bound. Omit invalid UTF-8 instead.
            diagnostic = new TextDecoder("utf-8", { fatal: true }).decode(diagnostics).trim()
          } catch {
            diagnostic = "[invalid UTF-8 diagnostic omitted]"
          }
          log("debug", `checker: ${diagnostic}${stderrOverflow ? " … [truncated]" : ""}`)
        }
        if (code !== 0) { done({ kind: "error", reason: `checker exit ${code ?? "signal"}` }); return }
        if (retainedBytes === 0) { done({ kind: "error", reason: "checker produced no verdict" }); return }
        let out: string
        try {
          out = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(output.subarray(0, retainedBytes))
        } catch (error) {
          if (!(error instanceof TypeError)) throw error
          done({ kind: "error", reason: "checker produced invalid UTF-8" })
          return
        }
        // One parser, one response version (12 §12.6, ADR-0026): exact v3 only.
        // No fallback, no v1 read — every anomaly is a checker defect.
        const parsed = parseV3Envelope(letter, out)
        done(parsed.ok ? { kind: "verdict", verdict: parsed.value } : { kind: "error", reason: parsed.reason })
      })
    })
  }
}

/** Reject-budget per ruleId per session (ADR-0010 / 04 §4.2): on exhaustion the hook
 * stops answering — the ask flows to the human; never auto-allowed. */
export class RejectBudgets {
  private readonly maxRejections: number
  private readonly windowMs: number
  private spend = new Map<string, { count: number; until: number }>()

  constructor(maxRejections: number, windowMs: number) {
    this.maxRejections = maxRejections
    this.windowMs = windowMs
  }

  /** Returns false when the rule is exhausted for this session. */
  trySpend(sessionID: string, ruleId: string, now = Date.now()): boolean {
    if (this.maxRejections <= 0) return false
    const key = `${sessionID}\u0000${ruleId}`
    const cur = this.spend.get(key)
    if (cur === undefined || cur.until <= now) {
      this.spend.set(key, { count: 1, until: now + this.windowMs })
      return true
    }
    cur.count++
    if (cur.count > this.maxRejections) {
      cur.until = now + this.windowMs
      return false
    }
    return true
  }
}
