import assert from "node:assert/strict"
import { test, type TestContext } from "node:test"
import { mockCommand, precheckFailureBody, verdictBody } from "./helpers/checker-fixture.ts"
import { askEvent, setupPermissionHook } from "./helpers/permission-fixture.ts"

const message = "Check search-scope failed (exit 1):\nSelect a file or subdirectory."
const rejection = { requestID: "request-call", sessionID: "test-session", decision: "reject" }

async function checkPermission(t: TestContext, behavior: Record<string, unknown>, options: Record<string, unknown> = {}) {
  const hook = await setupPermissionHook({
    checker: { command: mockCommand({ exit: 3, stdout: "", ...behavior }) },
    onCheckerError: "ask", ...options,
  }, [askEvent("git status")])
  t.after(hook.dispose)
  await hook.completed
  return hook.replies
}

for (const reason of ["spawn-failed", "timeout", "nonzero-exit", "signal-exit", "io-error", "cleanup-failed"]) {
  test(`permission.asked: exit-3 ${reason} rejects with the attributed message under onCheckerError ask`, async (t) => {
    const replies = await checkPermission(t, { stderr: precheckFailureBody({ reason, message }) })

    assert.deepEqual(replies, [{ ...rejection, message }])
  })
}

test("permission.asked: accepts 512 Unicode scalars and exactly 8192 UTF-8 bytes on stderr", async (t) => {
  const message = "🦊".repeat(512)
  const body = precheckFailureBody({ message, checkId: "c".repeat(64) })
  const stderr = body.padEnd(body.length + 8192 - Buffer.byteLength(body))
  assert.equal(Buffer.byteLength(stderr), 8192)

  const replies = await checkPermission(t, { stderr })

  assert.deepEqual(replies, [{ ...rejection, message }])
})

const invalidUtf8 = Buffer.concat([Buffer.from(precheckFailureBody().slice(0, -2)), Buffer.from([0xff, 0x22, 0x7d])])
const valid = precheckFailureBody()
const malformed: [string, Record<string, unknown>][] = [
  ["wrong protocol", { stderr: precheckFailureBody({ protocol: "shell-warden.verdict.v3" }) }],
  ["wrong invocation echo", { stderr: precheckFailureBody({ invocationId: "other:call" }) }],
  ["unknown field", { stderr: precheckFailureBody({ ruleId: "not-a-policy-result" }) }],
  ["missing message", { stderr: precheckFailureBody({ message: undefined }) }],
  ["empty message", { stderr: precheckFailureBody({ message: "" }) }],
  ["unknown reason", { stderr: precheckFailureBody({ reason: "deny" }) }],
  ["invalid check ID", { stderr: precheckFailureBody({ checkId: ".search" }) }],
  ["overlong check ID", { stderr: precheckFailureBody({ checkId: "c".repeat(65) }) }],
  ["trailing newline in check ID", { stderr: precheckFailureBody({ checkId: "search\n" }) }],
  ["invalid UTF-8", { stderrBase64: invalidUtf8.toString("base64") }],
  ["escaped lone surrogate", { stderr: precheckFailureBody({ message: "\ud800" }) }],
  ["513 Unicode scalars", { stderr: precheckFailureBody({ message: "🦊".repeat(513) }) }],
  ["8193 stderr bytes", { stderr: valid.padEnd(8193) }],
  ["two JSON values", { stderr: `${valid}\n${valid}` }],
  ["nonempty stdout", { stderr: valid, stdout: " " }],
  ["missing stderr", {}],
]

for (const [condition, behavior] of malformed) {
  test(`permission.asked: exit 3 with ${condition} falls back to native ask`, async (t) => {
    const replies = await checkPermission(t, behavior)

    assert.deepEqual(replies, [])
  })
}

for (const length of [256, 257]) {
  test(`permission.asked: echoed invocation ID of ${length} Unicode scalars ${length === 256 ? "rejects with attribution" : "degrades"}`, async (t) => {
    const messageID = "🦊".repeat(length - 5) // ":call" adds five scalars
    const stderr = precheckFailureBody({ invocationId: `${messageID}:call`, message })
    const hook = await setupPermissionHook({
      checker: { command: mockCommand({ exit: 3, stdout: "", stderr }) }, onCheckerError: "ask",
    }, [askEvent("git status", "call", messageID)])
    t.after(hook.dispose)

    await hook.completed

    assert.deepEqual(hook.replies, length === 256 ? [{ ...rejection, message }] : [])
  })
}

test("permission.asked: malformed exit 3 uses onCheckerError deny without exposing raw output", async (t) => {
  const log = t.mock.method(console, "error", () => {})

  const replies = await checkPermission(t, {
    stderr: precheckFailureBody({ message: "stderr-private-marker" }),
    stdout: "stdout-private-marker",
  }, { onCheckerError: "deny", logLevel: "debug" })

  assert.deepEqual(replies, [rejection])
  const diagnostics = log.mock.calls.map(({ arguments: args }) => args.join(" ")).join("\n")
  assert.match(diagnostics, /degrade .*exit 3/)
  assert.doesNotMatch(diagnostics, /stderr-private-marker|stdout-private-marker/)
})

test("permission.asked: bounded non-precheck diagnostics remain in debug logs only", async (t) => {
  const log = t.mock.method(console, "error", () => {})

  const replies = await checkPermission(t, {
    exit: 2, stderr: "config-invalid".padEnd(8192, "x") + "discarded-stderr-tail",
  }, { onCheckerError: "deny", logLevel: "debug" })

  assert.deepEqual(replies, [rejection])
  const diagnostic = log.mock.calls.map(({ arguments: args }) => args.join(" ")).find((line) => line.startsWith("checker: "))
  assert.equal(diagnostic, `checker: ${"config-invalid".padEnd(8192, "x")} … [truncated]`)
})

test("permission.asked: invalid UTF-8 stderr cannot exceed the rendered diagnostic byte bound", async (t) => {
  const log = t.mock.method(console, "error", () => {})

  const replies = await checkPermission(t, {
    exit: 2, stderrBase64: Buffer.alloc(8192, 0xff).toString("base64"),
  }, { onCheckerError: "deny", logLevel: "debug" })

  assert.deepEqual(replies, [rejection])
  const diagnostic = log.mock.calls.map(({ arguments: args }) => args.join(" ")).find((line) => line.startsWith("checker: "))
  assert.ok(diagnostic, "checker diagnostic must remain available to debug logging")
  const bytes = Buffer.byteLength(diagnostic)
  assert.ok(bytes <= 16 * 1024, `rendered diagnostic is ${bytes} bytes, above 16 KiB`)
})

test("permission.asked: precheck rejections do not spend the rule budget or stop at exhaustion", async (t) => {
  const log = t.mock.method(console, "error", () => {})
  const ruleDeny = (call: string) => verdictBody({
    invocationId: `msg:${call}`, verdict: "deny", message: "Denied by policy.",
  }, { verdict: "deny", ruleId: "search-scope", facts: undefined })
  const failure = (call: string) => ({
    exit: 3, stdout: "", stderr: precheckFailureBody({ invocationId: `msg:${call}`, message }),
  })
  const byCommand = {
    "git precheck-first": failure("precheck-first"),
    "git policy-first": { stdout: ruleDeny("policy-first") },
    "git policy-exhausted": { stdout: ruleDeny("policy-exhausted") },
    "git precheck-last": failure("precheck-last"),
  }
  const hook = await setupPermissionHook({
    checker: { command: mockCommand({ byCommand }) },
    rejectBudget: { maxRejections: 1 }, onCheckerError: "ask", logLevel: "debug",
  }, Object.keys(byCommand).map((raw) => askEvent(raw, raw.slice(4))))
  t.after(hook.dispose)

  await hook.completed

  assert.deepEqual(hook.replies, [
    { ...rejection, requestID: "request-precheck-first", message },
    { ...rejection, requestID: "request-policy-first", message: "Denied by policy." },
    { ...rejection, requestID: "request-precheck-last", message },
  ])
  const diagnostics = log.mock.calls.map(({ arguments: args }) => args.join(" ")).join("\n")
  assert.match(diagnostics, /reject budget exhausted for search-scope/)
  assert.doesNotMatch(diagnostics, /Select a file or subdirectory|shell-warden\.precheck-failure/)
})

test("permission.asked: a precheck failure is not reused by the authorization cache", async (t) => {
  const hook = await setupPermissionHook({
    checker: { command: mockCommand({ exit: 3, stdout: "", stderr: precheckFailureBody({ message }) }) },
    onCheckerError: "ask", cache: { enabled: true, ttlMs: 60_000 },
  }, [askEvent("git status"), askEvent("git status", "second-call")])
  t.after(hook.dispose)

  await hook.completed

  // The repeated command carries a new invocation ID, so the reused wire echo is invalid.
  assert.deepEqual(hook.replies, [{ ...rejection, message }])
})

test("permission.asked: disposal cancels an outstanding check without a late reply or new work", { timeout: 2_000 }, async (t) => {
  let markDelivered!: () => void
  const delivered = new Promise<void>((resolve) => { markDelivered = resolve })
  let continued = false
  const event = askEvent("git status")
  function* events() {
    yield { ...event, get data() { markDelivered(); return event.data } }
    continued = true
    yield askEvent("git status", "late")
  }
  const hook = await setupPermissionHook({
    checker: { command: mockCommand({ hold: true, ignoreSigterm: true, stdout: "" }) },
    onCheckerError: "deny", budgets: { checkTimeoutMs: 10_000, killGraceMs: 50 },
  }, events())
  t.after(hook.dispose)
  await delivered

  hook.dispose()
  await hook.completed

  assert.deepEqual(hook.replies, [])
  assert.equal(continued, false, "disposed hook must not take another ask")
})

test("permission.asked: timeout settles even when a descendant keeps the exited checker's pipes open", { timeout: 2_000 }, async (t) => {
  const hook = await setupPermissionHook({
    checker: { command: mockCommand({ stdout: verdictBody(), holdPipesMs: 4_000 }) },
    onCheckerError: "deny", budgets: { checkTimeoutMs: 1_000, killGraceMs: 50 },
  }, [askEvent("git status")])
  t.after(hook.dispose)

  await hook.completed

  assert.deepEqual(hook.replies, [rejection])
})
