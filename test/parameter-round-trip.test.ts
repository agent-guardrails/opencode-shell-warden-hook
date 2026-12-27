// Integration surface: permission.asked -> real Rust checker -> v3 validation
// -> actual hook reply/silence. The harness never executes the shell letters.
import test, { type TestContext } from "node:test"
import assert from "node:assert/strict"
import { mkdtempSync, rmdirSync, unlinkSync, writeFileSync } from "node:fs"
import { isAbsolute, join } from "node:path"
import { askEvent, setupPermissionHook } from "./helpers/permission-fixture.ts"

const binary = process.env.SHELL_WARDEN_TEST_BINARY
const skip = binary === undefined ? "set SHELL_WARDEN_TEST_BINARY to the paired checker" : false

function configPathFor(t: TestContext, config: object): string {
  const { TMPDIR } = process.env
  assert.ok(TMPDIR && isAbsolute(TMPDIR), "set TMPDIR to an existing absolute temporary directory")
  const directory = mkdtempSync(join(TMPDIR, "shell-warden-hook-"))
  const path = join(directory, "policy.json")
  t.after(() => {
    try { unlinkSync(path) } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error
    }
    rmdirSync(directory)
  })
  writeFileSync(path, JSON.stringify({
    version: 4, defaults: { action: "ask", redirectPolicy: "none" },
    redirectPolicies: { none: { redirects: { none: true }, paths: { none: true } } },
    ...config,
  }))
  return path
}

test("parameter permissions complete a real-checker hook round trip", {
  skip, timeout: 20_000,
}, async (t) => {
  assert.ok(binary && isAbsolute(binary))
  const allow = {
    id: "allow", action: "allow", expansions: { arguments: ["HOME"] },
    match: {
      arguments: { prefix: [], remainder: { each: { any: true } } },
      options: { none: true }, environment: { none: true },
      paths: { all: [{ coordinate: { argument: { index: 0, remainder: true } }, any: true }] },
      facts: { none: true }, nestedParts: { none: true },
    },
  }
  const profile = (name: string, restrictive: boolean) => ({
    id: name, executables: [name], options: {}, analyzer: "generic-v1",
    pathSources: [{ argument: { index: 0, remainder: true } }],
    // This peer fails parameter coverage, but must not veto a qualified allow.
    rules: [{ ...allow, id: "no-grant", expansions: { arguments: [] } }, allow, ...(restrictive ? [{
      id: "secret", action: "deny", message: "Restricted path.",
      match: { paths: { any: [{ coordinate: { argument: { index: 0, remainder: true } }, within: "/secret" }] } },
    }] : [])],
  })
  // https://github.com/agent-guardrails/opencode-shell-warden-hook/issues/34
  const optionProfile = (name: string, granted: boolean, restrictive: boolean) => ({
    id: name, executables: [name], analyzer: "generic-v1",
    options: { config: { aliases: ["--config", "-c"], arity: 1, inline: true } },
    rules: [{
      id: "allow-option", action: "allow",
      expansions: granted ? { optionValues: ["HOME"] } : { arguments: ["HOME"] },
      match: {
        arguments: { exact: ["list"] },
        options: { allowed: [{
          option: "config", required: true, repeatable: false, values: { each: { any: true } },
        }] },
        environment: { none: true }, paths: { none: true },
        facts: { none: true }, nestedParts: { none: true },
      },
    }, ...(restrictive ? [{
      id: "secret-option", action: "deny", message: "Restricted option.",
      match: { options: { values: { config: { oneOf: ["/secret"] } } } },
    }] : [])],
  })
  const configPath = configPathFor(t, {
    profiles: [
      profile("ls", false), profile("cat", true),
      optionProfile("example-tool", true, false),
      optionProfile("ungranted-tool", false, false),
      optionProfile("restricted-tool", true, true),
    ],
  })
  const commands = [
    'ls -- "$HOME"', 'ls "$HOME"', 'cat -- "$HOME"', "cat -- /public", "cat -- /secret",
    'example-tool -c "$HOME/config" list',
    'example-tool --config="${HOME}/config" list',
    "example-tool --config /public list",
    'ungranted-tool --config "$HOME/config" list',
    'example-tool -c "${HOME:-/tmp}/config" list',
    'restricted-tool --config="$HOME/config" list',
    "restricted-tool -c /public list",
    "restricted-tool --config /secret list",
    "ungranted-tool -c /public list",
  ]
  const { replies, completed, dispose } = await setupPermissionHook({
    checker: { command: [binary, "--config", configPath] }, onCheckerError: "deny",
  }, commands.map((raw, i) => askEvent(raw, String(i))))
  t.after(dispose)

  await completed

  assert.deepEqual(replies.map(({ requestID, decision }) => ({ requestID, decision })), [
    { requestID: "request-0", decision: "once" },
    { requestID: "request-3", decision: "once" },
    { requestID: "request-4", decision: "reject" },
    { requestID: "request-5", decision: "once" },
    { requestID: "request-6", decision: "once" },
    { requestID: "request-7", decision: "once" },
    { requestID: "request-11", decision: "once" },
    { requestID: "request-12", decision: "reject" },
    { requestID: "request-13", decision: "once" },
  ])
  assert.equal(replies[2]?.message, "Restricted path.")
  assert.equal(replies[7]?.message, "Restricted option.")
})

test("script checks complete a real-checker hook round trip without running shell letters", {
  skip, timeout: 20_000,
}, async (t) => {
  assert.ok(binary && isAbsolute(binary))
  const configPath = configPathFor(t, {
    preChecks: [{
      id: "fixture-check", timeoutMs: 1000, message: "Use a permitted mode.",
      command: [process.execPath, "-e", `
        const request = JSON.parse(require("node:fs").readFileSync(0, "utf8"))
        const raw = request.letter.commands[0].raw
        if (request.protocol !== "shell-warden.precheck.v1" || request.cwdProvenance !== "caller-supplied") {
          process.stdout.write("Unexpected check request.")
          process.exitCode = 2
        } else if (raw === "fixture-tool primary") {
          process.stdout.write("Choose a narrower mode.")
          process.stderr.write("private-check-stderr")
          process.exitCode = 7
        } else if (raw === "fixture-tool fallback") {
          process.stdout.write(Buffer.from([0xff]))
          process.exitCode = 8
        } else {
          process.stdout.write('{"verdict":"deny","message":"not a decision"}')
        }
      `],
    }],
    profiles: [{
      id: "fixture-tool", executables: ["fixture-tool"], options: {},
      rules: ["primary", "fallback", "pass"].map((mode) => ({
        id: mode, action: "allow",
        match: {
          arguments: { exact: [mode] },
          options: { none: true }, environment: { none: true }, paths: { none: true },
          facts: { none: true }, nestedParts: { none: true },
        },
      })),
    }],
  })
  const hook = await setupPermissionHook({
    checker: { command: [binary, "--config", configPath] }, onCheckerError: "ask",
    budgets: { checkTimeoutMs: 4_000 },
  }, ["primary", "fallback", "pass", "unmatched"].map((mode) => askEvent(`fixture-tool ${mode}`, mode)))
  t.after(hook.dispose)

  await hook.completed

  assert.deepEqual(hook.replies, [
    { requestID: "request-primary", sessionID: "test-session", decision: "reject",
      message: "Check fixture-check failed (exit 7):\nChoose a narrower mode." },
    { requestID: "request-fallback", sessionID: "test-session", decision: "reject",
      message: "Check fixture-check failed (exit 8):\nUse a permitted mode." },
    { requestID: "request-pass", sessionID: "test-session", decision: "once" },
  ])
})
