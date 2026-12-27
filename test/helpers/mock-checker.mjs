// Test-only checker stub — behaves per docs/spec/shell-warden/10-testing.md.
// Usage: node mock-checker.mjs --behavior '<json>'
// Supports raw stdout/stderr, exit status, and lifecycle fixtures. `byCommand`
// selects an override for the first raw command in the incoming letter.

import { spawn } from "node:child_process"

const argIndex = process.argv.indexOf("--behavior")
const def = argIndex === -1 ? {} : JSON.parse(process.argv[argIndex + 1] ?? "{}")
if (def.stdoutOnSigterm !== undefined) {
  process.on("SIGTERM", () => {
    process.stdout.write(def.stdoutOnSigterm, () => process.exit(0))
  })
} else if (def.ignoreSigterm) {
  process.on("SIGTERM", () => {})
}
let buf = ""
process.stdin.setEncoding("utf8")
process.stdin.on("data", (c) => { buf += c })
process.stdin.on("end", () => {
  const raw = JSON.parse(buf).commands[0]?.raw
  const behavior = { ...def, ...def.byCommand?.[raw] }
  const run = () => {
    const stdout = behavior.stdoutBase64 !== undefined
      ? Buffer.from(behavior.stdoutBase64, "base64")
      : behavior.stdoutBytes !== undefined
        ? Buffer.alloc(behavior.stdoutBytes, 0x78)
        : behavior.stdout ?? buf
    process.stdout.write(stdout)
    process.stderr.write(behavior.stderrBase64 !== undefined
      ? Buffer.from(behavior.stderrBase64, "base64")
      : behavior.stderr ?? "")
    if (behavior.holdPipesMs !== undefined) {
      spawn(process.execPath, ["-e", `setTimeout(() => {}, ${behavior.holdPipesMs})`], {
        stdio: ["ignore", "inherit", "inherit"],
      }).unref()
    }
    if (behavior.hold) setInterval(() => {}, 60_000)
    else process.exitCode = behavior.exit ?? 0
  }
  if (behavior.sleepMs) setTimeout(run, behavior.sleepMs)
  else run()
})
