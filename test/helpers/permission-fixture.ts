import assert from "node:assert/strict"
import plugin from "../../src/index.ts"

export interface PermissionReply {
  requestID: string
  sessionID: string
  decision: string
  message?: string
}

export function askEvent(raw: string, call = "call", messageID = "msg") {
  return {
    type: "permission.asked", location: { directory: "/repo" },
    data: {
      id: `request-${call}`, sessionID: "test-session", action: "shell", resources: [raw],
      source: { type: "tool", messageID, id: call },
    },
  }
}

export async function setupPermissionHook(
  options: Record<string, unknown>,
  events: Iterable<ReturnType<typeof askEvent>>,
) {
  const replies: PermissionReply[] = []
  let markCompleted!: () => void
  const completed = new Promise<void>((resolve) => { markCompleted = resolve })
  const ctx = {
    options: { cache: { enabled: false }, logLevel: "error", ...options },
    location: { directory: "/repo" },
    event: {
      subscribe: () => (async function* () {
        try {
          yield* events
        } finally {
          markCompleted()
        }
      })(),
    },
    permission: { reply: async (reply: PermissionReply) => { replies.push(reply) } },
  }
  const definition = plugin as unknown as { setup(ctx: unknown): Promise<(() => void) | undefined> }
  const dispose = await definition.setup(ctx)
  assert.ok(dispose, "hook setup must succeed")
  return { replies, completed, dispose }
}
