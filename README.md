# opencode-shell-warden-hook

OpenCode V2 hook plugin: forwards shell permission decisions to the shell-warden
checker over the one-shot letter protocol ([ADR-0016](https://github.com/agent-guardrails/docs/blob/main/adr/0016-two-tier-enforcement.md) —
no server, no long-lived process; the checker is spawned fresh on every check).

## Install

```sh
npm install @agent-guardrails/opencode-shell-warden-hook@0.4.0
```

`opencode.jsonc` (options per `docs/spec/shell-warden/04-shim-config.md` v2.0):

```jsonc
{
  "plugins": [
    {
      "package": "@agent-guardrails/opencode-shell-warden-hook",
      "options": {
        "checker": {
          "command": ["/opt/homebrew/bin/shell-warden", "--config", "/Users/me/.config/shell-warden/config.jsonc"]
        },
        "budgets": { "checkTimeoutMs": 2000, "killGraceMs": 250 },
        "onCheckerError": "ask",
        "actions": ["shell"]
      }
    }
  ]
}
```

## How it works

```
OpenCode server ── permission.asked ── shim ── spawn shell-warden (letter in → verdict out)
                                     ◀── allow | ask | deny ── (one JSON verdict, then EOF)
```

- `allow` → the request is confirmed (`once`); `deny` → rejected with the checker's
  prescriptive message; `ask` → the request is left untouched for the native prompt.
- The hook spawns a fresh checker with an empty environment for each uncached
  request (02-letter-verdict §2.1). The checker can run configured restriction-only
  script checks attached to individual allow rules before static comparison.
- The shim never loosens a decision and never synthesizes `allow`: checker defects
  (unexpected exit, timeout, malformed output, schema drift) degrade to `onCheckerError`
  (`ask` or `deny`).
- Hook-owned state: allow-only cache (`cache.ttlMs`) and the reject budget per rule
  per session (`rejectBudget`) — exhaustion hands the ask to the human.

## Active response contract

Keep the native OpenCode shell permission at `ask`; the hook does not replace
native denials.

The hook accepts `shell-warden.verdict.v3` for policy results on exit 0; the
letter remains version 1. Use the paired checker with configuration v4.
The checker owns parameter permissions and three-valued policy evaluation; the
hook only validates and applies its result. Unknown restrictive predicates remain
ask, not an automatic allow or a fabricated deny vote.

A rule's failed script check produces an ordinary `deny` with the same `ruleId`.
The checker supplies the script's bounded explanation through the existing
verdict message. Ordinary rejection budgets and allow caching apply unchanged.
To run checks on every request that reaches the hook, disable its allow cache
or set `cache.ttlMs` to zero. Native allows can bypass the hook. See the
[script check contract](https://github.com/agent-guardrails/docs/blob/a59b793d544773d36332017b6e7e2a16b3f34c06/spec/shell-warden/14-prechecks.md).

Tests: `npm test` and `npm run typecheck`. Set `SHELL_WARDEN_TEST_BINARY` to an
absolute path to the paired checker, and `TMPDIR` to an existing absolute
temporary directory, to also run the real-checker `permission.asked` round trips.
These tests verify reply/silence without executing shell letters.

CI pins the canonical contract and paired checker in the workflow and verifies
the verdict vector mirror against the pinned contract. Full rejected coverage
reasons must appear in the aggregate reasons; neither complete nor parameter
evidence may carry `allow-evidence-not-complete`, including after truncation.

All options, defaults and clamps: `04-shim-config.md` in the spec repo. Unknown keys
are ignored with a warning; only a broken `checker.command` / `sha256` /
`onCheckerError: "allow"` disables the plugin at load — the fail-closed posture
for misconfiguration.
