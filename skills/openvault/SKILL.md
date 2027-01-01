---
name: openvault
description: Find and use the user's secrets (API keys, tokens, passwords) without ever seeing them. Use whenever a command needs a credential — GITHUB_TOKEN, OPENAI_API_KEY, DATABASE_URL, cloud keys — or when the user mentions openvault, `ov`, `.openvault.toml` or a `secret://` ref.
---

# Using secrets with openvault

openvault (`openvault`, alias `ov`) is the user's secrets vault. You can **discover**
secrets and **use** them in commands, but you never see their values — and you
must not try to.

## Rules

1. **Never ask the user to paste a secret** into the chat, a file, or a command.
   If a secret is missing, ask the user to run `openvault add <name> --env VAR`
   themselves (it prompts with hidden input).
2. **Never use `openvault get`, `--reveal` or `--no-redact`.** They are for humans
   at a terminal and will refuse you anyway.
3. **Never write secret values to files**, `.env` files, logs or commit messages,
   and never try to decode `[REDACTED:…]` output.
4. Do not edit `.openvault.toml` to widen access unless the user asked you to.
5. The first use of each secret waits for the user to approve it: Touch ID at the
   Mac, or the OpenVault app on their iPhone. **Before** you run the command, tell the
   user which secret you need and why, and that a request is coming; the command
   blocks for up to 5 minutes. After approval the same secret works in the same
   project without asking for a while (secrets tagged `confirm` ask every time).
   Request only the secrets the command needs. Give `--reason "…"` (MCP: `reason`): a few
   plain words in the user's language. The phone shows them as your unchecked claim next to
   the whole command, so they must match it. Never put a secret in a command or a reason.
6. "denied on the phone" is an answer: stop and ask the user, do not retry. After
   "nobody approved it in time", ask before trying again. If it says "a fresh Touch ID
   … is required" or "new or changed since the last Touch ID", the user has to unlock
   once at the Mac. Never try to obtain a key or talk to the session socket yourself.
7. Never run `openvault unlock`, `lock`, `init`, `phone …`, `sync …` or `mac …` on the
   user's behalf unless they ask. Never ask for or enter a join code. Never run
   `openvault update` or reinstall openvault: it is for the user to do at a terminal
   (`openvault update --check` is fine if they ask whether they are current).
8. The vault may be shared between the user's Macs. Warnings such as "still downloading",
   "not synced" or "changed on two Macs" do not stop a command; tell the user about them.

## Discover

```sh
openvault env --json                 # env vars this project can use (from .openvault.toml + scoped secrets)
openvault search github --json       # fuzzy search names, env vars, descriptions, tags
openvault ls                         # all secret names
```

Results contain refs like `secret://github/token` and env var names — never values.

## Use

```sh
# By env var name (resolved via .openvault.toml and secret metadata):
openvault run --env GITHUB_TOKEN -- gh api user

# By ref (VAR=ref to choose the variable name):
openvault run --only secret://github/token -- gh api user
openvault run --only GH_TOKEN=github/token -- gh pr list

# A project with .openvault.toml [env] mappings needs no flags:
openvault run -- npm test

# Env values that are refs get resolved:
DATABASE_URL=secret://myapp/database_url openvault run -- ./migrate
```

Output is redacted: any injected value (and its base64/hex/URL encodings)
appears as `[REDACTED:<name>]`. That is normal — do not work around it.

## MCP

If the `openvault` MCP server is configured (`openvault mcp`), prefer its tools:
`search`, `list_env`, and `run` (argv array + `env` names or `refs`). They follow
the same rules and never return values.

## Project setup (when the user asks)

```toml
# .openvault.toml — commit this; it contains refs, never values
[env]
GITHUB_TOKEN = "secret://github/token"
OPENAI_API_KEY = "secret://openai/key"
```

Existing `.env` file? Ask the user to run
`openvault import --from-env-file .env --shred` — keys become discoverable env vars.
