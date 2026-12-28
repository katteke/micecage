---
name: micecage
description: Use a secret (an API token, a login's one-time code, a sudo password) without reading it, through micecage. Use when a task needs a credential that micecage holds; never ask the person for a password or token.
---

# Using secrets through micecage

micecage holds the secrets; you use them, you never see them. There is no
command that prints a secret, and asking the person to paste one is wrong.

- See what you may use: `micecage list -o json` (names, uses, hosts; never
  values).
- A web request with a token: `micecage http NAME GET https://host/path -o json`
  (`--data @file` for a body, `-H 'Name: value'` for a header). Only the hosts,
  paths and methods the secret's policy lists work, and only the headers
  Accept, Accept-Language, Content-Type, User-Agent, If-* and those the
  policy names; the answer comes back with the secret replaced by
  `[micecage:NAME]`. Never point it at an endpoint that echoes the request.
- A one-time code: `micecage code NAME`.
- A program that reads a password on its stdin: `micecage fill NAME --field
  password -- PROGRAM ARGS`; root through sudo: `micecage sudo NAME -- lmice
  ARGS`. Only where the policy allows it (sudo there means root for you).
- Exit codes: 0 done, 1 refused or failed (read the message: it says why and
  what the owner would change), 2 a wrong command, 3 needs approval. A
  "busy" refusal (four web requests under way, three of them yours) passes:
  try again in a moment.
- Locked: the owner unlocks it (`micecage unlock`); you never do, and you
  never change a policy or add a secret. Say what you need and why.
- Every use is logged with your account, allowed or refused.
