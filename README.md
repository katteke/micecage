# micecage

Agents use secrets without ever reading them.

micecage runs as its own account and keeps every secret sealed under a key
that only the owner's passphrase opens. An agent (or any program) asks it
over a Unix socket; the kernel says which account is asking. micecage then
makes the web request with the secret in it, gives the current one-time code,
or writes a password into a pipe for a program the secret's policy allows,
and writes each use into a log. There is no command that prints a secret.

Status: phase 1, reviewed across four rounds (2026-11-13 through 9d7a768);
each finding has a regression test in `review_test.go`, `review2_test.go`,
`review3_test.go` and `review4_test.go` (docs/threat-model.md).
Licence: AGPL-3.0-only (LICENSE). Linux only (SO_PEERCRED, prctl).

## What it does

- **Sealed at rest.** A random master key, wrapped with AES-256-GCM by a key
  derived from the owner's passphrase with Argon2id (64 MiB, 3 passes; a
  keyring asking for less is refused). Each secret is one sealed record:
  value, one-time code seed, note and its **policy**, all inside the
  encryption. A record's file name is a hash of its name, and the name is
  also inside the encryption and in the additional data, so a file swapped
  or copied is refused. A sealed manifest names every record file by its
  SHA-256 with a counter, so an older copy of a record or of the manifest is
  refused.
- **Opened by a person, for a while.** `micecage unlock` (the owner's
  account, the passphrase) keeps the data key in the broker's memory for 8
  hours by default and 24 at most; then it is wiped. All the broker's memory
  is locked against swap (it does not start otherwise) and the process is
  non-dumpable. Every change (add, policy, remove, import, log rotation)
  needs the passphrase again, each time: an agent sharing the owner's
  account can use what a policy allows, never change it. After three wrong
  passphrases in a row each try waits, from a second doubling to 30
  seconds, across restarts; each wrong one is a log line and a journal
  entry (`MICECAGE_EVENT=wrong-passphrase`).
- **Locked by the owner, always.** `micecage lock` and `status` never wait
  behind other requests, the CLI tries them again for 5 seconds under a
  flood of connections, and root or systemd lock without the socket:
  `systemctl kill --kill-whom=main -s USR1 micecage` locks it and wipes the
  key.
- **Callers named by the kernel.** SO_PEERCRED gives the calling uid; a
  request with any field the protocol does not know (a "via", an "asked_by")
  is refused. A secret's policy lists the accounts that may use it and how.
  The other way too: the CLI sends nothing to a socket that micecage's own
  account does not answer (`--broker-user`, default `micecage`), so a
  look-alike at `MICECAGE_SOCKET` never gets a passphrase.
- **One caller cannot stop it for the others.** No lock is held across a web
  request or a pipe write; a connection has 3 seconds to send its request,
  and past 128 open ones the oldest still sending, of the account with the
  most, is dropped (keeping up to 8 owner slots); 8 requests in progress per
  account, 64 in all (the owner's lock and status never count); 4 web
  requests at once, 3 per account; an answer is
  written base64-encoded as it goes, never built whole; one descriptor per
  request; every field capped; Go's collector kept below the unit's
  MemoryMax. Refusals: one log line per distinct operation, name, use and
  reason per account in 30 seconds, 32 at most, the rest counted in a line
  the timer writes.
- **Uses, never reveals:**
  - `http`: micecage makes the request, https only, to the policy's hosts,
    paths and methods, with the secret (8 to 4096 bytes) as a bearer token,
    basic sign-in, a named header or a query parameter. A host matches
    itself only (`*.example.com` matches the names under example.com); a
    host is plain ASCII (international names in their `xn--` form); a path
    prefix matches at a segment boundary, and a path hiding a `..` (`%2e`,
    `%252e`, `..;`, `..%3B`, also once decoded) or holding a `;` is
    refused. The caller sets only Accept, Accept-Language, Content-Type,
    User-Agent, the If-* conditions and the headers the policy names
    (`--headers`), never one that changes the encoding, range, method or
    address, nor `?_method=`, semicolon query separators or malformed
    `%`-escapes; a policy can pin the Content-Type every body
    goes with (`--content-type application/json`), so a server that reads
    a method from a form body never gets one. micecage uses no proxy and
    no CA bundle from the environment, asks for an unencoded answer and
    refuses one with any other Content-Encoding on any line, and answers
    redirects without following them. The answer comes back with every
    form of the secret it knows (plain, %-escaped, JSON-escaped, hex,
    base64, also inside a longer base64 text such as `Bearer ` and the
    token, and base64 split into lines) replaced by a marker, scrubbed
    before a long answer is cut. **An allowed endpoint that echoes its
    request in another form is a reveal**: allow only endpoints that do
    not.
  - `code`: the current RFC 6238 code (SHA-1/256/512, 6 to 8 digits), never
    the seed.
  - `fill` and `sudo`: the value written into the write end of a pipe the
    caller hands over (never a file: the descriptor must be a FIFO), for a
    field (`fill`) or a command (`sudo`) the policy names. **These are
    reveals to whatever reads that pipe**: the caller starts the program, so
    micecage cannot prove which one reads it, and the command a sudo policy
    names is the caller's claim. **sudo means root for every caller its
    policy names.** Off unless a policy says so.
- **A use log** the caller's account cannot write: one JSON line per unlock,
  change and use, allowed or refused, never a value, each line carrying the
  SHA-256 of the one before. A changed, cut or deleted log stops every use
  until the owner looks (`micecage log`, then `micecage log --rotate`,
  which keeps the old log); while the broker runs it checks the log against
  the head it holds before each use. Across a restart the journal holds it:
  micecage anchors the log's head and the store's counter there (out of
  its account's reach) and reads its own last anchor at start; a store or
  log behind it, as if put back while micecage was stopped, is refused
  until the owner takes it as it is with the passphrase
  (`micecage unlock --accept-rollback`).
- **Import from lmice's vault**, on the device that holds its key: each
  secret is decrypted by the system's root-owned `age` into memory, checked
  (a secret whose file holds another one's name is refused; one written
  before lmice bound its sites into the encryption only with
  `--trust-unbound`), and sent to the broker **with no uses**: lmice keeps
  uses in a plain `.toml` anything in its account can edit, so the owner
  sets each policy after (`micecage policy`). The sealed sites come in as
  the hosts to start from. Nothing is written in plain; lmice's vault is
  left as it is.

## Commands

    micecage serve --store DIR --owner USER [--socket PATH] [--max-unlock 24h]
    micecage init --store DIR [--generate]
    micecage unlock [--for 8h] [--accept-rollback] | lock | status | health | list
    micecage add NAME --callers USER --uses http --hosts api.example.com [--paths /v1/] [--headers X-Api-Version] [--content-type application/json] [--auth bearer] -y
    micecage policy NAME [policy flags] -y
    micecage remove NAME -y
    micecage http NAME METHOD URL [-H 'Name: value'] [--data TEXT|@FILE|@-]
    micecage code NAME
    micecage fill NAME --field password -- PROGRAM ARGS...
    micecage sudo NAME -- lmice ARGS...
    micecage log [--tail N] [--rotate]
    micecage import lmice --vault katteke -n

`-o json` everywhere (errors as `{"error":{"code","message","hint"}}`), `-n`
shows a change's plan, `-y` approves it; without either and without a
terminal a change exits 3. Exit codes: 0 done, 1 failed or refused, 2 usage,
3 needs approval, 4 found something (health, a broken log). The passphrase is
asked on the terminal (`/dev/tty`, no echo, put back on Ctrl-C) or read from
`--passphrase-fd N`. `--broker-user NAME` names the account micecage runs
as when it is not `micecage` (a test broker under your own account).

On the socket (one JSON line each way) an http answer's body travels as
`body_base64`; `micecage http` gives it as `body` when it is UTF-8 text,
as `body_base64` when not, and writes the bytes as they came without `-o
json`.

## The journal

Run by systemd, micecage writes to the journal with its native protocol,
so a reader such as lmice's Attention matches fields, not text:
`journalctl -u micecage MICECAGE_EVENT=rollback -o json`. Every entry has
`MESSAGE`, `PRIORITY`, `SYSLOG_IDENTIFIER=micecage`, `MICECAGE_EVENT` and
`MICECAGE_STORE`; journald adds `_SYSTEMD_UNIT`, `_UID` and `_PID`, which
no process can set. The events:

| `MICECAGE_EVENT` | `PRIORITY` | Fields | When |
|---|---|---|---|
| `rollback` | 2 | `MICECAGE_PROBLEM` | at start: the store or log is older than its last anchor; nothing is served until `unlock --accept-rollback` |
| `anchor-unchecked` | 3 | `MICECAGE_PROBLEM` | at start: no anchor to check against (the journal emptied or unreadable) though the store was used |
| `problem` | 3 | | accept errors, the failures file |
| `wrong-passphrase` | 4 | `MICECAGE_CALLER_UID`, `MICECAGE_CALLER_USER`, `MICECAGE_CALLER_PID`, `MICECAGE_OP`, `MICECAGE_IN_A_ROW`, `MICECAGE_NEXT_TRY_SECONDS` | each wrong passphrase |
| `rollback-accepted` | 4 | `MICECAGE_CALLER_UID` | the owner took a store or log as it is |
| `anchor` | 6 | `MICECAGE_LOG_SEQ`, `MICECAGE_LOG_HEAD`, `MICECAGE_STORE_COUNTER`, `MICECAGE_REASON` | each counter, log rotation, the log's head at most once a second, start, stop, once a day |
| `started` | 6 | the three above as found, `MICECAGE_ANCHOR` | each start |
| `unlocked` | 6 | `MICECAGE_CALLER_UID`, `MICECAGE_UNTIL` | each unlock |
| `locked` | 6 | `MICECAGE_BY` (the owner, a signal) | each lock |
| `stopped` | 6 | | each stop |

The unit turns journald's rate limit off for micecage
(LogRateLimitIntervalSec=0), and its account reads the system journal as a
member of systemd-journal (deploy/micecage.sysusers). Run by hand, the
same lines go to stderr.

## Building

    CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o micecage .
    go test ./...

One dependency: `golang.org/x/crypto` v0.58.0, for Argon2id only (Go's
standard library has no memory-hard password hash); the same version
lmidentityd already uses. The `age` program (root-owned, in /usr/bin,
/usr/local/bin or /bin) is needed only for importing from lmice.

## More

- [docs/threat-model.md](docs/threat-model.md): what it protects against, and what not.
- [docs/phase-2.md](docs/phase-2.md): its own account, the GUI unlock, the lmice bridge.
- [SKILL.md](SKILL.md): how an agent uses it.

## Review

Phase 1 is reviewed by two independent reads (lmice's ADR 0107: "at least two
independent sessions per phase, given the code and this record, not the
authors' summary") before anything uses it. The first two reads were on
2026-11-13; their findings and fixes are in docs/threat-model.md, "The
reviews of 2026-11-13". Two more read those fixes the same day ("The
re-reviews of 2026-11-13"). This round's fixes get the same kind of read
before a real secret goes in. The questions are in docs/threat-model.md,
"For the reviewers".
