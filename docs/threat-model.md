# micecage's threat model (phase 1)

Written 2026-11-13 with phase 1, and updated after its two independent
reviews (the section "The reviews of 2026-11-13" below), the two
independent re-reviews of their fixes (339c220; "The re-reviews of
2026-11-13"), the two reviews of f2e4532 ("The reviews of f2e4532"), and
the review of 9d7a768 ("The review of 9d7a768").
"Tested" names the test that holds a line.

## What it is for

Agents (coding agents, scripts, an assistant) use secrets the owner put
there: they make a web request with a token, get a one-time code, or give a
program a password, and never read the value. It answers lmice's audit of
2026-11-11 (lmice docs/research/2026-11-11-password-manager.md), whose
findings are named by number below.

## Who is who

- **The owner**: the account named by `serve --owner`, with the passphrase.
- **The broker's account**: micecage's own system account (phase 2); the
  only one that can enter the store and write the use log.
- **A caller**: any account the socket's group (`micecage-callers`) lets
  connect; its uid comes from the kernel. Today on lmice's main machine the
  agents run as the owner's account; phase 2 of lmice's ADR 0123 moves them
  to `lmagent`.

## What it protects against

| Threat | Holds | How | Tested |
|---|---|---|---|
| A stolen disk, a backup, a copied store (finding 1) | yes | the master key exists only wrapped by Argon2id(passphrase); records and manifest sealed | TestNothingIsWrittenInPlain, TestTheKeyringOpensOnlyWithThePassphrase |
| A store rewritten with weaker or absurd key settings | yes | a keyring asking Argon2id for less than 64 MiB and 3 passes, or more than 512 MiB, 16 passes, 16 threads, is refused | TestAWeakerKeyringIsRefused, TestAKeyringAskingTooMuchIsRefused |
| Guessing the passphrase through the socket | slowed | after 3 wrong ones in a row each try waits 1 s, doubling to 30 s, across restarts: at most 2,880 guesses a day, far from a generated passphrase or four random words, not from a weak one a person picked; each wrong one is a log line and a journal entry (`MICECAGE_EVENT=wrong-passphrase`) | TestWrongPassphrasesSlowDownAcrossARestart, TestWrongPassphrasesKeepTheOwnerOutForSecondsOnly |
| The owner kept out by an agent in the same account | within limits | wrong passphrases delay the next try 30 s at most, never a lock; only the owner's lock and status bypass request caps and keep reserved admission slots against a non-owner flood; under a flood of connections the CLI tries lock and status again for 5 s; root, or the owner through systemd, locks without the socket (SIGUSR1) | TestWrongPassphrasesKeepTheOwnerOutForSecondsOnly, TestIdleConnectionsNeverKeepTheOwnersLockOut, TestConnectionsPerAccountAreCapped, TestNonOwnerStatusAndLockAreCappedAndNeverEvictTheOwner, TestASignalLocksWithoutTheSocket, TestTheLockGetsThroughAFullSocketQueue, TestADroppedLockIsSentAgain, TestTheLockRetriesAreBounded |
| A caller labelling itself as the GUI or a person (findings 2, 3, 4) | yes | the uid comes from SO_PEERCRED; unknown request fields are refused at every level; only the owner's uid unlocks, and every change needs the passphrase again | TestOnlyTheOwnerUnlocksAndChanges, TestARequestLineIsWipedAfterDecoding |
| A look-alike socket catching the passphrase | yes | the CLI checks with SO_PEERCRED that micecage's account answers before it reads or sends a secret (`--broker-user`, never from the environment) | TestTheCLISendsNothingToAnotherAccountsSocket |
| An agent reading a value (finding 5) | yes for code; for http, every form micecage knows | there is no reveal; http answers are scrubbed of every known form of the secret, also base64 wrapped in lines or written with JSON's escapes; an answer with any Content-Encoding other than identity, on any of its lines, is refused; long ones are scrubbed before they are cut. A form micecage does not know (below) comes back | TestThereIsNoWayToReadAValue, TestTheAnswerNeverCarriesTheSecret, TestEveryKnownFormOfTheSecretIsScrubbed, TestAnEncodedAnswerIsNeverGivenBack, TestEveryContentEncodingIsChecked, TestALongAnswerIsScrubbedBeforeItIsCut, TestWrappedBase64IsScrubbed |
| An agent sending a secret to another host or path (finding 4) | yes | hosts, paths, methods, caller headers, the pinned Content-Type and auth live in the sealed policy; https only; ASCII hosts only; whole host names (subdomains only through `*.`); paths at segment boundaries, each segment checked once its escapes are decoded, no `;` or `%3B`; no proxy or CA bundle from the environment; redirects not followed | TestHTTPGoesOnlyWhereThePolicySays, TestAUnicodeHostIsNeverDialled, TestHTTPPolicyMatchesWholeNamesAndSegments, TestASemicolonOrItsEscapeIsRefusedInAPath, TestACallerSetsOnlyPlainHeaders, TestTheHTTPClientIgnoresTheEnvironment, TestARedirectIsNotFollowed |
| An agent using a method its policy does not allow | within limits | the method comes from the policy, and the headers that override it are refused; `?_method=`, semicolon query separators and malformed `%`-escapes in queries are refused; a policy can pin the Content-Type every body goes with, so a server that reads `_method` from a form body never gets a form. A server that reads it from a JSON body is not held (below) | TestACallerSetsOnlyPlainHeaders, TestAPolicyPinsTheContentType, TestMalformedQueryOrSemicolonCannotBypassMethodCheck |
| A policy or site changed by writing a file (finding 9) | yes | the policy is inside the record's encryption; a swapped, changed or older record, and an older manifest, are refused | TestASecretFileChangedSwappedOrOldIsRefused |
| A store put back while the broker runs | yes | the highest counter is kept in memory; a missing counter file is refused | TestAStorePutBackIsRefused |
| A store or log put back while the broker is stopped | yes, while the journal keeps the anchor | at start micecage reads its own last anchor from the journal (its account is in systemd-journal); a store counter or a log behind it, or a log with another entry where the anchor points (even with a corrupt tail), is refused for unlock, uses and changes until `unlock --accept-rollback` runs with the passphrase; anchors are paced (one a second at most, immediate on store changes and log rotation) and the unit turns journald's rate limit off for micecage | TestARollbackWhileStoppedIsRefusedAtTheStart, TestCorruptLogTailCannotMaskARollbackOrOverwriteTheAnchor, TestChangesAreRefusedDuringARollback, TestLogRotateAnchorsImmediately, TestAnchorsArePacedNotOneALine, TestTheJournalAnchorIsReadAsJournalctlGivesIt |
| A plain file deciding what an import may do | yes | the lmice import gives no uses: the owner sets each policy | TestTheImportTakesNoUseFromThePlainToml |
| Readable files (finding 10) | yes | the store is 0700, every file 0600; a store others can enter is refused | TestNothingIsWrittenInPlain |
| A plaintext import on disk (finding 12) | yes | the import decrypts into memory with the system's root-owned `age` and sends to the broker; lmice's vault is left untouched | TestImportFromLmice, TestTheImportRunsOnlyARootOwnedAge |
| A fill URL from a container the agent controls (finding 13) | yes | fill takes no URL: the policy names the fields, and the value goes only into a pipe | TestFillAndSudoWriteOnlyIntoAPipe |
| A value written into a file to read later | yes | fill and sudo write only into a FIFO | TestFillAndSudoWriteOnlyIntoAPipe |
| A use nobody can see afterwards | yes, past 32 different refusals in 30 s counted | each use is logged before it happens, and does not happen when the log cannot be written; every refusal is logged, one line per distinct operation, name, use and reason per account in each 30 s, 32 at most, the rest counted in a line the timer writes when the window ends; an edited, cut or deleted log stops all uses, also while the broker runs | TestTheLogRecordsEveryUseAndAnEditStopsUses, TestAUseThatCannotBeLoggedDoesNotHappen, TestEveryRefusalHasALogLine, TestTheLogIsCheckedWhileTheBrokerRuns, TestAProbeIsNeverHiddenByOtherRefusals, TestRefusalsAreThinnedPerAccount |
| A caller stopping the broker for everyone | yes, within limits | no lock held across I/O; pipe writes with a deadline; one descriptor per request; a request is read (3 s at most) before it counts, and past 128 open connections the oldest one still sending, of the account with the most, is dropped while keeping up to 8 owner slots; 8 requests in progress per account, 64 in all, the owner's lock and status never counted; 4 web requests at once, 3 per account, each answer written base64-encoded as it goes; request lines past 64 KiB read 4 at a time; Go's collector held below MemoryMax (512 MiB); capped fields; a log line it cannot read is a problem the owner mends, never a failed start; accept errors retried; Restart=on-failure | TestAFullPipeHoldsOnlyItsOwnRequest, TestASlowSiteHoldsOnlyItsOwnRequest, TestOneConnectionHoldsOneDescriptorAtMost, TestConnectionsPerAccountAreCapped, TestNonOwnerStatusAndLockAreCappedAndNeverEvictTheOwner, TestIdleConnectionsNeverKeepTheOwnersLockOut, TestAnHTTPCallerCannotRunTheBrokerOutOfMemory, TestHTTPUsesAreLimitedAcrossCallers, TestAnOversizedLogLineNeverStopsTheBroker, TestServeGoesOnAfterRunningOutOfDescriptors, TestRefusalsAreThinnedPerAccount, TestServeLocksItsMemoryOrDoesNotStart |
| Reading the broker's memory as the same account, or from swap | yes | the process is non-dumpable (PR_SET_DUMPABLE 0); all its memory is locked (mlockall), or it does not start; locking wipes the session key in place without calling munlock on Go heap pages. The lock counts Go's reservation of address space too (measured 2026-11-13: VmLck 1.27 GB, 85 MB of it resident), so the unit sets LimitMEMLOCK=infinity; MemoryMax=1G bounds what is used | TestTheProcessIsNotDumpable, TestServeLocksItsMemoryOrDoesNotStart, TestLockWipesKeyWithoutUnlockingMemoryPages |

## What it does not protect against, said plainly

- **Fill and sudo are reveals.** Whatever holds the read end of the pipe gets
  the value; the caller starts that program, so micecage cannot prove which
  one it is. The `argv` it logs, and the command a sudo policy names, are the
  caller's claim. **Sudo means root for every caller its policy names**: the
  caller can hand the pipe to any program and so read the login password.
  Keep them off unless needed; prefer `http`.
- **Root**, and today every agent through the owner's passwordless sudo on
  lmice's main machine, can read the broker's memory while it is unlocked,
  replace its binary, and rewrite the store and log (lmice ADR 0123 phase 4
  takes that sudo away).
- **While agents run as the owner's account** (until lmice ADR 0123 phase 3),
  an agent can use every secret whose policy names that account, can catch
  the passphrase if it is typed into a terminal the agent can read (the same
  display, a keylogger in the account, a `micecage` earlier on PATH), can
  make the owner wait up to 30 seconds per wrong passphrase it sends (every
  one a log line and a journal entry), and can hold its account's 8
  requests in progress so the owner's other requests answer "busy".
  The owner's lock and status never count against those caps, but they do
  not always answer: a process flooding connect() on the socket (any
  account the socket's group lets in) fills its listen queue, and a flood
  from the owner's own account also gets the lock dropped unread ("busy");
  one try failed 19 times in 30 (review of f2e4532). Under a socket flood
  the CLI tries lock and status again for 5 seconds (10 ms apart, doubling
  to 200 ms; "The reviews of f2e4532" has the measurement); past that,
  root, or the owner through systemd, locks with SIGUSR1 (`systemctl kill
  --kill-whom=main -s USR1 micecage`), which needs no socket. Unlock from
  a terminal or device agents cannot reach.
- **An allowed endpoint that echoes its request is a reveal.** micecage
  scrubs the forms it knows (plain, %-escaped in both cases, JSON with and
  without `\/`, hex, base64 in four alphabets including inside a longer
  base64 text, and base64 split by line ends, CR, LF or JSON's `\n` and
  `\r`, or written with `\/`); a site that echoes the secret otherwise
  (encrypted, hashed, split by spaces, tags or into a list, reversed, a
  substring the caller picks), or a token that can mint new tokens, hands
  access back. Base64 wrapped by a line end followed by spaces (an indented,
  pretty-printed PEM block or YAML) is not joined, and header values are
  scrubbed of the forms as they stand, without unwrapping. In base64
  inside a longer text up to two bytes at each end of the value can stay
  around the marker. A wrapped form is found across the
  4 MiB cut when its lines hold 16 characters or more. `http` keeps the
  value out of the agent's context, not out of the site's: allow only
  endpoints that do not echo.
- **A server that takes the method from the body.** micecage refuses the
  headers and the `?_method=` parameter that override a method, and a policy
  can pin the Content-Type (`--content-type application/json`) so a form
  body never reaches a server that reads `_method` from one (Rails, Symfony,
  Express's method-override). A server that reads `_method` from a JSON body
  (Laravel does) makes a POST any method: for such a server, allow only the
  methods you would allow all of.
- **Across a restart** micecage holds the store and the log against its own
  last anchor in the journal (each store counter at once, the log's head at
  most once a second, at start, at stop and once a day; the unit turns
  journald's rate limit off for it). It cannot check against an anchor the
  journal no longer holds: a journal emptied, a volatile journal after a
  reboot, a store moved to another system. Then it serves and says so
  (`MICECAGE_EVENT=anchor-unchecked`, health 4) when the store has been
  used. The newest second of log lines before a crash has no anchor yet, so
  a cut of those alone passes. A journal micecage cannot read is said the
  same way. Someone who can also rewrite the journal (root) is outside this
  model.
- **The broker's account reads the whole system journal.** It is in
  `systemd-journal` to read its own anchors at start, and that membership
  lets it read every unit's and every account's entries, not only its own:
  whoever takes over the broker's account reads them all. A narrower way
  is a phase-2 option (docs/phase-2.md): a root `ExecStartPre=+` step that
  reads the anchor and hands it to the broker, or a journal namespace of
  micecage's own.
- **The log while running**: micecage compares the file with what it left
  (device, inode, size, change and modify times) before each use, and walks
  the whole chain again when any differs. An edit of the same length made
  within the file system's timestamp granularity of micecage's own write is
  found only at the next walk (the next change of the file, `micecage log`,
  or the next start).
- **Go's memory**: strings holding a value during a request (the record, the
  HTTP header, the request Go sends) cannot be wiped, nor can the copies Go's
  JSON encoder keeps in its pool in the CLI (an import's or an add's values;
  the passphrase is spliced in from the CLI's own buffer and is not among
  them); Argon2id's working memory is freed, not zeroed. Byte slices holding
  passphrases, keys, request lines and pipe values are wiped. In the broker
  all of it is locked in memory (no swap) and the process is non-dumpable;
  the CLI is non-dumpable before it reads a secret and ends a moment later,
  but its pages are not locked: use encrypted swap or none.
- **A request in flight when the owner locks** keeps the copy of the key it
  took and finishes (bounded by the 30 s http timeout); the next one is
  refused.
- **Allowed uses fill the log as fast as they come**: refusals are thinned
  per account, allowed uses are not (each is logged before it happens). An
  account a policy names can grow the log; the disk's own limits bound the
  damage, the log shows who. The journal gets an anchor a second at most,
  whatever the pace.
- **Refusals past 32 different ones in 30 seconds** of one account are
  counted, not written one by one: an account that sends 32 different
  refusals first can hide a 33rd among the count. The count itself says
  how many, and the account's refusal pace is the alarm.
- **Paths with `;`** (matrix parameters) cannot be used: `;` and `%3B` are
  refused, as servers read them differently.
- **No approvals yet.** A policy allows or refuses; asking the owner per use
  (lmice's `ask`) needs signed approvals: phase 2.

## The reviews of 2026-11-13

Two independent reviews read phase 1 (the code, this record and lmice's
ADR 0107, not the author's summary). Both said "not ready for a real
secret". Each finding, what holds now, and what remains:

### Critical

- **C1. A Unicode host passed a policy and was dialled as another.**
  `hostAllowed` lowercased with Unicode rules, net/http dialled the IDNA
  form: `https://gİthub.com/` passed `github.com` and went to
  xn--github-qyd.com with the token. Now: a request's host must be plain
  ASCII (letters, digits, `-`, `_`, `.`, or an IP address), nothing in the
  address may be non-ASCII or a control character, an escape in the host is
  refused as written, and lowercasing is ASCII only (the Kelvin sign no
  longer becomes `k`). International names go in their `xn--` form, in the
  policy and the request alike. Tested: TestAUnicodeHostIsNeverDialled.
  Remains: nothing known.

### High

- **H1. The scrubbing could be bypassed.** A caller's `Accept-Encoding:
  gzip` (or `Range`, `TE`) got the body undecoded; a body cut at 4 MiB
  before scrubbing kept all but the last character; JSON's `\/`, hex,
  base64 of `Bearer `+token and lower-case `%xx` passed. Now: a caller sets
  only Accept, Accept-Language, Content-Type, User-Agent and the If-*
  conditions, plus the headers its policy names (`--headers`), and never one
  that changes the encoding, the range, the method or the address; micecage
  asks for `identity` and refuses any other Content-Encoding; it reads past
  the cut by the longest form, scrubs, then cuts, and withholds the bytes
  before the cut that could begin a form; it scrubs the extra forms above;
  a value for http is 8 to 4096 bytes. Tested: TestACallerSetsOnlyPlainHeaders,
  TestAnEncodedAnswerIsNeverGivenBack, TestALongAnswerIsScrubbedBeforeItIsCut,
  TestEveryKnownFormOfTheSecretIsScrubbed, TestAShortSecretIsNotTakenForHTTP.
  Remains: an allowed endpoint that echoes its request in another form is a
  reveal (above).
- **H2. One lock held across http and pipe I/O.** A full pipe hung status,
  lock and expiry; a slow host serialised everything for 30 s. Now: the
  session lock only copies the key, the store's read lock covers reading a
  record, the log has its own lock; the web request and the pipe write run
  with no lock held; the pipe is written without blocking, with a 5 s
  deadline, in one write under PIPE_BUF (all or nothing). Tested:
  TestAFullPipeHoldsOnlyItsOwnRequest, TestASlowSiteHoldsOnlyItsOwnRequest.
  Remains: nothing known.
- **H3. Any connecting account could stop the broker for good.** A 2 MiB
  name written into a refusal line broke the log reader at the next start
  ("token too long"); refusals were fsynced without limit; one connection
  piled 8,000 descriptors; EMFILE ended `serve`; connections were unlimited.
  Now: what a refusal line names is validated first and every field is
  capped (the request's fields too); the log reader reports a line longer
  than 64 KiB as a problem (uses stop, the owner rotates the log), never an
  error that stops the start; refusals are written 20 at once per account,
  then one per 5 s, the rest counted in the next line (changed by N6
  below); one descriptor per request, only with its first message; 8
  connections per account and 64 in all, each with 10 s to send its request
  (changed by N1 and N2 below); accept errors from want of descriptors or
  memory are tried again; the unit has Restart=on-failure.
  Tested: TestAnOversizedLogLineNeverStopsTheBroker,
  TestOneConnectionHoldsOneDescriptorAtMost,
  TestServeGoesOnAfterRunningOutOfDescriptors,
  TestConnectionsPerAccountAreCapped, TestRefusalsAreThinnedPerAccount,
  TestTheUnitLetsCallersInAndComesBack. Remains: a caller can hold its 8
  connections and use them as fast as allowed uses go (above).
- **H4. The lmice import took uses, kind and user from the unsigned .toml.**
  An edited `.toml` turned an http token into a fill and a sudo. Now: the
  import gives no uses and no callers; the sealed sites become the http
  hosts to start from; the plan shows lmice's uses as "not taken" and the
  kind and user as labels from the plain file, for the owner to check; the
  owner sets each policy with `micecage policy`. Tested:
  TestTheImportTakesNoUseFromThePlainToml, TestImportFromLmice. Remains: the
  user name is still the plain file's (a wrong one fails a sign-in, it
  reveals nothing); the owner reads it in the plan.

### Medium

- **M1. The fill and sudo descriptor was closed twice.** The deferred close
  captured the descriptor before the use handed it over, so a second close
  could hit a descriptor another request had opened meanwhile. Now: the
  close reads the descriptor when it runs, and a handed-over one is no
  longer the broker's. Tested: TestAPipeIsClosedOnce.
- **M2. The log was checked at start only.** An edit while running, a
  deleted log or one cut at a line boundary was accepted. Now: the head, the
  count and the file's stamp are kept in memory and checked before each use
  (above); a log shorter than the count is "cut", a deleted one "gone", a
  well-formed line micecage did not write is found. Tested:
  TestTheLogIsCheckedWhileTheBrokerRuns, TestTheLogRecordsEveryUseAndAnEditStopsUses.
  Remains: across a restart, the journal (above).
- **M3. Rollback of the store.** No highest counter in memory, a missing
  counter file switched the check off, a whole store put back was accepted.
  Now: the highest counter is kept in memory, a missing or unreadable
  counter file is refused (with the fix: `echo 1 > DIR/counter` accepts the
  manifest as it is), and each counter goes to the journal. Tested:
  TestAStorePutBackIsRefused. Remains: a whole store put back while the
  broker is stopped: built since (R5 below).
- **M4. Passphrase guessing was unthrottled** from the owner's account. Now:
  the delay above (an hour at most then; 30 seconds since R4 below), kept in
  the store's `failures` file across restarts, one
  passphrase checked at a time, a log line and a journal line for each wrong
  one. Tested: TestWrongPassphrasesSlowDownAcrossARestart. Remains: the
  broker's own account can reset the file (it could read the keyring and
  guess offline anyway); an agent in the owner's account can keep the delay
  up (above).
- **M5. Gaps in the http policy.** A path prefix matched without a segment
  boundary (`/repos/mine` allowed `/repos/mine-not`), `%252e` passed,
  `X-HTTP-Method-Override` and `X-Original-URL` passed, a host matched all
  its subdomains, the default transport followed `HTTPS_PROXY` and
  `SSL_CERT_FILE`. Now: prefixes match at a segment boundary; an escape of a
  character a plain address never escapes (`%2e`, `%2f`, `%5c`, `%25`, a
  letter or digit, a control) is refused, and so are `.`/`..` segments (also
  `..;`) and `//`; caller headers by allowlist (H1); a host matches itself,
  `*.NAME` the names under NAME; micecage's own transport has no proxy and
  reads the system's CA bundle from its fixed paths once at start. Tested:
  TestHTTPPolicyMatchesWholeNamesAndSegments, TestACallerSetsOnlyPlainHeaders,
  TestTheHTTPClientIgnoresTheEnvironment. Remains: a policy written before
  this change with a bare host no longer matches its subdomains (no real
  secret was in it).
- **M6. Deploy files and the CLI's socket.** `Group=micecage` with a 0750
  runtime folder left the socket unreachable for `micecage-callers`; the
  CLI sent the passphrase to whatever answered at `--socket` or
  `MICECAGE_SOCKET`. Now: `Group=micecage-callers` (the socket and its
  folder are theirs to reach, the store stays 0700), and the CLI checks with
  SO_PEERCRED that the account named by `--broker-user` (default
  `micecage`) answers before it asks for or sends anything. Tested:
  TestTheUnitLetsCallersInAndComesBack, TestTheCLISendsNothingToAnotherAccountsSocket.

### Low

- **Terminal codes in `micecage log`.** Stored and printed raw. Now: a
  refusal names a caller's words only quoted and capped, and the text view
  prints every field with control and format characters spelled out.
  Tested: TestTheLogViewPrintsNoTerminalCodes.
- **Refusals without a log line** (a change without the passphrase, a
  non-owner lock or log read, an unknown operation, a malformed request, a
  bad time). Now: every refusal is logged in one place (thinned as in H3).
  Tested: TestEveryRefusalHasALogLine.
- **policy, remove and log --rotate skipped noDumps; Ctrl-C at the prompt
  left echo off.** Now: every passphrase read makes the process
  non-dumpable first, and a signal at the prompt puts echo back before the
  program ends. Tested: TestEveryCommandThatReadsASecretIsNonDumpable,
  TestCtrlCAtThePromptPutsEchoBack.
- **Passphrase buffers not wiped, not locked against swap.** Now: the
  broker locks all its memory (mlockall; the unit sets
  LimitMEMLOCK=infinity and MemoryMax=1G) or does not start; the request
  line, its read buffer and the strict-field check's copies are wiped (the
  strict check no longer uses json.Decoder, which kept a copy); the CLI reads
  secrets without bufio or strings and splices the passphrase into the
  request from its own buffer. Tested: TestServeLocksItsMemoryOrDoesNotStart,
  TestARequestLineIsWipedAfterDecoding. Remains: Go's own copies (above).
- **putRecords overwrote a record before the manifest committed.** Now:
  each version of a record is a new file (`records/ID-SUM.json`), the
  manifest is written next, and only then is the old version set aside.
  Tested: TestAChangeThatStopsHalfwayKeepsTheOldRecord.
- **A set-aside name with one-second resolution, overwritten; two brokers
  on one store.** Now: set-aside names carry nanoseconds and are made with
  a link that never replaces a file (a clash gets `-2`); the broker holds a
  lock file on its store. Tested: TestASetAsideNeverReplacesAnother,
  TestTwoBrokersNeverServeOneStore.
- **Secrets under 4 characters never scrubbed.** Now: http needs 8 to 4096
  bytes, and every form is scrubbed whatever its length. Tested:
  TestAShortSecretIsNotTakenForHTTP.
- **`status` answered any caller.** It shows any caller whether micecage is
  locked and whether its log is whole, nothing secret; the owner also sees
  until when, how many secrets, the counter and the problems. Tested:
  TestStatusTellsOtherAccountsLittle.
- **No upper bound on the key settings.** Now: at most 512 MiB, 16 passes,
  16 threads. Tested: TestAKeyringAskingTooMuchIsRefused.
- **`age` from PATH.** Now: the first `age` in /usr/bin, /usr/local/bin or
  /bin that root owns and only root can change, with a fixed PATH for it.
  Tested: TestTheImportRunsOnlyARootOwnedAge.
- **sudo trusted the caller's argv**, so it gave the login password to every
  listed caller. Now: it is off unless a policy names it (the import never
  does), and the help, the README and the question a policy with sudo asks
  say that sudo means root for its callers. Tested: TestSudoIsSaidToBeRoot.
  Remains: what it says; a sudo that holds needs the program started by
  micecage itself, which is not phase 1.

## The re-reviews of 2026-11-13

Two independent re-reviews read the fixes (339c220) the same way, and
found the items below; two limits were built at once rather than deferred:
R4 and R5. The rows of the table that said more than held (reading a value
over http, a caller stopping the broker, uses nobody sees, the owner's
lock) now say what holds. The scenario of each finding was run against
339c220 and failed there; SIGUSR1 and the pinned Content-Type are new.

- **N2. An allowed http caller could run the broker out of memory** (both).
  JSON wrote each control byte of an answer as `\u0001` (six bytes),
  replies were built whole and held up to 60 s: eight connections of one
  account asking for 4 MiB of control bytes took the heap to about 750 MiB
  (613 MiB measured again on 339c220), two accounts past MemoryMax=1G, and
  under mlockall memory once used is never given back, so the broker was
  killed and came back locked. Now: the socket carries an answer's body as
  `body_base64`, written as it is encoded (4/3 of the body, whatever its
  bytes; the CLI gives `body` as text when it is UTF-8, as before); 4 web
  requests at once in all and 3 per account (another account always has
  one; a request waits up to 30 s for its slot, then "busy"); an answer
  waits 10 s at most to be read; an answer is read into buffers wiped as
  they are outgrown; request lines past 64 KiB are read 4 at a time; Go's
  collector is held below MemoryMax (debug.SetMemoryLimit, 512 MiB). The
  memory lock counts Go's reservation of address space (VmLck 1.27 GB at
  start, 85 MB resident), which LimitMEMLOCK=infinity takes. Tested:
  TestAnHTTPCallerCannotRunTheBrokerOutOfMemory (two accounts, sixteen
  connections: 75 MiB at its peak), TestHTTPUsesAreLimitedAcrossCallers,
  TestTheCLIGivesTheBodyAsItCame, TestServeLocksItsMemoryOrDoesNotStart.
  Remains: what is in progress is bounded, not free: 64 requests may wait
  with their bodies (1 MiB each) for a slot.
- **N3. Content-Encoding read from its first line only** (both).
  `identity` then `gzip` gave the gzipped echo back. Now: every value of
  every Content-Encoding line, split on commas, must be identity. Tested:
  TestEveryContentEncodingIsChecked. Remains: nothing known.
- **N1. The owner's lock could be blocked** (review 2). Eight idle
  connections from the owner's account (an agent sharing it) filled its cap
  at accept, so `lock` and `status` answered "busy". Now: a request is read
  (3 s at most, was 10) before it counts; past 128 open connections the
  oldest one still sending, of the account with the most, is dropped, so a
  new request always gets read; lock and status never count against the
  caps; root or systemd lock without the socket: SIGUSR1 locks micecage
  and wipes the key (`systemctl kill --kill-whom=main -s USR1 micecage`),
  logged as the `signal` and journalled. Tested:
  TestIdleConnectionsNeverKeepTheOwnersLockOut,
  TestConnectionsPerAccountAreCapped, TestASignalLocksWithoutTheSocket, and
  live with the real binary under a user unit. Remains: an agent in the
  owner's account holding 8 slow requests makes the owner's other requests
  "busy" (above).
- **R4. Wrong passphrases locked the owner out** (the owner's ask). The
  delay doubled to an hour and blocked every change. Now: 30 seconds at
  most (1, 2, 4, 8, 16, 30): 2,880 guesses a day through the socket, about a
  million a year, against Argon2id at 64 MiB; far from a generated
  passphrase (160 bits) or four random words, not from a weak one a person
  picked, and offline guessing against a copied keyring is held by
  Argon2id alone either way. Lock never waits on it. Every wrong one is a
  log line and a journal entry Attention reads: `MICECAGE_EVENT=wrong-passphrase`,
  `PRIORITY=4`, `MICECAGE_CALLER_UID`, `MICECAGE_CALLER_USER`,
  `MICECAGE_CALLER_PID`, `MICECAGE_OP`, `MICECAGE_IN_A_ROW`,
  `MICECAGE_NEXT_TRY_SECONDS` (README, "The journal"). Tested:
  TestWrongPassphrasesKeepTheOwnerOutForSecondsOnly,
  TestWrongPassphrasesSlowDownAcrossARestart. Remains: an agent sharing the
  owner's account can keep the owner waiting 30 s per guess (above).
- **R5. A rollback while the broker was stopped** (the owner's ask, M3's
  remainder) and **N7, anchors lost to journald's rate limit** (review 2).
  Now: micecage writes its anchors to the journal with the native protocol
  (`MICECAGE_EVENT=anchor`, `MICECAGE_LOG_SEQ`, `MICECAGE_LOG_HEAD`,
  `MICECAGE_STORE_COUNTER`, `MICECAGE_STORE`), each counter at once, the
  log's head at most once a second, at start, stop and once a day; no longer
  one journal line per log line. At start it reads its own last anchor with
  the system's root-owned journalctl, matched on the fields journald sets
  itself (`_SYSTEMD_UNIT`, `_UID`), its account a member of systemd-journal
  (deploy/micecage.sysusers; reading the journal is less than the secrets
  the broker holds, and keeps the unit to one program). A store counter or
  a log behind the anchor, a log with another entry where it points, or a
  counter file gone is refused: unlock, uses and health say so
  (`MICECAGE_EVENT=rollback`, `PRIORITY=2`), and nothing is anchored over
  it, until the owner runs `micecage unlock --accept-rollback` with the
  passphrase: the store is sealed again past every counter it showed, the
  log set aside (kept) and started anew, journalled as
  `rollback-accepted`. The unit sets LogRateLimitIntervalSec=0. Tested:
  TestARollbackWhileStoppedIsRefusedAtTheStart (the whole store, the log
  cut, the log replaced, the counter gone, no anchor, a journal that cannot
  be read), TestAnchorsArePacedNotOneALine,
  TestTheJournalAnchorIsReadAsJournalctlGivesIt, and live: a store put back
  under a user unit with the unit's syscall filter, refused, accepted,
  clean at the next start. Remains: an anchor the journal no longer holds,
  and the newest second before a crash (above).
- **N6. Thinning hid probing** (both). 25 refusals of anything hid the
  next probe of a real secret, and the count came only with the account's
  next refusal. Now: one line per distinct operation, name, use and reason
  per account in each 30 s, 32 at most; the rest are counted in a line the
  timer writes when the window ends. Tested:
  TestAProbeIsNeverHiddenByOtherRefusals, TestRefusalsAreThinnedPerAccount.
  Remains: 32 different refusals first hide a 33rd in the count (above).
- **N5. `..%3B` and `;` in a path** (both). Tomcat reads both as parameters
  that hide a `..`. Now: `;` and `%3B` are refused, and each segment is
  checked once its escapes are decoded (also refusing escapes that decode
  to no UTF-8, such as `%C0%AE`). Tested:
  TestASemicolonOrItsEscapeIsRefusedInAPath. Remains: matrix parameters
  cannot be used.
- **L3. A method override in a form body** (review 1). Now: a policy can
  pin the Content-Type every body goes with (`--content-type`), a caller's
  other media type is refused, and `?_method=` is refused. Tested:
  TestAPolicyPinsTheContentType. Remains: a server that reads `_method` from
  a JSON body (above).
- **N4. Base64 split into lines** (review 2). MIME (76 columns, CRLF), PEM
  (64, LF) and JSON's `\n` hid the base64 forms. Now: a run of base64
  characters split by line ends or written with `\/` is joined, and given
  joined when it holds a form, so the form is scrubbed; a run without one
  is left as it was. Tested: TestWrappedBase64IsScrubbed (also across the
  4 MiB cut). Remains: other splits, a line end followed by spaces, and
  header values, which are not unwrapped (above).

## The reviews of f2e4532

Two independent reviews of f2e4532 both judged it ready for a real secret
with the limits as written; review 2 made that conditional on correcting
one claim, that the owner's lock always answers. Corrected:

- **The owner's lock under a socket flood** (review 2). With another
  process flooding connect() on the socket, `micecage lock` failed 19
  times in 30 with "connect: resource temporarily unavailable" (the listen
  queue full; the CLI tried once). Measured again with a flood from the
  owner's own account, some locks that got through the queue were dropped
  unread ("busy", past 128 open connections). Now: the CLI tries lock and
  status again for 5 seconds, 10 ms apart doubling to 200 ms, when the
  socket cannot queue the connect (EAGAIN) or refuses it (ECONNREFUSED,
  the broker restarting) and when the broker answers "busy"; other
  operations try once. Under one process flooding connect() as the owner,
  the real binary (built as under "Building" in the README) failed 22
  locks in 30 with one try and none in 30 with the retries (2026-11-13);
  against the tests' broker, 50 in 60 and none in 60. Tested:
  TestTheLockGetsThroughAFullSocketQueue (a real full queue),
  TestADroppedLockIsSentAgain, TestTheLockRetriesAreBounded. Remains: a
  flood that outlasts 5 seconds of tries; then SIGUSR1 (above).
- **Two scrub limits named**: base64 wrapped by a line end followed by
  spaces is not joined, and header values are not unwrapped (above).
- **The journal read named**: the broker's account reads the whole system
  journal; the narrower ways are a phase-2 option (above, docs/phase-2.md).
- **A test said to be flaky**: `go test -race ./...` passed 20 runs in 20
  on 2026-11-13 (no test skipped); no race or timing fault was found to fix.

## The review of 9d7a768

An independent review of 9d7a768 found five items, each fixed with a
regression test in `review4_test.go`:

- **Non-owner `status` and `lock` bypassed request caps and triggered
  `arrive()` self-eviction (high).** Only the owner's `lock` and `status`
  are exempt from `enter()`. In `arrive()`, up to `ownerReserve` (8)
  incoming owner connections are kept from eviction so a flood from other
  accounts cannot evict or self-evict the owner's `lock` or `status`.
  Tested: `TestNonOwnerStatusAndLockAreCappedAndNeverEvictTheOwner`.
- **A corrupt log tail masked a rollback and let startup overwrite the
  journal anchor (medium).** `checkAnchor()` checks `lseq < found.Seq`,
  `headAt != found.Head` and read errors even when `verifyLog` reports a
  corrupt tail, setting `rollback`, `logBehind` and `hold` so
  `anchorNow("start")` cannot overwrite the anchor. Tested:
  `TestCorruptLogTailCannotMaskARollbackOrOverwriteTheAnchor`.
- **`Munlock(b.key)` unlocked Go's `mlockall` heap page before wipe
  (medium).** Removed the redundant `syscall.Mlock(key)` and
  `syscall.Munlock(b.key)`; `lockLocked()` wipes `b.key` in place while
  keeping the process's `mlockall` pages locked. Tested:
  `TestLockWipesKeyWithoutUnlockingMemoryPages`.
- **`?_method=` could be bypassed with `;` or a malformed `%`-escape in
  the query (low-medium).** `buildHTTP` parses `u.RawQuery` with
  `url.ParseQuery`, refuses parse errors (including `;` separators and
  broken `%`-escapes), and checks the parsed query keys for `_method`.
  Tested: `TestMalformedQueryOrSemicolonCannotBypassMethodCheck`.
- **Hardening gaps (low).** `ownerChange()` refuses `put`, `policy`,
  `remove` and `log-rotate` while `b.rollback` is set; `logRotate()` calls
  `anchorNow("rotate")` immediately so a crash within one second of
  rotation cannot trigger a false rollback; `importCmd` sanitizes refused
  item names and reasons with `printable()`. Tested:
  `TestChangesAreRefusedDuringARollback`, `TestLogRotateAnchorsImmediately`,
  `TestImportRefusalPrintsNoTerminalCodes`.

## For the reviewers

Two independent reads, each given this repository and lmice's ADR 0107 and
the 2026-11-11 audit, not the author's summary. Questions:

1. Can any caller other than the owner's uid unlock, change a policy, add or
   remove a secret, or read the log? Can the owner's own uid change anything
   without the passphrase?
2. Is there any path from a request to a value in a response, an error
   message, the log, a file in the store, or the broker's stderr (look at
   http errors, scrubbing, the import's errors, panics)?
3. Can an `http` use reach a host, port, path or method its policy does not
   allow (URL parsing, IPv6 hosts, ports, encoded paths, redirects, header
   injection, query auth)?
4. Can a record, the manifest or the keyring be replaced, swapped, rolled
   back or weakened without a refusal? Is AES-GCM used safely (nonces, AAD,
   one key per purpose)?
5. Do `fill` and `sudo` write anywhere but a pipe? Can the descriptor check
   be bypassed (a FIFO opened elsewhere, a socket)?
6. Can the use log be changed without a refusal (other than across a
   restart, which the journal anchors)? Does every refused use leave a line?
7. Does the lmice import ever write plaintext, trust a site from the plain
   `.toml` without `--trust-unbound`, take a use from it, or accept a payload
   whose binding names another secret?
8. What does the CLI leave behind: the passphrase in argv, the environment, a
   file, the terminal's scrollback?
9. Can one caller stop the broker for the others (a lock held, descriptors,
   memory, the log, the disk)? Can any connection pattern keep the owner's
   `lock` or `status` out, or take the heap past the unit's MemoryMax?
10. Can a store or log put back while the broker is stopped pass the start
    without `--accept-rollback`? Can anything but micecage's own process
    write an entry the anchor check takes?
11. Does the joined base64 run, the streamed answer or the slot logic open a
    path to a value or a way around a policy?
