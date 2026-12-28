# Phase 2: its own account, the GUI unlock, the lmice bridge

Phase 1 is the program and its tests. Phase 2 puts it where its threat model
holds, after phase 1's reviews pass. Nothing here is done yet; what phase 2
once listed and phase 1 now does is named under "Built into phase 1" below.

## 1. Its own account (the person's root step)

A system account `micecage` with no login, no home in /home, no sudo; the
store in `/var/lib/micecage` (0700, the account's); the socket in
`/run/micecage/micecage.sock` (0660, group `micecage-callers`, whose
members are the owner and the agents' account `lmagent`). The unit runs the
broker with `micecage-callers` as its group, so the socket and its folder
(0750) are the callers' to reach while the store stays the broker's alone;
it restarts on a failure, lets the broker lock its memory
(LimitMEMLOCK=infinity: the lock counts Go's reservation of address space,
about 1.3 GB, of which some 85 MB is used at start; MemoryMax=1G), and turns
journald's rate limit off for it (LogRateLimitIntervalSec=0). The account is
a member of systemd-journal, so micecage reads its own last anchor at
start; that lets the account read the whole system journal, every unit's
and every account's entries, not only its anchors. A narrower way is the
phase-2 option: a root `ExecStartPre=+` step that reads the anchor and
hands it to the broker, with the account out of systemd-journal, or a
journal namespace of micecage's own (`LogNamespace=`) that only its
account reads. The files are in `deploy/`:

- `deploy/micecage.sysusers` → `/etc/sysusers.d/micecage.conf`
- `deploy/micecage.service` → `/etc/systemd/system/micecage.service`
- the binary root-owned in `/usr/local/lib/micecage/micecage`: the broker
  never runs a program its callers can write.

The root steps, in order (each the person's, e.g. lmice's `lmice root install
--micecage`, ADR 0123's installer, when it gets that word):

1. `install -o root -g root -m 0755 micecage /usr/local/lib/micecage/micecage`
2. `install -m 0644 deploy/micecage.sysusers /etc/sysusers.d/micecage.conf && systemd-sysusers`
3. `usermod -aG micecage-callers OWNER` (and `lmagent` once it exists)
4. `install -m 0644 deploy/micecage.service /etc/systemd/system/ && systemctl daemon-reload`
5. `sudo -u micecage /usr/local/lib/micecage/micecage init --store /var/lib/micecage` (the person types the passphrase; never an agent)
6. `systemctl enable --now micecage`, then `systemd-analyze security micecage` (aim: under 2.0)

Root and systemd lock it without the socket:
`systemctl kill --kill-whom=main -s USR1 micecage` (it locks and wipes the
key; logged and journalled).

## 2. Unlocking from a place agents cannot reach

- Today: `micecage unlock` at a terminal. On lmice's main machine that
  terminal is reachable by agents running as the owner (ADR 0107's limit).
- Next: lmice's GUI (micedale) gets an Unlock button on a person session
  (password and authenticator, lmice ADR 0125); micedale passes the
  passphrase to the socket and keeps nothing. That needs micedale running as
  an account agents are not (lmice ADR 0123 phase 3).
- Signed approvals (lmice ADR 0107 decision 5): a policy may say `ask`, and
  the broker then waits for the owner's signature over {name, use, target,
  nonce, expiry} from an unlocked client; no codes in notifications.

## 3. The lmice bridge

lmice treats micecage like any product it integrates (lmice ADR 0114): a
component file, `components/micecage.toml` in lmice, describes how lmice
installs, checks and uses it; lmice's code names no product. A draft is in
lmice's repository at `components/micecage.toml.draft` (not wired in).
What lmice's side then does:

- `lmice vault http|code` ask micecage's socket first, falling back to
  lmice's own vault until every secret is moved;
- the agent desktops' fill asks micecage for a pipe write instead of
  reading lmice's vault (`vault::fill_value`);
- Attention reads `micecage health -o json` (locked, log chain, store);
- `micecage import lmice` moves the agents' vaults (katteke, work) over,
  after which lmice's plain key files for them are kept encrypted and wiped,
  as `lmice vault protect` does for personal.

## 4. Before anything real goes in

- Phase 1's two reviews, findings fixed or answered in a commit.
- The agents' account `lmagent` (lmice ADR 0123 phase 3): until then
  micecage cannot tell an agent from the owner, and says so.
- The fixes of the reviews of 2026-11-13 read independently, as phase 1
  was (docs/threat-model.md).
- A drill on the installed unit: init, import a throwaway vault, set its
  policies, use, lock (also with `systemctl kill -s USR1`), restart, unlock,
  rotate the log, restore the store from a backup and see the counter
  refuse an older manifest while running, and the next start refuse it
  until `micecage unlock --accept-rollback`. (Part of it ran on 2026-11-13
  under a user unit with the unit's syscall filter and a throwaway store:
  unlock, add, a code, a policy change, a wrong passphrase, the SIGUSR1
  lock, a store put back refused at the start, accepted, clean at the next
  start. The import, the log rotation and the system unit with its own
  account are still to run.)
- Attention reads micecage's journal events by their fields (README, "The
  journal"): `rollback` and `anchor-unchecked` at a start,
  `wrong-passphrase` at any time, each an item for the owner.

## Built into phase 1

What earlier versions of this page left to phase 2 or to Attention, now in
micecage itself (docs/threat-model.md, "The re-reviews of 2026-11-13"):

- The rollback check across a restart: micecage reads its own last anchor
  from the journal at start and refuses a store or log behind it until the
  owner accepts it; Attention no longer compares heads itself, it reads the
  `rollback` event.
- A lock that needs no socket (SIGUSR1).
- Journal entries with fields a reader matches, paced so journald's rate
  limit never drops an anchor.
