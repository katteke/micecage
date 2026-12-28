# Security

## Reporting a flaw

Please report a security flaw privately, through GitHub's "Report a
vulnerability" button on this repository's Security tab, never in a public
issue. Say what an attacker can do, what they need for it (local account,
socket access, network position), and the steps to reproduce it.

You get an answer when the report has been read, and a note when a fix is
released. There is no paid bug bounty.

## What is supported

The `main` branch is supported. A fix comes as a commit on `main` (and a new
release once tagged releases begin); older commits are not backported.

## Threat model

What micecage protects against, and what it does not:
[docs/threat-model.md](docs/threat-model.md).
