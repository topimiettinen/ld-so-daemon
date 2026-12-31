<!-- SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause -->

# Security policy

## Reporting a vulnerability

Please report security vulnerabilities privately using
[GitHub's private vulnerability reporting](https://github.com/topimiettinen/ld-so-daemon/security/advisories/new)
("Report a vulnerability" on the Security tab of the repository).
Please don't open a public issue for a security problem.

Reports are acknowledged within 14 days. There are no known
vulnerabilities at the moment.

## Scope

The server does the privileged work (ELF parsing and relocation
processing) and the client is a minimal freestanding program. Both
are in scope, as are the seccomp filters and the profile formats.

## Supported versions

There are no releases yet: only the latest master is supported.
