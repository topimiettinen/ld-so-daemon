<!-- SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause -->

# Release notes

## Version 0.0.0-alpha (unreleased)

First alpha of a dynamic loader with privilege separation: a very
simple freestanding client and a more complex server.

- the server does all ELF relocation processing based on
  predefined configuration profiles
- the client doesn't need access to any programs or libraries at
  all; file descriptors are passed with SCM_RIGHTS
- server randomizes the address space of the client, installs guard
  pages around DSOs and seccomp filters which allow system calls
  only from known executable segments
- systemd service name and SELinux contexts are used to select the
  profile
- CI builds with gcc and clang, runs the end-to-end demo test,
  builds the servers with UBSan, and analyzes the code with CodeQL,
  Flawfinder, SonarCloud and zizmor
