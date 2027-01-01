<!-- SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause -->

# Contributing to ld.so-daemon

Thank you for considering to contribute!

## Reporting bugs and requesting enhancements

Please use the
[GitHub issue tracker](https://github.com/topimiettinen/ld-so-daemon/issues).
Security vulnerabilities must not be reported in public issues: see
[SECURITY.md](SECURITY.md).

## Submitting changes

Changes are submitted as pull requests from topic branches. Commits
in `git format-patch` / `git am` compatible form are preferred, with
a summary line in the `area: change` form and a body explaining the
motivation. Keep commits focused: one logical change per commit.

If an AI assistant contributed significantly to a commit, please add
a trailer line such as:

    Co-Developed: Vibe + GLM (Mistral AI)

Contributions are accepted under the project licenses,
LGPL-2.1-or-later OR BSD-3-Clause, see the top-level `LICENSE.*` files.

## Code style

The code style follows `.clang-format` (Linux kernel style, tabs,
80 columns). The pre-commit hooks check for secrets with gitleaks,
style with cpplint, pylint and trailing whitespace.

## Tests and CI

New functionality must come with tests where practical: extend the
tests registered in `meson.build` so that `meson test` covers the
change. The CI builds with gcc and clang, runs the tests, builds
the servers with UBSan, and lints the workflows with actionlint and
zizmor. All checks must pass before merging.

Version 2 of the client-server wire protocol keeps the server's
relocation processing testable without a live client: keep the
parsing and planning code pure, without socket input or output.
