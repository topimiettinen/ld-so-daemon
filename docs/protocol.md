<!-- SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause -->

# ld.so-daemon wire protocol

The authoritative definition of the packets is
[`ld-so-protocol.h`](../ld-so-protocol.h); this document is a
readable overview. Protocol version 2, in development, adds status
acknowledgements and new commands, see the header for details.

## Transport

The server listens on the abstract UNIX socket `\0ld-so-daemon`
(`AF_UNIX`, `SOCK_STREAM`). The client connects and then only
executes commands from the server: it doesn't send anything back.

File descriptors (executables, libraries, `memfd`s holding
relocated data and seccomp filters) are passed as `SCM_RIGHTS`
ancillary data. The client stores them in an array and refers to
them by index in the following commands.

## Commands

The server sends packets whose first character is the command code:

| Code | Meaning |
| ---- | ------- |
| `C`  | call the function at the address |
| `E`  | exit with the given status |
| `F`  | receive file descriptors (in `SCM_RIGHTS` ancillary data) |
| `L`  | close the received file descriptor at the given index |
| `M`  | `mmap()` a memory area, possibly from a received descriptor |
| `O`  | install a seccomp filter (with `PR_SET_NO_NEW_PRIVS`) |
| `S`  | switch to a new stack: copy it and adjust `rsp` and `rbp` |
| `U`  | `munmap()` a memory area |

Using these primitives the server loads and relocates the client's
executable and libraries: the server maps the file segments into its
own address space, applies the relocations, stages the modified
writable data in `memfd`s and then commands the client to map
everything at randomized addresses, with guard pages around the
DSOs, and finally calls the program entry point.
