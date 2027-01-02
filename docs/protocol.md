<!-- SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause -->

# ld.so-daemon wire protocol

The authoritative definition of the packets is
[`ld-so-protocol.h`](../ld-so-protocol.h); this document is a
readable overview. The current protocol version is 2: packets have
versioned headers, the client acknowledges each command with a
status reply and there are new commands for `mprotect()` and setting
the FS base, see the header for details.

## Transport

The server listens on the abstract UNIX socket `\0ld-so-daemon`
(`AF_UNIX`, `SOCK_STREAM`). The client connects and then only
executes commands from the server and sends status replies back: it
doesn't send anything else.

File descriptors (executables, libraries, `memfd`s holding
relocated data and seccomp filters) are passed as `SCM_RIGHTS`
ancillary data. The client stores them in an array and refers to
them by index in the following commands.

## Commands

The server sends packets with a versioned header
(`struct packet_header`), where the command code is one of:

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
| `P`  | `mprotect()` a memory area |
| `A`  | set the FS base (thread pointer) with `arch_prctl(ARCH_SET_FS)` |

## Replies

The client acknowledges every command except `E` with a `struct
reply`, containing the protocol version, the command code being
acknowledged and the raw system call return value: 0 on success or a
negative errno value on failure. The replies are used only for error
detection, never for security decisions. The server sets a receive
timeout on the socket so that a stuck client cannot stall it.

Using these primitives the server loads and relocates the client's
executable and libraries. It first plans all files so that global
symbol lookup, copy relocations and the static TLS layout can be
resolved across file boundaries. The server maps the file segments
into its own address space, applies the relocations, stages the
modified writable data and BSS in `memfd`s and classifies pages using
`PT_GNU_RELRO`.

It then commands the client to map everything, with RELRO pages
read-only from the start and other writable pages left writable.
`ET_DYN` files receive randomized addresses; fixed-address `ET_EXEC`
files are mapped at their linked addresses. Guard pages are added
around the mappings. When TLS is present, the server also installs a
static TLS block, a dynamic thread vector and the thread pointer with
the `A` command. Global-dynamic code uses the loaded runtime's
`__tls_get_addr` implementation with this vector.

After all mappings and TLS are ready, the server installs the seccomp
filter and calls `DT_INIT` and `DT_INIT_ARRAY` constructors, starting
with libraries and finishing with the executable. The program entry
point is called last.
