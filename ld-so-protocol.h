// SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause
// Co-Developed: Vibe + GLM (Mistral AI)

#ifndef LD_SO_PROTOCOL_H
#define LD_SO_PROTOCOL_H

#include <sys/types.h>

#define LD_SO_DAEMON_SOCKET_NICE "ld-so-daemon"
#define LD_SO_DAEMON_SOCKET "\0"LD_SO_DAEMON_SOCKET_NICE

/*
  Protocol version 2: versioned packet headers, status replies from
  the client for every command except Exit, and new commands for
  mprotect() and setting the FS base (arch_prctl(ARCH_SET_FS)).

  The client never sends anything else. Replies are pure status
  reports used for error detection, never for security decisions.
*/
#define LD_SO_PROTOCOL_VERSION 2

/* Commands */
#define LD_SO_CMD_CALL 'C'     // Call function at address
#define LD_SO_CMD_EXIT 'E'     // Exit with status
#define LD_SO_CMD_FD 'F'       // Receive file descriptors
#define LD_SO_CMD_CLOSE 'L'    // cLose received file descriptor
#define LD_SO_CMD_MMAP 'M'     // mmap() memory area
#define LD_SO_CMD_SECCOMP 'O'  // seccOmp() install filter
#define LD_SO_CMD_STACK 'S'    // Switch stack
#define LD_SO_CMD_MUNMAP 'U'   // mUnmap() memory area
#define LD_SO_CMD_MPROTECT 'P' // mprotect() memory area
#define LD_SO_CMD_SET_FS 'A'   // set FS bAse (thread pointer)

struct packet_header {
	unsigned char version;
	unsigned char code;
	unsigned short payload_length;
};

struct mmap_args {
	void *addr;
	size_t length;
	int prot;
	int flags;
	int fd;
	off_t offset;
};

struct munmap_args {
	void *addr;
	size_t length;
};

struct mprotect_args {
	void *addr;
	size_t length;
	int prot;
};

struct seccomp_args {
	unsigned short len;
	void *filter;
	unsigned int flags;
};

struct stack_args {
	void *dst, *src;
	size_t length;
	unsigned long delta;
};

union packet_payload {
	struct mmap_args mmap;
	struct munmap_args munmap;
	struct mprotect_args mprotect;
	struct seccomp_args seccomp;
	struct stack_args stack;
	unsigned long longval;
};

struct packet {
	struct packet_header header;
	union packet_payload payload;
};

/*
  Reply sent by the client after each command except Exit. Status is
  the raw system call return value: 0 on success or a negative errno
  value on failure.
*/
struct reply {
	unsigned char version;
	unsigned char code; // command being acknowledged
	unsigned short reserved;
	long status;
};

#endif // LD_SO_PROTOCOL_H
