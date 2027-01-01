// SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause
// Co-Developed: Vibe + GLM (Mistral AI)

#include "ld-so-protocol.h"

#include <asm/prctl.h>
#include <asm/unistd.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/prctl.h>
#include <linux/seccomp.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/*
  Local system call implementations
*/

// int close(int fd)
static int sys_close(int fd) {
	int r;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_close), "D"(fd)
		     : "rcx", "r11", "memory");
	return r;
}

// int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen)
static int sys_connect(int sockfd, const struct sockaddr *addr,
		       socklen_t addrlen) {
	int r;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_connect), "D"(sockfd), "S"(addr), "d"(addrlen)
		     : "rcx", "r11", "memory");
	return r;
}

// void exit(int status)
static void sys_exit(int status) {
	int r;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_exit), "D"(status)
		     : "rcx", "r11", "memory");
}

// long mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset)
static long sys_mmap(void *addr, size_t length, int prot, int flags, int fd,
		     off_t offset) {
	long r;
	register void *_addr asm("rdi") = addr;
	register size_t _length asm("rsi") = length;
	register int _prot asm("rdx") = prot;
	register int _flags asm("r10") = flags;
	register int _fd asm("r8") = fd;
	register off_t _offset asm("r9") = offset;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_mmap), "r"(_addr), "r"(_length), "r"(_prot),
		       "r"(_flags), "r"(_fd), "r"(_offset)
		     : "rcx", "r11", "memory");
	return r;
}

// int munmap(void *addr, size_t length) {
static int sys_munmap(void *addr, size_t length) {
	int r;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_munmap), "r"(addr), "r"(length)
		     : "rcx", "r11", "memory");
	return r;
}

// int mprotect(void *addr, size_t length, int prot)
static int sys_mprotect(void *addr, size_t length, int prot) {
	int r;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_mprotect), "D"(addr), "S"(length), "d"(prot)
		     : "rcx", "r11", "memory");
	return r;
}

// int arch_prctl(int code, unsigned long addr)
static int sys_arch_prctl(int code, unsigned long addr) {
	int r;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_arch_prctl), "D"(code), "S"(addr)
		     : "rcx", "r11", "memory");
	return r;
}

// int prctl(int option, unsigned long arg2)
static int sys_prctl(int option, unsigned long arg2) {
	int r;
	register int _option asm("rdi") = option;
	register unsigned long _arg2 asm("rsi") = arg2;
	register long _unused1 asm("rdx") = 0;
	register long _unused2 asm("r10") = 0;
	register long _unused3 asm("r8") = 0;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_prctl), "r"(_option), "r"(_arg2), "r"(_unused1),
		       "r"(_unused2), "r"(_unused3)
		     : "rcx", "r11", "memory");
	return r;
}

// int seccomp(unsigned int operation, unsigned int flags, void *args);
static int sys_seccomp(unsigned int operation, unsigned int flags, void *args) {
	int r;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_seccomp), "D"(operation), "S"(flags), "d"(args)
		     : "rcx", "r11", "memory");
	return r;
}

// ssize_t recvmsg(int sockfd, struct msghdr *msg, int flags)
static ssize_t sys_recvmsg(int sockfd, struct msghdr *msg, int flags) {
	ssize_t r;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_recvmsg), "D"(sockfd), "S"(msg), "d"(flags)
		     : "rcx", "r11", "memory");
	return r;
}

// ssize_t send(int sockfd, const void *buf, size_t count, int flags)
static ssize_t sys_send(int sockfd, const void *buf, size_t count, int flags) {
	ssize_t r;
	register long _flags asm("r10") = flags;
	register long _unused1 asm("r8") = 0; // destination address
	register long _unused2 asm("r9") = 0; // address length
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_sendto), "D"(sockfd), "S"(buf), "d"(count),
		       "r"(_flags), "r"(_unused1), "r"(_unused2)
		     : "rcx", "r11", "memory");
	return r;
}

// int socket(int domain, int type, int protocol)
static int sys_socket(int domain, int type, int protocol) {
	int r;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_socket), "D"(domain), "S"(type), "d"(protocol)
		     : "rcx", "r11", "memory");
	return r;
}

// ssize_t write(int fd, const void *buf, size_t count)
static ssize_t sys_write(int fd, const void *buf, size_t count) {
	ssize_t r;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_write), "D"(fd), "S"(buf), "d"(count)
		     : "rcx", "r11", "memory");
	return r;
}

/*
  Local library function implementations. The compiler may also
  generate calls to these even in a freestanding environment (see
  GCC manual), so they must be provided with -nostdlib.
*/

// void *memcpy(void *dest, const void *src, size_t n)
void *memcpy(void *dst, const void *src, size_t count) {
	char *d = dst;
	const char *s = src;
	while (count-- > 0)
		*d++ = *s++;
	return dst;
}

// void *memmove(void *dest, const void *src, size_t n)
void *memmove(void *dst, const void *src, size_t count) {
	char *d = dst;
	const char *s = src;
	if (d < s) {
		while (count-- > 0)
			*d++ = *s++;
	} else if (d > s) {
		d += count;
		s += count;
		while (count-- > 0)
			*--d = *--s;
	}
	return dst;
}

// void *memset(void *s, int c, size_t n)
void *memset(void *dst, int c, size_t count) {
	char *d = dst;
	while (count-- > 0)
		*d++ = c;
	return dst;
}

// int memcmp(const void *s1, const void *s2, size_t n)
int memcmp(const void *a, const void *b, size_t count) {
	const unsigned char *x = a;
	const unsigned char *y = b;
	while (count-- > 0) {
		if (*x != *y)
			return *x - *y;
		x++;
		y++;
	}
	return 0;
}

// For some reason, macro CMSG_NXTHDR() doesn't get inlined, so we provide it here
static struct cmsghdr *xCMSG_NXTHDR(struct msghdr *mhdr, struct cmsghdr *cmsg) {
	if ((size_t)cmsg->cmsg_len < sizeof(struct cmsghdr))
		return NULL;

	cmsg = (struct cmsghdr *)((unsigned char *)cmsg +
				  CMSG_ALIGN(cmsg->cmsg_len));
	if ((unsigned char *)(cmsg + 1) >
		    ((unsigned char *)mhdr->msg_control + mhdr->msg_controllen) ||
	    ((unsigned char *)cmsg + CMSG_ALIGN(cmsg->cmsg_len) >
	     ((unsigned char *)mhdr->msg_control + mhdr->msg_controllen)))
		return NULL;
	return cmsg;
}

/*
  Acknowledge a command to the server with a status code, the raw
  system call return value: 0 on success or a negative errno value on
  failure.
*/
static void send_reply(int fd, unsigned char code, long status) {
	struct reply reply = {
		.version = LD_SO_PROTOCOL_VERSION,
		.code = code,
		.status = status,
	};
	sys_send(fd, &reply, sizeof(reply), 0);
}

void _start_c(void);

__attribute__((naked)) void _start(void) {
	asm volatile("andq $-16, %rsp\n"
		     "call _start_c\n");
}

// First function started from kernel
void _start_c(void) {
	int r;

	// Connect to server's UNIX socket
	static const struct sockaddr_un sa = { .sun_family = AF_UNIX,
					       .sun_path = LD_SO_DAEMON_SOCKET };
	int fd = sys_socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		static const char fail[] = "Can't create sockets, exiting\n";
		sys_write(2, fail, sizeof(fail));
		sys_exit(-1);
	}

	r = sys_connect(fd, (const struct sockaddr *)&sa, sizeof(LD_SO_DAEMON_SOCKET) + 1);
	if (r < 0) {
		static const char fail[] = "Can't connect to " LD_SO_DAEMON_SOCKET_NICE
					   ", exiting\n";
		sys_write(2, fail, sizeof(fail));
		sys_exit(-1);
	}

	int fds[1024];

	for (;;) {
		// Get commands from server
		/* Flawfinder: ignore */
		char buf[4096];
		struct packet p;
		struct iovec iov = {
			// TBD the pointers may be stale after stack switch
			.iov_base = &p,
			.iov_len = sizeof(p),
		};
		struct msghdr msg = {
			// TBD the pointers may be stale after stack switch
			.msg_iov = &iov,
			.msg_iovlen = sizeof(iov) / sizeof(struct iovec),
			// TBD the pointers may be stale after stack switch
			.msg_control = buf,
			.msg_controllen = sizeof(buf)
		};
		r = sys_recvmsg(fd, &msg, 0);
		// A full packet must be received
		if (r != sizeof(p))
			sys_exit(-1);

		// The protocol version must match
		if (p.header.version != LD_SO_PROTOCOL_VERSION) {
			send_reply(fd, p.header.code, -EPROTO);
			sys_exit(-1);
		}

		// Process commands from server
		switch (p.header.code) {
		case LD_SO_CMD_CALL: // Call
			// The called function may not return, so
			// acknowledge before calling
			send_reply(fd, p.header.code, 0);
			asm volatile("call *%0\n"
				     :
				     : "r"(p.payload.longval)
				     : "memory");
			break;
		case LD_SO_CMD_EXIT: // Exit
			sys_exit(p.payload.longval);
			break;
		case LD_SO_CMD_FD: { // File descriptors
			long status = 0;
			for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
			     cmsg != NULL; cmsg = xCMSG_NXTHDR(&msg, cmsg)) {
				if (cmsg->cmsg_level == SOL_SOCKET &&
				    cmsg->cmsg_type == SCM_RIGHTS) {
					// Copy only the descriptors, not the header
					size_t length = cmsg->cmsg_len - CMSG_LEN(0);
					if (length > sizeof(fds)) {
						status = -EMSGSIZE;
						break;
					}
					memcpy(&fds, CMSG_DATA(cmsg), length);
					break;
				}
			}
			send_reply(fd, p.header.code, status);
			break;
		}
		case LD_SO_CMD_CLOSE: // cLose
			r = sys_close(fds[p.payload.longval]);
			send_reply(fd, p.header.code, r);
			break;
		case LD_SO_CMD_MMAP: { // Mmap
			long ret = sys_mmap(p.payload.mmap.addr, p.payload.mmap.length,
					    p.payload.mmap.prot, p.payload.mmap.flags,
					    p.payload.mmap.fd == -1 ?
						    -1 : fds[p.payload.mmap.fd],
					    p.payload.mmap.offset);
			send_reply(fd, p.header.code, ret < 0 ? ret : 0);
			break;
		}
		case LD_SO_CMD_MPROTECT: // mProtect
			r = sys_mprotect(p.payload.mprotect.addr,
					 p.payload.mprotect.length,
					 p.payload.mprotect.prot);
			send_reply(fd, p.header.code, r);
			break;
		case LD_SO_CMD_SECCOMP: { // seccOmp
			r = sys_prctl(PR_SET_NO_NEW_PRIVS, 1);
			if (r < 0) {
				send_reply(fd, p.header.code, r);
				break;
			}

			struct sock_fprog seccomp;
			seccomp.len = p.payload.seccomp.len;
			seccomp.filter = p.payload.seccomp.filter;
			r = sys_seccomp(SECCOMP_SET_MODE_FILTER,
					p.payload.seccomp.flags, &seccomp);
			send_reply(fd, p.header.code, r);
			break;
		}
		case LD_SO_CMD_SET_FS: // Set thread pointer
			r = sys_arch_prctl(ARCH_SET_FS, p.payload.longval);
			send_reply(fd, p.header.code, r);
			break;
		case LD_SO_CMD_STACK: // Switch stack
			// TBD the switch may make the pointers stale
			memcpy(p.payload.stack.dst, p.payload.stack.src,
				p.payload.stack.length);
			asm volatile(
				"subq %%rsp, %%rbp\n"
				"subq %0, %%rsp\n"
				"addq %%rsp, %%rbp\n"
				:
				: "r"(p.payload.stack.delta)
				: "memory");
			send_reply(fd, p.header.code, 0);
			break;
		case LD_SO_CMD_MUNMAP: // mUnmap
			r = sys_munmap(p.payload.munmap.addr,
				       p.payload.munmap.length);
			send_reply(fd, p.header.code, r);
			break;
		default:
			// Unknown command: report and continue
			send_reply(fd, p.header.code, -ENOSYS);
			break;
		}
	}
}
