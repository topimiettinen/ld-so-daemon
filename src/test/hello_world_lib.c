// SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause

#include "hello_world_lib.h"

#include <asm/unistd.h>
#include <stdlib.h>
#include <unistd.h>

/*
  Data segment with a relocation, for testing RELRO classification.
*/
const char *const lib_data = "Hello World from ld-so-daemon!\n";

/*
  Local system call implementations
*/

// int close(int fd)
int sys_close(int fd) {
	int r;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_close), "D"(fd)
		     : "rcx", "r11", "memory");
	return r;
}

// void exit(int status)
void sys_exit(int status) {
	int r;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_exit), "D"(status)
		     : "rcx", "r11", "memory");
}

// int open(const char *pathname, int flags, mode_t mode)
int sys_open(const char *pathname, int flags, mode_t mode) {
	int r;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_open), "D"(pathname), "S"(flags), "d"(mode)
		     : "rcx", "r11", "memory");
	return r;
}

// ssize_t read(int fd, void *buf, size_t count)
ssize_t sys_read(int fd, void *buf, size_t count) {
	ssize_t r;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_read), "D"(fd), "S"(buf), "d"(count)
		     : "rcx", "r11", "memory");
	return r;
}

// ssize_t write(int fd, const void *buf, size_t count)
ssize_t sys_write(int fd, const void *buf, size_t count) {
	ssize_t r;
	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_write), "D"(fd), "S"(buf), "d"(count)
		     : "rcx", "r11", "memory");
	return r;
}

// Version 2.0 variant of sys_write with additional behavior
ssize_t sys_write_v2(int fd, const void *buf, size_t count) {
	// Version 2.0 adds a simple prefix before writing
	static const char prefix[] = "[v2] ";
	sys_write(fd, prefix, sizeof(prefix) - 1);
	return sys_write(fd, buf, count);
}
