// SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause

#include <asm/unistd.h>

extern int ifunc_function(void);
extern int call_ifunc(void);

static void sys_exit(int status) {
	int r;

	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_exit), "D"(status)
		     : "rcx", "r11", "memory");
}

void _start_c(void) __attribute__((visibility("hidden")));

__attribute__((naked)) void _start(void) {
	asm volatile("andq $-16, %rsp\n"
		     "call _start_c\n");
}

void _start_c(void) {
	int result = ifunc_function();

	if (result == 42)
		result = call_ifunc();
	sys_exit(result);
}
