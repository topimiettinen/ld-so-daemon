// SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause

#include "reloc_lib.h"

#include <asm/unistd.h>

struct tls_index {
	unsigned long module;
	unsigned long offset;
};

struct dtv_entry {
	void *pointer;
	unsigned long counter;
};

int copied_data = 30;
__thread int gd_tls = 10;
__thread int ie_tls __attribute__((tls_model("initial-exec"))) = 20;
extern __thread int main_tls;

void *__tls_get_addr(const struct tls_index *index) {
	struct dtv_entry *dtv;

	asm volatile("mov %%fs:8, %0" : "=r"(dtv));
	return (char *)dtv[index->module].pointer + index->offset;
}

void lib_legacy_init(void) {
	copied_data++;
	ie_tls++;
}

__attribute__((constructor)) static void lib_array_init(void) {
	copied_data++;
	gd_tls++;
}

int read_lib_tls(void) {
	return gd_tls + ie_tls + main_tls;
}

int *get_copied_data(void) {
	return &copied_data;
}

ssize_t sys_write(int fd, const void *buf, size_t count) {
	ssize_t r;

	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_write), "D"(fd), "S"(buf), "d"(count)
		     : "rcx", "r11", "memory");
	return r;
}

void sys_exit(int status) {
	int r;

	asm volatile("syscall"
		     : "=a"(r)
		     : "0"(__NR_exit), "D"(status)
		     : "rcx", "r11", "memory");
}
