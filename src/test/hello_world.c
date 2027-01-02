// SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause

#include "hello_world_lib.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

// bss
char foo[8192];

// relocations
const char msg[] = "Hello World from ld-so-daemon!\n/proc/self/maps:\n";
volatile size_t msg_size = sizeof(msg);
const char *ptr = msg;

// First function started from kernel
void _start(void) {
	msg_size = sizeof(msg);
	sys_write(STDOUT_FILENO, ptr, msg_size);
	sys_write_v2(STDOUT_FILENO, "Versioned symbol call worked!\n",
		     sizeof("Versioned symbol call worked!\n") - 1);

	int fd = sys_open("/proc/self/maps", O_RDONLY | O_NOCTTY | O_CLOEXEC, 0);
	if (fd < 0) {
		sys_write(STDERR_FILENO, "Can't open /proc/self/maps\n", sizeof("Can't open /proc/self/maps\n"));
		sys_exit(EXIT_FAILURE);
	}

	int r;
	do {
		char buf[4096];
		r = sys_read(fd, buf, sizeof(buf));
		if (r > 0)
			sys_write(STDOUT_FILENO, buf, r);
	} while (r > 0);

	sys_close(fd);

	sys_exit(EXIT_SUCCESS);
}
