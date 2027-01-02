// SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause

#include "reloc_lib.h"

extern int copied_data;

__thread int main_tls = 40;

void main_legacy_init(void) {
	main_tls++;
}

__attribute__((constructor)) static void main_array_init(void) {
	copied_data++;
	main_tls++;
}

static void fail(int status) {
	static const char message[] = "relocation/TLS/constructor test failed\n";

	sys_write(2, message, sizeof(message) - 1);
	sys_exit(status);
}

void _start(void) {
	static const char success[] =
		"copy relocations, TLS and constructors worked!\n";

	if (copied_data != 33)
		fail(1);
	if (main_tls != 42)
		fail(2);
	if (read_lib_tls() != 74)
		fail(3);
	if (get_copied_data() != &copied_data)
		fail(4);
	copied_data = 50;
	if (*get_copied_data() != 50)
		fail(5);
	sys_write(1, success, sizeof(success) - 1);
	sys_exit(0);
}
