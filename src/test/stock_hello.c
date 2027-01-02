// SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause

#include <unistd.h>

int main(void) {
	static const char message[] = "Hello from stock write!\n";
	ssize_t written = write(STDOUT_FILENO, message, sizeof(message) - 1);

	return written == (ssize_t)(sizeof(message) - 1) ? 0 : 1;
}
