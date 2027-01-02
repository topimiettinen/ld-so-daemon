// SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause

#pragma once

#include <sys/types.h>

int read_lib_tls(void);
int *get_copied_data(void);
ssize_t sys_write(int fd, const void *buf, size_t count);
void sys_exit(int status);
