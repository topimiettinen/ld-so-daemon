// SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause

static int implementation(void) {
	return 42;
}

static void *resolve_ifunc(void) {
	return (void *)&implementation;
}

int ifunc_function(void) __attribute__((ifunc("resolve_ifunc")));
static int local_ifunc(void) __attribute__((ifunc("resolve_ifunc")));

int call_ifunc(void) {
	return local_ifunc();
}
