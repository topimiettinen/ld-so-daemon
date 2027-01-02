// SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause

#define _GNU_SOURCE
#include "config.h"
#include "ld-so-protocol.h"

#include <assert.h>
#include <errno.h>
#include <elf.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <selinux/selinux.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <systemd/sd-daemon.h>
#include <systemd/sd-login.h>
#include <sys/random.h>
#include <unistd.h>

#define MAX_EVENTS 10
#define MAX_FILES 256
#define STD_MAPS 6 // vvar + vvar_vclock + vdso + vsyscall + stack + heap
#define MAX_MAPS (MAX_FILES + STD_MAPS)
#define MAX_MAPPING_RANGES 3

//#define DEBUG 1
//#define DEBUG_RND_ADDR 1
//#define DEBUG_PID_MAPS 1
#if DEBUG
#define DPRINTF(format, ...)						\
	fprintf(stderr, "%s: " format, __FUNCTION__, ##__VA_ARGS__)

#if DEBUG_RND_ADDR
#define DPRINTF_RND_ADDR DPRINTF
#else // DEBUG_RND_ADDR
#define DPRINTF_RND_ADDR(format, ...) do { } while (0)
#endif // DEBUG_RND_ADDR

#if DEBUG_PID_MAPS
#define DPRINTF_PID_MAPS DPRINTF
#else // DEBUG_PID_MAPS
#define DPRINTF_PID_MAPS(format, ...) do { } while (0)
#endif // DEBUG_PID_MAPS

#else // DEBUG
#define DPRINTF(format, ...) do { } while (0)
#define DPRINTF_RND_ADDR DPRINTF
#define DPRINTF_PID_MAPS DPRINTF
#endif // DEBUG

// TODO assumes page size of 4096
#define PAGE_BITS 12
#define PAGE_SIZE (1 << PAGE_BITS)
#define PAGE_MASK (~(PAGE_SIZE - 1))
#define PAGE_ALIGN_UP(size) (((size) + (PAGE_SIZE - 1)) & PAGE_MASK)

// TODO assumes x86-64
#define ELF_MACHINE EM_X86_64

#ifdef FORCE_CLIENT
#undef CLIENT
#define CLIENT FORCE_CLIENT
#endif

struct mapping {
	unsigned long start;
	unsigned long stop;
};

struct mapping_range {
	unsigned long start, stop;
	int prot;
	off_t offset;
};

struct mmap_list {
	struct mmap_args mmap;
	int our_fd;
	bool our_fd_private;
	void *our_mmap;
	int file_id;
	bool bss;
	struct mapping_range ranges[MAX_MAPPING_RANGES];
	size_t n_ranges;
	struct mmap_list *next;
};

struct version_def {
	Elf64_Half ndx;
	const char *name;
	struct version_def *next;
};

struct version_need {
	const char *file;
	const char *name;
	Elf64_Half other;
	struct version_need *next;
};

struct loaded_file;
struct deferred_relocation;

struct deferred_relocation_list {
	struct deferred_relocation *head;
	struct deferred_relocation *tail;
};

struct tls_module {
	unsigned int id;
	long offset;
	unsigned long vaddr;
	unsigned long file_size;
	unsigned long memory_size;
	unsigned long align;
};

struct symtab_list {
	const Elf64_Sym *symtab;
	const char *strtab;
	unsigned int n_symbols;
	const Elf64_Versym *versym;
	struct version_def *verdefs;
	struct version_need *verneeds;
	unsigned long their_base;
	void *image;
	unsigned long image_size;
	struct loaded_file *file;
	struct symtab_list *next;
};

struct loaded_file {
	int file_id;
	int fd;
	bool call;
	void *image;
	size_t image_size;
	const Elf64_Ehdr *elf_header;
	unsigned long their_base;
	unsigned long max_addr;
	void *our_base;
	unsigned long relro_start;
	unsigned long relro_end;
	struct mmap_list *mmaps;
	struct symtab_list *symtab;
	struct tls_module tls;
	bool has_tls;
	unsigned long init;
	unsigned long init_array;
	unsigned long init_array_size;
	struct deferred_relocation_list deferred_relocations;
	struct loaded_file *next;
};

struct client_info {
	int fd;
	struct ucred creds;
	char *unit;
	char *pidcon;
	char *peercon;
	struct mapping maps[MAX_MAPS];
	struct mapping exec_maps[MAX_MAPS];
	int n_maps;
	int n_exec_maps;
	struct symtab_list *symtabs;
	struct loaded_file *files;
	struct loaded_file *files_tail;
	struct loaded_file *executable;
	unsigned long tls_size;
	unsigned int tls_count;
	size_t n_deferred_relocations;
};

static unsigned long random_address_mask;
static int getrandom_bytes;
static int user_va_space_bits;
static bool selinux_enabled;

// Set socket nonblocking
static void set_nonblock(int fd) {
	int r;

	r = fcntl(fd, F_SETFL, O_NONBLOCK);
	if (r < 0) {
		perror("fcntl");
		exit(EXIT_FAILURE);
	}
}

// Register new file descriptors for epoll()ing
static void epoll_register(int epollfd, int fd, int events) {
	int r;

	struct epoll_event ev;
	ev.events = events;
	ev.data.fd = fd;
	r = epoll_ctl(epollfd, EPOLL_CTL_ADD, fd, &ev);
	if (r < 0) {
		perror("epoll_ctl: add listen_sock");
		exit(EXIT_FAILURE);
	}
}

// Enable socket options SO_PASSCRED, SO_PASSSEC
static void set_options(int fd) {
	int r;
	static const int one = 1;
	static const int options[] = { SO_PASSCRED, SO_PASSSEC };

	for (unsigned int i = 0; i < sizeof(options) / sizeof(int); i++) {
		r = setsockopt(fd, SOL_SOCKET, options[i], &one, sizeof(one));
		if (r < 0) {
			perror("setsockopt");
			exit(EXIT_FAILURE);
		}
	}
}

// Get client's PID, UID, GID
static void get_cred(int fd, size_t size, struct ucred *ret_ucred) {
	int r;
	socklen_t ret_size = size;
	r = getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ret_ucred, &ret_size);
	if (r < 0 || ret_size != size) {
		perror("getsockopt");
		exit(EXIT_FAILURE);
	}
}

/*
  Get needed random bytes, never giving up.
*/
static void get_random(void *data, size_t bytes) {
	for (;;) {
		ssize_t r = getrandom(data, bytes, GRND_RANDOM);
		if (r == bytes)
			return;
	}
}

static int probe_user_va_space_bits(int max_bits) {
	for (int bits = max_bits; bits >= 33; bits--) {
		void *addr = (void *)((1UL << bits) - 2 * PAGE_SIZE);
		void *ret = mmap(addr, PAGE_SIZE, PROT_NONE,
				 MAP_ANONYMOUS | MAP_PRIVATE |
				 MAP_FIXED_NOREPLACE,
				 -1, 0);
		if (ret == MAP_FAILED)
			continue;

		int r = munmap(ret, PAGE_SIZE);
		if (r < 0) {
			perror("munmap");
			abort();
		}

		return bits;
	}

	return 35;
}

// Find a random free address range
static unsigned long get_free_address(const struct client_info *client,
				      size_t size) {
	for (;;) {
		unsigned long addr;
	retry:
		get_random(&addr, getrandom_bytes);

		addr <<= PAGE_BITS;
		addr &= random_address_mask;

		DPRINTF_RND_ADDR("checking %lx + %zx < %lx\n", addr, size,
				 random_address_mask);
		if (addr + size >= random_address_mask)
			goto retry;

		for (int i = 0; i < client->n_maps; i++) {
			DPRINTF_RND_ADDR("checking %lx < %lx + %zx < %lx\n",
					 client->maps[i].start, addr, size,
					 client->maps[i].stop);
			if (addr < client->maps[i].stop &&
			    addr + size > client->maps[i].start)
				goto retry;
		}
		DPRINTF_RND_ADDR("found %lx\n", addr);
		return addr;
	}
}

// Initialize a command packet
static void init_packet(struct packet *p, char code) {
	memset(p, 0, sizeof(*p));
	p->header.version = LD_SO_PROTOCOL_VERSION;
	p->header.code = code;
	p->header.payload_length = sizeof(p->payload);
}

// Send a packet, possibly also file descriptors (one ATM), without
// waiting for a reply
static int send_packet_noack(struct client_info *client, struct packet *p, int fd) {
	union {
		char buf[CMSG_SPACE(sizeof(fd))];
		struct cmsghdr align;
	} u;

	struct iovec iov = {
		.iov_base = p,
		.iov_len = sizeof(*p),
	};
	struct msghdr msg = {
		.msg_iov = &iov,
		.msg_iovlen = sizeof(iov) / sizeof(struct iovec),
	};

	if (fd >= 0) {
		msg.msg_control = u.buf;
		msg.msg_controllen = sizeof(u.buf);

		struct cmsghdr *cmsg;
		cmsg = CMSG_FIRSTHDR(&msg);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(fd));
		memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));
	}
	ssize_t sent = sendmsg(client->fd, &msg, MSG_NOSIGNAL);
	if (sent == -1)
		return -errno;
	return 0;
}

// Read a status reply from the client
static int recv_reply(struct client_info *client, const struct packet *p) {
	struct reply reply;
	char *buf = (char *)&reply;
	size_t got = 0;

	while (got < sizeof(reply)) {
		ssize_t r = recv(client->fd, buf + got, sizeof(reply) - got, 0);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			return -ECONNRESET;
		got += r;
	}

	if (reply.version != LD_SO_PROTOCOL_VERSION ||
	    reply.code != p->header.code)
		return -EPROTO;

	return reply.status;
}

// Send a command and check the client's status reply
static int send_command(struct client_info *client, struct packet *p, int fd) {
	int r = send_packet_noack(client, p, fd);
	if (r < 0)
		return r;
	return recv_reply(client, p);
}

// Send a file descriptor
static int send_fd(struct client_info *client, int fd) {
	struct packet p;
	init_packet(&p, LD_SO_CMD_FD);
	return send_command(client, &p, fd);
}

// Send Call command
static int send_call(struct client_info *client, unsigned long address) {
	struct packet p;
	init_packet(&p, LD_SO_CMD_CALL);
	p.payload.longval = address;
	return send_command(client, &p, -1);
}

// Set the thread pointer
static int send_set_fs(struct client_info *client, unsigned long address) {
	struct packet p;
	init_packet(&p, LD_SO_CMD_SET_FS);
	p.payload.longval = address;
	return send_command(client, &p, -1);
}

// Send cLose command
static int send_close(struct client_info *client, int fd) {
	struct packet p;
	init_packet(&p, LD_SO_CMD_CLOSE);
	p.payload.longval = fd;
	return send_command(client, &p, -1);
}

// Send Mmap command
static int send_mmap(struct client_info *client, void *addr,
		     size_t length, int prot, int flags, int fd,
		     off_t offset) {
	struct packet p;
	init_packet(&p, LD_SO_CMD_MMAP);
	p.payload.mmap.addr = addr;
	p.payload.mmap.length = length;
	p.payload.mmap.prot = prot;
	p.payload.mmap.flags = flags;
	p.payload.mmap.fd = fd;
	p.payload.mmap.offset = offset;
	return send_command(client, &p, -1);
}

// Send mUnmap command
static int send_munmap(struct client_info *client,
		       unsigned long start, size_t length) {
	struct packet p;
	init_packet(&p, LD_SO_CMD_MUNMAP);
	p.payload.munmap.addr = (void *)start;
	p.payload.munmap.length = length;
	return send_command(client, &p, -1);
}

// Send mProtect command
static int send_mprotect(struct client_info *client, void *addr,
			 size_t length, int prot) {
	struct packet p;
	init_packet(&p, LD_SO_CMD_MPROTECT);
	p.payload.mprotect.addr = addr;
	p.payload.mprotect.length = length;
	p.payload.mprotect.prot = prot;
	return send_command(client, &p, -1);
}

// Send seccOmp command
static int send_seccomp(struct client_info *client,
			unsigned short len, void *filter, unsigned int flags) {
	struct packet p;
	init_packet(&p, LD_SO_CMD_SECCOMP);
	p.payload.seccomp.len = len;
	p.payload.seccomp.filter = filter;
	p.payload.seccomp.flags = flags;
	return send_command(client, &p, -1);
}

// Send Switch stack
static int send_switch_stack(struct client_info *client, void *dst, void *src,
			     size_t length, unsigned long delta) {
	struct packet p;
	init_packet(&p, LD_SO_CMD_STACK);
	p.payload.stack.dst = dst;
	p.payload.stack.src = src;
	p.payload.stack.length = length;
	p.payload.stack.delta = delta;
	return send_command(client, &p, -1);
}

/*
  Make all writable file backed segments of a loaded file read-only,
  as explicitly requested by a profile W directive. By default only
  pages covered by PT_GNU_RELRO are read-only.
*/
static int protect_writable_segments(struct client_info *client,
				     const struct loaded_file *file) {
	int ret = 0;

	for (const struct mmap_list *l = file->mmaps; l; l = l->next) {
		// Only file backed segments, not BSS
		if (l->bss || l->mmap.fd == -1 || !(l->mmap.prot & PROT_WRITE))
			continue;

		void *addr = (void *)(file->their_base +
				      (unsigned long)l->mmap.addr);
		int prot = l->mmap.prot & ~PROT_WRITE;
		int r = send_mprotect(client, addr, l->mmap.length, prot);
		if (r < 0) {
			fprintf(stderr, "mprotect file %d: %s\n", file->file_id,
				strerror(-r));
			ret = r;
		}
	}
	return ret;
}

static int classify_page(const struct mmap_list *l, unsigned long addr,
			 unsigned long relro_start, unsigned long relro_end) {
	int prot = l->mmap.prot;

	if (addr >= relro_start && addr < relro_end)
		prot &= ~PROT_WRITE;
	return prot;
}

static size_t classify_segment(struct mmap_list *l, unsigned long relro_start,
			       unsigned long relro_end) {
	unsigned long start = (unsigned long)l->mmap.addr;
	unsigned long end = start + PAGE_ALIGN_UP(l->mmap.length);
	size_t count = 0;

	if (l->mmap.fd == -1 || !(l->mmap.prot & PROT_WRITE)) {
		l->ranges[0].start = start;
		l->ranges[0].stop = start + l->mmap.length;
		l->ranges[0].prot = l->mmap.prot;
		l->ranges[0].offset = l->mmap.offset;
		return 1;
	}

	while (start < end) {
		int prot = classify_page(l, start, relro_start, relro_end);
		unsigned long stop = start + PAGE_SIZE;

		while (stop < end &&
		       classify_page(l, stop, relro_start, relro_end) == prot)
			stop += PAGE_SIZE;
		assert(count < MAX_MAPPING_RANGES);
		l->ranges[count].start = start;
		l->ranges[count].stop = stop;
		l->ranges[count].prot = prot;
		l->ranges[count].offset = start - (unsigned long)l->mmap.addr;
		count++;
		start = stop;
	}
	return count;
}

static void dump_symbols(const struct client_info *client) {
#if DEBUG
	for (struct symtab_list *p = client->symtabs; p; p = p->next) {
		for (unsigned int i = 0; i < p->n_symbols; i++) {
			const Elf64_Sym *symbol = &p->symtab[i];
			DPRINTF("Symbol %u name %s (%u) value %lx shndx %x addr %lx\n", i,
				&p->strtab[symbol->st_name],
				symbol->st_name, symbol->st_value, symbol->st_shndx,
				p->their_base + symbol->st_value);
		}
	}
#endif
}

/*
  Parse .gnu.version_d section: version definitions in a DSO.
  Each Elf64_Verdef entry has one or more Elf64_Verdaux auxiliary
  entries. The first auxiliary entry is the version name itself;
  subsequent entries are parent versions in the version hierarchy.
*/
static struct version_def *parse_verdef(void *image, const Elf64_Shdr *section,
					const char *strtab) {
	struct version_def *defs = NULL, *tail = NULL;
	const Elf64_Verdef *verdef = (void *)((unsigned long)image + section->sh_offset);

	while (verdef) {
		const Elf64_Verdaux *verdaux = (void *)((unsigned long)verdef + verdef->vd_aux);
		if (verdef->vd_cnt > 0 && verdaux) {
			struct version_def *new = malloc(sizeof(*new));
			new->ndx = verdef->vd_ndx;
			new->name = &strtab[verdaux->vda_name];
			new->next = NULL;
			DPRINTF("verdef ndx %u name %s flags %x\n",
				verdef->vd_ndx, new->name, verdef->vd_flags);
			if (tail)
				tail->next = new;
			else
				defs = new;
			tail = new;
		}
		if (verdef->vd_next)
			verdef = (void *)((unsigned long)verdef + verdef->vd_next);
		else
			verdef = NULL;
	}
	return defs;
}

/*
  Parse .gnu.version_r section: version requirements from other DSOs.
  Each Elf64_Verneed entry has one or more Elf64_Vernaux auxiliary
  entries with the needed version name.
*/
static struct version_need *parse_verneed(void *image, const Elf64_Shdr *section,
					  const char *strtab) {
	struct version_need *needs = NULL, *tail = NULL;
	const Elf64_Verneed *verneed = (void *)((unsigned long)image + section->sh_offset);

	while (verneed) {
		const char *file = &strtab[verneed->vn_file];
		const Elf64_Vernaux *vernaux = (void *)((unsigned long)verneed + verneed->vn_aux);
		for (unsigned int j = 0; j < verneed->vn_cnt && vernaux; j++) {
			struct version_need *new = malloc(sizeof(*new));
			new->file = file;
			new->name = &strtab[vernaux->vna_name];
			new->other = vernaux->vna_other;
			new->next = NULL;
			DPRINTF("verneed file %s name %s other %u flags %x\n",
				file, new->name, vernaux->vna_other, vernaux->vna_flags);
			if (tail)
				tail->next = new;
			else
				needs = new;
			tail = new;
			if (vernaux->vna_next)
				vernaux = (void *)((unsigned long)vernaux + vernaux->vna_next);
			else
				vernaux = NULL;
		}
		if (verneed->vn_next)
			verneed = (void *)((unsigned long)verneed + verneed->vn_next);
		else
			verneed = NULL;
	}
	return needs;
}

// Find version name for a given version index in a symtab
static const char *get_version_name(const struct symtab_list *symtab, Elf64_Half ndx) {
	if (ndx == VER_NDX_LOCAL || ndx == VER_NDX_GLOBAL)
		return NULL;
	for (struct version_def *d = symtab->verdefs; d; d = d->next) {
		if (d->ndx == ndx)
			return d->name;
	}
	return NULL;
}

// Find required version name for a symbol index in a symtab
static const char *get_required_version(const struct symtab_list *symtab,
					unsigned int symbol_index) {
	if (!symtab->versym)
		return NULL;
	Elf64_Versym vs = symtab->versym[symbol_index];
	Elf64_Half ndx = vs & 0x7fff;
	if (ndx == VER_NDX_LOCAL || ndx == VER_NDX_GLOBAL)
		return NULL;
	for (struct version_need *n = symtab->verneeds; n; n = n->next) {
		if (n->other == ndx)
			return n->name;
	}
	return NULL;
}

// Check if a definition matches a required version
static bool version_matches(const struct symtab_list *def_symtab,
			    unsigned int def_index, const char *required_version) {
	if (!required_version)
		return true;
	const char *def_version = get_version_name(def_symtab,
			def_symtab->versym ? def_symtab->versym[def_index] & 0x7fff : VER_NDX_GLOBAL);
	if (!def_version)
		return false;
	return strcmp(def_version, required_version) == 0;
}

struct symbol_match {
	struct symtab_list *symtab;
	const Elf64_Sym *symbol;
};

struct deferred_relocation {
	unsigned long offset;
	unsigned long addend;
	unsigned int type;
	struct symbol_match match;
	struct deferred_relocation *next;
};

static bool symbol_is_hidden(const Elf64_Sym *symbol) {
	unsigned char visibility = ELF64_ST_VISIBILITY(symbol->st_other);

	return ELF64_ST_BIND(symbol->st_info) == STB_LOCAL ||
		visibility == STV_INTERNAL || visibility == STV_HIDDEN;
}

static bool symbol_is_local(const Elf64_Sym *symbol) {
	return symbol_is_hidden(symbol) ||
		ELF64_ST_VISIBILITY(symbol->st_other) == STV_PROTECTED;
}

static bool find_global_symbol(struct client_info *client, const char *name,
			       const char *version,
			       const struct loaded_file *skip,
			       struct symbol_match *match) {
	for (struct symtab_list *p = client->symtabs; p; p = p->next) {
		if (p->file == skip)
			continue;
		for (unsigned int i = 0; i < p->n_symbols; i++) {
			const Elf64_Sym *symbol = &p->symtab[i];
			if (symbol->st_shndx == SHN_UNDEF || symbol_is_hidden(symbol) ||
			    strcmp(&p->strtab[symbol->st_name], name) != 0 ||
			    !version_matches(p, i, version))
				continue;
			match->symtab = p;
			match->symbol = symbol;
			DPRINTF("Found symbol %s version %s value %lx\n", name,
				version ? version : "(none)",
				p->their_base + symbol->st_value);
			return true;
		}
	}
	return false;
}

static bool resolve_symbol(struct client_info *client,
			   struct loaded_file *requesting_file,
			   unsigned int index, const struct loaded_file *skip,
			   struct symbol_match *match) {
	struct symtab_list *requesting = requesting_file->symtab;
	const Elf64_Sym *symbol;
	const char *version = NULL;

	if (!requesting || index >= requesting->n_symbols)
		return false;
	symbol = &requesting->symtab[index];
	if (requesting->versym) {
		Elf64_Half ndx = requesting->versym[index] & 0x7fff;
		if (symbol->st_shndx == SHN_UNDEF)
			version = get_required_version(requesting, index);
		else
			version = get_version_name(requesting, ndx);
	}

	if (!skip && symbol->st_shndx != SHN_UNDEF && symbol_is_local(symbol)) {
		match->symtab = requesting;
		match->symbol = symbol;
		return true;
	}
	if (find_global_symbol(client, &requesting->strtab[symbol->st_name],
			       version, skip, match))
		return true;
	if (!skip && symbol->st_shndx != SHN_UNDEF) {
		match->symtab = requesting;
		match->symbol = symbol;
		return true;
	}
	return false;
}

static bool valid_symbol_match(const struct symbol_match *match) {
	return match->symtab && match->symtab->file && match->symbol;
}

static unsigned long get_symbol_address(const struct symbol_match *match) {
	if (!valid_symbol_match(match))
		return 0;
	return match->symtab->their_base + match->symbol->st_value;
}

static int defer_relocation(struct client_info *client,
			    struct loaded_file *file,
			    const Elf64_Rela *rela, unsigned int type,
			    const struct symbol_match *match) {
	struct deferred_relocation *new;

	if (client->n_deferred_relocations == SIZE_MAX)
		return -EOVERFLOW;
	new = calloc(1, sizeof(*new));
	if (!new)
		return -ENOMEM;
	new->offset = rela->r_offset;
	new->addend = rela->r_addend;
	new->type = type;
	if (match)
		new->match = *match;
	if (file->deferred_relocations.tail)
		file->deferred_relocations.tail->next = new;
	else
		file->deferred_relocations.head = new;
	file->deferred_relocations.tail = new;
	client->n_deferred_relocations++;
	return 0;
}

static unsigned long find_got_offset(const struct loaded_file *file,
				     unsigned int symbol, unsigned int type) {
	const Elf64_Ehdr *elf_header = file->elf_header;

	for (unsigned int i = 0; i < elf_header->e_shnum; i++) {
		const Elf64_Shdr *section = (void *)((unsigned long)file->image +
					       elf_header->e_shoff +
					       elf_header->e_shentsize * i);
		if (section->sh_type != SHT_RELA || section->sh_entsize == 0)
			continue;
		size_t count = section->sh_size / section->sh_entsize;
		for (size_t j = 0; j < count; j++) {
			const Elf64_Rela *rela = (void *)((unsigned long)file->image +
						    section->sh_offset +
						    section->sh_entsize * j);
			if (ELF64_R_SYM(rela->r_info) == symbol &&
			    ELF64_R_TYPE(rela->r_info) == type)
				return rela->r_offset;
		}
	}
	return ULONG_MAX;
}

static bool is_tls_module_relocation(unsigned int type) {
	return type == R_X86_64_DTPMOD64 || type == R_X86_64_DTPOFF64 ||
		type == R_X86_64_DTPOFF32 || type == R_X86_64_TPOFF64 ||
		type == R_X86_64_TPOFF32;
}

// RELocate with Addend type
static int process_rela(struct client_info *client, struct loaded_file *file,
			const Elf64_Shdr *elf_section, bool copy_pass) {
	size_t n_relocs;

	if (elf_section->sh_entsize == 0)
		return -EINVAL;
	n_relocs = elf_section->sh_size / elf_section->sh_entsize;
	for (size_t i = 0; i < n_relocs; i++) {
		const Elf64_Rela *elf_rela = (void *)((unsigned long)file->image +
						elf_section->sh_offset +
						elf_section->sh_entsize * i);
		unsigned long offset = elf_rela->r_offset;
		Elf64_Xword symbol_index = ELF64_R_SYM(elf_rela->r_info);
		unsigned int type = ELF64_R_TYPE(elf_rela->r_info);
		unsigned long addend = elf_rela->r_addend;
		unsigned long *ptr = (void *)((unsigned long)file->our_base +
					      offset);
		struct symbol_match match = { 0 };
		unsigned long value;
		DPRINTF("Got reloc off %lx sym %lx type %x addend %lx base %lx\n",
			offset, symbol_index, type, addend, file->their_base);

		if ((type == R_X86_64_COPY) != copy_pass)
			continue;
		if (type == R_X86_64_NONE)
			continue;
		if (type == R_X86_64_RELATIVE) {
			*ptr = file->their_base + addend;
			continue;
		}
		if (type == R_X86_64_IRELATIVE) {
			int r = defer_relocation(client, file, elf_rela, type, NULL);
			if (r < 0)
				return r;
			continue;
		}
		if (symbol_index > UINT_MAX)
			return -EOVERFLOW;
		if (!file->symtab || symbol_index >= file->symtab->n_symbols)
			return -EINVAL;
		if (symbol_index == 0 && is_tls_module_relocation(type)) {
			match.symtab = file->symtab;
			match.symbol = &file->symtab->symtab[0];
		} else if (!resolve_symbol(client, file, (unsigned int)symbol_index,
					   type == R_X86_64_COPY ? file : NULL,
					   &match)) {
			const Elf64_Sym *symbol =
				&file->symtab->symtab[symbol_index];
			if (ELF64_ST_BIND(symbol->st_info) == STB_WEAK &&
			    type != R_X86_64_COPY &&
			    !is_tls_module_relocation(type)) {
				memset(&match, 0, sizeof(match));
			} else {
				fprintf(stderr,
					"Unresolved symbol index %lx for relocation type %x "
					"in file %d\n",
					symbol_index, type, file->file_id);
				return -ENOENT;
			}
		}
		if (match.symbol && (!match.symtab || !match.symtab->file))
			return -EINVAL;
		if (is_tls_module_relocation(type) &&
		    (!match.symtab || !match.symtab->file || !match.symbol))
			return -EINVAL;
		if (match.symbol &&
		    ELF64_ST_TYPE(match.symbol->st_info) == STT_GNU_IFUNC) {
			int r = defer_relocation(client, file, elf_rela, type, &match);
			if (r < 0)
				return r;
			continue;
		}
		value = get_symbol_address(&match);

		switch (type) {
		case R_X86_64_COPY: {
			const Elf64_Sym *destination =
				&file->symtab->symtab[symbol_index];
			const void *source;
			size_t size;

			if (!valid_symbol_match(&match))
				return -EINVAL;
			size = destination->st_size ?
				destination->st_size :
				match.symbol->st_size;
			source = (void *)((unsigned long)match.symtab->file->our_base +
					  match.symbol->st_value);
			if (size == 0)
				return -EINVAL;
			memcpy(ptr, source, size);
			break;
		}
		case R_X86_64_64:
			*ptr = value + addend;
			break;
		case R_X86_64_JUMP_SLOT:
		case R_X86_64_GLOB_DAT:
			*ptr = value;
			break;
		case R_X86_64_PC32:
		case R_X86_64_PLT32:
			*(uint32_t *)ptr = (uint32_t)(value + addend -
				(file->their_base + offset));
			break;
		case R_X86_64_DTPMOD64:
			if (!match.symtab->file->has_tls)
				return -EINVAL;
			*ptr = match.symtab->file->tls.id;
			break;
		case R_X86_64_DTPOFF64:
			if (!match.symtab->file->has_tls)
				return -EINVAL;
			*ptr = match.symbol->st_value + addend;
			break;
		case R_X86_64_DTPOFF32:
			if (!match.symtab->file->has_tls)
				return -EINVAL;
			*(uint32_t *)ptr = (uint32_t)(match.symbol->st_value + addend);
			break;
		case R_X86_64_TPOFF64:
			if (!match.symtab->file->has_tls)
				return -EINVAL;
			*ptr = match.symtab->file->tls.offset +
				match.symbol->st_value + addend;
			break;
		case R_X86_64_TPOFF32:
			if (!match.symtab->file->has_tls)
				return -EINVAL;
			*(uint32_t *)ptr = (uint32_t)(match.symtab->file->tls.offset +
				match.symbol->st_value + addend);
			break;
		case R_X86_64_TLSGD:
		case R_X86_64_GOTTPOFF: {
			unsigned int got_type = type == R_X86_64_TLSGD ?
				R_X86_64_DTPMOD64 :
				R_X86_64_TPOFF64;
			unsigned long got = find_got_offset(
				file, (unsigned int)symbol_index, got_type);
			if (got == ULONG_MAX)
				return -ENOENT;
			*(uint32_t *)ptr = (uint32_t)(file->their_base + got + addend -
				(file->their_base + offset));
			break;
		}
		default:
			fprintf(stderr, "Unhandled relocation type %x\n", type);
			return -ENOTSUP;
		}
	}
	return 0;
}

// Create a writable memory region with memfd and copy initial data
static int copy_maps(struct mmap_list *p, void *base) {
	int r, ret = -1;

	assert(p);
	assert(base);

	int orig_fd = p->our_fd;

	size_t map_length = PAGE_ALIGN_UP(p->mmap.length);

	p->our_fd = memfd_create("ld-so-server relocations", MFD_CLOEXEC);
	if (p->our_fd < 0) {
		goto finish;
	}
	p->our_fd_private = true;
	r = ftruncate(p->our_fd, map_length);
	if (r < 0) {
		perror("ftruncate");
		goto finish;
	}

	base = (void *)((unsigned long)base + p->mmap.addr);
	DPRINTF("mmapping memfd %p + %lx\n", base, map_length);

	p->our_mmap = mmap(base, map_length, p->mmap.prot, p->mmap.flags,
			   p->our_fd, 0);
	if (p->our_mmap == MAP_FAILED) {
		perror("mmap");
		goto finish;
	}
	if (orig_fd != -1)
		pread(orig_fd, base, p->mmap.length, p->mmap.offset);

	p->mmap.offset = 0;

	// All OK
	ret = 0;
finish:
	return ret;
}

/*
  Install seccomp filters to only allow system calls from executable
  segments.
*/
static int add_seccomp(struct client_info *client) {
	struct sock_filter *filter = NULL;
	unsigned int count = 0;
	int seccomp_fd = -1;
	int ret = -1;
	int r;

	for (unsigned int i = 0; i < client->n_exec_maps; i++) {
		DPRINTF("seccomping %lx ... %lx\n",
				client->exec_maps[i].start, client->exec_maps[i].stop);
		unsigned long start = client->exec_maps[i].start;
		unsigned long stop = client->exec_maps[i].stop;
		count += 7;
		filter = realloc(filter, sizeof(struct sock_filter) * count);
		if (!filter)
			goto finish;
		// TODO endianness
		// Compare MSW of IP to this segment
		filter[count - 7] = (struct sock_filter)
			BPF_STMT(BPF_LD + BPF_W + BPF_ABS,
				 (offsetof(struct seccomp_data, instruction_pointer)) + sizeof(int));
		filter[count - 6] = (struct sock_filter)
			BPF_JUMP(BPF_JMP + BPF_JGE + BPF_K,
				 start >> 32, 0, 5);
		filter[count - 5] = (struct sock_filter)
			BPF_JUMP(BPF_JMP + BPF_JGT + BPF_K,
				 stop >> 32, 4, 0);

		// Compare LSW of IP to this segment
		filter[count - 4] = (struct sock_filter)
			BPF_STMT(BPF_LD + BPF_W + BPF_ABS,
				 (offsetof(struct seccomp_data, instruction_pointer)));
		filter[count - 3] = (struct sock_filter)
			BPF_JUMP(BPF_JMP + BPF_JGE + BPF_K,
				 start & 0xffffffff, 0, 2);
		filter[count - 2] = (struct sock_filter)
			BPF_JUMP(BPF_JMP + BPF_JGT + BPF_K,
				 stop & 0xffffffff, 1, 0);

		// All OK: allow
		filter[count - 1] = (struct sock_filter)
			BPF_STMT(BPF_RET + BPF_K, SECCOMP_RET_ALLOW);
	}
	count++;
	filter = realloc(filter, sizeof(struct sock_filter) * count);
	if (!filter)
		goto finish;
	// No match: kill
	filter[count - 1] = (struct sock_filter)
		BPF_STMT(BPF_RET + BPF_K, SECCOMP_RET_KILL_PROCESS);

	for (unsigned int i = 0; i < count; i++)
		DPRINTF("code 0x%x jt %d jf %d k %x\n", filter[i].code, filter[i].jt, filter[i].jf, filter[i].k);

	seccomp_fd = memfd_create("ld-so-server seccomp", MFD_CLOEXEC);
	if (seccomp_fd < 0) {
		perror("memfd_create");
		goto finish;
	}

	size_t seccomp_length = sizeof(struct sock_filter) * count;
	r = ftruncate(seccomp_fd, seccomp_length);
	if (r < 0) {
		perror("ftruncate");
		goto finish;
	}

	ssize_t nwritten = pwrite(seccomp_fd, filter, seccomp_length, 0);
	if (nwritten < 0) {
		perror("pwrite");
		goto finish;
	}

	r = send_fd(client, seccomp_fd);
	if (r < 0) {
		fprintf(stderr, "send_fd: %s\n", strerror(-r));
		goto finish;
	}

	close(seccomp_fd);
	seccomp_fd = -1;

	unsigned long seccomp_base = get_free_address(client, seccomp_length);

	r = send_mmap(client, (void *)seccomp_base, seccomp_length, PROT_READ,
		      MAP_FIXED_NOREPLACE | MAP_PRIVATE, 0, 0);
	if (r < 0) {
		fprintf(stderr, "send_mmap: %s\n", strerror(-r));
		goto finish;
	}

	r = send_close(client, 0);
	if (r < 0) {
		fprintf(stderr, "send_close: %s\n", strerror(-r));
		goto finish;
	}

	r = send_seccomp(client, count, (void *)seccomp_base, SECCOMP_FILTER_FLAG_LOG);
	if (r < 0) {
		fprintf(stderr, "send_seccomp: %s\n", strerror(-r));
		goto finish;
	}

	r = send_munmap(client, seccomp_base, seccomp_length);
	if (r < 0) {
		fprintf(stderr, "send_munmap: %s\n", strerror(-r));
		goto finish;
	}

	// All OK
	ret = 0;
finish:
	free(filter);
	if (seccomp_fd >= 0)
		close(seccomp_fd);
	return ret;
}

static unsigned long align_up(unsigned long value, unsigned long align) {
	return (value + align - 1) & ~(align - 1);
}

static int reserve_range(struct client_info *client, unsigned long start,
			 unsigned long stop, unsigned long exec_start,
			 unsigned long exec_stop) {
	unsigned long guard_start;
	unsigned long guard_stop;

	if (start < PAGE_SIZE || stop < start || stop > ULONG_MAX - PAGE_SIZE)
		return -EINVAL;
	guard_start = start - PAGE_SIZE;
	guard_stop = stop + PAGE_SIZE;
	for (int i = 0; i < client->n_maps; i++) {
		if (guard_start < client->maps[i].stop &&
		    guard_stop > client->maps[i].start)
			return -EEXIST;
	}
	if (client->n_maps >= MAX_MAPS)
		return -EOVERFLOW;
	client->maps[client->n_maps].start = guard_start;
	client->maps[client->n_maps].stop = guard_stop;
	client->n_maps++;
	if (exec_start) {
		if (client->n_exec_maps >= MAX_MAPS)
			return -EOVERFLOW;
		client->exec_maps[client->n_exec_maps].start = exec_start;
		client->exec_maps[client->n_exec_maps].stop = exec_stop;
		client->n_exec_maps++;
	}
	return 0;
}

static int reserve_file_range(struct client_info *client,
			      struct loaded_file *file) {
	unsigned long low = ULONG_MAX;
	unsigned long high = 0;
	unsigned long exec_low = ULONG_MAX;
	unsigned long exec_high = 0;

	for (struct mmap_list *l = file->mmaps; l; l = l->next) {
		unsigned long start = file->their_base +
			(unsigned long)l->mmap.addr;
		unsigned long stop = start + l->mmap.length;
		if (start < low)
			low = start;
		if (stop > high)
			high = stop;
		if (l->mmap.prot & PROT_EXEC) {
			if (start < exec_low)
				exec_low = start;
			if (stop > exec_high)
				exec_high = stop;
		}
	}
	if (low == ULONG_MAX)
		return -EINVAL;
	high = PAGE_ALIGN_UP(high);
	if (exec_low == ULONG_MAX)
		exec_low = 0;
	return reserve_range(client, low, high, exec_low, exec_high);
}

static int parse_dynamic(struct loaded_file *file) {
	const Elf64_Ehdr *elf_header = file->elf_header;

	for (unsigned int i = 0; i < elf_header->e_phnum; i++) {
		const Elf64_Phdr *segment = (void *)((unsigned long)file->image +
					       elf_header->e_phoff +
					       elf_header->e_phentsize * i);
		if (segment->p_type != PT_DYNAMIC)
			continue;
		size_t count = segment->p_filesz / sizeof(Elf64_Dyn);
		const Elf64_Dyn *dynamic = (void *)((unsigned long)file->image +
					      segment->p_offset);
		for (size_t j = 0; j < count; j++) {
			switch (dynamic[j].d_tag) {
			case DT_NULL:
				return 0;
			case DT_INIT:
				file->init = dynamic[j].d_un.d_ptr;
				break;
			case DT_INIT_ARRAY:
				file->init_array = dynamic[j].d_un.d_ptr;
				break;
			case DT_INIT_ARRAYSZ:
				file->init_array_size = dynamic[j].d_un.d_val;
				break;
			}
		}
	}
	return 0;
}

static int parse_symtab(struct loaded_file *file) {
	const Elf64_Ehdr *elf_header = file->elf_header;
	const Elf64_Sym *dynamic_symtab = NULL;
	const char *dynamic_strtab = NULL;
	unsigned int n_symbols = 0;
	const Elf64_Versym *versym = NULL;
	const Elf64_Shdr *verdef_section = NULL;
	const Elf64_Shdr *verneed_section = NULL;

	for (unsigned int i = 0; i < elf_header->e_shnum; i++) {
		const Elf64_Shdr *section = (void *)((unsigned long)file->image +
					       elf_header->e_shoff +
					       elf_header->e_shentsize * i);
		if (section->sh_type == SHT_DYNSYM) {
			Elf64_Word strtab_link = section->sh_link;
			const Elf64_Shdr *strtab_section;
			size_t count;
			if (section->sh_entsize == 0 ||
			    strtab_link >= elf_header->e_shnum)
				return -EINVAL;
			dynamic_symtab = (void *)((unsigned long)file->image +
						  section->sh_offset);
			count = section->sh_size / section->sh_entsize;
			if (count > UINT_MAX)
				return -EOVERFLOW;
			n_symbols = (unsigned int)count;
			strtab_section = (void *)((unsigned long)file->image +
						  elf_header->e_shoff +
						  elf_header->e_shentsize *
							  (unsigned long)strtab_link);
			dynamic_strtab = (void *)((unsigned long)file->image +
						  strtab_section->sh_offset);
		} else if (section->sh_type == SHT_GNU_versym) {
			versym = (void *)((unsigned long)file->image +
					  section->sh_offset);
		} else if (section->sh_type == SHT_GNU_verdef) {
			verdef_section = section;
		} else if (section->sh_type == SHT_GNU_verneed) {
			verneed_section = section;
		}
	}
	if (!dynamic_strtab || !dynamic_symtab)
		return 0;

	struct symtab_list *new = calloc(1, sizeof(*new));
	if (!new)
		return -ENOMEM;
	new->strtab = dynamic_strtab;
	new->symtab = dynamic_symtab;
	new->n_symbols = n_symbols;
	new->versym = versym;
	new->their_base = file->their_base;
	new->image = file->image;
	new->image_size = file->image_size;
	new->file = file;
	if (verdef_section)
		new->verdefs = parse_verdef(file->image, verdef_section,
					    dynamic_strtab);
	if (verneed_section)
		new->verneeds = parse_verneed(file->image, verneed_section,
					      dynamic_strtab);
	file->symtab = new;
	return 0;
}

static void register_symtab(struct client_info *client,
			    struct loaded_file *file) {
	struct symtab_list *new = file->symtab;

	if (!new)
		return;
	if (!client->symtabs) {
		client->symtabs = new;
	} else {
		struct symtab_list *tail = client->symtabs;
		while (tail->next)
			tail = tail->next;
		tail->next = new;
	}
	dump_symbols(client);
}

static void free_loaded_file(struct loaded_file *file) {
	struct mmap_list *l = file->mmaps;
	struct symtab_list *symtab = file->symtab;
	struct deferred_relocation *deferred = file->deferred_relocations.head;

	while (l) {
		struct mmap_list *next = l->next;
		if (l->our_fd_private && l->our_fd >= 0)
			close(l->our_fd);
		free(l);
		l = next;
	}
	while (deferred) {
		struct deferred_relocation *next = deferred->next;
		free(deferred);
		deferred = next;
	}
	if (file->our_base && file->our_base != MAP_FAILED && file->max_addr)
		munmap(file->our_base, file->max_addr);
	if (file->image && file->image != MAP_FAILED)
		munmap(file->image, file->image_size);
	if (symtab) {
		struct version_def *def = symtab->verdefs;
		struct version_need *need = symtab->verneeds;
		while (def) {
			struct version_def *next = def->next;
			free(def);
			def = next;
		}
		while (need) {
			struct version_need *next = need->next;
			free(need);
			need = next;
		}
		free(symtab);
	}
	free(file);
}

static void free_client_files(struct client_info *client) {
	struct loaded_file *file = client->files;

	while (file) {
		struct loaded_file *next = file->next;
		int fd = file->fd;
		free_loaded_file(file);
		if (fd >= 0)
			close(fd);
		file = next;
	}
	client->files = NULL;
	client->files_tail = NULL;
	client->executable = NULL;
	client->symtabs = NULL;
	client->n_deferred_relocations = 0;
}

static struct loaded_file *plan_loaded_file(struct client_info *client,
					    int file_id, int fd,
					    size_t stat_length, bool call) {
	struct loaded_file *file = calloc(1, sizeof(*file));
	int saved_n_maps = client->n_maps;
	int saved_n_exec_maps = client->n_exec_maps;
	int r;

	if (!file)
		return NULL;
	file->file_id = file_id;
	file->fd = fd;
	file->call = call;
	file->image_size = stat_length;
	file->image = mmap(NULL, stat_length, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file->image == MAP_FAILED)
		goto fail;
	if (stat_length < sizeof(Elf64_Ehdr))
		goto fail;
	file->elf_header = file->image;
	const Elf64_Ehdr *elf_header = file->elf_header;
	if (memcmp(elf_header->e_ident, ELFMAG, SELFMAG) != 0 ||
	    elf_header->e_machine != ELF_MACHINE ||
	    (elf_header->e_type != ET_EXEC && elf_header->e_type != ET_DYN) ||
	    elf_header->e_phentsize != sizeof(Elf64_Phdr) ||
	    elf_header->e_shentsize != sizeof(Elf64_Shdr)) {
		fprintf(stderr, "Not a supported ELF file\n");
		goto fail;
	}

	for (unsigned int i = 0; i < elf_header->e_phnum; i++) {
		const Elf64_Phdr *segment = (void *)((unsigned long)file->image +
					       elf_header->e_phoff +
					       elf_header->e_phentsize * i);
		if (segment->p_type == PT_GNU_RELRO) {
			file->relro_start = segment->p_vaddr & PAGE_MASK;
			file->relro_end = PAGE_ALIGN_UP(segment->p_vaddr +
							segment->p_memsz);
		} else if (segment->p_type == PT_TLS) {
			if (file->has_tls ||
			    segment->p_filesz > segment->p_memsz ||
			    segment->p_offset + segment->p_filesz > stat_length)
				goto fail;
			file->has_tls = true;
			file->tls.vaddr = segment->p_vaddr;
			file->tls.file_size = segment->p_filesz;
			file->tls.memory_size = segment->p_memsz;
			file->tls.align = segment->p_align > 1 ?
				segment->p_align :
				1;
			if ((file->tls.align & (file->tls.align - 1)) != 0)
				goto fail;
		} else if (segment->p_type == PT_LOAD) {
			unsigned long offset;
			unsigned long vaddr;
			unsigned long align;
			unsigned long length;
			unsigned long file_length;
			if (segment->p_memsz == 0)
				continue;
			offset = segment->p_offset;
			vaddr = segment->p_vaddr;
			align = vaddr & ~PAGE_MASK;
			length = segment->p_memsz;
			file_length = segment->p_filesz;
			if (file->max_addr < vaddr + length)
				file->max_addr = vaddr + length;
			vaddr -= align;
			offset -= align;
			length += align;
			file_length += align;
			struct mmap_list *new = calloc(1, sizeof(*new));
			if (!new)
				goto fail;
			new->mmap.addr = (void *)vaddr;
			new->mmap.length = file_length;
			new->mmap.prot = 0;
			if (segment->p_flags & PF_X)
				new->mmap.prot |= PROT_EXEC;
			if (segment->p_flags & PF_W)
				new->mmap.prot |= PROT_WRITE;
			if (segment->p_flags & PF_R)
				new->mmap.prot |= PROT_READ;
			new->mmap.flags = MAP_FIXED_NOREPLACE | MAP_PRIVATE;
			new->mmap.fd = 0;
			new->mmap.offset = offset;
			new->our_fd = fd;
			new->file_id = file_id;
			new->next = file->mmaps;
			file->mmaps = new;
			if (PAGE_ALIGN_UP(file_length) < PAGE_ALIGN_UP(length)) {
				struct mmap_list *bss = calloc(1, sizeof(*bss));
				if (!bss)
					goto fail;
				bss->mmap.addr = (void *)(vaddr +
							  PAGE_ALIGN_UP(
								  file_length));
				bss->mmap.length = PAGE_ALIGN_UP(length) -
					PAGE_ALIGN_UP(file_length);
				bss->mmap.prot = new->mmap.prot;
				bss->mmap.flags = MAP_FIXED_NOREPLACE |
					MAP_PRIVATE;
				bss->mmap.fd = 0;
				bss->our_fd = -1;
				bss->file_id = file_id;
				bss->bss = true;
				bss->next = file->mmaps;
				file->mmaps = bss;
			}
		}
	}
	if (!file->mmaps)
		goto fail;

	file->our_base = mmap(NULL, file->max_addr, PROT_NONE,
			      MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	if (file->our_base == MAP_FAILED)
		goto fail;
	r = munmap(file->our_base, file->max_addr);
	if (r < 0)
		goto fail;
	if (elf_header->e_type == ET_EXEC) {
		file->their_base = 0;
	} else {
		unsigned long area = get_free_address(
			client, file->max_addr + 2 * PAGE_SIZE);
		file->their_base = area + PAGE_SIZE;
	}
	if (reserve_file_range(client, file) < 0)
		goto fail;

	for (struct mmap_list *p = file->mmaps; p; p = p->next) {
		if (p->mmap.prot & PROT_WRITE) {
			if (copy_maps(p, file->our_base) < 0)
				goto fail;
		} else {
			void *base = (void *)((unsigned long)file->our_base +
					      (unsigned long)p->mmap.addr);
			p->our_mmap = mmap(base, p->mmap.length, p->mmap.prot,
					   p->mmap.flags, p->our_fd,
					   p->mmap.offset);
			if (p->our_mmap == MAP_FAILED)
				goto fail;
		}
	}
	if (parse_symtab(file) < 0 || parse_dynamic(file) < 0)
		goto fail;
	register_symtab(client, file);
	if (client->files_tail)
		client->files_tail->next = file;
	else
		client->files = file;
	client->files_tail = file;
	return file;

fail:
	fprintf(stderr, "Can't plan file descriptor %d\n", fd);
	client->n_maps = saved_n_maps;
	client->n_exec_maps = saved_n_exec_maps;
	free_loaded_file(file);
	return NULL;
}

static struct loaded_file *process_file(struct client_info *client, int file_id,
					const char *path, bool call) {
	struct loaded_file *file = NULL;
	struct stat st;
	int fd;

	if (path[0] != '/') {
		fprintf(stderr, "File %d path isn't absolute, ignoring\n", file_id);
		return NULL;
	}
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "Bad file %d, ignoring\n", file_id);
		return NULL;
	}
	if (fstat(fd, &st) < 0) {
		fprintf(stderr, "Can't stat file %d, ignoring\n", file_id);
		goto finish;
	}
	if (!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode)) {
		fprintf(stderr, "Bad file type for %d, ignoring\n", file_id);
		goto finish;
	}
	if ((st.st_mode & S_IROTH) != S_IROTH) {
		fprintf(stderr, "File %d isn't world readable, ignoring\n", file_id);
		goto finish;
	}
	if (selinux_enabled) {
		char *filecon;
		if (fgetfilecon_raw(fd, &filecon) < 0)
			goto finish;
		selinux_check_access(client->pidcon, filecon, "file", "execute",
				     NULL);
		freecon(filecon);
	}
	file = plan_loaded_file(client, file_id, fd, st.st_size, call);
	if (file)
		return file;

finish:
	close(fd);
	return NULL;
}

static int assign_tls(struct client_info *client) {
	unsigned long used = 0;
	unsigned long max_align = 1;
	unsigned int count = 0;

	for (struct loaded_file *file = client->files; file; file = file->next) {
		if (!file->has_tls)
			continue;
		if (used > (unsigned long)LONG_MAX ||
		    file->tls.memory_size > (unsigned long)LONG_MAX - used ||
		    used + file->tls.memory_size >
			    ULONG_MAX - (file->tls.align - 1))
			return -EOVERFLOW;
		count++;
		used = align_up(used + file->tls.memory_size, file->tls.align);
		if (used > (unsigned long)LONG_MAX)
			return -EOVERFLOW;
		file->tls.id = count;
		file->tls.offset = -(long)used;
		if (file->tls.align > max_align)
			max_align = file->tls.align;
	}
	if (used > ULONG_MAX - (max_align - 1))
		return -EOVERFLOW;
	client->tls_size = align_up(used, max_align);
	if (client->tls_size > (unsigned long)LONG_MAX)
		return -EOVERFLOW;
	client->tls_count = count;
	return 0;
}

static int relocate_files(struct client_info *client) {
	for (unsigned int pass = 0; pass < 2; pass++) {
		for (struct loaded_file *file = client->files; file;
		     file = file->next) {
			const Elf64_Ehdr *elf_header = file->elf_header;
			for (unsigned int i = 0; i < elf_header->e_shnum; i++) {
				const Elf64_Shdr *section =
					(void *)((unsigned long)file->image +
						 elf_header->e_shoff +
						 elf_header->e_shentsize * i);
				if (section->sh_type != SHT_RELA)
					continue;
				int r = process_rela(client, file, section,
						     pass == 1);
				if (r < 0)
					return r;
			}
		}
	}
	if (client->n_deferred_relocations) {
		fprintf(stderr,
			"Deferred %zu IFUNC relocations require client-side resolution\n",
			client->n_deferred_relocations);
		return -ENOTSUP;
	}
	return 0;
}

static int send_file_mappings(struct client_info *client,
			      struct loaded_file *file) {
	unsigned long low = ULONG_MAX;
	unsigned long high = 0;

	for (struct mmap_list *l = file->mmaps; l; l = l->next)
		l->n_ranges = classify_segment(l, file->relro_start,
					       file->relro_end);
	for (struct mmap_list *l = file->mmaps; l; l = l->next) {
		if (l->mmap.prot & PROT_WRITE && l->our_fd >= 0 && l->our_mmap) {
			size_t length = PAGE_ALIGN_UP(l->mmap.length);
			ssize_t written = pwrite(l->our_fd, l->our_mmap, length,
						 0);
			if (written != (ssize_t)length)
				return -EIO;
		}
		if (l->mmap.fd != -1) {
			int r = send_fd(client, l->our_fd);
			if (r < 0)
				return r;
		}
		for (size_t i = 0; i < l->n_ranges; i++) {
			struct mapping_range *range = &l->ranges[i];
			int r = send_mmap(
				client, (void *)(file->their_base + range->start),
				range->stop - range->start, range->prot,
				l->mmap.flags, l->mmap.fd, range->offset);
			if (r < 0)
				return r;
		}
		unsigned long start = file->their_base +
			(unsigned long)l->mmap.addr;
		if (start < low)
			low = start;
		if (start + l->mmap.length > high)
			high = start + l->mmap.length;
		if (l->mmap.fd != -1) {
			int r = send_close(client, l->mmap.fd);
			if (r < 0)
				return r;
		}
	}
	high = PAGE_ALIGN_UP(high);
	int r = send_mmap(client, (void *)(low - PAGE_SIZE), PAGE_SIZE, PROT_NONE,
			  MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_PRIVATE, -1,
			  0);
	if (r < 0)
		return r;
	return send_mmap(client, (void *)high, PAGE_SIZE, PROT_NONE,
			 MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_PRIVATE, -1,
			 0);
}

static int send_all_mappings(struct client_info *client) {
	for (struct loaded_file *file = client->files; file; file = file->next) {
		int r = send_file_mappings(client, file);
		if (r < 0)
			return r;
	}
	return 0;
}

static int setup_tls(struct client_info *client) {
	const size_t tcb_size = 2 * sizeof(unsigned long);
	const size_t dtv_entry_size = 2 * sizeof(unsigned long);
	size_t dtv_size;
	size_t total;
	size_t map_length;
	unsigned long base;
	unsigned long thread_pointer;
	int fd = -1;
	int r = -1;

	if (client->tls_count == 0)
		return 0;
	if ((size_t)client->tls_count + 1 > SIZE_MAX / dtv_entry_size ||
	    client->tls_size > SIZE_MAX - tcb_size)
		return -EOVERFLOW;
	dtv_size = ((size_t)client->tls_count + 1) * dtv_entry_size;
	if (dtv_size > SIZE_MAX - client->tls_size - tcb_size)
		return -EOVERFLOW;
	total = client->tls_size + tcb_size + dtv_size;
	if (total > SIZE_MAX - (PAGE_SIZE - 1))
		return -EOVERFLOW;
	map_length = PAGE_ALIGN_UP(total);
	if (map_length > ULONG_MAX - 2 * PAGE_SIZE)
		return -EOVERFLOW;
	base = get_free_address(client, map_length + 2 * PAGE_SIZE) + PAGE_SIZE;
	thread_pointer = base + client->tls_size;
	if (reserve_range(client, base, base + map_length, 0, 0) < 0)
		return -EEXIST;
	fd = memfd_create("ld-so-server TLS", MFD_CLOEXEC);
	if (fd < 0)
		return -errno;
	if (ftruncate(fd, map_length) < 0) {
		r = -errno;
		goto finish;
	}
	for (struct loaded_file *file = client->files; file; file = file->next) {
		if (!file->has_tls)
			continue;
		long offset = (long)client->tls_size + file->tls.offset;
		unsigned long pointer = thread_pointer + file->tls.offset;
		unsigned long dtv[2] = { pointer, 0 };
		if (offset < 0 ||
		    (unsigned long)offset + file->tls.memory_size >
			    client->tls_size) {
			r = -EINVAL;
			goto finish;
		}
		if (file->tls.file_size &&
		    pwrite(fd,
			   (void *)((unsigned long)file->our_base +
				    file->tls.vaddr),
			   file->tls.file_size,
			   offset) != (ssize_t)file->tls.file_size) {
			r = -EIO;
			goto finish;
		}
		if (pwrite(fd, dtv, sizeof(dtv),
			   client->tls_size + tcb_size +
				   file->tls.id * dtv_entry_size) !=
		    (ssize_t)sizeof(dtv)) {
			r = -EIO;
			goto finish;
		}
	}
	unsigned long tcb[2] = { thread_pointer, thread_pointer + tcb_size };
	if (pwrite(fd, tcb, sizeof(tcb), client->tls_size) !=
	    (ssize_t)sizeof(tcb)) {
		r = -EIO;
		goto finish;
	}
	r = send_fd(client, fd);
	if (r < 0)
		goto finish;
	r = send_mmap(client, (void *)base, map_length, PROT_READ | PROT_WRITE,
		      MAP_FIXED_NOREPLACE | MAP_PRIVATE, 0, 0);
	if (r < 0)
		goto finish;
	r = send_close(client, 0);
	if (r < 0)
		goto finish;
	r = send_mmap(client, (void *)(base - PAGE_SIZE), PAGE_SIZE, PROT_NONE,
		      MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_PRIVATE, -1, 0);
	if (r < 0)
		goto finish;
	r = send_mmap(client, (void *)(base + map_length), PAGE_SIZE, PROT_NONE,
		      MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_PRIVATE, -1, 0);
	if (r < 0)
		goto finish;
	r = send_set_fs(client, thread_pointer);

finish:
	if (fd >= 0)
		close(fd);
	return r;
}

static int run_constructors(struct client_info *client) {
	for (unsigned int pass = 0; pass < 2; pass++) {
		for (struct loaded_file *file = client->files; file;
		     file = file->next) {
			if (file->call != (pass == 1))
				continue;
			if (file->init) {
				int r = send_call(client,
						  file->their_base + file->init);
				if (r < 0)
					return r;
			}
			if (!file->init_array || !file->init_array_size)
				continue;
			if (file->init_array_size % sizeof(unsigned long) != 0)
				return -EINVAL;
			for (unsigned long offset = 0;
			     offset < file->init_array_size;
			     offset += sizeof(unsigned long)) {
				unsigned long address = *(
					unsigned long *)((unsigned long)file->our_base +
							 file->init_array +
							 offset);
				if (address) {
					int r = send_call(client, address);
					if (r < 0)
						return r;
				}
			}
		}
	}
	return 0;
}

static struct loaded_file *find_file(struct client_info *client, int file_id) {
	for (struct loaded_file *file = client->files; file; file = file->next) {
		if (file->file_id == file_id)
			return file;
	}
	return NULL;
}

struct profile_command {
	char type;
	int file_id;
	char *path;
};

static bool process_profile(struct client_info *client, const char *prefix) {
	int r;
	bool found = false;
	bool ok = false;
	struct profile_command commands[MAX_FILES * 2] = { 0 };
	size_t n_commands = 0;
#ifdef FORCE_UNIT
	FILE *f = fopen(FORCE_UNIT, "r");
	DPRINTF("Forced profile %s\n", FORCE_UNIT);
#else
	char path[4096];

	r = snprintf(path, sizeof(path), "%s/ld.so.daemon/%s.profile", prefix,
		     client->unit);
	if (r < 0 || r > sizeof(path))
		return false;
	FILE *f = fopen(path, "r");
#endif
	if (!f)
		return false;
	found = true;

	for (;;) {
		char line[BUFSIZ];
		if (!fgets(line, sizeof(line), f))
			break;
		if (line[strlen(line) - 1] == '\n')
			line[strlen(line) - 1] = '\0';
		size_t len = strlen(line);
		DPRINTF("Got line %s\n", line);
		if (line[0] == '#' || line[0] == '\0')
			continue;
		if (line[0] != 'E' && line[0] != 'L' && line[0] != 'W')
			break;
		if (len <= 2 || n_commands >= MAX_FILES * 2)
			goto finish;
		char *endptr;
		int file_id = strtoul(line + 2, &endptr, 0);
		if (endptr == line + 2 || file_id < 0 || file_id >= MAX_FILES)
			goto finish;
		commands[n_commands].type = line[0];
		commands[n_commands].file_id = file_id;
		if (line[0] != 'W') {
			if (*endptr == '\0' || endptr[1] == '\0')
				goto finish;
			commands[n_commands].path = strdup(endptr + 1);
			if (!commands[n_commands].path)
				goto finish;
		}
		n_commands++;
	}

	for (unsigned int pass = 0; pass < 2; pass++) {
		for (size_t i = 0; i < n_commands; i++) {
			bool call = commands[i].type == 'E';
			if (call != (pass == 0) || commands[i].type == 'W')
				continue;
			if (call && client->executable) {
				fprintf(stderr,
					"Multiple executables in profile\n");
				goto finish;
			}
			struct loaded_file *file = process_file(
				client, commands[i].file_id, commands[i].path,
				call);
			if (!file) {
				fprintf(stderr, "Can't load file %d\n",
					commands[i].file_id);
				goto finish;
			}
			if (call)
				client->executable = file;
		}
	}
	r = assign_tls(client);
	if (r < 0) {
		fprintf(stderr, "Can't assign TLS: %s\n", strerror(-r));
		goto finish;
	}
	r = relocate_files(client);
	if (r < 0) {
		fprintf(stderr, "Can't relocate files: %s\n", strerror(-r));
		goto finish;
	}
	r = send_all_mappings(client);
	if (r < 0) {
		fprintf(stderr, "Can't send mappings: %s\n", strerror(-r));
		goto finish;
	}
	for (struct loaded_file *file = client->files; file; file = file->next) {
		if (file->fd >= 0)
			close(file->fd);
		file->fd = -1;
	}
	r = setup_tls(client);
	if (r < 0) {
		fprintf(stderr, "Can't set up TLS: %s\n", strerror(-r));
		goto finish;
	}
	for (size_t i = 0; i < n_commands; i++) {
		if (commands[i].type != 'W')
			continue;
		struct loaded_file *file = find_file(client, commands[i].file_id);
		if (!file) {
			fprintf(stderr, "File %d not loaded, can't protect\n",
				commands[i].file_id);
			continue;
		}
		r = protect_writable_segments(client, file);
		if (r < 0)
			fprintf(stderr, "Can't protect file %d: %s\n",
				file->file_id, strerror(-r));
	}
	if (client->executable) {
		if (add_seccomp(client) < 0 || run_constructors(client) < 0)
			goto finish;
		r = send_call(client,
			      client->executable->their_base +
				      client->executable->elf_header->e_entry);
		if (r < 0)
			goto finish;
	}
	ok = true;

finish:
	for (struct loaded_file *file = client->files; file; file = file->next) {
		if (file->fd >= 0)
			close(file->fd);
		file->fd = -1;
	}
	for (size_t i = 0; i < n_commands; i++)
		free(commands[i].path);
	fclose(f);
	if (found && !ok)
		fprintf(stderr, "Failed to process profile\n");
	return found;
}

/*
  Load a profile named `service.profile` using the name of the
  service. The profiles are loaded from directories

  `/etc/ld.so.daemon` (local admin)
  `/usr/lib/ld.so.daemon/` (distro),
  `/run/ld.so.daemon` (generators)

  The first found wins and further directories are not read: it
  wouldn't make sense to merge the files.
*/
static void process_profiles(struct client_info *client) {
#ifdef PROFILE_DIR
	// Test use
	if (process_profile(client, PROFILE_DIR))
		return;
#endif
	if (process_profile(client, "/run"))
		return;
	if (process_profile(client, SYSCONFDIR))
		return;
	if (process_profile(client, LIBDIR))
		return;
}

// Install guard pages around DSOs with mmap(..., PROT_NONE, ...)
static int add_guards(struct client_info *client,
		      unsigned long start, size_t length) {
	int r = send_mmap(client, (void *)(start - PAGE_SIZE), PAGE_SIZE, PROT_NONE,
			  MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_PRIVATE, -1, 0);
	// Adjacent segments may already occupy the guard page
	if (r < 0 && r != -EEXIST) {
		fprintf(stderr, "send_mmap: %s\n", strerror(-r));
		return r;
	}
	if (length) {
		r = send_mmap(client, (void *)(start + length), PAGE_SIZE, PROT_NONE,
			      MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_PRIVATE,
			      -1, 0);
		// Adjacent segments may already occupy the guard page
		if (r < 0 && r != -EEXIST) {
			fprintf(stderr, "send_mmap: %s\n", strerror(-r));
			return r;
		}
	}
	return 0;
}

/*
  Switch stacks:
  - map a new area for new stack
  - order client to copy the old stack and switch to new stack
  - unmap old stack
*/
static unsigned long process_stack(struct client_info *client,
				   unsigned long start, size_t length) {
	int r;
	// TODO check RLIMIT_STACK but 2MB should be good enough for
	// all apps and a fully allocated stack is better for
	// randomization, or make this configurable per client
	size_t new_length = 2 * 1024 * 1024;
	unsigned long addr = get_free_address(client, new_length);

	// Map a new stack
	r = send_mmap(client, (void *)addr, new_length, PROT_READ | PROT_WRITE,
		      MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_PRIVATE,
		      -1, 0);
	if (r < 0) {
		fprintf(stderr, "send_mmap: %s\n", strerror(-r));
		return (unsigned long)-1;
	}

	// Switch to new stack
	// delta = old_stack_top - new_stack_top
	unsigned long delta = (start + length) - (addr + new_length);
	r = send_switch_stack(client, (void *)(addr + new_length - length),
			      (void *)start, length, delta);
	if (r < 0) {
		fprintf(stderr, "send_switch_stack: %s\n", strerror(-r));
		return (unsigned long)-1;
	}

	// Unmap old stack
	r = send_munmap(client, start, length);
	if (r < 0) {
		fprintf(stderr, "send_munmap: %s\n", strerror(-r));
		return (unsigned long)-1;
	}

	if (add_guards(client, addr, new_length) < 0)
		return (unsigned long)-1;

	return 0;
}

/*
  Check that /proc/$CLIENT/exe points to our client.
*/
static bool check_pid_exe(struct client_info *client, pid_t pid) {
	int r;
	char path[4096];

	r = snprintf(path, sizeof(path), "/proc/%d/exe", pid);
	if (r >= sizeof(path))
		return false;

	char buf[PATH_MAX];
	r = readlink(path, buf, sizeof(buf) - 1);
	if (r < 0)
		return false;
	// readlink() doesn't NUL terminate the result
	buf[r] = '\0';

	// TBD: assumes that the server can access the client exe,
	// need not be true
	r = access(buf, R_OK | X_OK);
	if (r < 0)
		return false;

	if (strcmp(buf, CLIENT) != 0) {
		DPRINTF("Bad exe %s, want %s\n", buf, CLIENT);
		return false;
	}

	return true;
}

/*
  Read /proc/$CLIENT/maps and check for unexpected segments.

  [heap] segments are unmapped (TBD, assumes libaslrmalloc)

  [stack] segments are relocated (TBD, could be too fragile)

  [vvar], [vvar_vclock] and [vdso] segments are not relocated and get
  guard pages. [vsyscall] is left untouched.

  Other segments must point to our client executable.
*/
static int check_pid_maps(struct client_info *client, pid_t pid, bool process) {
	int r;
	char path[4096];

	r = snprintf(path, sizeof(path), "/proc/%d/maps", pid);
	if (r >= sizeof(path))
		return -1;

	FILE *f = fopen(path, "r");
	if (!f)
		return false;

	for (;;) {
		char line[BUFSIZ];
		char *s = fgets(line, sizeof(line), f);
		if (line[strlen(line) - 1] == '\n')
			line[strlen(line) - 1] = '\0';

		if (!s)
			goto finish;

		DPRINTF_PID_MAPS("Got line %s\n", line);

		unsigned long start, stop, offset;
		int pos;
		char x;
		r = sscanf(line, "%lx-%lx %*c%*c%c%*c %lx %*x:%*x %*d %n",
			   &start, &stop, &x, &offset, &pos);
		if (r == EOF)
			return -1;
		char *name = &line[pos];
		DPRINTF_PID_MAPS("start %lx stop %lx x %c offset %lx %s\n", start,
				 stop, x, offset, name);

		// On the second pass, don't process but just output
		// TODO could verify that changes are applied correctly
		if (!process)
			continue;

		client->maps[client->n_maps].start = start;
		client->maps[client->n_maps].stop = stop;
		client->n_maps++;
		assert(client->n_maps < MAX_MAPS);

		if (x == 'x') {
			client->exec_maps[client->n_exec_maps].start = start;
			client->exec_maps[client->n_exec_maps].stop = stop;
			client->n_exec_maps++;
			assert(client->n_exec_maps < MAX_MAPS);
			DPRINTF_PID_MAPS("exec start %lx stop %lx %s\n", start,
					 stop, name);
		}

		// TODO unmapping would assume libaslrmalloc
		if (strcmp(name, "[heap]") == 0) {
			//send_munmap(client, start, stop - start);
			//add_guards(client, start, stop - start);
			continue;
		}

		if (strcmp(name, "[vsyscall]") == 0)
			continue;

		// TODO check if these can be relocated
		if (strcmp(name, "[vvar]") == 0 || strcmp(name, "[vvar_vclock]") == 0 ||
		    strcmp(name, "[vdso]") == 0) {
			if (add_guards(client, start, stop - start) < 0) {
				fclose(f);
				return false;
			}
			continue;
		}

		// TODO maybe switching stacks is too fragile
		if (strcmp(name, "[stack]") == 0) {
			if (process_stack(client, start, stop - start) ==
			    (unsigned long)-1) {
				fclose(f);
				return false;
			}
			continue;
		}

		// Does this point to our client executable?
		if (strcmp(name, CLIENT) == 0) {
			// TODO no guard page is mapped at the end to
			// allow for heap
			if (add_guards(client, start, 0) < 0) {
				fclose(f);
				return false;
			}
			continue;
		}

		// Bad segments
		fprintf(stderr, "Bad segment %s, want %s\n", name, CLIENT);
		fclose(f);
		return false;
	}

finish:
	fclose(f);
	return true;
}

// Identify client
static void process_client(int client_fd) {
	int r;

	struct client_info client;
	memset(&client, 0, sizeof(client));

	client.fd = client_fd;

	// Set a timeout for client replies: a stuck client must not
	// stall the server
	struct timeval tv = { .tv_sec = 5 };
	r = setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	if (r < 0)
		perror("setsockopt");

	get_cred(client_fd, sizeof(client.creds), &client.creds);

	sd_pid_get_unit(client.creds.pid, &client.unit);

	// SELinux context checks, if SELinux is enabled
	if (selinux_enabled) {
		r = getpidcon_raw(client.creds.pid, &client.pidcon);
		if (r < 0)
			goto finish;

		r = getpeercon_raw(client_fd, &client.peercon);
		if (r < 0)
			goto finish;
	}

	DPRINTF("PID %u UID %u GID %u unit %s pidcon %s peercon %s\n",
		client.creds.pid, client.creds.uid, client.creds.gid,
		client.unit, client.pidcon, client.peercon);

	if (!check_pid_exe(&client, client.creds.pid))
		goto finish;

	// First pass: process segments
	r = check_pid_maps(&client, client.creds.pid, true);
	if (!r)
		goto finish;

	// Second pass: only output (should verify)
	r = check_pid_maps(&client, client.creds.pid, false);
	if (!r)
		goto finish;

	// Load profile
	process_profiles(&client);

finish:
	free_client_files(&client);
	free(client.unit);
	if (client.pidcon)
		freecon(client.pidcon);
	if (client.peercon)
		freecon(client.peercon);

	close(client_fd);
}

int main(void) {
	int r;

	// SELinux context checks are only done if SELinux is enabled
	selinux_enabled = is_selinux_enabled() > 0;

	/*
	  Calculate a mask for requesting random addresses so that the
	  kernel should accept them. The usable virtual address space
	  depends on the kernel paging mode, so probe it with mmap().
	*/
	user_va_space_bits = probe_user_va_space_bits(56);
	random_address_mask = ((1UL << user_va_space_bits) - 1) &
		PAGE_MASK;

	// Also calculate number of random bytes needed for each address
	getrandom_bytes = (user_va_space_bits - PAGE_BITS + 7) / 8;

	// Set up listening socket
	int listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (listen_fd < 0) {
		sd_notifyf(0,
			   "STATUS=Failed to start up: %s\n"
			   "ERRNO=%i",
			   strerror(errno), errno);
		perror("Can't create sockets, exiting\n");
		exit(EXIT_FAILURE);
	}

	struct sockaddr_un sa = { .sun_family = AF_UNIX,
				  .sun_path = LD_SO_DAEMON_SOCKET };
	r = bind(listen_fd, (const struct sockaddr *)&sa, sizeof(LD_SO_DAEMON_SOCKET) + 1);
	if (r < 0) {
		sd_notifyf(0,
			   "STATUS=Failed to start up: %s\n"
			   "ERRNO=%i",
			   strerror(errno), errno);
		perror("Can't bind sockets, exiting\n");
		exit(EXIT_FAILURE);
	}

	r = listen(listen_fd, SOMAXCONN);
	if (r < 0) {
		sd_notifyf(0,
			   "STATUS=Failed to start up: %s\n"
			   "ERRNO=%i",
			   strerror(errno), errno);
		perror("Can't listen to sockets, exiting\n");
		exit(EXIT_FAILURE);
	}

	int epoll_fd = epoll_create1(0);
	if (epoll_fd < 0) {
		sd_notifyf(0,
			   "STATUS=Failed to start up: %s\n"
			   "ERRNO=%i",
			   strerror(errno), errno);
		perror("epoll_create1");
		exit(EXIT_FAILURE);
	}

	set_nonblock(listen_fd);
	set_options(listen_fd);
	epoll_register(epoll_fd, listen_fd, EPOLLIN | EPOLLHUP | EPOLLET);

	sd_notify(0, "READY=1");

	// Main event loop
	for (;;) {
		struct epoll_event events[MAX_EVENTS];
		int nfds = epoll_wait(epoll_fd, events, MAX_EVENTS, -1);
		if (nfds < 0 && errno == EINTR)
			continue;
		if (nfds < 0) {
			perror("epoll_wait");
			exit(EXIT_FAILURE);
		}
		if (nfds == 0) {
			fprintf(stderr, "epoll_wait: timeout");
			exit(EXIT_FAILURE);
		}

		for (int n = 0; n < nfds; ++n) {
			int fd = events[n].data.fd;
			if (fd == listen_fd) {
				DPRINTF("event on listen fd %d\n", fd);

				int client_fd = accept4(listen_fd, NULL, NULL,
							SOCK_CLOEXEC);
				if (client_fd < 0) {
					perror("Can't accept sockets, exiting\n");
					exit(EXIT_FAILURE);
				}
				process_client(client_fd);
			}
		}
	}
	return -1;
}
