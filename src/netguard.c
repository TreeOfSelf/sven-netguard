#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include "netguard.h"

#define HASH_PROCESS 0x9a23be9au
#define HASH_NORMAL 0x90598724u
#define HASH_FILE 0xa9060991u
#define HASH_VOICE 0x0658f946u

#define NET_MESSAGE 0x16a7c40
#define MAX_UPLOAD (16u << 20)
#define FSB_OVERFLOWED 2
#define ENTRY __attribute__((force_align_arg_pointer))

typedef struct {
	const char *name;
	int flags;
	unsigned char *data;
	int maxsize;
	int cursize;
} sizebuf_t;

typedef int (*bunzip_fn)(char *, unsigned *, char *, unsigned, int, int);
typedef int (*readbuf_fn)(int, void *);
typedef void (*szwrite_fn)(sizebuf_t *, const void *, int);

static unsigned char *base;
static int state;

static const struct {
	const char *name;
	uint32_t start, end, hash;
} funcs[] = {
	{ "Netchan_Process", 0x3d4f0, 0x3e448, HASH_PROCESS },
	{ "Netchan_CopyNormalFragments", 0x400a0, 0x4022a, HASH_NORMAL },
	{ "Netchan_CopyFileFragments", 0x40230, 0x408e5, HASH_FILE },
	{ "SV_ParseVoiceData", 0x75a40, 0x75bf6, HASH_VOICE },
};

static void blocked(const char *what)
{
	static time_t last;
	static unsigned count;
	time_t now = time(NULL);
	count++;
	if (now == last)
		return;
	last = now;
	fprintf(stderr, "netguard: blocked %s (total %u)\n", what, count);
}

static ENTRY int guard_bunzip_message(char *dst, unsigned *dlen, char *src, unsigned slen, int small, int verbosity)
{
	int r = -1;
	if ((int)slen > 0)
		r = ((bunzip_fn)(base + 0x9ed91))(dst, dlen, src, slen, small, verbosity);
	if (r != 0) {
		dst[0] = (char)0xff;
		*dlen = 1;
		blocked("corrupt compressed message");
	}
	return r;
}

static ENTRY void *guard_upload_alloc(unsigned size)
{
	return size && size <= MAX_UPLOAD ? calloc(1, size) : NULL;
}

static ENTRY int guard_bunzip_upload(char *dst, unsigned *dlen, char *src, unsigned slen, int small, int verbosity)
{
	int r = -1;
	if (dst && (int)slen > 0)
		r = ((bunzip_fn)(base + 0x9ed91))(dst, dlen, src, slen, small, verbosity);
	if (r != 0) {
		*dlen = 0;
		blocked("corrupt compressed upload");
	}
	return r;
}

static ENTRY int guard_voice_read(int len, void *buf)
{
	int r = ((readbuf_fn)(base + 0xd040))(len, buf);
	if (r == -1) {
		memset(buf, 0, (size_t)len);
		blocked("truncated voice packet");
	}
	return r;
}

static ENTRY void guard_fragment_write(sizebuf_t *frag, const unsigned char *src, int len)
{
	const sizebuf_t *msg = (const sizebuf_t *)(base + NET_MESSAGE);
	uintptr_t off = (uintptr_t)src - (uintptr_t)msg->data;
	if (len < 0 || msg->cursize < 0 || off > (uintptr_t)msg->cursize || (uintptr_t)len > (uintptr_t)msg->cursize - off) {
		frag->flags |= FSB_OVERFLOWED;
		frag->cursize = 0;
		blocked("fragment outside packet");
		return;
	}
	((szwrite_fn)(base + 0xfce0))(frag, src, len);
}

static const struct {
	uint32_t site, target;
	void *guard;
} calls[] = {
	{ 0x3e123, 0xfce0, guard_fragment_write },
	{ 0x40192, 0x9ed91, guard_bunzip_message },
	{ 0x407cc, 0x3b640, guard_upload_alloc },
	{ 0x4081f, 0x9ed91, guard_bunzip_upload },
	{ 0x75ac3, 0xd040, guard_voice_read },
};

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static int protect(int prot)
{
	uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
	for (size_t i = 0; i < COUNT(calls); i++) {
		uintptr_t a = (uintptr_t)(base + calls[i].site);
		uintptr_t start = a & ~(page - 1);
		uintptr_t end = (a + 5 + page - 1) & ~(page - 1);
		if (mprotect((void *)start, end - start, prot) != 0)
			return -1;
	}
	return 0;
}

int netguard_install(void *handle)
{
	if (state)
		return state;
	state = -1;
	if (getenv("NETGUARD_DISABLE")) {
		fprintf(stderr, "netguard: disabled by NETGUARD_DISABLE\n");
		return state;
	}
	struct link_map *lm = NULL;
	if (dlinfo(handle, RTLD_DI_LINKMAP, &lm) != 0 || !lm) {
		fprintf(stderr, "netguard: NOT ACTIVE, engine base not found\n");
		return state;
	}
	base = (unsigned char *)lm->l_addr;
	for (size_t i = 0; i < COUNT(funcs); i++) {
		uint32_t h = 0x811c9dc5u;
		for (uint32_t a = funcs[i].start; a < funcs[i].end; a++)
			h = (h ^ base[a]) * 0x01000193u;
		if (h != funcs[i].hash) {
			fprintf(stderr, "netguard: NOT ACTIVE, %s differs (hash %08x), engine was updated\n", funcs[i].name, h);
			return state;
		}
	}
	for (size_t i = 0; i < COUNT(calls); i++) {
		int32_t rel;
		memcpy(&rel, base + calls[i].site + 1, 4);
		if (base[calls[i].site] != 0xe8 || calls[i].site + 5 + (uint32_t)rel != calls[i].target) {
			fprintf(stderr, "netguard: NOT ACTIVE, unexpected call at %x\n", calls[i].site);
			return state;
		}
	}
	if (protect(PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
		protect(PROT_READ | PROT_EXEC);
		fprintf(stderr, "netguard: NOT ACTIVE, mprotect failed\n");
		return state;
	}
	for (size_t i = 0; i < COUNT(calls); i++) {
		int32_t rel = (int32_t)((uintptr_t)calls[i].guard - (uintptr_t)(base + calls[i].site + 5));
		memcpy(base + calls[i].site + 1, &rel, 4);
	}
	protect(PROT_READ | PROT_EXEC);
	state = 1;
	fprintf(stderr, "netguard: active, %zu engine calls guarded\n", COUNT(calls));
	return state;
}

#ifndef NETGUARD_EMBEDDED
void *dlopen(const char *file, int mode)
{
	static void *(*real)(const char *, int);
	if (!real)
		real = (void *(*)(const char *, int))dlsym(RTLD_NEXT, "dlopen");
	void *h = real(file, mode);
	if (h && !state && file) {
		const char *slash = strrchr(file, '/');
		if (!strcmp(slash ? slash + 1 : file, "engine_i686.so"))
			netguard_install(h);
	}
	return h;
}
#endif
