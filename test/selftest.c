#define _GNU_SOURCE
#include <alloca.h>
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../src/netguard.h"
#include "valid_bz2.h"

#define CANARY 0x5a
#define CLIENT_SIZE 0x31f78

typedef struct {
	const char *name;
	int flags;
	unsigned char *data;
	int maxsize;
	int cursize;
} sizebuf_t;

typedef struct frag {
	struct frag *next;
	uint32_t id;
	sizebuf_t buf;
	unsigned char data[0x700];
} frag_t;

static unsigned char *base;
static sizebuf_t *msg;

#define AT(off) (base + 0xd1000 + (off))

static void __attribute__((noinline)) dirty_stack(void)
{
	volatile unsigned char *p = alloca(0x60000);
	for (size_t i = 0; i < 0x60000; i++)
		p[i] = CANARY;
}

static int canaries(const unsigned char *p, int n)
{
	int c = 0;
	for (int i = 0; p && i < n; i++)
		c += p[i] == CANARY;
	return c;
}

static frag_t *frag(const void *data, int len)
{
	frag_t *f = calloc(1, sizeof *f);
	f->id = 0x00010001;
	f->buf.name = "frag";
	f->buf.flags = 1;
	f->buf.data = f->data;
	f->buf.maxsize = 0x578;
	f->buf.cursize = len;
	memcpy(f->data, data, (size_t)len);
	return f;
}

static unsigned char *channel(int stream, frag_t *f)
{
	unsigned char *c = calloc(1, 0x21000);
	*(frag_t **)(c + 0x20028 + stream * 4) = f;
	*(int *)(c + 0x20030 + stream * 4) = 1;
	return c;
}

static int normal(const void *data, int len)
{
	unsigned char *c = channel(0, frag(data, len));
	dirty_stack();
	((int (*)(void *))(base + 0x400a0))(c);
	return msg->cursize;
}

static int t_valid_message(void)
{
	int n = normal(valid_bz2, sizeof valid_bz2);
	int ok = n == VALID_LEN;
	for (int i = 0; ok && i < n; i++)
		ok = msg->data[i] == (unsigned char)(i % 7 + 1);
	printf("%d bytes, content %s", n, ok ? "intact" : "WRONG");
	return ok;
}

static int t_plain_message(void)
{
	int n = normal("\x01hello", 6);
	printf("%d bytes", n);
	return n == 6 && !memcmp(msg->data, "\x01hello", 6);
}

static int t_corrupt_message(void)
{
	static const char bad[] = "BZ2\0BZh9 this is not bzip2 data";
	int n = normal(bad, sizeof bad);
	int c = canaries(msg->data, n);
	printf("message size %d, %d stale stack bytes exposed", n, c);
	return c == 0 && n <= 1;
}

static unsigned char *file_stream(int claimed, const void *body, int len)
{
	unsigned char b[0x578];
	int n = 0;
	memcpy(b, "!MD5test", 9);
	n += 9;
	memcpy(b + n, "bz2", 4);
	n += 4;
	memcpy(b + n, &claimed, 4);
	n += 4;
	memcpy(b + n, body, (size_t)len);
	n += len;
	unsigned char *c = channel(1, frag(b, n));
	((int (*)(void *))(base + 0x40230))(c);
	return c;
}

static int t_valid_upload(void)
{
	unsigned char *c = file_stream(VALID_LEN, valid_bz2 + 4, sizeof valid_bz2 - 4);
	unsigned char *p = *(unsigned char **)(c + 0x2013c);
	int n = *(int *)(c + 0x20140);
	int ok = p && n == VALID_LEN;
	for (int i = 0; ok && i < n; i++)
		ok = p[i] == (unsigned char)(i % 7 + 1);
	printf("%d bytes, content %s", n, ok ? "intact" : "WRONG");
	return ok;
}

static int t_corrupt_upload(void)
{
	void *hold[64];
	for (int i = 0; i < 64; i++) {
		hold[i] = malloc(20000);
		memset(hold[i], CANARY, 20000);
	}
	for (int i = 0; i < 64; i += 2)
		free(hold[i]);
	unsigned char *c = file_stream(20000, "not bzip2 data", 15);
	unsigned char *p = *(unsigned char **)(c + 0x2013c);
	int n = *(int *)(c + 0x20140);
	int k = canaries(p, n);
	printf("upload size %d, %d stale heap bytes exposed", n, k);
	return k == 0 && n == 0;
}

static int t_huge_upload(void)
{
	unsigned char *c = file_stream(-1, "not bzip2 data", 15);
	void *p = *(void **)(c + 0x2013c);
	int n = *(int *)(c + 0x20140);
	printf("buffer %s, recorded size %d", p ? "allocated" : "NULL", n);
	return n == 0;
}

static int voice(int claimed, int sent)
{
	unsigned char *clients = calloc(32, CLIENT_SIZE);
	unsigned char *out = calloc(1, 0x4000);
	*(int *)clients = 1;
	*(int *)(clients + 0x31f60) = 1;
	*(int *)(clients + 0x31f64) = 1;
	sizebuf_t *dg = (sizebuf_t *)(clients + 0x20500);
	dg->name = "datagram";
	dg->data = out;
	dg->maxsize = 0x4000;
	*(unsigned char **)(AT(0x107c520) + 4) = clients;
	*(float *)AT(0x1c2c) = 1.0f;
	memset(msg->data, 1, 0x2000);
	msg->data[0] = (unsigned char)claimed;
	msg->data[1] = (unsigned char)(claimed >> 8);
	msg->cursize = 2 + sent;
	*(int *)AT(0x7c88) = 0;
	*(int *)AT(0x7c84) = 0;
	dirty_stack();
	((void (*)(void *))(base + 0x75a40))(clients);
	int k = canaries(dg->data, dg->cursize);
	printf("relayed %d bytes, %d stale stack bytes exposed", dg->cursize, k);
	return k;
}

static int t_valid_voice(void)
{
	return voice(100, 100) == 0;
}

static int t_short_voice(void)
{
	return voice(4096, 4) == 0;
}

static int process(int offset, int length, int cursize)
{
	unsigned char *c = calloc(1, 0x21000);
	memset(msg->data, CANARY, 0x8000);
	uint32_t *w = (uint32_t *)msg->data;
	w[0] = 0x40000001u;
	w[1] = 0;
	unsigned char *p = msg->data + 8;
	*p++ = 1;
	uint32_t id = 0x00010002;
	memcpy(p, &id, 4);
	memcpy(p + 4, &offset, 4);
	memcpy(p + 8, &length, 4);
	p += 12;
	*p++ = 0;
	memset(p, 1, (size_t)(cursize - (int)(p - msg->data)));
	msg->cursize = cursize;
	*(int *)(AT(0x626d40) + 0x310e8) = 1;
	((int (*)(void *))(base + 0x3d4f0))(c);
	frag_t *f = *(frag_t **)(c + 0x20028);
	int k = f && !(f->buf.flags & 2) ? canaries(f->buf.data, f->buf.cursize) : 0;
	printf("fragment %s, %d bytes, %d stale packet bytes exposed", f && (f->buf.flags & 2) ? "rejected" : "accepted", f ? f->buf.cursize : 0, k);
	return f && f->buf.cursize == length ? k : -1;
}

static int t_valid_fragment(void)
{
	return process(0, 200, 300) == 0;
}

static int t_edge_fragment(void)
{
	return process(0, 278, 300) == 0;
}

static int t_oob_fragment(void)
{
	return process(0x3000, 1000, 100) <= 0;
}

static const struct {
	const char *name;
	int (*run)(void);
} tests[] = {
	{ "legit plain message", t_plain_message },
	{ "legit compressed message", t_valid_message },
	{ "legit compressed upload", t_valid_upload },
	{ "legit voice", t_valid_voice },
	{ "legit fragment", t_valid_fragment },
	{ "legit fragment, exact fit", t_edge_fragment },
	{ "1 corrupt compressed message", t_corrupt_message },
	{ "2 truncated voice", t_short_voice },
	{ "3 corrupt upload", t_corrupt_upload },
	{ "3 upload claiming size -1", t_huge_upload },
	{ "4 fragment outside packet", t_oob_fragment },
};

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: %s /path/to/engine_i686.so [guard]\n", argv[0]);
		return 2;
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	void *h = dlopen(argv[1], RTLD_LAZY);
	if (!h) {
		fprintf(stderr, "%s\n", dlerror());
		return 2;
	}
	struct link_map *lm;
	dlinfo(h, RTLD_DI_LINKMAP, &lm);
	base = (unsigned char *)lm->l_addr;
	if (argc > 2 && netguard_install(h) != 1)
		return 2;
	msg = (sizebuf_t *)AT(0x15d6c40);
	msg->name = "net_message";
	msg->data = AT(0x15d6c60);
	msg->maxsize = 0x40000;
	int failed = 0;
	for (size_t i = 0; i < sizeof tests / sizeof tests[0]; i++) {
		pid_t pid = fork();
		if (!pid) {
			printf("%-32s ", tests[i].name);
			int ok = tests[i].run();
			_exit(ok ? 0 : 1);
		}
		int st;
		waitpid(pid, &st, 0);
		int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
		if (WIFSIGNALED(st))
			printf("crashed with signal %d", WTERMSIG(st));
		printf(" -> %s\n", ok ? "ok" : "VULNERABLE/FAIL");
		failed += !ok;
	}
	printf("%d of %zu failed\n", failed, sizeof tests / sizeof tests[0]);
	return failed != 0;
}
