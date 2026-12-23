/* Load a PE image at its preferred base, then enter each straight run named
 * in a list with every register set, stop it at the run's end with an int3,
 * and print what the registers, the flags and memory held. The upper halves
 * of the ymm registers are given twice, in the registers and in the slots a
 * rewrite keeps them in, so either image finds its own. `block_oracle.py`
 * builds this, writes the list and runs both images under qemu.
 *
 * A line of the list is: start, end, pointer mask, index mask, seed,
 * mask of the upper halves to clear, mask of those whose slot is clear too,
 * trials.
 */
#define _GNU_SOURCE
#include <asm/prctl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <ucontext.h>
#include <unistd.h>

#define ARENA ((unsigned char *)0x30000000)
#define ARENA_SIZE (1 << 19)
#define STACK ((unsigned char *)0x20000000)
#define STACK_SIZE (1 << 17)
#define TEB_AT ((unsigned char *)0x38000000)
/* SLOTS_AT, ymm0's slot in the per-thread block, comes from the caller. */
#define WORDS(size) ((size) / 8)

/* Numbered as the instruction set numbers them; 4 is rsp. */
uint64_t in_gpr[16], in_target, in_host_rsp;
unsigned char in_ymm[16][32];

void enter(void);
__asm__(
        ".text\n"
        ".globl enter\n"
        "enter:\n"
        "\tvmovups in_ymm+0(%rip), %ymm0\n"
        "\tvmovups in_ymm+32(%rip), %ymm1\n"
        "\tvmovups in_ymm+64(%rip), %ymm2\n"
        "\tvmovups in_ymm+96(%rip), %ymm3\n"
        "\tvmovups in_ymm+128(%rip), %ymm4\n"
        "\tvmovups in_ymm+160(%rip), %ymm5\n"
        "\tvmovups in_ymm+192(%rip), %ymm6\n"
        "\tvmovups in_ymm+224(%rip), %ymm7\n"
        "\tvmovups in_ymm+256(%rip), %ymm8\n"
        "\tvmovups in_ymm+288(%rip), %ymm9\n"
        "\tvmovups in_ymm+320(%rip), %ymm10\n"
        "\tvmovups in_ymm+352(%rip), %ymm11\n"
        "\tvmovups in_ymm+384(%rip), %ymm12\n"
        "\tvmovups in_ymm+416(%rip), %ymm13\n"
        "\tvmovups in_ymm+448(%rip), %ymm14\n"
        "\tvmovups in_ymm+480(%rip), %ymm15\n"
        "\tmov in_gpr+0(%rip), %rax\n"
        "\tmov in_gpr+8(%rip), %rcx\n"
        "\tmov in_gpr+16(%rip), %rdx\n"
        "\tmov in_gpr+24(%rip), %rbx\n"
        "\tmov in_gpr+32(%rip), %rsp\n"
        "\tmov in_gpr+40(%rip), %rbp\n"
        "\tmov in_gpr+48(%rip), %rsi\n"
        "\tmov in_gpr+56(%rip), %rdi\n"
        "\tmov in_gpr+64(%rip), %r8\n"
        "\tmov in_gpr+72(%rip), %r9\n"
        "\tmov in_gpr+80(%rip), %r10\n"
        "\tmov in_gpr+88(%rip), %r11\n"
        "\tmov in_gpr+96(%rip), %r12\n"
        "\tmov in_gpr+104(%rip), %r13\n"
        "\tmov in_gpr+112(%rip), %r14\n"
        "\tmov in_gpr+120(%rip), %r15\n"
        "\tjmp *in_target(%rip)\n");

static const int GREG[16] = {
	REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI, REG_RDI,
	REG_R8, REG_R9, REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15
};

static uint64_t state;
static sigjmp_buf escape;
static uint64_t out_gpr[16], out_rip, out_flags;
static unsigned char out_xmm[16][16];
uint64_t out_upper[16][2];
static uint64_t *pristine_arena, *pristine_stack;

static uint64_t next(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

/* Small floats, small integers, raw bits and pointers, mixed: a value of
 * every kind a run may load and go on to use. */
static uint64_t value(void)
{
	uint64_t r = next();
	float pair[2];

	switch (r >> 61) {
	case 0:
	case 1:
		return next();
	case 2:
	case 3:
		return (uint64_t)(ARENA + ARENA_SIZE / 2 + (r & 0xfff0));
	case 4:
		return r & 0x3f0000003fULL;
	default:
		pair[0] = (int32_t)(r % 4000 - 2000) / 100.0f;
		pair[1] = (int32_t)(next() % 4000 - 2000) / 100.0f;
		memcpy(&r, pair, 8);
		return r;
	}
}

/* What a pass fills memory with: a loaded value used as an index has to be
 * small and one used as a base a pointer, and nothing here knows which. */
enum { MIXED, SMALL, POINTERS };
static const struct { int stack, arena; } PASS[] = {
	{ MIXED, MIXED }, { POINTERS, SMALL }, { SMALL, SMALL },
	{ POINTERS, POINTERS }, { SMALL, MIXED }
};

static uint64_t content(int kind)
{
	uint64_t r = next();

	if (kind == SMALL)
		return r & 0x3f0000003fULL & ((r >> 62) ? 0x3f : ~0ULL);
	if (kind == POINTERS)
		return (uint64_t)(ARENA + ARENA_SIZE / 2 + (r & 0xffe0));
	return value();
}

/* Pages mapped where a run reached for memory nobody gave it, filled from
 * their address alone so that both images find the same there. */
#define PAGE 4096
#define PAGES 256
static uint64_t *pages[PAGES];
static volatile int mapped;

static uint64_t placed(uint64_t address)
{
	uint64_t r = address * 0x9e3779b97f4a7c15ULL;

	r ^= r >> 29;
	return r >> 63 ? r >> 1 & 0x3f
	               : (uint64_t)(ARENA + ARENA_SIZE / 2 + (r & 0xffe0));
}

static int give_page(uint64_t address)
{
	uint64_t *page = (uint64_t *)(address & ~(uint64_t)(PAGE - 1));

	if (mapped == PAGES || address < 1 << 16 || address >> 47)
		return 0;
	if (mmap(page, PAGE, PROT_READ | PROT_WRITE,
	         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0)
	    != page)
		return 0;
	for (int i = 0; i < PAGE / 8; i++)
		page[i] = placed((uint64_t)(page + i));
	pages[mapped++] = page;
	return 1;
}

/* What was written to them, whatever order they were asked for in. */
static uint64_t take_pages(void)
{
	uint64_t sum = 0;

	for (int k = 0; k < mapped; k++) {
		for (int i = 0; i < PAGE / 8; i++)
			if (pages[k][i] != placed((uint64_t)(pages[k] + i)))
				sum += ((uint64_t)(pages[k] + i) ^ pages[k][i] << 7
				        ^ pages[k][i] >> 57) * 1099511628211ULL;
		munmap(pages[k], PAGE);
	}
	mapped = 0;
	return sum;
}

static void caught(int sig, siginfo_t *info, void *context)
{
	ucontext_t *uc = context;

	/* First of all, while they still hold what the run left. */
	__asm__ volatile(
	        "vextractf128 $1, %%ymm0, out_upper+0(%%rip)\n\t"
	        "vextractf128 $1, %%ymm1, out_upper+16(%%rip)\n\t"
	        "vextractf128 $1, %%ymm2, out_upper+32(%%rip)\n\t"
	        "vextractf128 $1, %%ymm3, out_upper+48(%%rip)\n\t"
	        "vextractf128 $1, %%ymm4, out_upper+64(%%rip)\n\t"
	        "vextractf128 $1, %%ymm5, out_upper+80(%%rip)\n\t"
	        "vextractf128 $1, %%ymm6, out_upper+96(%%rip)\n\t"
	        "vextractf128 $1, %%ymm7, out_upper+112(%%rip)\n\t"
	        "vextractf128 $1, %%ymm8, out_upper+128(%%rip)\n\t"
	        "vextractf128 $1, %%ymm9, out_upper+144(%%rip)\n\t"
	        "vextractf128 $1, %%ymm10, out_upper+160(%%rip)\n\t"
	        "vextractf128 $1, %%ymm11, out_upper+176(%%rip)\n\t"
	        "vextractf128 $1, %%ymm12, out_upper+192(%%rip)\n\t"
	        "vextractf128 $1, %%ymm13, out_upper+208(%%rip)\n\t"
	        "vextractf128 $1, %%ymm14, out_upper+224(%%rip)\n\t"
	        "vextractf128 $1, %%ymm15, out_upper+240(%%rip)\n\t"
	        : : : "memory");
	/* A write lands on the page after `out_upper` was taken, so a run that
	 * goes on has it taken again at its end. */
	if (sig == SIGSEGV && give_page((uint64_t)info->si_addr))
		return;
	for (int i = 0; i < 16; i++)
		out_gpr[i] = uc->uc_mcontext.gregs[GREG[i]];
	out_rip = uc->uc_mcontext.gregs[REG_RIP];
	out_flags = uc->uc_mcontext.gregs[REG_EFL];
	memcpy(out_xmm, uc->uc_mcontext.fpregs->_xmm, sizeof out_xmm);
	siglongjmp(escape, sig);
}

static void load(const char *path)
{
	FILE *file = fopen(path, "rb");
	if (!file)
		exit(2);
	fseek(file, 0, SEEK_END);
	long size = ftell(file);
	unsigned char *raw = malloc(size);
	fseek(file, 0, SEEK_SET);
	if (fread(raw, 1, size, file) != (size_t)size)
		exit(2);
	fclose(file);
	uint32_t pe = *(uint32_t *)(raw + 0x3c);
	uint16_t sections = *(uint16_t *)(raw + pe + 6);
	uint16_t optional = *(uint16_t *)(raw + pe + 20);
	uint64_t base = *(uint64_t *)(raw + pe + 24 + 24);
	uint32_t image = *(uint32_t *)(raw + pe + 24 + 56);
	unsigned char *at = mmap((void *)base, image,
	                         PROT_READ | PROT_WRITE | PROT_EXEC,
	                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
	if (at != (void *)base) {
		perror("mmap");
		exit(2);
	}
	for (int i = 0; i < sections; i++) {
		unsigned char *s = raw + pe + 24 + optional + 40 * i;
		uint32_t length = *(uint32_t *)(s + 16);
		uint32_t virtual_size = *(uint32_t *)(s + 8);
		if (length > virtual_size && virtual_size)
			length = virtual_size;
		memcpy(at + *(uint32_t *)(s + 12), raw + *(uint32_t *)(s + 20),
		       length);
	}
	free(raw);
}

/* A hash of what changed, and the memory put back as it was. */
static uint64_t changes(uint64_t *now, const uint64_t *was, size_t words)
{
	uint64_t h = 1469598103934665603ULL;

	for (size_t i = 0; i < words; i++) {
		if (now[i] == was[i])
			continue;
		h = (h ^ i) * 1099511628211ULL;
		h = (h ^ now[i]) * 1099511628211ULL;
		now[i] = was[i];
	}
	return h;
}

static void *map(void *at, size_t size)
{
	void *got = mmap(at, size, PROT_READ | PROT_WRITE,
	                 MAP_PRIVATE | MAP_ANONYMOUS | (at ? MAP_FIXED : 0),
	                 -1, 0);
	if (got == MAP_FAILED)
		exit(2);
	return got;
}

int main(int argc, char **argv)
{
	if (argc < 4) {
		fprintf(stderr, "usage: block_sweep image list registers|slots\n");
		return 2;
	}
	/* Where this image keeps the upper halves of the ymm registers. */
	int in_slots = strcmp(argv[3], "slots") == 0;
	load(argv[1]);
	uint64_t *teb = map(TEB_AT, 1 << 20);
	uint64_t *index = teb + WORDS(0x80000);
	unsigned char *block = (unsigned char *)teb + 0x90000;
	for (int i = 0; i < 64; i++)
		index[i] = (uint64_t)block;
	teb[WORDS(0x30)] = (uint64_t)teb;
	teb[WORDS(0x58)] = (uint64_t)index;
	if (syscall(SYS_arch_prctl, ARCH_SET_GS, teb) != 0)
		return 2;
	uint64_t *arena = map(ARENA, ARENA_SIZE);
	uint64_t *stack = map(STACK, STACK_SIZE);
	pristine_arena = map(NULL, ARENA_SIZE);
	pristine_stack = map(NULL, STACK_SIZE);
	stack_t alternate = { .ss_sp = malloc(1 << 16), .ss_size = 1 << 16 };
	sigaltstack(&alternate, NULL);
	struct sigaction action = { .sa_sigaction = caught,
	                            .sa_flags = SA_ONSTACK | SA_NODEFER
	                                        | SA_SIGINFO };
	int fatal[] = { SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGVTALRM, SIGTRAP };
	for (size_t i = 0; i < sizeof fatal / sizeof *fatal; i++)
		sigaction(fatal[i], &action, NULL);

	FILE *list = fopen(argv[2], "r");
	if (!list)
		return 2;
	for (volatile size_t pass = 0; pass < sizeof PASS / sizeof *PASS;
	     pass++) {
		state = 0x9e3779b97f4a7c15ULL + pass;
		for (size_t i = 0; i < WORDS(ARENA_SIZE); i++)
			arena[i] = pristine_arena[i] = content(PASS[pass].arena);
		for (size_t i = 0; i < WORDS(STACK_SIZE); i++)
			stack[i] = pristine_stack[i] = content(PASS[pass].stack);
		rewind(list);
		unsigned long long start, end, pointers, indices, seed, clear, zero;
		int trials;
		while (fscanf(list, "%llx %llx %llx %llx %llx %llx %llx %d", &start, &end,
		                      &pointers, &indices, &seed, &clear, &zero,
		                      &trials) == 8) {
			unsigned char *stop = (unsigned char *)end, kept = *stop;
			*stop = 0xcc;
			for (volatile int trial = 0; trial < trials; trial++) {
				state = 0x9e3779b97f4a7c15ULL ^ (seed * 7919 + pass * 64 + trial + 1);
				for (int i = 0; i < 20; i++)
					next();
				for (int i = 0; i < 16; i++) {
					uint64_t r = next();
					if (pointers >> i & 1)
						in_gpr[i] = (uint64_t)ARENA + ARENA_SIZE / 2
						            + (r & 0xfe0)
						            + (trial % 3 == 2 ? r >> 32 & 24 : 0);
					else if (indices >> i & 1)
						in_gpr[i] = r & 0x3f;
					else
						in_gpr[i] = r >> 63 ? r & 0x3f : value();
				}
				/* Even trials enter with 16-byte alignment, odd ones as a
				 * call leaves it. */
				in_gpr[4] = (uint64_t)STACK + STACK_SIZE / 2
				            - (trial & 1 ? 8 : 0);
				for (int i = 0; i < 16; i++) {
					uint64_t *half = (uint64_t *)in_ymm[i];
					for (int k = 0; k < 4; k++)
						half[k] = value();
					memcpy(block + SLOTS_AT + 16 * i, half + 2, 16);
					/* Cleared in the register and not in the slot: a
					 * rewrite that trusts the slot here is wrong. */
					if (clear >> i & 1)
						half[2] = half[3] = 0;
					if (zero >> i & 1)
						memset(block + SLOTS_AT + 16 * i, 0, 16);
				}
				in_target = start;
				struct itimerval timer = { .it_value = { 0, 500000 } };
				struct itimerval off = { { 0, 0 }, { 0, 0 } };
				int sig = sigsetjmp(escape, 1);
				if (sig == 0) {
					setitimer(ITIMER_VIRTUAL, &timer, NULL);
					enter();
				}
				setitimer(ITIMER_VIRTUAL, &off, NULL);
				uint64_t in_arena = changes(arena, pristine_arena,
				                            WORDS(ARENA_SIZE))
				                    + take_pages();
				/* Below rsp is nobody's. Above it each word that changed
				 * is printed, by its distance, for the caller to judge. */
				size_t top = out_gpr[4] < (uint64_t)STACK
				             || out_gpr[4] >= (uint64_t)STACK + STACK_SIZE
				             ? 0 : (out_gpr[4] - (uint64_t)STACK) / 8;
				char words[4096] = "-";
				size_t used = 0;
				for (size_t i = top; i < WORDS(STACK_SIZE); i++)
					if (stack[i] != pristine_stack[i]
					    && used < sizeof words - 64)
						used += snprintf(words + used, 64, "%zx=%llx,",
						                 (i - top) * 8,
						                 (unsigned long long)stack[i]);
				changes(stack, pristine_stack, WORDS(STACK_SIZE));
				printf("%llx %d %d %llx %llx %llx %s", start,
				       (int)(pass * 64) + trial, sig,
				       (unsigned long long)out_rip,
				       (unsigned long long)out_flags & 0x8d5,
				       (unsigned long long)in_arena, words);
				for (int i = 0; i < 16; i++)
					printf(" %llx", (unsigned long long)out_gpr[i]);
				for (int i = 0; i < 16; i++)
					printf(" %016llx%016llx",
					       *(unsigned long long *)(out_xmm[i] + 8),
					       *(unsigned long long *)out_xmm[i]);
				if (in_slots)
					memcpy(out_upper, block + SLOTS_AT, sizeof out_upper);
				for (int i = 0; i < 16; i++)
					printf(" %016llx%016llx",
					       (unsigned long long)out_upper[i][1],
					       (unsigned long long)out_upper[i][0]);
				printf("\n");
			}
			*stop = kept;
		}
	}
	fflush(stdout);
	return 0;
}
