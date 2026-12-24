/* A load that faults inside a stub that has moved the stack, with an
 * `__except`, its filter or a `__finally` in the same function: each is told
 * where the frame is, and the function goes on in it. In assembler, since a
 * `__try` with no call in it is not one to clang. Finding 427. */
#include <stdio.h>
#include <windows.h>

int held[16], ran;
int shifted(const int *from, int by);
int ended(const int *from, int by);

/* `vpsllvd` has no SSE form, so it is done whole, on a frame of its own. */
__asm__(
"	.text\n"
"	.globl shifted\n"
"	.def shifted; .scl 2; .type 32; .endef\n"
"	.seh_proc shifted\n"
"shifted:\n"
"	pushq	%rbx\n"
"	.seh_pushreg %rbx\n"
"	subq	$80, %rsp\n"
"	.seh_stackalloc 80\n"
"	.seh_endprologue\n"
"	movl	$11, 32(%rsp)\n"
"	movl	%edx, 36(%rsp)\n"
"	vmovdqu	held(%rip), %ymm0\n"
"shifted_low:\n"
"	vpsllvd	(%rcx), %ymm0, %ymm0\n"
"shifted_high:\n"
"	vmovdqu	%ymm0, 48(%rsp)\n"
"	movl	48(%rsp), %eax\n"
"	addl	76(%rsp), %eax\n"
"	jmp	4f\n"
"shifted_landing:\n"
"	movl	32(%rsp), %eax\n"
"	addl	36(%rsp), %eax\n"
"4:	vzeroupper\n"
"	addq	$80, %rsp\n"
"	popq	%rbx\n"
"	ret\n"
"	.seh_handler __C_specific_handler, @except, @unwind\n"
"	.seh_handlerdata\n"
"	.long	1\n"
"	.rva	shifted_low, shifted_high, judged, shifted_landing\n"
"	.text\n"
"	.seh_endproc\n"
/* The filter: adds one to a local, and takes the fault if it was there. */
"	.def judged; .scl 3; .type 32; .endef\n"
"judged:\n"
"	xorl	%eax, %eax\n"
"	cmpl	$11, 32(%rdx)\n"
"	jne	5f\n"
"	incl	32(%rdx)\n"
"	incl	%eax\n"
"5:	ret\n"
"	.globl ended\n"
"	.def ended; .scl 2; .type 32; .endef\n"
"	.seh_proc ended\n"
"ended:\n"
"	pushq	%rbx\n"
"	.seh_pushreg %rbx\n"
"	subq	$80, %rsp\n"
"	.seh_stackalloc 80\n"
"	.seh_endprologue\n"
"	movl	%edx, 36(%rsp)\n"
"	vmovdqu	held(%rip), %ymm0\n"
"ended_low:\n"
"	vpsllvd	(%rcx), %ymm0, %ymm0\n"
"ended_high:\n"
"	vmovdqu	%ymm0, 48(%rsp)\n"
"	movl	48(%rsp), %eax\n"
"	addl	76(%rsp), %eax\n"
"	vzeroupper\n"
"	addq	$80, %rsp\n"
"	popq	%rbx\n"
"	ret\n"
"	.seh_handler __C_specific_handler, @except, @unwind\n"
"	.seh_handlerdata\n"
"	.long	1\n"
"	.rva	ended_low, ended_high, last\n"
"	.long	0\n"
"	.text\n"
"	.seh_endproc\n"
"	.def last; .scl 3; .type 32; .endef\n"
"last:\n"
"	movl	36(%rdx), %eax\n"
"	addl	%eax, ran(%rip)\n"
"	ret\n");

__attribute__((noinline)) static int outside(const int *from, int by)
{
	int got = -1;
	__try {
		got = ended(from, by);
	} __except (EXCEPTION_EXECUTE_HANDLER) {
		got = -2;
	}
	return got;
}

int main(void)
{
	for (int i = 0; i < 16; i++)
		held[i] = i + 1;
	printf("shifted %d\n", shifted(held + 1, 100));
	printf("shifted %d\n", shifted(NULL, 100));
	printf("ended %d ran %d\n", outside(held + 1, 100), ran);
	int got = outside(NULL, 100);
	printf("ended %d ran %d\n", got, ran);
	return 0;
}
