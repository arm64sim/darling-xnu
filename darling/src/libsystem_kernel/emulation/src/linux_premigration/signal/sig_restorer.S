.text
.globl _sig_restorer
.private_extern _sig_restorer

#ifdef __x86_64__
_sig_restorer:
	movl $15, %eax
	syscall

#elif defined(__i386__)

_sig_restorer:
	movl $173, %eax
	int $0x80

#elif defined(__aarch64__)

#include <svc_trampoline.h>
.p2align 2
_sig_restorer:
	// arm64sim: rt_sigreturn from mldr's page outside the simulator's Mach-O range (svc_trampoline.h)
	movz x16, #(DARLING_A64_SVC_RESTORER & 0xffff)
	movk x16, #(DARLING_A64_SVC_RESTORER >> 16), lsl #16
	br x16

#elif defined(__ppc__)

// rt_sigreturn of the i386 Linux ABI, through the ppc backend's Darling-private system call
.align 2
_sig_restorer:
	li r0, 173
	.long 0x44000022
#endif
