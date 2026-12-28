#include <darling/emulation/linux_premigration/signal/sigexc.h>

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/errno.h>
#include <sys/signal.h>
#include <sys/mman.h>
#include <mach/vm_page_size.h>
#include <_libkernel_init.h>

#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigaction.h>
#include <darling/emulation/conversion/signal/duct_signals.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/exit.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigaltstack.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mman/mman.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/kill.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/bsdthread_register.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_canceled.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/psynch_inproc.h>
#include <darling/emulation/xnu_syscall/mach/impl/mach_sq.h>
#include <darling/emulation/common/tsd.h>
#include <darling/emulation/other/restartable.h>
#include <darling/emulation/xnu_syscall/machdep/impl/tls.h>
#include <darling/emulation/linux_premigration/signal/tsd_trap.h>
#include <darling/emulation/linux_premigration/signal/arm64_insn_emu.h>

#include <darlingserver/rpc.h>

// Support for Darwin debugging.
// Unlike other Unix-like systems, macOS doesn't use wait() to handle events in the debugged process.
// wait() only receives termination events.

static volatile bool am_i_ptraced = false;
static void handle_rt_signal(int signum);
static void sigexc_fake_suspend(struct linux_ucontext* ctxt);
extern void sig_restorer(void);
extern int getpid(void);

extern _libkernel_functions_t _libkernel_functions;

void darling_sigexc_uninstall(void);
// The interrupted PC of a thread inside a restartable range is replaced by the range's recovery
// address (see restartable.c); no server call, so it is safe in the middle of any RPC.
static void restartable_sync_handler(int signum, struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
#if defined(__x86_64__)
	ctxt->uc_mcontext.gregs.rip = darling_restartable_sync_interrupted(ctxt->uc_mcontext.gregs.rip);
#elif defined(__i386__)
	ctxt->uc_mcontext.gregs.eip = (int) darling_restartable_sync_interrupted((unsigned int) ctxt->uc_mcontext.gregs.eip);
#elif defined(__aarch64__) || defined(__arm64__)
	ctxt->uc_mcontext.gregs.pc = darling_restartable_sync_interrupted(ctxt->uc_mcontext.gregs.pc);
#elif defined(__ppc__)
	ctxt->uc_mcontext.gregs.srr0 = darling_restartable_sync_interrupted(ctxt->uc_mcontext.gregs.srr0);
#endif
}

void sigrt_handler(int signum, struct linux_siginfo* info, struct linux_ucontext* ctxt);

#define SIGEXC_STACK_SIZE (48ULL * 1024ULL)

#ifndef SIGALTSTACK_GUARD
	#define SIGALTSTACK_GUARD 1
#endif

// Each thread's state for running handlers off Darling's alternate stack. It sits right below that
// stack (in memory the stack's allocation reserves for it) and is found through the thread's
// __PTK_DARLING_SIGEXC_SIGNAL slot, which it shares with the fault guard's signal number.
struct sigexc_thread_state
{
	// Darling's alternate stack of this thread
	struct linux_stack darling;
	// the alternate stack taken away while an application handler runs on the interrupted stack
	// (LINUX_SS_DISABLE in ss_flags when none is), and where that handler's stack started
	struct linux_stack parked;
	uintptr_t handler_sp;
	// what sigexc_thread_setup() mapped for this stack; NULL for the main thread's, which is static
	char* mapping;
};
#define SIGEXC_STATE_SIZE 64
_Static_assert(sizeof(struct sigexc_thread_state) <= SIGEXC_STATE_SIZE, "state must fit its reserve");
// the low bits of the slot hold the guard's signal number (1-31), the rest the state's address
#define SIGEXC_SLOT_SIGNAL_MASK ((uintptr_t) (SIGEXC_STATE_SIZE - 1))

size_t default_sigaltstack_size = SIGEXC_STACK_SIZE;

static uintptr_t sigexc_slot(void)
{
	return (uintptr_t) _pthread_getspecific_direct(__PTK_DARLING_SIGEXC_SIGNAL);
}

static int guard_signal(void)
{
	return (int) (sigexc_slot() & SIGEXC_SLOT_SIGNAL_MASK);
}

static void set_guard_signal(int linux_signum)
{
	_pthread_setspecific_direct(__PTK_DARLING_SIGEXC_SIGNAL,
			(void*) ((sigexc_slot() & ~SIGEXC_SLOT_SIGNAL_MASK) | (uintptr_t) linux_signum));
}

// Recorded for a thread that has no alternate stack of Darling's (its allocation failed), so that a
// stack the application installs later is never taken for Darling's.
static struct sigexc_thread_state sigexc_no_altstack __attribute__((aligned(SIGEXC_STATE_SIZE)));

// The state as recorded so far: NULL before the first change, or &sigexc_no_altstack.
static struct sigexc_thread_state* recorded_state(void)
{
	return (struct sigexc_thread_state*) (sigexc_slot() & ~SIGEXC_SLOT_SIGNAL_MASK);
}

static void record_state(struct sigexc_thread_state* state)
{
	_pthread_setspecific_direct(__PTK_DARLING_SIGEXC_SIGNAL, (void*) ((uintptr_t) state | guard_signal()));
}

// The thread's state, recorded the first time Darling's alternate stack is about to change (the
// application installs its own, or Darling takes it away). Until then the alternate stack the kernel
// has is Darling's, so the state is found below it. NULL when the thread has no alternate stack.
static struct sigexc_thread_state* thread_state(void)
{
	struct sigexc_thread_state* state = recorded_state();
	if (state == &sigexc_no_altstack)
		return NULL;
	if (state != NULL)
		return state;

	struct linux_stack current;
	if (LINUX_SYSCALL(__NR_sigaltstack, NULL, &current) != 0 || (current.ss_flags & LINUX_SS_DISABLE))
	{
		record_state(&sigexc_no_altstack);
		return NULL;
	}

	state = (struct sigexc_thread_state*) ((char*) current.ss_sp - SIGEXC_STATE_SIZE);
	state->darling = current;
	state->darling.ss_flags = 0;
	state->parked.ss_flags = LINUX_SS_DISABLE;
	state->handler_sp = 0;
	record_state(state);
	return state;
}

void sigexc_altstack_will_change(void)
{
	// The application's stack replaces whatever Darling parked, live handler or not.
	struct sigexc_thread_state* state = thread_state();
	if (state != NULL)
		state->parked.ss_flags = LINUX_SS_DISABLE;
}

void sigexc_altstack_app_view(struct linux_stack* stack)
{
	struct sigexc_thread_state* state = thread_state();
	if (state == NULL)
		return;
	if ((stack->ss_flags & LINUX_SS_DISABLE) && !(state->parked.ss_flags & LINUX_SS_DISABLE))
		*stack = state->parked;
	if (!(stack->ss_flags & LINUX_SS_DISABLE) && stack->ss_sp == state->darling.ss_sp)
	{
		stack->ss_sp = NULL;
		stack->ss_flags = LINUX_SS_DISABLE;
		stack->ss_size = 0;
	}
}

// void sigexc_call_on_stack(uintptr_t sp, void (*fn)(void*), void* arg): calls fn(arg) with the stack
// pointer set to sp (16-byte aligned) and returns on the caller's stack. The frame pointer links fn's
// frames to the caller's, so backtraces go through.
void sigexc_call_on_stack(uintptr_t sp, void (*fn)(void*), void* arg);
__asm__(
	".text\n"
	".private_extern _sigexc_call_on_stack\n"
#if defined(__x86_64__)
	"_sigexc_call_on_stack:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	movq %rdi, %rsp\n"
	"	movq %rdx, %rdi\n"
	"	callq *%rsi\n"
	"	movq %rbp, %rsp\n"
	"	popq %rbp\n"
	"	retq\n"
#elif defined(__i386__)
	"_sigexc_call_on_stack:\n"
	"	pushl %ebp\n"
	"	movl %esp, %ebp\n"
	"	movl 8(%ebp), %esp\n"
	"	subl $12, %esp\n" // keeps the stack 16-byte aligned at the call
	"	pushl 16(%ebp)\n"
	"	calll *12(%ebp)\n"
	"	movl %ebp, %esp\n"
	"	popl %ebp\n"
	"	retl\n"
#elif defined(__aarch64__) || defined(__arm64__)
	".p2align 2\n"
	"_sigexc_call_on_stack:\n"
	"	stp x29, x30, [sp, #-16]!\n"
	"	mov x29, sp\n"
	"	mov sp, x0\n"
	"	mov x0, x2\n"
	"	blr x1\n"
	"	mov sp, x29\n"
	"	ldp x29, x30, [sp], #16\n"
	"	ret\n"
#elif defined(__ppc__)
	// a frame on the new stack whose back chain is the old stack pointer
	".align 2\n"
	"_sigexc_call_on_stack:\n"
	"	mflr r0\n"
	"	stw r0, 8(r1)\n"
	"	addi r3, r3, -64\n"
	"	rlwinm r3, r3, 0, 0, 27\n"
	"	stw r1, 0(r3)\n"
	"	mr r1, r3\n"
	"	mtctr r4\n"
	"	mr r3, r5\n"
	"	bctrl\n"
	"	lwz r1, 0(r1)\n"
	"	lwz r0, 8(r1)\n"
	"	mtlr r0\n"
	"	blr\n"
#endif
);

// Darwin's x86_64 and arm64 ABIs let a function use the 128 bytes below its stack pointer, and XNU
// leaves them alone when it puts a signal frame on that stack.
#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm64__)
#define SIGEXC_RED_ZONE 128
#else
#define SIGEXC_RED_ZONE 0
#endif

static uintptr_t interrupted_sp(const struct linux_ucontext* ctxt)
{
#if defined(__x86_64__)
	return ctxt->uc_mcontext.gregs.rsp;
#elif defined(__i386__)
	return ctxt->uc_mcontext.gregs.esp;
#elif defined(__aarch64__) || defined(__arm64__)
	return ctxt->uc_mcontext.gregs.sp;
#elif defined(__ppc__)
	return ctxt->uc_mcontext.gregs.r[1];
#endif
}

// Where the application's handler for the signal of ctxt runs: 0 for right here, on the stack the
// kernel gave sigexc_handler, or the stack pointer to run it at on the interrupted stack. The kernel
// switched to the alternate stack because the handler asked for it (SA_ONSTACK), or because the
// signal is a fault that may come from an overflowed stack. The handler stays there only if it asked
// for it and the stack is the application's: Darling's means the application installed none.
static uintptr_t app_handler_stack(int linux_signum, const struct linux_ucontext* ctxt)
{
	const struct linux_stack* altstack = &ctxt->uc_stack;
	uintptr_t base = (uintptr_t) altstack->ss_sp;
	uintptr_t here = (uintptr_t) __builtin_frame_address(0);
	uintptr_t sp = interrupted_sp(ctxt);

	bool here_on_altstack = here > base && here - base <= altstack->ss_size;
	bool interrupted_on_altstack = sp > base && sp - base <= altstack->ss_size;
	if ((altstack->ss_flags & LINUX_SS_DISABLE) || !here_on_altstack || interrupted_on_altstack)
		return 0;

	struct sigexc_thread_state* state = recorded_state();
	bool darling_altstack = state == NULL
		|| (state != &sigexc_no_altstack && state->darling.ss_sp == altstack->ss_sp);
	if (!darling_altstack && (sig_flags[linux_signum] & BSD_SA_ONSTACK))
		return 0;

	return (sp - SIGEXC_RED_ZONE) & ~(uintptr_t) 15;
}

// A handler that left by longjmp() never gave back the alternate stack it parked. A signal that
// interrupts the thread above where that handler started (a nested one is always below) gives it
// back, if nothing installed another since, and makes sure this signal's return keeps it.
// Known limit: the test compares addresses, so a handler that switches to a stack at higher addresses
// (swapcontext() to a fiber) and is interrupted there gets the stack back while its frames are live.
void sigexc_unpark_abandoned_altstack(struct linux_ucontext* ctxt)
{
	struct sigexc_thread_state* state = recorded_state();
	if (state == NULL || state == &sigexc_no_altstack || (state->parked.ss_flags & LINUX_SS_DISABLE)
			|| interrupted_sp(ctxt) <= state->handler_sp)
		return;

	struct linux_stack current;
	if (LINUX_SYSCALL(__NR_sigaltstack, NULL, &current) == 0 && (current.ss_flags & LINUX_SS_DISABLE)
			&& LINUX_SYSCALL(__NR_sigaltstack, &state->parked, NULL) == 0)
		ctxt->uc_stack = state->parked;
	state->parked.ss_flags = LINUX_SS_DISABLE;
}

// Linux's sigreturn reinstalls the alternate stack the signal found (uc_stack); XNU's leaves the
// one the handler ended with, which may be one the handler installed or disabled itself.
static void keep_current_altstack(struct linux_ucontext* ctxt)
{
	struct linux_stack current;
	if (LINUX_SYSCALL(__NR_sigaltstack, NULL, &current) != 0)
		return;
	current.ss_flags &= ~LINUX_SS_ONSTACK;
	ctxt->uc_stack = current;
}

struct app_handler_call
{
	int linux_signum;
	struct linux_siginfo* info;
	struct linux_ucontext* ctxt;
	linux_sigset_t mask;
	uintptr_t sp;
};

// Runs the application's handler on the interrupted stack while sigexc_handler's frames stay on the
// alternate stack. Every signal is blocked on the way in and out. A signal arriving while the handler
// runs must not be delivered on top of those frames, so the alternate stack is taken away for the time
// and given back afterwards, unless the handler installed a stack of its own.
static void run_app_handler_off_altstack(void* arg)
{
	const struct app_handler_call* call = (const struct app_handler_call*) arg;
	struct sigexc_thread_state* state = thread_state();
	const struct linux_stack off = { .ss_sp = NULL, .ss_flags = LINUX_SS_DISABLE, .ss_size = 0 };
	const linux_sigset_t all = ~0ull;

	if (state != NULL && LINUX_SYSCALL(__NR_sigaltstack, &off, &state->parked) == 0)
	{
		state->parked.ss_flags = 0;
		state->handler_sp = call->sp;
	}

	LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */, &call->mask, NULL, sizeof(linux_sigset_t));
	handler_linux_to_bsd(call->linux_signum, call->info, call->ctxt);
	LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */, &all, NULL, sizeof(linux_sigset_t));

	if (state != NULL && !(state->parked.ss_flags & LINUX_SS_DISABLE))
	{
		struct linux_stack now;
		if (LINUX_SYSCALL(__NR_sigaltstack, NULL, &now) == 0 && (now.ss_flags & LINUX_SS_DISABLE))
			LINUX_SYSCALL(__NR_sigaltstack, &state->parked, NULL);
		state->parked.ss_flags = LINUX_SS_DISABLE;
	}
}

// The slot counts the guest's handlers in its low half and the signals the guest does not see in its high half.
#define SIGEXC_UNSEEN ((uintptr_t) 1 << (sizeof(uintptr_t) * 4))

// Does not ask whether there is a TSD: sigexc_handler() has used it for its fault guard by then.
void sigexc_count_unseen(void)
{
	_pthread_setspecific_direct(__PTK_DARLING_SIGNAL_HANDLERS_RUN, (void*)(sigexc_interruptions() + SIGEXC_UNSEEN));
}

void sigexc_run_app_handler(int linux_signum, struct linux_siginfo* info, struct linux_ucontext* ctxt,
		const linux_sigset_t* mask)
{
	// On another stack, the mask is applied there (run_app_handler_off_altstack()); until then every
	// signal stays blocked, and so it stays after that handler (the rest of the caller,
	// dserver_rpc_interrupt_exit() included, runs with it until sigreturn restores the interrupted
	// mask; faults then cannot be caught there).
	_pthread_setspecific_direct(__PTK_DARLING_SIGNAL_HANDLERS_RUN, (void*)(sigexc_interruptions() + 1));

	uintptr_t stack = ctxt ? app_handler_stack(linux_signum, ctxt) : 0;
	const linux_sigset_t all = ~0ull;
	LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */,
		stack != 0 ? &all : mask, NULL, sizeof(linux_sigset_t));

	if (stack != 0)
	{
		struct app_handler_call call = { linux_signum, info, ctxt, *mask, stack };
		sigexc_call_on_stack(stack, run_app_handler_off_altstack, &call);
	}
	else
		handler_linux_to_bsd(linux_signum, info, ctxt);

	if (ctxt != NULL)
		keep_current_altstack(ctxt);
}

#if defined(__x86_64__)
static void mcontext_to_thread_state(const struct linux_gregset* regs, x86_thread_state64_t* s);
static void mcontext_to_float_state(const linux_fpregset_t fx, x86_float_state64_t* s);
static void thread_state_to_mcontext(const x86_thread_state64_t* s, struct linux_gregset* regs);
static void float_state_to_mcontext(const x86_float_state64_t* s, linux_fpregset_t fx);
#elif defined(__i386__)
static void mcontext_to_thread_state(const struct linux_gregset* regs, x86_thread_state32_t* s);
static void mcontext_to_float_state(const linux_fpregset_t fx, x86_float_state32_t* s);
static void thread_state_to_mcontext(const x86_thread_state32_t* s, struct linux_gregset* regs);
static void float_state_to_mcontext(const x86_float_state32_t* s, linux_fpregset_t fx);
#elif defined(__aarch64__) || defined(__arm64__)
#include <mach/arm/thread_status.h>
/* RPC exchanges Darwin arm_neon_state64_t, not Linux's FPSIMD record layout. */
typedef struct { __uint128_t vregs[32]; unsigned int fpsr; unsigned int fpcr; } arm_neon_state64_t_linux;
static void mcontext_to_thread_state(const struct linux_gregset* regs, arm_thread_state64_t* s);
static void mcontext_to_float_state(const unsigned char* reserved, arm_neon_state64_t_linux* s);
static void thread_state_to_mcontext(const arm_thread_state64_t* s, struct linux_gregset* regs);
static void float_state_to_mcontext(const arm_neon_state64_t_linux* s, unsigned char* reserved);
#endif

static void state_from_kernel(struct linux_ucontext* ctxt, const void* tstate, const void* fstate);
static void state_to_kernel(struct linux_ucontext* ctxt, void* tstate, void* fstate);

// Each kern_printf is a darlingserver request, and a handled signal makes
// dozens of them (register dumps included). Build with -DDEBUG_SIGEXC to trace.
#ifdef DEBUG_SIGEXC
#define kern_printf(...) __simple_kprintf(__VA_ARGS__)
#else
#define kern_printf(...)
#endif

static void restartable_sync_handler(int signum, struct linux_siginfo* info, struct linux_ucontext* ctxt);

void sigexc_setup1(void)
{
	struct linux_sigaction sa;

	handle_rt_signal(SIGNAL_SIGEXC_SUSPEND);
	handle_rt_signal(SIGNAL_S2C);

	sa.sa_sigaction = (linux_sig_handler*)restartable_sync_handler;
	sa.sa_mask = 0;
	sa.sa_flags = LINUX_SA_RESTORER | LINUX_SA_SIGINFO | LINUX_SA_RESTART | LINUX_SA_ONSTACK;
	sa.sa_restorer = sig_restorer;
	LINUX_SYSCALL(__NR_rt_sigaction, SIGNAL_RESTARTABLE_SYNC, &sa, NULL, sizeof(sa.sa_mask));
}

void sigexc_setup2(void)
{
	linux_sigset_t set;
	set = (1ull << (SIGNAL_SIGEXC_SUSPEND-1));
	set |= (1ull << (SIGNAL_S2C-1));
	set |= (1ull << (SIGNAL_RESTARTABLE_SYNC-1));

	LINUX_SYSCALL(__NR_rt_sigprocmask, 1 /* LINUX_SIG_UNBLOCK */,
		&set, NULL, sizeof(linux_sigset_t));
}

// every signal but the ones the kernel raises for a fault
static const linux_sigset_t all_but_fault_signals = ~((1ull << (LINUX_SIGSEGV - 1)) | (1ull << (LINUX_SIGBUS - 1))
	| (1ull << (LINUX_SIGILL - 1)) | (1ull << (LINUX_SIGFPE - 1)) | (1ull << (LINUX_SIGTRAP - 1))
	| (1ull << (LINUX_SIGSYS - 1)));

int sigexc_interrupt_enter(bool transparent)
{
	// a handler that ran while we wait for this reply would call interrupt_enter as well and take our reply for
	// its own (they're indistinguishable); from then on, every call of both handlers would receive the reply meant
	// for the call before it. so block the signals that run such handlers (all but the ones the kernel raises for
	// a fault, which are synchronous and can't be held back) until the server has answered.
	const linux_sigset_t block = all_but_fault_signals;
	linux_sigset_t previous;

	LINUX_SYSCALL(__NR_rt_sigprocmask, 0 /* LINUX_SIG_BLOCK */,
		&block, &previous, sizeof(linux_sigset_t));

	int status = dserver_rpc_interrupt_enter(transparent);

	LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */,
		&previous, NULL, sizeof(linux_sigset_t));

	return status;
}

static void dump_gregs(const struct linux_gregset* regs)
{
	unsigned long long* p = (unsigned long long*) regs;
	for (int i = 0; i < 23; i++)
	{
		kern_printf("sigexc:   gregs 0x%llx\n", p[i]);
	}
}

static void handle_rt_signal(int signum)
{
	int rv;
	struct linux_sigaction sa;

	sa.sa_sigaction = (linux_sig_handler*)sigrt_handler;
	sa.sa_mask = (1ull << (SIGNAL_SIGEXC_SUSPEND-1)) | (1ull << (signum-1));
	sa.sa_flags = LINUX_SA_RESTORER | LINUX_SA_SIGINFO | LINUX_SA_RESTART | LINUX_SA_ONSTACK;
	sa.sa_restorer = sig_restorer;

	rv = LINUX_SYSCALL(__NR_rt_sigaction, signum,
			&sa, NULL,
			sizeof(sa.sa_mask));

	//char buf[128];
	//__simple_sprintf(xyzbuf, "Setting handler for RT signal %d: %d", signum, rv);
	//external/lkm_call(0x1028, buf);
}

void sigexc_setup(void)
{
	darling_sigexc_self();
	sigexc_setup1();
	sigexc_setup2();

#ifdef VARIANT_DYLD
	// A process started suspended waits here for SIGCONT. Like XNU, which suspends such a process's task and does
	// not stop it with a signal, it is not stopped by Linux: a Linux stop would send its parent a SIGCHLD that
	// interrupts the parent's blocking calls. The signals that come meanwhile stay pending until it is resumed;
	// only Darling's own real-time signals (thread suspension, server messages) are handled while it waits. Its
	// parent's wait4/waitid learn of the stop and of the resume from darlingserver.
	const linux_sigset_t keep_unblocked = (1ull << (SIGNAL_SIGEXC_SUSPEND - 1)) | (1ull << (SIGNAL_S2C - 1))
		| (1ull << (SIGNAL_RESTARTABLE_SYNC - 1));
	const linux_sigset_t wait_mask = ~keep_unblocked;
	linux_sigset_t saved_mask;
	bool started_suspended;

	// blocked before darlingserver reports the process as stopped, so that a SIGCONT sent right after stays pending
	LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */, &wait_mask, &saved_mask, sizeof(linux_sigset_t));
	int code = dserver_rpc_started_suspended(&started_suspended);
	if (code < 0) {
		__simple_printf("Failed to get started_suspended status: %d\n", code);
		__simple_abort();
	}
	if (started_suspended) {
		const linux_sigset_t cont = 1ull << (LINUX_SIGCONT - 1);

		kern_printf("sigexc: start_suspended -> suspending (ret to %p)\n", __builtin_return_address(0));
		while (LINUX_SYSCALL(__NR_rt_sigtimedwait, &cont, NULL, NULL, sizeof(linux_sigset_t)) != LINUX_SIGCONT)
			; // interrupted by one of Darling's real-time signals
		kern_printf("sigexc: start_suspended -> wokenup (ret to %p)\n", __builtin_return_address(0));
		// resumed: darlingserver stops reporting this process as stopped at start-up (see wait4)
		code = dserver_rpc_started_suspended(&started_suspended);
		if (code < 0) {
			__simple_printf("Failed to clear started_suspended status: %d\n", code);
			__simple_abort();
		}
		LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */, &saved_mask, NULL, sizeof(linux_sigset_t));
	} else {
		int32_t tracer;

		LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */, &saved_mask, NULL, sizeof(linux_sigset_t));
		code = dserver_rpc_get_tracer(&tracer);
		if (code < 0) {
			__simple_printf("Failed to get tracer status: %d\n", code);
			__simple_abort();
		}
		if (tracer != 0) {
			kern_printf("sigexc: already traced -> SIGTRAP\n");
			sys_kill(getpid(), SIGTRAP, 0);
		}
	}
#else

#endif
}

static void cancel_interrupted_syscall(struct linux_ucontext* ctxt)
{
#if defined(__x86_64__)
	ctxt->uc_mcontext.gregs.rip = pthread_cancelable_syscall_interrupted(ctxt->uc_mcontext.gregs.rip);
#elif defined(__i386__)
	ctxt->uc_mcontext.gregs.eip = pthread_cancelable_syscall_interrupted(ctxt->uc_mcontext.gregs.eip);
#elif defined(__aarch64__) || defined(__arm64__)
	ctxt->uc_mcontext.gregs.pc = pthread_cancelable_syscall_interrupted(ctxt->uc_mcontext.gregs.pc);
#elif defined(__ppc__)
	ctxt->uc_mcontext.gregs.srr0 = pthread_cancelable_syscall_interrupted(ctxt->uc_mcontext.gregs.srr0);
#endif
}

// Arm64Sim: a wait that a handler of the guest ends although Linux restarts it (pthread_canceled.c)
static void end_restarted_wait(struct linux_ucontext* ctxt)
{
	struct linux_gregset* regs = &ctxt->uc_mcontext.gregs;
#if defined(__x86_64__)
	regs->rip = pthread_syscall_handler_ran(regs->rip, regs->rax);
#elif defined(__i386__)
	regs->eip = pthread_syscall_handler_ran(regs->eip, regs->eax);
#elif defined(__aarch64__) || defined(__arm64__)
	regs->pc = pthread_syscall_handler_ran(regs->pc, regs->regs[8]);
#elif defined(__ppc__)
	regs->srr0 = pthread_syscall_handler_ran(regs->srr0, regs->r[0]);
#endif
}

void sigrt_handler(int signum, struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
	// a suspension must wait until this thread has woken the waiter of a message it just queued
	if (signum == SIGNAL_SIGEXC_SUSPEND && mach_sq_defer_signal(signum, info))
		return;

	int status = sigexc_interrupt_enter(true);

	if (status != 0) {
		__simple_printf("*** dserver_rpc_interrupt_enter failed with code %d ***\n", status);
		__simple_abort();
	}

	if (signum == SIGNAL_SIGEXC_SUSPEND) {
#if defined(__x86_64__)
	x86_thread_state64_t tstate;
	x86_float_state64_t fstate;
#elif defined(__i386__)
	x86_thread_state32_t tstate;
	x86_float_state32_t fstate;
#elif defined(__aarch64__) || defined(__arm64__)
	arm_thread_state64_t tstate;
	arm_neon_state64_t_linux fstate;
#elif defined(__ppc__)
	// Darwin's ppc thread, float and vector states (the frame holds them already, sigaction.h)
	struct bsd_thread_state tstate;
	struct bsd_float_vector_state fstate;
#endif

	kern_printf("sigexc: sigrt_handler SUSPEND\n");

	thread_t thread = mach_thread_self();
	state_to_kernel(ctxt, &tstate, &fstate);

	int ret = dserver_rpc_thread_suspended(&tstate, &fstate);
	if (ret < 0) {
		__simple_printf("dserver_rpc_thread_suspended failed internally: %d", ret);
		__simple_abort();
	}

	state_from_kernel(ctxt, &tstate, &fstate);

	// darlingserver also sends this signal to interrupt a cancelable syscall
	// when it marks the thread for cancellation
	cancel_interrupted_syscall(ctxt);
	} else if (signum == SIGNAL_S2C) {
		__simple_kprintf("sigexc: sigrt_handler S2C");

		int ret = dserver_rpc_s2c_perform();
		if (ret < 0) {
			__simple_printf("dserver_rpc_s2c_perform failed internally: %d", ret);
			__simple_abort();
		}
	} else {
		__simple_printf("Unknown/unrecognized real-time signal: %d", signum);
	}

	if (ctxt)
		restart_if_in_restartable_range(ctxt);

	status = dserver_rpc_interrupt_exit();

	if (status != 0) {
		__simple_printf("*** dserver_rpc_interrupt_exit failed with code %d ***\n", status);
		__simple_abort();
	}
}


// Makes sigexc_handler the Linux handler of a signal. Whether the kernel restarts a
// blocking syscall that this handler interrupted, and whether it runs the handler on the
// alternate stack, is what the application asked for with SA_RESTART and SA_ONSTACK (see
// sigexc_set_disposition()), because the application's handler runs within this one.
static void install_sigexc_handler(int linux_signum, bool restart, bool onstack)
{
	struct linux_sigaction sa;
	sa.sa_sigaction = (linux_sig_handler*) sigexc_handler;
	sa.sa_mask = 0x7fffffff; // all other standard Unix signals should be blocked while the handler is run
	sa.sa_mask |= (1ull << (SIGNAL_SIGEXC_SUSPEND-1));
	sa.sa_flags = LINUX_SA_RESTORER | LINUX_SA_SIGINFO;
	if (restart)
		sa.sa_flags |= LINUX_SA_RESTART;
	if (onstack)
		sa.sa_flags |= LINUX_SA_ONSTACK;
	sa.sa_restorer = sig_restorer;

	LINUX_SYSCALL(__NR_rt_sigaction, linux_signum,
			&sa, NULL,
			sizeof(sa.sa_mask));
}

bool sigexc_handles_signal(int linux_signum)
{
	return linux_signum >= 1 && linux_signum <= 31
		&& linux_signum != LINUX_SIGSTOP && linux_signum != LINUX_SIGKILL
		&& linux_signum != LINUX_SIGCHLD && linux_signum != LINUX_SIGTTOU
		&& linux_signum != LINUX_SIGTTIN;
}

void sigexc_set_disposition(int linux_signum, bool has_handler, int bsd_flags)
{
	if (!sigexc_handles_signal(linux_signum))
		return;
	// Without an application handler, nothing but Darling's own code runs. SIGSEGV and SIGBUS may
	// come from an overflowed stack, which has no room for sigexc_handler: it runs on the alternate
	// stack to report them as a Mach exception, as XNU does before any handler runs, and moves a
	// handler without SA_ONSTACK to the interrupted stack (app_handler_stack()).
	bool fault = linux_signum == LINUX_SIGSEGV || linux_signum == LINUX_SIGBUS;
	if (!has_handler)
		install_sigexc_handler(linux_signum, true, true);
	else
		install_sigexc_handler(linux_signum, bsd_flags & BSD_SA_RESTART, fault || (bsd_flags & BSD_SA_ONSTACK));
}

void darling_sigexc_self(void)
{
	am_i_ptraced = true;

	__simple_kprintf("darling_sigexc_self()\n");
	// Keep kernel dispositions that must survive exec.
	for (int i = 1; i <= 31; i++)
	{
		if (i == LINUX_SIGSTOP || i == LINUX_SIGKILL || i == LINUX_SIGCHLD)
			continue;

		// As in sys_sigaction, the terminal driver itself needs to see SIG_IGN
		// for background read() and tcsetpgrp(). Keep normal exception delivery
		// for a default disposition or if the query fails.
		if (i == LINUX_SIGTTIN || i == LINUX_SIGTTOU)
		{
			struct linux_sigaction old;
			if (LINUX_SYSCALL(__NR_rt_sigaction, i, NULL, &old, sizeof(old.sa_mask)) == 0 &&
					(bsd_sig_handler*) old.sa_sigaction == XNU_SIG_IGN)
				continue;
		}

		install_sigexc_handler(i, true, true);
	}

	// Mapped like every other thread's: a guard page inside this image's own data would make a data segment that
	// cannot be read as a whole, which conservative garbage collectors do with every loaded image.
	sigexc_thread_setup();
}


static void state_to_kernel(struct linux_ucontext* ctxt, void* tstate, void* fstate)
{
#if defined(__x86_64__)

	dump_gregs(&ctxt->uc_mcontext.gregs);
	mcontext_to_thread_state(&ctxt->uc_mcontext.gregs, (x86_thread_state64_t*) tstate);
	mcontext_to_float_state(ctxt->uc_mcontext.fpregs, (x86_float_state64_t*) fstate);

#elif defined(__i386__)
	mcontext_to_thread_state(&ctxt->uc_mcontext.gregs, (x86_thread_state32_t*) tstate);
	mcontext_to_float_state(ctxt->uc_mcontext.fpregs, (x86_float_state32_t*) fstate);
#elif defined(__aarch64__) || defined(__arm64__)
	mcontext_to_thread_state(&ctxt->uc_mcontext.gregs, (arm_thread_state64_t*) tstate);
	mcontext_to_float_state(ctxt->uc_mcontext.__reserved, (arm_neon_state64_t_linux*) fstate);
#elif defined(__ppc__)
	memcpy(tstate, &ctxt->uc_mcontext.gregs, sizeof(struct bsd_thread_state));
	struct bsd_float_vector_state* state = fstate;
	memcpy(&state->fs, &ctxt->uc_mcontext.fs, sizeof(state->fs));
	memcpy(&state->vs, &ctxt->uc_mcontext.vs, sizeof(state->vs));
#endif

}

static void state_from_kernel(struct linux_ucontext* ctxt, const void* tstate, const void* fstate)
{
#if defined(__x86_64__)

	thread_state_to_mcontext((const x86_thread_state64_t*) tstate, &ctxt->uc_mcontext.gregs);
	float_state_to_mcontext((const x86_float_state64_t*) fstate, ctxt->uc_mcontext.fpregs);

	dump_gregs(&ctxt->uc_mcontext.gregs);

#elif defined(__i386__)
	thread_state_to_mcontext((const x86_thread_state32_t*) tstate, &ctxt->uc_mcontext.gregs);
	float_state_to_mcontext((const x86_float_state32_t*) fstate, ctxt->uc_mcontext.fpregs);
#elif defined(__aarch64__) || defined(__arm64__)
	thread_state_to_mcontext((const arm_thread_state64_t*) tstate, &ctxt->uc_mcontext.gregs);
	float_state_to_mcontext((const arm_neon_state64_t_linux*) fstate, ctxt->uc_mcontext.__reserved);
#elif defined(__ppc__)
	memcpy(&ctxt->uc_mcontext.gregs, tstate, sizeof(struct bsd_thread_state));
	const struct bsd_float_vector_state* state = fstate;
	memcpy(&ctxt->uc_mcontext.fs, &state->fs, sizeof(state->fs));
	// thread_set_state() can give vector registers to a thread that has not used AltiVec yet
	if (memcmp(&ctxt->uc_mcontext.vs, &state->vs, sizeof(state->vs)) != 0)
		ctxt->uc_flags |= LINUX_PPC_UC_VECTORS;
	memcpy(&ctxt->uc_mcontext.vs, &state->vs, sizeof(state->vs));
#endif
}

// Whether the kernel raised this signal for a fault in the current thread.
// Such a signal can only be handled by the thread that caused it.
static bool is_thread_fault(int linux_signum, const struct linux_siginfo* info)
{
	if (info == NULL || info->si_code <= 0)
		return false; // sent by a process, not raised by the kernel

	switch (linux_signum)
	{
		case LINUX_SIGSEGV:
		case LINUX_SIGBUS:
		case LINUX_SIGILL:
		case LINUX_SIGFPE:
		case LINUX_SIGTRAP:
		case LINUX_SIGSYS:
			return true;
		default:
			return false;
	}
}

// kqueue signal filters (EVFILT_SIGNAL) count every attempt to deliver a
// signal to the process, whatever the signal's disposition (including
// SIG_IGN) and whichever thread takes it. A signal that reaches a handler here
// is gone before a signalfd could see it, so libkqueue registers an eventfd
// for each signal filter and every such signal is counted on those eventfds.
#define SIGEXC_KQUEUE_WATCHERS 16

// A slot holds an eventfd plus one; zero means free.
static int kqueue_watchers[32][SIGEXC_KQUEUE_WATCHERS];
// Number of threads currently writing to the eventfds above.
static int kqueue_notifiers;

int sigexc_kqueue_watch(int linux_signum, int fd)
{
	if (linux_signum <= 0 || linux_signum >= 32 || fd < 0)
		return -EINVAL;

	for (int i = 0; i < SIGEXC_KQUEUE_WATCHERS; i++)
	{
		int expected = 0;
		if (__atomic_compare_exchange_n(&kqueue_watchers[linux_signum][i], &expected, fd + 1,
				false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			return 0;
	}
	return -ENOSPC;
}

void sigexc_kqueue_unwatch(int linux_signum, int fd)
{
	if (linux_signum <= 0 || linux_signum >= 32 || fd < 0)
		return;

	for (int i = 0; i < SIGEXC_KQUEUE_WATCHERS; i++)
	{
		int expected = fd + 1;
		if (__atomic_compare_exchange_n(&kqueue_watchers[linux_signum][i], &expected, 0,
				false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			break;
	}

	// The caller closes the eventfd next. Wait until no thread can still be
	// writing to it, so that a reused descriptor never receives a count.
	// The writers run with standard signals blocked and never wait, so this
	// cannot spin on a writer interrupted on the same thread.
	while (__atomic_load_n(&kqueue_notifiers, __ATOMIC_ACQUIRE) != 0)
		LINUX_SYSCALL0(__NR_sched_yield);
}

// Adds count to every watcher's eventfd but except_fd.
static void sigexc_kqueue_count(int linux_signum, uint64_t count, int except_fd)
{
	if (linux_signum <= 0 || linux_signum >= 32)
		return;

	__atomic_add_fetch(&kqueue_notifiers, 1, __ATOMIC_ACQ_REL);
	for (int i = 0; i < SIGEXC_KQUEUE_WATCHERS; i++)
	{
		int slot = __atomic_load_n(&kqueue_watchers[linux_signum][i], __ATOMIC_ACQUIRE);
		if (slot != 0 && slot - 1 != except_fd)
			LINUX_SYSCALL(__NR_write, slot - 1, &count, sizeof(count));
	}
	__atomic_sub_fetch(&kqueue_notifiers, 1, __ATOMIC_ACQ_REL);
}

// Without this, a signal in the child of fork() would be written to whatever
// now has the descriptor numbers of the parent's eventfds.
void sigexc_kqueue_postfork_child(void)
{
	__builtin_memset(kqueue_watchers, 0, sizeof(kqueue_watchers));
	kqueue_notifiers = 0;
}

static void sigexc_kqueue_notify(int linux_signum)
{
	sigexc_kqueue_count(linux_signum, 1, -1);
}

void sigexc_kqueue_taken(int linux_signum, int own_fd, int count)
{
	sigexc_kqueue_count(linux_signum, count, own_fd);
}

#define SIGEXC_SI_TKILL (-6)

// The signal arrived on a thread that cannot talk to darlingserver: one that
// was not created as a Darwin thread (it never had a connection), or any
// thread once the server is gone. The signal cannot be processed here.
static void handle_signal_without_server(int linux_signum, struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
	int pid = LINUX_SYSCALL0(__NR_getpid);
	int tid = LINUX_SYSCALL0(__NR_gettid);

	// A signal sent to the process may be handled by any of its threads.
	// Keep it blocked on this thread once the handler returns and send it to
	// the process again, so that a thread that can process it takes it (or it
	// stays pending until one can). A signal sent to this very thread cannot
	// be processed here either, so it is passed on to the process the same way.
	if (!is_thread_fault(linux_signum, info) && tid != pid && info != NULL && ctxt != NULL)
	{
		long requeued;

		ctxt->uc_sigmask |= (1ull << (linux_signum - 1));

		// The kernel lets a thread other than the main one use rt_sigqueueinfo() only for signals
		// that carry data (sigqueue(), timers, ...): it refuses the siginfo of kill() and tgkill()
		// (SI_USER and SI_TKILL), which have to be sent again with kill().
		if (info->si_code < 0 && info->si_code != SIGEXC_SI_TKILL)
			requeued = LINUX_SYSCALL(__NR_rt_sigqueueinfo, pid, linux_signum, info);
		else
			requeued = LINUX_SYSCALL(__NR_kill, pid, linux_signum);

		if (requeued == 0)
			return;
		ctxt->uc_sigmask &= ~(1ull << (linux_signum - 1));
	}

	// Otherwise apply the default action, as if no handler were installed.
	// Returning from a fault handler would just fault again.
	struct linux_sigaction sa;
	sa.sa_sigaction = (linux_sig_handler*) NULL; // SIG_DFL
	sa.sa_mask = 0;
	sa.sa_flags = LINUX_SA_RESTORER | LINUX_SA_SIGINFO;
	sa.sa_restorer = sig_restorer;

	LINUX_SYSCALL(__NR_rt_sigaction, linux_signum, &sa, NULL, sizeof(sa.sa_mask));

	linux_sigset_t unblock = (1ull << (linux_signum - 1));
	LINUX_SYSCALL(__NR_rt_sigprocmask, 1 /* LINUX_SIG_UNBLOCK */,
			&unblock, NULL, sizeof(linux_sigset_t));

	LINUX_SYSCALL(__NR_tgkill, pid, tid, linux_signum);
}

unsigned long sigexc_handlers_run(void)
{
	return sigexc_interruptions() & (SIGEXC_UNSEEN - 1);
}

uintptr_t sigexc_interruptions(void)
{
	return bsdthread_registered() ? (uintptr_t)_pthread_getspecific_direct(__PTK_DARLING_SIGNAL_HANDLERS_RUN) : 0;
}

bool sigexc_only_unseen_since(uintptr_t interruptions)
{
	uintptr_t now = sigexc_interruptions();
	return now != interruptions && ((now ^ interruptions) & (SIGEXC_UNSEEN - 1)) == 0;
}

#if defined(__aarch64__) || defined(__arm64__)
// Emulates trapped ARM64 EL0 register reads before RPC and Mach exception delivery:
// - Darling-private TSD read trap (see tsd_trap.h) that dyld leaves in place of
//   a Darwin TPIDRRO_EL0 read; Linux owns TPIDR_EL0.
// - Darwin `mrs Xt, CNTPCT_EL0` where the host kernel traps it (seen on Asahi
//   aarch64, where CNTVCT_EL0 and CNTFRQ_EL0 are readable). CNTVCT_EL0 equals
//   CNTPCT_EL0 only when CNTVOFF_EL2 is zero, which EL0 cannot read.
// - instructions of later architecture extensions that the host CPU lacks
//   (arm64_insn_emu.h). This is a fix for the host CPU, so it comes before the
//   application's handlers and a debugger see anything.
static bool emulate_arm64_sigill(const struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
	struct linux_gregset* regs = &ctxt->uc_mcontext.gregs;
	// Only a synchronous undefined-instruction trap at the saved PC: the
	// instruction word is not read for any other SIGILL.
	if (info->si_code != 1 /* ILL_ILLOPC */ || (uintptr_t)info->si_addr != (uintptr_t)regs->pc)
		return false;

	uint32_t insn = *(const uint32_t*)regs->pc;
	uint32_t destination;
	uint64_t value;

	if (darling_tsd_trap_decode(insn, &destination))
	{
		value = (uintptr_t)sys_thread_get_tsd_base();
	}
	else if ((insn & 0xFFFFFFE0u) == 0xD53BE020u)
	{
		__asm__ volatile("mrs %0, cntvct_el0" : "=r"(value));
		destination = insn & 0x1F;
	}
	else
	{
		return arm64_insn_emu_sigill(regs, arm64_insn_emu_fpsimd(&ctxt->uc_mcontext));
	}

	if (destination != 31)
		regs->regs[destination] = value;
	regs->pc += sizeof(uint32_t);
	return true;
}

#endif

// Signal taps: libkqueue's EVFILT_SIGNAL registers one (__darling_sigexc_add_tap) to count every signal the process
// receives, as XNU's kqueue records a signal when it is posted, whatever its disposition (dispatch signal sources:
// the app usually sets SIG_IGN). libkqueue used to rely on a signalfd plus blocking the signal on the registering
// thread only: a process-directed signal that Linux delivered to any other thread came here and was dropped as
// ignored, so a source missed most signals. Called from the handler: taps must be async-signal-safe.
#define SIGEXC_MAX_TAPS 4
static void (*volatile sigexc_taps[SIGEXC_MAX_TAPS])(int bsd_signum);

VISIBLE
int __darling_sigexc_add_tap(void (*tap)(int bsd_signum))
{
	for (int i = 0; i < SIGEXC_MAX_TAPS; i++)
	{
		if (sigexc_taps[i] == tap)
			return 0;
		if (__sync_bool_compare_and_swap(&sigexc_taps[i], NULL, tap))
			return 0;
		if (sigexc_taps[i] == tap)
			return 0;
	}
	return -1;
}

// Darwin signals whose default action is to ignore them (SIGCONT also continues the process); on Linux
// SIGIO and SIGPWR, which SIGINFO maps to, end it.
static bool default_action_ignores(int bsd_signum)
{
	switch (bsd_signum)
	{
		case SIGURG:
		case SIGCONT:
		case SIGCHLD:
		case SIGIO:
		case SIGWINCH:
		case SIGINFO:
			return true;
		default:
			return false;
	}
}

// Whether this handler will run a handler of the application for the signal (unless the server changes the signal,
// as a debugger can). Only such a signal ends a wait of the thread in XNU: psignal_internal() calls
// thread_abort_safely() for a signal it delivers, not for one that is ignored, by SIG_IGN or by default. For any other,
// the interrupt is transparent, as Darling's own are.
static bool runs_app_handler(int linux_signum)
{
	if (linux_signum <= 0 || linux_signum >= 32)
		return false;
	if (signum_linux_to_bsd(linux_signum) <= 0)
		return false;
	return sig_handlers[linux_signum] != SIG_IGN && sig_handlers[linux_signum] != SIG_DFL;
}

// xnu forces the restartable-ranges PC check on every sigreturn, because the PC saved in a signal
// frame is invisible to task_restartable_ranges_synchronize while the handler runs.
void restart_if_in_restartable_range(struct linux_ucontext* ctxt)
{
#if defined(__x86_64__)
	uint64_t recovery = darling_restartable_recovery_pc(ctxt->uc_mcontext.gregs.rip);

	if (recovery)
		ctxt->uc_mcontext.gregs.rip = recovery;
#elif defined(__i386__)
	uint64_t recovery = darling_restartable_recovery_pc((unsigned int) ctxt->uc_mcontext.gregs.eip);

	if (recovery)
		ctxt->uc_mcontext.gregs.eip = (int) recovery;
#elif defined(__aarch64__) || defined(__arm64__)
	uint64_t recovery = darling_restartable_recovery_pc(ctxt->uc_mcontext.gregs.pc);

	if (recovery)
		ctxt->uc_mcontext.gregs.pc = recovery;
#elif defined(__ppc__)
	uint64_t recovery = darling_restartable_recovery_pc(ctxt->uc_mcontext.gregs.srr0);

	if (recovery)
		ctxt->uc_mcontext.gregs.srr0 = (unsigned int) recovery;
#endif
}

#if defined(__aarch64__) || defined(__arm64__)
// arm64sim: a Darwin TSD base read that no loader rewrote (mldr rewrites the main image and dyld, dyld its own shared
// cache; nothing rewrites dyld_sim or what it maps: the runtime's dyld cache, apps). The documented sequence
// `mrs Xt, TPIDRRO_EL0; and Xt, Xt, #~7` (or #0xfffffffffff8, mldr's tsd_rewrite.h) reads 0 here, so the next load
// or store through Xt faults. In the iOS 27.2 runtime: dyld_sim's os_unfair_lock asserts, and in its cache libdyld's
// tlv_get_addr (every thread-local variable access).
// The pair is rewritten where it is, as mldr does (tsd_rewrite.h: `mrs Xt, TPIDR_EL0; ldr Xt, [Xt, #slot]`): once
// per site and process, and only the patched page becomes private. This fault goes on after the pair with Xt the TSD
// base, as the udf trap does (the mask leaves the base as it is), so an unpublished slot never loops here.
// The second word is written first: a thread that runs the half-done pair (`mrs Xt, TPIDRRO_EL0; ldr Xt, [Xt,
// #slot]`) faults on the ldr with Xt 0 and comes here as well, and so does one that read Xt before the rewrite.
#define A64_MRS_MASK 0xFFFFFFE0u
#define A64_MRS_TPIDRRO_EL0 0xD53BD060u
#define A64_MRS_TPIDR_EL0 0xD53BD040u
#define A64_AND_CLEAR_LOW3 0x927DF000u // and Xd, Xn, #~7
#define A64_AND_TSD48 0x927DB000u // and Xd, Xn, #0xfffffffffff8
#define A64_LDR_X_UOFFSET 0xF9400000u // ldr Xt, [Xn, #imm12 * 8]

static bool write_code_word(uint32_t* at, uint32_t word)
{
	// through /proc/self/mem: the page keeps its protection, so other threads running code on it never fault
	static int mem_fd = -2;
	if (mem_fd == -2)
		mem_fd = LINUX_SYSCALL(__NR_openat, -100 /* AT_FDCWD */, "/proc/self/mem", 02000002 /* O_RDWR|O_CLOEXEC */, 0);
	if (mem_fd >= 0 && LINUX_SYSCALL(__NR_pwrite64, mem_fd, &word, sizeof(word), (uintptr_t) at) == sizeof(word))
		return true;
	// no /proc/self/mem: write and execute for a moment
	const uintptr_t page = (uintptr_t) at & ~((uintptr_t) vm_page_size - 1);
	if (LINUX_SYSCALL(__NR_mprotect, page, vm_page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
		return false;
	__atomic_store_n(at, word, __ATOMIC_RELAXED);
	LINUX_SYSCALL(__NR_mprotect, page, vm_page_size, PROT_READ | PROT_EXEC);
	return true;
}

// The instruction cache sees the new word (not __builtin___clear_cache: the simulator's libcompiler_rt, which binds
// this library's imports there, has no __clear_cache)
static void sync_code_word(const uint32_t* at)
{
	__asm__ volatile("dc cvau, %0\n\tdsb ish\n\tic ivau, %0\n\tdsb ish\n\tisb" : : "r"(at) : "memory");
}

static bool rewrite_arm64_tsd_fault(const struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
	struct linux_gregset* regs = &ctxt->uc_mcontext.gregs;
	const uintptr_t pc = regs->pc;
	const unsigned long slot = sys_thread_get_native_tsd_slot_offset();
	// the pair and the faulting instruction on one page: no read here can fault
	if ((pc & 3) != 0 || (pc & ((uintptr_t) vm_page_size - 1)) < 4 || slot == ~0UL || (slot & 7) != 0 || slot / 8 > 0xFFF)
		return false;

	const uint32_t* code = (const uint32_t*) pc;
	uint32_t* pair = NULL;
	uint32_t t;
	// `ldr Xt, [Xt, #slot]`, the rewritten second word (another `ldr Xt, [Xt, #imm]` after a lone read is left alone)
#define IS_SLOT_LDR(w, t) ((w) == (A64_LDR_X_UOFFSET | (uint32_t) (slot / 8) << 10 | (t) << 5 | (t)))
	// the ldr of a half-done pair faulted
	if ((code[-1] & A64_MRS_MASK) == A64_MRS_TPIDRRO_EL0 && IS_SLOT_LDR(code[0], code[-1] & 31))
	{
		t = code[-1] & 31;
		pair = (uint32_t*) &code[-1];
	}
	// a load or store through Xt after the pair (either word may be rewritten by now)
	else if ((pc & ((uintptr_t) vm_page_size - 1)) >= 8 && (code[0] & 0x0A000000u) == 0x08000000u)
	{
		t = (code[0] >> 5) & 31;
		const uint32_t mrs = code[-2], second = code[-1];
		if ((mrs & A64_MRS_MASK) != A64_MRS_TPIDRRO_EL0 && (mrs & A64_MRS_MASK) != A64_MRS_TPIDR_EL0)
			return false;
		if ((mrs & 31) != t || (second != (A64_AND_CLEAR_LOW3 | t << 5 | t) && second != (A64_AND_TSD48 | t << 5 | t) && !IS_SLOT_LDR(second, t)))
			return false;
		pair = (uint32_t*) &code[-2];
	}
	else
		return false;
	if (t == 31 || regs->regs[t] != 0)
		return false;
	const uintptr_t base = (uintptr_t) sys_thread_get_tsd_base();
	if (base == 0)
		return false;

	const uint32_t want[2] = { A64_MRS_TPIDR_EL0 | t, A64_LDR_X_UOFFSET | (uint32_t) (slot / 8) << 10 | t << 5 | t };
	if ((pair[1] != want[1] && !write_code_word(&pair[1], want[1])) || (pair[0] != want[0] && !write_code_word(&pair[0], want[0])))
		return false;
	sync_code_word(&pair[0]);
	sync_code_word(&pair[1]);
	regs->regs[t] = base;
	regs->pc = (uintptr_t) (pair + 2);
	return true;
#undef IS_SLOT_LDR
}
#endif

#if defined(__aarch64__) || defined(__arm64__)
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/openat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/mkdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/write.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

// arm64sim: the crash record of a simulator program that dies of a signal it has no handler for, as libarm64jit writes
// it on an x86-64 host (jit.cpp guest_backtrace, host.cpp on_fault): the signal, the registers, and the pc, lr and the
// frame chain, each named as /proc/self/maps names it ("cache" in the shared cache's window, else the file and its
// offset), in $X86SIM_A64_LOG/<program>.<pid>.log. x86sim logs, app-state and capture read and symbolicate it there
// (devctl.rs CRASH_MARKS, Symbolizer). Natively there is no translator, so without this a crash left only its signal.
static char crashlog_dir[256];
static char crashlog_exe[128];

static bool crashlog_prefix(const char* s, const char* p, const char** rest)
{
	while (*p && *s == *p)
		s++, p++;
	if (*p)
		return false;
	*rest = s;
	return true;
}

// From __libkernel_init: X86SIM_A64_LOG (only a simulator job has it) and the program's name (apple[]'s executable_path)
void sigexc_crashlog_init(const char* envp[], const char* apple[])
{
	extern bool darling_x86sim_arm64;
	const char *dir = NULL, *exe = NULL, *v;
	for (size_t i = 0; envp != NULL && envp[i] != NULL; i++)
		if (crashlog_prefix(envp[i], "X86SIM_A64_LOG=", &v))
			dir = v;
	for (size_t i = 0; apple != NULL && apple[i] != NULL; i++)
		if (crashlog_prefix(apple[i], "executable_path=", &v))
			exe = v;
	if (!darling_x86sim_arm64 || dir == NULL || *dir == '\0' || __simple_strlen(dir) >= sizeof(crashlog_dir))
		return;
	const char* base = exe;
	for (const char* p = exe; p != NULL && *p; p++)
		if (*p == '/')
			base = p + 1;
	__simple_snprintf(crashlog_dir, sizeof(crashlog_dir), "%s", dir);
	__simple_snprintf(crashlog_exe, sizeof(crashlog_exe), "%s", (base != NULL && *base) ? base : "guest");
}

static unsigned long crashlog_hex(const char** p)
{
	unsigned long v = 0;
	for (;; (*p)++) {
		char c = **p;
		if (c >= '0' && c <= '9') v = v * 16 + (c - '0');
		else if (c >= 'a' && c <= 'f') v = v * 16 + (c - 'a' + 10);
		else break;
	}
	return v;
}

// The name of address a, as libarm64jit's where(): "<file>+0x<offset in it>", "cache", or "" (nothing mapped there)
static void crashlog_where(unsigned long a, char* out, size_t outlen)
{
	const bool window = a >= 0x180000000UL && a < 0x300000000UL;
	char buf[2048], line[768];
	size_t ll = 0;
	bool found = false;
	long fd = LINUX_SYSCALL(__NR_openat, -100 /* AT_FDCWD */, "/proc/self/maps", 02000000 /* O_RDONLY|O_CLOEXEC */, 0);
	out[0] = '\0';
	while (fd >= 0 && !found) {
		long n = LINUX_SYSCALL(__NR_read, fd, buf, sizeof(buf));
		if (n <= 0)
			break;
		for (long i = 0; i < n && !found; i++) {
			if (buf[i] != '\n') {
				if (ll < sizeof(line) - 1)
					line[ll++] = buf[i];
				continue;
			}
			line[ll] = '\0';
			ll = 0;
			// lo-hi perms offset dev inode path
			const char* p = line;
			unsigned long lo = crashlog_hex(&p);
			if (*p++ != '-') continue;
			unsigned long hi = crashlog_hex(&p);
			if (a < lo || a >= hi) continue;
			while (*p == ' ') p++;
			while (*p && *p != ' ') p++;  // perms
			while (*p == ' ') p++;
			unsigned long off = crashlog_hex(&p);
			for (int field = 0; field < 2; field++) {  // dev, inode
				while (*p == ' ') p++;
				while (*p && *p != ' ') p++;
			}
			while (*p == ' ') p++;
			found = true;
			bool cache = false;
			const char* rest;
			for (const char* q = p; *q && !cache; q++)
				cache = crashlog_prefix(q, "/dyld_sim_shared_cache", &rest);
			if (window && (*p == '\0' || cache))
				break;
			__simple_snprintf(out, outlen, "%s+0x%lx", *p ? p : "anon", a - lo + off);
		}
	}
	if (fd >= 0)
		LINUX_SYSCALL(__NR_close, fd);
	if (out[0] == '\0' && window)
		__simple_snprintf(out, outlen, "cache");
}

static void crashlog_line(int fd, const char* fmt, ...) __attribute__((format(printf, 2, 3)));
static void crashlog_line(int fd, const char* fmt, ...)
{
	char b[1024];
	va_list ap;
	va_start(ap, fmt);
	int n = __simple_vsnprintf(b, sizeof(b) - 1, fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if (n > (int)sizeof(b) - 2)
		n = sizeof(b) - 2;
	// __simple_vsnprintf writes hex digits in upper case; the readers' frame lines take libarm64jit's lower case
	for (int i = 0; i + 1 < n; i++)
		if (b[i] == '0' && b[i + 1] == 'x')
			for (int j = i + 2; j < n && ((b[j] >= '0' && b[j] <= '9') || (b[j] >= 'A' && b[j] <= 'F') || (b[j] >= 'a' && b[j] <= 'f')); j++)
				if (b[j] >= 'A' && b[j] <= 'F')
					b[j] += 'a' - 'A';
	b[n++] = '\n';
	sys_write(fd, b, n);
}

// Reads 8 bytes of this process without faulting on a bad frame pointer
static bool crashlog_read(unsigned long a, unsigned long* v)
{
	struct { void* base; unsigned long len; } local = { v, sizeof(*v) }, remote = { (void*)a, sizeof(*v) };
	return LINUX_SYSCALL(__NR_process_vm_readv, LINUX_SYSCALL0(__NR_getpid), &local, 1, &remote, 1, 0) == sizeof(*v);
}

// The first NUL-separated entry of /proc/self/<name> that starts with prefix (prefix "" : the first entry), without
// it, in out. For a record written before __libkernel_init ran (dyld_sim's halts), where envp and apple[] are unknown;
// and for settings read where envp isn't at hand (geteuid.c).
bool sigexc_proc_entry(const char* name, const char* prefix, char* out, size_t outlen)
{
	char path[32], buf[1024], cur[512];
	size_t cl = 0;
	bool found = false, skip = false;
	__simple_snprintf(path, sizeof(path), "/proc/self/%s", name);
	long fd = LINUX_SYSCALL(__NR_openat, -100 /* AT_FDCWD */, path, 02000000 /* O_RDONLY|O_CLOEXEC */, 0);
	while (fd >= 0 && !found) {
		long n = LINUX_SYSCALL(__NR_read, fd, buf, sizeof(buf));
		if (n <= 0)
			break;
		for (long i = 0; i < n && !found; i++) {
			if (buf[i] != '\0') {
				if (cl < sizeof(cur) - 1)
					cur[cl++] = buf[i];
				else
					skip = true;  // longer than any value wanted here
				continue;
			}
			cur[cl] = '\0';
			const char* rest;
			if (!skip && crashlog_prefix(cur, prefix, &rest) && __simple_strlen(rest) < outlen) {
				__simple_snprintf(out, outlen, "%s", rest);
				found = true;
			}
			cl = 0;
			skip = false;
		}
	}
	if (fd >= 0)
		LINUX_SYSCALL(__NR_close, fd);
	return found;
}

// arm64sim: why a simulator program aborted, as libarm64jit logs it on x86-64 (handlers.cpp h_abort_with, host.cpp
// h_helper_abort): "_abort_with_payload: namespace <n> code 0x<c>: <reason>" in $X86SIM_A64_LOG/<program>.<pid>.log.
// dyld_sim's halts (library or symbol not found, wrong platform) come before libsimshim, which records the others, is
// loaded; x86sim app-state and the launch checks (appstate.rs abort_reason) show them as why the app died. A halt
// comes before __libkernel_init too: the folder and the program's name then come from /proc/self.
void sigexc_crashlog_abort(const char* fn, unsigned int ns, unsigned long long code, const char* reason)
{
	char dir[256], exe[128], arg0[512];
	if (crashlog_dir[0] != '\0') {
		__simple_snprintf(dir, sizeof(dir), "%s", crashlog_dir);
		__simple_snprintf(exe, sizeof(exe), "%s", crashlog_exe);
	} else {
		if (!sigexc_proc_entry("environ", "X86SIM_A64_LOG=", dir, sizeof(dir)) || dir[0] == '\0')
			return;
		const char* base = "guest";
		if (sigexc_proc_entry("cmdline", "", arg0, sizeof(arg0)) && arg0[0] != '\0') {
			base = arg0;
			for (const char* p = arg0; *p; p++)
				if (*p == '/')
					base = p + 1;
		}
		__simple_snprintf(exe, sizeof(exe), "%s", *base ? base : "guest");
	}
	char path[512];
	const int pid = LINUX_SYSCALL0(__NR_getpid);
	__simple_snprintf(path, sizeof(path), "%s/%s.%d.log", dir, exe, pid);
	sys_mkdir(dir, 0777);
	long fd = sys_openat(-2 /* AT_FDCWD */, path, 0x1000209 /* O_WRONLY|O_APPEND|O_CREAT|O_CLOEXEC */, 0644);
	if (fd < 0)
		return;
	crashlog_line(fd, "%s: namespace %u code 0x%llx: %s", fn, ns, code, reason ? reason : "(null)");
	sys_close(fd);
}

static void sigexc_crashlog(int bsd_signum, const struct linux_siginfo* info, const struct linux_ucontext* ctxt)
{
	// the signals whose default action is a core, as XNU's sigprop SA_CORE
	if (crashlog_dir[0] == '\0' || ctxt == NULL || !(bsd_signum == SIGQUIT || bsd_signum == SIGILL || bsd_signum == SIGTRAP ||
			bsd_signum == SIGABRT || bsd_signum == SIGEMT || bsd_signum == SIGFPE || bsd_signum == SIGBUS ||
			bsd_signum == SIGSEGV || bsd_signum == SIGSYS))
		return;
	char path[512], w[640];
	const int pid = LINUX_SYSCALL0(__NR_getpid);
	__simple_snprintf(path, sizeof(path), "%s/%s.%d.log", crashlog_dir, crashlog_exe, pid);
	sys_mkdir(crashlog_dir, 0777);
	long fd = sys_openat(-2 /* AT_FDCWD */, path, 0x1000209 /* O_WRONLY|O_APPEND|O_CREAT|O_CLOEXEC */, 0644);
	if (fd < 0)
		return;
	const struct linux_gregset* g = &ctxt->uc_mcontext.gregs;
	const int code = info ? info->si_code : 0;
	crashlog_where(g->pc, w, sizeof(w));
	if (code > 0)  // the kernel's: a fault of this thread
		crashlog_line(fd, "guest fault at pc 0x%llx %s (signal %d, code %d, addr 0x%llx): no guest handler, killing pid %d",
			g->pc, w, bsd_signum, code, g->fault_address, pid);
	else
		crashlog_line(fd, "signal %d sent by pid %d (code %d), no guest action: default action",
			bsd_signum, info ? info->si_pid : 0, code);
	for (int i = 0; i < 31; i += 4)
		crashlog_line(fd, "  x%d 0x%llx x%d 0x%llx x%d 0x%llx x%d 0x%llx", i, g->regs[i], i + 1, i + 1 < 31 ? g->regs[i + 1] : 0,
			i + 2, i + 2 < 31 ? g->regs[i + 2] : 0, i + 3, i + 3 < 31 ? g->regs[i + 3] : 0);
	crashlog_line(fd, "  sp 0x%llx pstate 0x%llx", g->sp, g->pstate);
	crashlog_line(fd, "  #-1 0x%llx %s", g->pc, w);
	crashlog_where(g->regs[30], w, sizeof(w));
	crashlog_line(fd, "  lr 0x%llx %s", g->regs[30], w);
	// deep enough to reach main, as the translator's (x86sim test names a crash's frame by the main executable's)
	unsigned long fp = g->regs[29], ret, next;
	for (int k = 0; k < 128 && fp > 0x10000 && !(fp & 7); k++) {
		if (!crashlog_read(fp + 8, &ret) || !crashlog_read(fp, &next) || ret < 0x1000)
			break;
		crashlog_where(ret, w, sizeof(w));
		crashlog_line(fd, "  #%d 0x%lx %s", k, ret, w);
		if (next <= fp)
			break;
		fp = next;
	}
	sys_close(fd);
}
#endif

#if defined(__aarch64__) || defined(__arm64__)
#include <darling/emulation/xnu_syscall/mach/mach_syscall_table.h>
#define A64_SVC_0x80 0xD4001001u

// x0 (x1) of a Darwin call made through Darling's own dispatchers, which take XNU's trap ABI (x16 = the number,
// x0-x7 = the arguments) and preserve what a C call preserves: a BSD call answers -errno, a Mach trap its kern_return_t
static uint64_t call_darwin_dispatcher(bool mach, uint64_t nr, const uint64_t* a, uint64_t* x1_out)
{
	register uint64_t x0 __asm__("x0") = a[0], x1 __asm__("x1") = a[1], x2 __asm__("x2") = a[2], x3 __asm__("x3") = a[3];
	register uint64_t x4 __asm__("x4") = a[4], x5 __asm__("x5") = a[5], x6 __asm__("x6") = a[6], x7 __asm__("x7") = a[7];
	register uint64_t x16 __asm__("x16") = nr;
	if (mach)
		__asm__ volatile("bl __darling_mach_syscall" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x6), "+r"(x7), "+r"(x16)
			: : "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x17", "x30", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
			"v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31", "memory", "cc");
	else
		__asm__ volatile("bl __darling_bsd_syscall" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x6), "+r"(x7), "+r"(x16)
			: : "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x17", "x30", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
			"v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31", "memory", "cc");
	*x1_out = x1;
	return x0;
}

// A system call made from where the simulator's Mach-O code lives, which mldr's seccomp filter turned into SIGSYS
// (trap_darwin_svc; svc_trampoline.h has the range): an arm64 Linux kernel would have run it as its own syscall x8.
// "svc #0x80" is a Darwin system call: the shared cache's (IOKit's iokit_user_client_trap) or a program's own (a Unity
// player's UnityFramework, "mov x16, #0; svc #0x80" for __sysctl, stat64 and getpid). Answered as XNU would, through
// Darling's dispatchers, as libarm64jit's h_xnu_syscall does on an x86-64 host. XNU's convention
// (bsd/dev/arm/systemcalls.c): x16 is the number (> 0 BSD, 0 the indirect form: the number in x0; < 0 a Mach trap).
// A BSD call returns with the carry flag clear, its result in x0 and its second (pipe's) in x1, else 0; or with carry
// set, the errno in x0 and x1 = 0. A Mach trap's answer is in x0, x1 as it was. The registers a svc leaves alone stay
// as they were (the kernel restores them from the signal frame).
// Any other svc there is a Linux system call: x86Sim's guest shims make theirs with "svc #0xffe9" (host/simfb), which
// an arm64 Linux kernel runs as it is. Run here, from Darling's page; not the calls that need the caller's own stack
// and registers (no shim makes them).
#if !defined(VARIANT_DYLD)
extern uint64_t mach_absolute_time(void);
extern uint64_t mach_continuous_time(void);
#endif

// sigprocmask (48) and __pthread_sigmask (329) made with svc #0x80 run inside this SIGSYS handler, whose mask is not
// the caller's: they read and change the mask the kernel restores when the handler returns (as libarm64jit's
// h_sigmask does with the guest's). SIGKILL and SIGSTOP can't be blocked.
static long svc_sigmask(struct linux_ucontext* ctxt, const uint64_t* args)
{
	const int how = (int) args[0];
	const sigset_t* set = (const sigset_t*) args[1];
	sigset_t* oldset = (sigset_t*) args[2];
	linux_sigset_t mask = ctxt->uc_sigmask, in;
	if (set != NULL)
	{
		sigset_bsd_to_linux(set, &in);
		switch (how)
		{
			case SIG_BLOCK: mask |= in; break;
			case SIG_UNBLOCK: mask &= ~in; break;
			case SIG_SETMASK: mask = in; break;
			default: return -EINVAL;
		}
		mask &= ~((1ull << (LINUX_SIGKILL - 1)) | (1ull << (LINUX_SIGSTOP - 1)));
	}
	if (oldset != NULL)
		sigset_linux_to_bsd(&ctxt->uc_sigmask, oldset);
	ctxt->uc_sigmask = mask;
	return 0;
}

static bool emulate_darwin_svc(const struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
	struct linux_gregset* regs = &ctxt->uc_mcontext.gregs;
	if (info->si_code != 1 /* SYS_SECCOMP */ || (regs->pc & 3) != 0)
		return false;
	const uint32_t insn = ((const uint32_t*) regs->pc)[-1];
	if ((insn & 0xFFE0001Fu) != 0xD4000001u) // svc #imm16
		return false;
	if (insn != A64_SVC_0x80)
	{
		const uint64_t nr = regs->regs[8];
		if (nr == 220 /* clone */ || nr == 435 /* clone3 */ || nr == 139 /* rt_sigreturn */)
			regs->regs[0] = (uint64_t) -38; // -ENOSYS
		else
		{
			// with the caller's signal mask, not this handler's: a call that blocks (openurl's and fseventsd's
			// inotify reads) stays open to signals, as when the kernel ran it directly
			linux_sigset_t handler_mask;
			LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */, &ctxt->uc_sigmask, &handler_mask,
				sizeof(linux_sigset_t));
			regs->regs[0] = (uint64_t) linux_syscall(regs->regs[0], regs->regs[1], regs->regs[2], regs->regs[3],
				regs->regs[4], regs->regs[5], (int) nr);
			LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */, &handler_mask, NULL, sizeof(linux_sigset_t));
		}
		return true;
	}
	int64_t nr = (int64_t) regs->regs[16];
	uint64_t x1 = regs->regs[1];
#if !defined(VARIANT_DYLD)
	if (nr == -3 || nr == -4) // arm64's fast time traps: mach_absolute_time / mach_continuous_time (syscall_sw.h)
	{
		regs->regs[0] = nr == -3 ? mach_absolute_time() : mach_continuous_time();
		return true;
	}
#endif
	if (nr < 0)
	{
		// XNU's Mach trap table has 128 entries; one Darling has none for is kern_invalid's KERN_INVALID_ARGUMENT
		// (iokit_user_client_trap, the one call these simulators make this way, among them)
		regs->regs[0] = nr > -128 && __mach_syscall_table[-nr] ? call_darwin_dispatcher(true, (uint64_t) nr, regs->regs, &x1) : 4;
	}
	else
	{
		// pipe (42) takes no arguments and answers both descriptors in x0 / x1; Darling's sys_pipe stores them
		// through its first argument (the indirect form's second)
		uint64_t a[8];
		int fds[2] = { -1, -1 };
		for (int k = 0; k < 8; k++)
			a[k] = regs->regs[k];
		const bool pipe = nr == 42 || (nr == 0 && a[0] == 42);
		if (pipe)
			a[nr == 0] = (uint64_t) fds;
		const int64_t call = nr == 0 ? (int64_t) a[0] : nr;
		int64_t r = call == 48 || call == 329 ? svc_sigmask(ctxt, a + (nr == 0))
			: (int64_t) call_darwin_dispatcher(false, (uint64_t) nr, a, &x1);
		if (r < 0 && r > -4096)
		{
			regs->regs[0] = (uint64_t) -r;
			regs->regs[1] = 0;
			regs->pstate |= 1ULL << 29;
		}
		else
		{
			regs->regs[0] = pipe ? (uint64_t) (uint32_t) fds[0] : (uint64_t) r;
			regs->regs[1] = pipe ? (uint64_t) (uint32_t) fds[1] : 0;
			regs->pstate &= ~(1ULL << 29);
		}
	}
	return true;
}
#endif

// How many SIGCONTs the threads of this process have taken.
static unsigned int continues;

// Whether a SIGCONT came while the handler of a SIGTSTP, SIGTTIN or SIGTTOU ran (`before` is `continues` at its start).
// Linux removes a pending SIGCONT when such a signal is sent, so one that is there now came later, and it has ended the
// stop. The SIGCONT with which a debugger resumes the process does not.
static bool continued_since(unsigned int before)
{
	linux_sigset_t pending = 0;
	int32_t tracer = 0;

	LINUX_SYSCALL(__NR_rt_sigpending, &pending, sizeof(linux_sigset_t));
	if (__atomic_load_n(&continues, __ATOMIC_SEQ_CST) == before && !(pending & (1ull << (LINUX_SIGCONT - 1))))
		return false;
	return dserver_rpc_get_tracer(&tracer) >= 0 && tracer == 0;
}

void sigexc_handler(int linux_signum, struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
	if (linux_signum == LINUX_SIGCONT)
		__atomic_add_fetch(&continues, 1, __ATOMIC_SEQ_CST);
	const unsigned int continues_before = __atomic_load_n(&continues, __ATOMIC_SEQ_CST);

#if defined(__aarch64__) || defined(__arm64__)
	if (linux_signum == LINUX_SIGSYS && info && emulate_darwin_svc(info, ctxt))
		return;
	// Consume the emulated register reads before RPC and Mach exception delivery.
	if (linux_signum == LINUX_SIGILL && info && emulate_arm64_sigill(info, ctxt))
		return;
	if ((linux_signum == LINUX_SIGSEGV || linux_signum == LINUX_SIGBUS) && info && rewrite_arm64_tsd_fault(info, ctxt))
		return;
#endif
	// the same for a signal delivered as a Mach exception, which can stop the thread for long
	if (!is_thread_fault(linux_signum, info) && mach_sq_defer_signal(linux_signum, info))
		return;
	// Re-entrancy guard. The first thing this handler does is enter a server RPC,
	// which takes duct-tape mutexes. A thread running inside a signal handler has
	// no registered dtape thread, so dtape_mutex_lock takes its fallback path
	// (duct-tape/src/locks.c) and spins waiting for an owner to drop the lock. If
	// anything inside the handler faults, the kernel reinvokes the handler, which
	// spins again - and with both threads in that state the spin never ends.
	//
	// That was observed turning a single guest SIGSEGV into ~30 nested handler
	// entries and ~3000 "Trying to lock mutex without an active thread!"
	// warnings across two threads, which destroyed the original crash's stack: the
	// cores only ever showed the signal trampoline.
	//
	// One entry per thread is allowed. A fault while already inside the handler
	// cannot be reported through the same path, so kill the thread outright: the
	// process still dies, but the core describes the first fault instead of the
	// livelock.
	//
	// Only for signals that are themselves a fault. A benign re-entry - a SIGWINCH
	// delivered while the handler is already running, which happens during normal
	// startup - must not take the thread down with it.
	// Compiler TLS requires __tlv_bootstrap, which is unavailable in the
	// static dyld variant. Direct TSD is already initialized for signal delivery.
	int in_sigexc_handler_signal = guard_signal();

	if (in_sigexc_handler_signal) {
		bool nested_is_fault =
				linux_signum == LINUX_SIGSEGV || linux_signum == LINUX_SIGBUS ||
				linux_signum == LINUX_SIGILL || linux_signum == LINUX_SIGFPE ||
				linux_signum == LINUX_SIGSYS || linux_signum == LINUX_SIGTRAP;

		if (nested_is_fault) {
			kern_printf("sigexc: fault (%d) inside the handler for signal %d, killing this thread\n",
					linux_signum, in_sigexc_handler_signal);

			// Report where it faulted before killing the thread. Without this the
			// register state is lost with the process and the nested fault - the
			// one that actually matters - stays as invisible as it was before the
			// guard existed. The usual dump further down is never reached, because
			// that path would block on the same RPC that faulted.
#if defined(__x86_64__)
			if (ctxt)
				kern_printf("sigexc: nested fault at RIP 0x%llx\n",
					(unsigned long long)ctxt->uc_mcontext.gregs.rip);
#elif defined(__aarch64__) || defined(__arm64__)
			if (ctxt)
				kern_printf("sigexc: nested fault at PC 0x%llx, fault_addr 0x%llx, SP 0x%llx\n",
					(unsigned long long)ctxt->uc_mcontext.gregs.pc,
					(unsigned long long)ctxt->uc_mcontext.gregs.fault_address,
					(unsigned long long)ctxt->uc_mcontext.gregs.sp);
#elif defined(__i386__)
			if (ctxt)
				kern_printf("sigexc: nested fault at EIP 0x%llx\n",
					(unsigned long long)ctxt->uc_mcontext.gregs.eip);
#endif

			LINUX_SYSCALL(__NR_exit_group, 128 + LINUX_SIGKILL);
			// exit_group does not return.
		}

		// Not a fault: fall through and let the nested signal be handled.
	} else {
		set_guard_signal(linux_signum);
	}

	if (ctxt != NULL)
		sigexc_unpark_abandoned_altstack(ctxt);

	// XNU resumes a process for PT_CONTINUE without a signal
	const bool debugger_resume = linux_signum == LINUX_SIGCONT && info != NULL && info->si_code == SIGEXC_SI_RESUME;
	int status = sigexc_interrupt_enter(debugger_resume || !runs_app_handler(linux_signum));

	if (status != 0) {
		handle_signal_without_server(linux_signum, info, ctxt);
		set_guard_signal(in_sigexc_handler_signal);
		return;
	}

	if (!runs_app_handler(linux_signum))
		sigexc_count_unseen();

	if (!is_thread_fault(linux_signum, info))
		sigexc_kqueue_notify(linux_signum);

	kern_printf("sigexc_handler(%d, %p, %p)\n", linux_signum, info, ctxt);


	if (debugger_resume)
		goto out;
	if (linux_signum == LINUX_SIGCONT && !runs_app_handler(linux_signum))
	{
		// only a classically traced process (PT_ATTACH, PT_TRACE_ME) reports it: it stops for this signal, too
		bool classic = false;
		dserver_rpc_ptrace_resume(getpid(), 0, false, &classic);
		if (!classic)
			goto out;
	}

	int bsd_signum = signum_linux_to_bsd(linux_signum);
	if (bsd_signum <= 0)
	{
		kern_printf("sigexc: Unmapped signal!\n");
		goto out;
	}

#ifdef __x86_64__
	kern_printf("sigexc: have RIP 0x%llx\n", ctxt->uc_mcontext.gregs.rip);
#elif defined(__aarch64__) || defined(__arm64__)
	if (linux_signum == LINUX_SIGSEGV || linux_signum == LINUX_SIGBUS || linux_signum == LINUX_SIGILL)
		kern_printf("sigexc: fatal signal %d in PID %d at PC 0x%llx, fault_addr 0x%llx, SP 0x%llx\n",
			linux_signum, getpid(),
			(unsigned long long)ctxt->uc_mcontext.gregs.pc,
			(unsigned long long)ctxt->uc_mcontext.gregs.fault_address,
			(unsigned long long)ctxt->uc_mcontext.gregs.sp);
#endif

	thread_t thread = mach_thread_self();

#if defined(__x86_64__)
	x86_thread_state64_t tstate;
	x86_float_state64_t fstate;
#elif defined(__i386__)
	x86_thread_state32_t tstate;
	x86_float_state32_t fstate;
#elif defined(__aarch64__) || defined(__arm64__)
	arm_thread_state64_t tstate;
	arm_neon_state64_t_linux fstate;
#elif defined(__ppc__)
	// Darwin's ppc thread, float and vector states (the frame holds them already, sigaction.h)
	struct bsd_thread_state tstate;
	struct bsd_float_vector_state fstate;
#endif

	state_to_kernel(ctxt, &tstate, &fstate);

	// info is NULL for signals the kernel raises itself rather than delivering
	// from another process, so its fields cannot be read unconditionally.
	int sig_pid = info ? info->si_pid : 0;
	int sig_code = info ? info->si_code : 0;
	unsigned long long sig_addr = info ? (unsigned long long) info->si_addr : 0;

	// the exception state that thread_get_state() reports for a fault, as the kernel recorded it in the frame
	bool has_exception_state = false;
	uint64_t exception_fault_address = 0;
	uint32_t exception_trapno = 0, exception_err = 0;
#if defined(__x86_64__)
	if (is_thread_fault(linux_signum, info))
	{
		has_exception_state = true;
		exception_fault_address = ctxt->uc_mcontext.gregs.cr2;
		exception_trapno = ctxt->uc_mcontext.gregs.trapno;
		exception_err = ctxt->uc_mcontext.gregs.err;
	}
#elif defined(__ppc__)
	if (is_thread_fault(linux_signum, info))
	{
		has_exception_state = true;
		exception_fault_address = ctxt->uc_mcontext.es.dar;
		exception_trapno = ctxt->uc_mcontext.es.exception;
		exception_err = ctxt->uc_mcontext.es.dsisr;
	}
#endif

	int ret = dserver_rpc_sigprocess(bsd_signum, linux_signum, sig_pid, sig_code, (void *) sig_addr, &tstate, &fstate,
			exception_fault_address, exception_trapno, exception_err, has_exception_state, &bsd_signum);
	if (ret < 0) {
#if defined(__x86_64__)
		__simple_printf("sigprocess failed internally while processing Linux signal %d: %d in PID %d (RIP 0x%llx)\n", linux_signum, ret, getpid(), (unsigned long long)ctxt->uc_mcontext.gregs.rip);
#else
		__simple_printf("sigprocess failed internally while processing Linux signal %d: %d in PID %d\n", linux_signum, ret, getpid());
#endif
		__simple_abort();
	}
	state_from_kernel(ctxt, &tstate, &fstate);

	if (!bsd_signum)
	{
		kern_printf("sigexc: drop signal\n");
		goto out;
	}

	linux_signum = signum_bsd_to_linux(bsd_signum);

	for (int i = 0; i < SIGEXC_MAX_TAPS; i++)
	{
		void (*tap)(int) = sigexc_taps[i];
		if (tap)
			tap(bsd_signum);
	}

	if (sig_handlers[linux_signum] != SIG_IGN
			&& !(sig_handlers[linux_signum] == SIG_DFL && default_action_ignores(bsd_signum)))
	{
		if (sig_handlers[linux_signum])
		{
			kern_printf("sigexc: will forward signal to app handler (%p)\n", sig_handlers[linux_signum]);

			// a psynch wait this signal interrupts ends before the handler runs, as in XNU
			psynch_inproc_signal_arrived();
			if (ctxt)
				end_restarted_wait(ctxt);

			// Update the signal mask to what the application actually wanted
			// sig_masks holds the Darwin-numbered mask given to sigaction()
			sigset_t bsd_mask = sig_masks[linux_signum];
			linux_sigset_t set;
			sigset_bsd_to_linux(&bsd_mask, &set);

			// Keep the current signal blocked, which is the default behavior
			// (sig_flags holds the Darwin flags given to sigaction())
			if (!(sig_flags[linux_signum] & BSD_SA_NODEFER))
				set |= (1ull << (linux_signum-1));

			// The guard covers only Darling's own handler code. The
			// application's handler may fault on purpose (and handle that
			// fault with its own SIGSEGV handler), as it can on macOS, so
			// lift the guard while it runs and put it back afterwards.
			int lifted_guard_signal = guard_signal();
			set_guard_signal(0);

			sigexc_run_app_handler(linux_signum, info, ctxt, &set);

			set_guard_signal(lifted_guard_signal);
		}
		else
		{
			if (bsd_signum == SIGSTOP)
			{
				kern_printf("sigexc: emulating SIGSTOP\n");
				LINUX_SYSCALL(__NR_kill, LINUX_SYSCALL0(__NR_getpid), LINUX_SIGSTOP);
			}
			else
			{
				kern_printf("sigexc: emulating default signal effects\n");
#if defined(__aarch64__) || defined(__arm64__)
				sigexc_crashlog(bsd_signum, info, ctxt);
#endif
				// Set handler to SIG_DFL
				struct linux_sigaction sa;
				sa.sa_sigaction = (linux_sig_handler*) NULL; // SIG_DFL
				sa.sa_mask = 0x7fffffff; // all other standard Unix signals should be blocked while the handler is run
				sa.sa_flags = LINUX_SA_RESTORER | LINUX_SA_SIGINFO | LINUX_SA_RESTART | LINUX_SA_ONSTACK;
				sa.sa_restorer = sig_restorer;

				LINUX_SYSCALL(__NR_rt_sigaction, linux_signum,
						&sa, NULL,
						sizeof(sa.sa_mask));

				// Target the faulting thread. kill(0, sig) is process-directed, and
				// sa_mask above blocks this signal here, so the kernel had to deliver it
				// to some other thread - which then appears in the core as the crasher.
				// Unblocking first is required or a thread-directed signal stays pending.
				linux_sigset_t unblock = (1ull << (linux_signum - 1));
				LINUX_SYSCALL(__NR_rt_sigprocmask, 1 /* LINUX_SIG_UNBLOCK */,
						&unblock, NULL, sizeof(linux_sigset_t));

				int pid = LINUX_SYSCALL(__NR_getpid);
				int tid = LINUX_SYSCALL(__NR_gettid);
				const bool stop = bsd_signum == SIGTSTP || bsd_signum == SIGTTIN || bsd_signum == SIGTTOU;
				if (!stop || !continued_since(continues_before))
					LINUX_SYSCALL(__NR_tgkill, pid, tid, linux_signum);

				// the process goes on after a stop, and its next SIGTSTP is for a debugger or a kqueue filter, too
				if (bsd_signum == SIGTSTP)
					install_sigexc_handler(linux_signum, true, true);
			}
		}
	}

	kern_printf("sigexc: handler (%d) returning\n", linux_signum);

out:
	if (ctxt)
		restart_if_in_restartable_range(ctxt);

	status = dserver_rpc_interrupt_exit();

	if (status != 0) {
		__simple_printf("*** dserver_rpc_interrupt_exit failed with code %d ***\n", status);
		__simple_abort();
	}

	// Clear the outermost guard, retaining it when a benign nested signal returns.
	set_guard_signal(in_sigexc_handler_signal);
}

#define DUMPREG(regname) kern_printf("sigexc:   " #regname ": 0x%llx\n", regs->regname);

#if defined(__x86_64__)
void mcontext_to_thread_state(const struct linux_gregset* regs, x86_thread_state64_t* s)
{
	s->__rax = regs->rax;
	s->__rbx = regs->rbx;
	s->__rcx = regs->rcx;
	s->__rdx = regs->rdx;
	s->__rdi = regs->rdi;
	s->__rsi = regs->rsi;
	s->__rbp = regs->rbp;
	s->__rsp = regs->rsp;
	s->__r8 = regs->r8;
	s->__r9 = regs->r9;
	s->__r10 = regs->r10;
	s->__r11 = regs->r11;
	s->__r12 = regs->r12;
	s->__r13 = regs->r13;
	s->__r14 = regs->r14;
	s->__r15 = regs->r15;
	s->__rip = regs->rip;
	s->__rflags = regs->efl;
	s->__cs = regs->cs;
	s->__fs = regs->fs;
	s->__gs = regs->gs;

	kern_printf("sigexc: saving to kernel:\n");
	DUMPREG(rip);
	DUMPREG(efl);
	DUMPREG(rax);
	DUMPREG(rbx);
	DUMPREG(rcx);
	DUMPREG(rdx);
	DUMPREG(rdi);
	DUMPREG(rsi);
	DUMPREG(rbp);
	DUMPREG(rsp);
}

void mcontext_to_float_state(const linux_fpregset_t fx, x86_float_state64_t* s)
{
	// fpregs is NULL on WSL1. See https://github.com/microsoft/WSL/issues/2555.
	if (fx == NULL)
	{
		memset(s, 0, sizeof(x86_float_state64_t));
		return;
	}

	kern_printf("sigexc: fcw out: 0x%x", fx->cwd);
	kern_printf("sigexc: xmm0 out: 0x%x", fx->_xmm[0].element[0]);
	*((uint16_t*)&s->__fpu_fcw) = fx->cwd;
	*((uint16_t*)&s->__fpu_fsw) = fx->swd;
	s->__fpu_ftw = fx->ftw;
	s->__fpu_fop = fx->fop;
	s->__fpu_ip = fx->rip;
	s->__fpu_cs = 0;
	s->__fpu_dp = fx->rdp;
	s->__fpu_ds = 0;
	s->__fpu_mxcsr = fx->mxcsr;
	s->__fpu_mxcsrmask = fx->mxcr_mask;

	memcpy(&s->__fpu_stmm0, fx->_st, 128);
	memcpy(&s->__fpu_xmm0, fx->_xmm, 256);
}

void thread_state_to_mcontext(const x86_thread_state64_t* s, struct linux_gregset* regs)
{
	regs->rax = s->__rax;
	regs->rbx = s->__rbx;
	regs->rcx = s->__rcx;
	regs->rdx = s->__rdx;
	regs->rdi = s->__rdi;
	regs->rsi = s->__rsi;
	regs->rbp = s->__rbp;
	regs->rsp = s->__rsp;
	regs->r8 = s->__r8;
	regs->r9 = s->__r9;
	regs->r10 = s->__r10;
	regs->r11 = s->__r11;
	regs->r12 = s->__r12;
	regs->r13 = s->__r13;
	regs->r14 = s->__r14;
	regs->r15 = s->__r15;
	regs->rip = s->__rip;
	regs->efl = s->__rflags;
	regs->cs = s->__cs;
	regs->fs = s->__fs;
	regs->gs = s->__gs;

	kern_printf("sigexc: restored from kernel:\n");
	DUMPREG(rip);
	DUMPREG(efl);
	DUMPREG(rax);
	DUMPREG(rbx);
	DUMPREG(rcx);
	DUMPREG(rdx);
	DUMPREG(rdi);
	DUMPREG(rsi);
	DUMPREG(rbp);
	DUMPREG(rsp);
}

void float_state_to_mcontext(const x86_float_state64_t* s, linux_fpregset_t fx)
{
	if (fx == NULL)
	{
		return;
	}

	fx->cwd = *((uint16_t*)&s->__fpu_fcw);
	fx->swd = *((uint16_t*)&s->__fpu_fsw);
	fx->ftw = s->__fpu_ftw;
	fx->fop = s->__fpu_fop;
	fx->rip = s->__fpu_ip;
	fx->rdp = s->__fpu_dp;
	fx->mxcsr = s->__fpu_mxcsr;
	fx->mxcr_mask = s->__fpu_mxcsrmask;

	memcpy(fx->_st, &s->__fpu_stmm0, 128);
	memcpy(fx->_xmm, &s->__fpu_xmm0, 256);
	kern_printf("sigexc: fcw in: 0x%x", fx->cwd);
	kern_printf("sigexc: xmm0 in: 0x%x", fx->_xmm[0].element[0]);
}

#elif defined(__i386__)
void mcontext_to_thread_state(const struct linux_gregset* regs, x86_thread_state32_t* s)
{
	s->__eax = regs->eax;
	s->__ebx = regs->ebx;
	s->__ecx = regs->ecx;
	s->__edx = regs->edx;
	s->__edi = regs->edi;
	s->__esi = regs->esi;
	s->__ebp = regs->ebp;
	s->__esp = regs->esp;
	s->__ss = regs->ss;
	s->__eflags = regs->efl;
	s->__eip = regs->eip;
	s->__cs = regs->cs;
	s->__ds = regs->ds;
	s->__es = regs->es;
	s->__fs = regs->fs;
	s->__gs = regs->gs;
}

// Linux gives an i386 signal handler the x87 state in the legacy FSAVE layout
// (full tag word, packed 10-byte registers, opcode in the top of the CS
// selector word), followed by an FXSAVE image unless `magic` says it's
// missing. On sigreturn the kernel takes the x87 state from the legacy part
// and MXCSR and the XMM registers from the FXSAVE image. Darwin's float state
// is in the FXSAVE layout (abridged tag word, 16-byte register slots).
#define LINUX_FPSTATE_MAGIC_NO_FXSR 0xffff

static uint8_t x87_tag_to_abridged(unsigned long tag)
{
	uint8_t abridged = 0;
	for (int i = 0; i < 8; i++) {
		// 11 marks an empty register
		if (((tag >> (2 * i)) & 3) != 3)
			abridged |= 1 << i;
	}
	return abridged;
}

static unsigned long x87_tag_from_abridged(uint8_t abridged)
{
	// the kernel only distinguishes empty registers from the others
	unsigned long tag = 0;
	for (int i = 0; i < 8; i++) {
		if (!(abridged & (1 << i)))
			tag |= 3UL << (2 * i);
	}
	return tag;
}

void mcontext_to_float_state(const linux_fpregset_t fx, x86_float_state32_t* s)
{
	memset(s, 0, sizeof(*s));
	if (fx == NULL)
		return;

	*((uint16_t*)&s->__fpu_fcw) = fx->cw;
	*((uint16_t*)&s->__fpu_fsw) = fx->sw;
	s->__fpu_ftw = x87_tag_to_abridged(fx->tag);
	s->__fpu_fop = (fx->cssel >> 16) & 0x7ff;
	s->__fpu_ip = fx->ipoff;
	s->__fpu_cs = fx->cssel & 0xffff;
	s->__fpu_dp = fx->dataoff;
	s->__fpu_ds = fx->datasel & 0xffff;

	struct __darwin_mmst_reg* st = &s->__fpu_stmm0;
	for (int i = 0; i < 8; i++)
		memcpy(st[i].__mmst_reg, &fx->_st[i], sizeof(fx->_st[i]));

	if (fx->magic != LINUX_FPSTATE_MAGIC_NO_FXSR) {
		s->__fpu_mxcsr = fx->mxcsr;
		memcpy(&s->__fpu_xmm0, fx->_xmm, sizeof(fx->_xmm));
	} else {
		s->__fpu_mxcsr = 0x1f80;
	}
}

void thread_state_to_mcontext(const x86_thread_state32_t* s, struct linux_gregset* regs)
{
	regs->eax = s->__eax;
	regs->ebx = s->__ebx;
	regs->ecx = s->__ecx;
	regs->edx = s->__edx;
	regs->edi = s->__edi;
	regs->esi = s->__esi;
	regs->ebp = s->__ebp;
	regs->esp = s->__esp;
	regs->ss = s->__ss;
	regs->efl = s->__eflags;
	regs->eip = s->__eip;
	regs->cs = s->__cs;
	regs->ds = s->__ds;
	regs->es = s->__es;
	regs->fs = s->__fs;
	regs->gs = s->__gs;
}

void float_state_to_mcontext(const x86_float_state32_t* s, linux_fpregset_t fx)
{
	if (fx == NULL)
		return;

	const uint16_t fcw = *((const uint16_t*)&s->__fpu_fcw);
	const uint16_t fsw = *((const uint16_t*)&s->__fpu_fsw);
	const struct __darwin_mmst_reg* st = &s->__fpu_stmm0;

	fx->cw = fcw;
	fx->sw = fsw;
	fx->tag = x87_tag_from_abridged(s->__fpu_ftw);
	fx->ipoff = s->__fpu_ip;
	fx->cssel = s->__fpu_cs | ((unsigned long)(s->__fpu_fop & 0x7ff) << 16);
	fx->dataoff = s->__fpu_dp;
	fx->datasel = s->__fpu_ds;
	for (int i = 0; i < 8; i++)
		memcpy(&fx->_st[i], st[i].__mmst_reg, sizeof(fx->_st[i]));

	if (fx->magic != LINUX_FPSTATE_MAGIC_NO_FXSR) {
		// keep the FXSAVE image consistent with the legacy part
		fx->_fxsr_env[0] = fcw | ((uint32_t)fsw << 16);
		fx->_fxsr_env[1] = s->__fpu_ftw | ((uint32_t)s->__fpu_fop << 16);
		fx->_fxsr_env[2] = s->__fpu_ip;
		fx->_fxsr_env[3] = s->__fpu_cs;
		fx->_fxsr_env[4] = s->__fpu_dp;
		fx->_fxsr_env[5] = s->__fpu_ds;
		fx->mxcsr = s->__fpu_mxcsr;
		for (int i = 0; i < 8; i++) {
			memset(&fx->_fxsr_st[i], 0, sizeof(fx->_fxsr_st[i]));
			memcpy(&fx->_fxsr_st[i], st[i].__mmst_reg, 10);
		}
		memcpy(fx->_xmm, &s->__fpu_xmm0, sizeof(fx->_xmm));
	}
}
#endif

#if defined(__aarch64__) || defined(__arm64__)

#define FPSIMD_MAGIC 0x46508001

void mcontext_to_thread_state(const struct linux_gregset* regs, arm_thread_state64_t* s)
{
	for (int i = 0; i < 29; i++)
		s->__x[i] = regs->regs[i];
	s->__fp = regs->regs[29];
	s->__lr = regs->regs[30];
	s->__sp = regs->sp;
	s->__pc = regs->pc;
	s->__cpsr = (uint32_t)regs->pstate;
	s->__pad = 0;
}

void thread_state_to_mcontext(const arm_thread_state64_t* s, struct linux_gregset* regs)
{
	for (int i = 0; i < 29; i++)
		regs->regs[i] = s->__x[i];
	regs->regs[29] = s->__fp;
	regs->regs[30] = s->__lr;
	regs->sp = s->__sp;
	regs->pc = s->__pc;
	regs->pstate = s->__cpsr;
}

/* Bound for scanning the __reserved area; arbitrarily malformed `size`
 * fields must not cause us to walk off the end. Linux fixed __reserved at
 * 4096 bytes for ARM64. */
#define LINUX_MCONTEXT_RESERVED_SIZE 4096

void mcontext_to_float_state(const unsigned char* reserved, arm_neon_state64_t_linux* s)
{
	const unsigned char* end = reserved + LINUX_MCONTEXT_RESERVED_SIZE;
	const struct linux_aarch64_ctx* ctx = (const struct linux_aarch64_ctx*)reserved;
	while ((const unsigned char*)ctx + sizeof(*ctx) <= end && ctx->magic != 0) {
		if (ctx->magic == FPSIMD_MAGIC) {
			const struct linux_fpsimd_context* fpsimd = (const struct linux_fpsimd_context*)ctx;
			if ((const unsigned char*)fpsimd + sizeof(*fpsimd) > end)
				break;
			s->fpsr = fpsimd->fpsr;
			s->fpcr = fpsimd->fpcr;
			memcpy(s->vregs, fpsimd->vregs, sizeof(s->vregs));
			return;
		}
		if (ctx->size == 0)
			break;
		ctx = (const struct linux_aarch64_ctx*)((const unsigned char*)ctx + ctx->size);
	}
	memset(s, 0, sizeof(*s));
}

void float_state_to_mcontext(const arm_neon_state64_t_linux* s, unsigned char* reserved)
{
	unsigned char* end = reserved + LINUX_MCONTEXT_RESERVED_SIZE;
	struct linux_aarch64_ctx* ctx = (struct linux_aarch64_ctx*)reserved;
	while ((unsigned char*)ctx + sizeof(*ctx) <= end && ctx->magic != 0) {
		if (ctx->magic == FPSIMD_MAGIC) {
			struct linux_fpsimd_context* fpsimd = (struct linux_fpsimd_context*)ctx;
			if ((unsigned char*)fpsimd + sizeof(*fpsimd) > end)
				return;
			fpsimd->fpsr = s->fpsr;
			fpsimd->fpcr = s->fpcr;
			memcpy(fpsimd->vregs, s->vregs, sizeof(s->vregs));
			return;
		}
		if (ctx->size == 0)
			return;
		ctx = (struct linux_aarch64_ctx*)((unsigned char*)ctx + ctx->size);
	}
}

#endif /* __aarch64__ || __arm64__ */

#if SIGALTSTACK_GUARD
#define SIGEXC_THREAD_GUARD vm_page_size
#else
#define SIGEXC_THREAD_GUARD 0
#endif

void sigexc_thread_setup(void)
{
	// x86Sim: a new thread inherits its creator's signal mask, which can have the
	// SIGEXC/S2C signals blocked (threads started from inside a syscall, e.g. the
	// workqueue). darlingserver then cannot reach the thread for S2C calls and both
	// sides wait forever. Make sure they are unblocked.
	sigexc_setup2();

	// [guard page][sigexc_thread_state][stack]
	struct linux_stack newstack = {
		.ss_flags = 0,
		.ss_size = default_sigaltstack_size
	};
	size_t length = SIGEXC_THREAD_GUARD + SIGEXC_STATE_SIZE + newstack.ss_size;
	char* mapping = (char*) sys_mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);

	// -1..-4095 is the Linux syscall error range, not an address.
	if (((intptr_t) mapping) < 0 && ((intptr_t) mapping) >= -4095) {
		__simple_kprintf("sigexc: could not allocate a thread alt stack\n");
		return;
	}

#if SIGALTSTACK_GUARD
	// mprotect protects a whole page, so the reserve must be a page: a smaller one
	// leaves the guard overlapping the stack it sits below.
	if (sys_mprotect(mapping, vm_page_size, PROT_NONE) < 0) {
		__simple_kprintf("sigexc: could not protect the thread alt stack guard page\n");
	}
#endif

	newstack.ss_sp = mapping + SIGEXC_THREAD_GUARD + SIGEXC_STATE_SIZE;
	((struct sigexc_thread_state*) (mapping + SIGEXC_THREAD_GUARD))->mapping = mapping;
	// not sys_sigaltstack(): that is the application's, and records the stack it replaces
	LINUX_SYSCALL(__NR_sigaltstack, &newstack, NULL);
}

// Gives the ending thread's alternate stack back (sigexc_thread_setup() maps one for every thread). The TSD that
// recorded_state() reads may already be gone (see ksyn_thread_release_exiting()), so the stack is the one the kernel
// has, and the state below it tells whether it is Darling's. Signals stay blocked from here on, but for the ones the
// kernel raises for a fault: a handler would find the state through the stale TSD.
void sigexc_thread_exit(void)
{
	const linux_sigset_t block = all_but_fault_signals;
	LINUX_SYSCALL(__NR_rt_sigprocmask, 0 /* LINUX_SIG_BLOCK */, &block, NULL, sizeof(linux_sigset_t));

	// in use: the thread ends inside a handler that runs on it
	struct linux_stack current;
	if (LINUX_SYSCALL(__NR_sigaltstack, NULL, &current) != 0
			|| (current.ss_flags & (LINUX_SS_DISABLE | LINUX_SS_ONSTACK)))
		return;

	// Below a stack of the application's there may be nothing mapped; Darling's starts right after the state, on
	// the state's page. (Known limit: a thread that installed one of its own leaves Darling's mapped.)
	char* page = (char*) ((uintptr_t) current.ss_sp & ~((uintptr_t) vm_page_size - 1));
	if ((char*) current.ss_sp - page != SIGEXC_STATE_SIZE)
		return;
	char* mapping = ((const struct sigexc_thread_state*) page)->mapping;
	if (mapping == NULL || mapping != page - SIGEXC_THREAD_GUARD)
		return;

	const struct linux_stack off = { .ss_sp = NULL, .ss_flags = LINUX_SS_DISABLE, .ss_size = 0 };
	if (LINUX_SYSCALL(__NR_sigaltstack, &off, NULL) == 0)
		sys_munmap(mapping, SIGEXC_THREAD_GUARD + SIGEXC_STATE_SIZE + current.ss_size);
}
