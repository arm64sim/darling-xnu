#include <darling/emulation/xnu_syscall/bsd/impl/psynch/ulock_wait.h>

#include <sys/errno.h>
#include <stdbool.h>
#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_canceled.h>
#include <darling/emulation/common/sigsafe_lock.h> // x86Sim
#include <darling/emulation/xnu_syscall/mach/impl/mach_time.h>

struct timespec
{
	long tv_sec;
	long tv_nsec;
};

// x86Sim: (ported from willi/darling-xnu#6) XNU's ulock_wait() returns how many other threads still wait on the
// address; futex(FUTEX_WAIT) doesn't say, so the waiters are counted here, per address. Userspace relies on the count
// both ways: os_unfair_lock keeps its waiters bit while it isn't 0, and pthread_dependency_wait_np() (and libdispatch's
// thread events) crash on anything but 0 for their single waiter. The hashed buckets used before counted every
// waiter on a colliding address too: backboardd SIGILLed in pthread_dependency_wait_np ("__ulock_wait() failed",
// -ret = -1) under CoreMotion/CoreLocation at boot.
#define ULOCK_WAITERS_MAX 512

struct ulock_waiters
{
	void* addr;
	uint32_t count;
};

static libsimple_lock_t ulock_waiters_lock = LIBSIMPLE_LOCK_INITIALIZER;
static struct ulock_waiters ulock_waiters[ULOCK_WAITERS_MAX];
static unsigned int ulock_waiters_used;

// Counts a waiter on `addr`; false if the table is full, and then it isn't counted.
static bool ulock_waiter_add(void* addr)
{
	bool added = true;
	unsigned int i;
	unsigned long long mask = sigsafe_lock(&ulock_waiters_lock);

	for (i = 0; i < ulock_waiters_used && ulock_waiters[i].addr != addr; i++);
	if (i < ulock_waiters_used)
		ulock_waiters[i].count++;
	else if (ulock_waiters_used < ULOCK_WAITERS_MAX)
		ulock_waiters[ulock_waiters_used++] = (struct ulock_waiters) { addr, 1 };
	else
		added = false;
	sigsafe_unlock(&ulock_waiters_lock, mask);
	return added;
}

// Uncounts a waiter on `addr`; returns how many are left.
static uint32_t ulock_waiter_remove(void* addr)
{
	uint32_t left = 0;
	unsigned int i;
	unsigned long long mask = sigsafe_lock(&ulock_waiters_lock);

	for (i = 0; i < ulock_waiters_used && ulock_waiters[i].addr != addr; i++);
	if (i < ulock_waiters_used)
	{
		left = --ulock_waiters[i].count;
		if (left == 0)
			ulock_waiters[i] = ulock_waiters[--ulock_waiters_used];
	}
	sigsafe_unlock(&ulock_waiters_lock, mask);
	return left;
}

void ulock_atfork_child(void)
{
	// the parent's other threads, and so their waits, don't exist in the child
	libsimple_lock_init(&ulock_waiters_lock);
	ulock_waiters_used = 0;
}

// futex_waitv(2) always uses 64-bit time and pointer fields, also for 32-bit callers.
struct waitv_timespec
{
	int64_t tv_sec;
	int64_t tv_nsec;
};

struct futex_waitv_entry
{
	uint64_t val;
	uint64_t uaddr;
	uint32_t flags;
	uint32_t reserved;
};

#ifndef __NR_futex_waitv
#	define __NR_futex_waitv 449
#endif
#define WAITV_FUTEX_32 2
#define MONOTONIC_CLOCK 1

// A wait on a 64-bit word.
//
// A futex compares only 32 bits, so waiting on the low half alone would sleep through a change
// of the high half (and miss its wake-up if the change happens between a separate 64-bit check and
// the futex call). futex_waitv() queues the thread on both halves of the word and compares both
// under the futex hash bucket locks, so the 64-bit comparison and the decision to sleep are one
// atomic step. A wake on the address of the word (its low half) reaches the thread.
// The timeout of futex_waitv() is absolute.
static long ulock_wait64(void* addr, uint64_t value, uint64_t timeout_ns, uint32_t futex_flags, bool cancel_point)
{
	struct futex_waitv_entry words[2];
	struct waitv_timespec abs_timeout;
	struct waitv_timespec* timeout = NULL;

	words[0].val = (uint32_t) value;
	words[0].uaddr = (uint64_t)(uintptr_t) addr;
	words[0].flags = WAITV_FUTEX_32 | futex_flags;
	words[0].reserved = 0;
	words[1].val = (uint32_t) (value >> 32);
	words[1].uaddr = (uint64_t)(uintptr_t) addr + 4;
	words[1].flags = WAITV_FUTEX_32 | futex_flags;
	words[1].reserved = 0;

	if (timeout_ns != 0)
	{
		struct timespec now;
		int64_t ns;

		LINUX_SYSCALL(__NR_clock_gettime, MONOTONIC_CLOCK, &now);
		ns = (int64_t) now.tv_nsec + (int64_t) (timeout_ns % 1000000000ULL);
		abs_timeout.tv_sec = (int64_t) now.tv_sec + (int64_t) (timeout_ns / 1000000000ULL) + ns / 1000000000;
		abs_timeout.tv_nsec = ns % 1000000000;
		timeout = &abs_timeout;
	}

	// Arm64Sim: ends with EINTR after a handler of the application, as ulock_wait32()
	return pthread_syscall_restart(cancel_point, (long) words, 2, 0, (long) timeout, MONOTONIC_CLOCK, 0, __NR_futex_waitv);
}

// Arm64Sim: XNU ends the wait with EINTR once a handler of the application ran, with SA_RESTART too. Linux restarts a
// futex wait without a timeout for SA_RESTART, and never one with a timeout: so every wait has one (an absolute one,
// which a wait made again keeps), and it is made again when only Darling's own signals (a suspended thread, a call from
// darlingserver) interrupted it. Test: arm64sim's tests/arm64/sigblock.c. (Linux restarts futex_waitv() with a
// timeout too: pthread_canceled.c.)
#define ULOCK_FUTEX_WAIT_BITSET 9
#define ULOCK_FUTEX_MATCH_ANY 0xffffffffl
static long ulock_wait32(void* addr, uint64_t value, uint64_t timeout_ns, uint32_t futex_flags, bool cancel_point)
{
	struct timespec until = { 0x7fffffff, 0 };

	if (timeout_ns != 0)
	{
		struct timespec now;
		LINUX_SYSCALL(__NR_clock_gettime, MONOTONIC_CLOCK, &now);
		uint64_t ns = (uint64_t) now.tv_nsec + timeout_ns % 1000000000ull;
		uint64_t sec = (uint64_t) now.tv_sec + timeout_ns / 1000000000ull + ns / 1000000000ull;
		if (sec < 0x7fffffff)
			until = (struct timespec) { (long) sec, (long) (ns % 1000000000ull) };
	}
	return pthread_syscall_restart(cancel_point, (long) addr, ULOCK_FUTEX_WAIT_BITSET | futex_flags, (long) value,
		(long) &until, 0, ULOCK_FUTEX_MATCH_ANY, __NR_futex);
}

static long ulock_wait_ns(uint32_t operation, void* addr, uint64_t value, uint64_t timeout_ns);

// timeout is in us
long sys_ulock_wait(uint32_t operation, void* addr, uint64_t value, uint32_t timeout)
{
	return ulock_wait_ns(operation, addr, value, (uint64_t) timeout * 1000);
}

// x86Sim: ulock_wait2 (BSD syscall 544): XNU's ulock_wait with a 64-bit timeout in nanoseconds (or, with
// ULF_DEADLINE, a mach_absolute_time deadline). It was missing (ENOSYS); libdispatch uses it for every timed wait
// (dispatch_group_wait/dispatch_semaphore_wait with a timeout, _dlock_wait) and crashes on an unexpected error:
// "_dlock_wait.cold" SIGILL in Safari's WBSHistoryServiceStore load.
long sys_ulock_wait2(uint32_t operation, void* addr, uint64_t value, uint64_t timeout, uint64_t value2)
{
	// ULF_DEADLINE: the timeout is an absolute deadline in mach_absolute_time units. One already past is the shortest
	// wait rather than an immediate timeout: the value comparison still has to happen, atomically with the sleep.
	if (operation & XNU_ULF_DEADLINE)
	{
		if (timeout != 0)
		{
			uint64_t now_ns = darling_monotonic_ns();
			uint64_t deadline_ns = darling_mach_to_ns(timeout);
			timeout = (deadline_ns > now_ns) ? (deadline_ns - now_ns) : 1;
		}
		operation &= ~XNU_ULF_DEADLINE;
	}
	return ulock_wait_ns(operation, addr, value, timeout);
}

static long ulock_wait_ns(uint32_t operation, void* addr, uint64_t value, uint64_t timeout)
{
	int ret, op;

	op = operation & XNU_UL_OPCODE_MASK;
	if (op == XNU_UL_COMPARE_AND_WAIT || op == XNU_UL_UNFAIR_LOCK ||
		op == XNU_UL_COMPARE_AND_WAIT_SHARED || op == XNU_UL_UNFAIR_LOCK64_SHARED ||
		op == XNU_UL_COMPARE_AND_WAIT64 || op == XNU_UL_COMPARE_AND_WAIT64_SHARED)
	{
		// (upstream Darling) operations on memory shared between processes must use the shared futex key
		uint32_t futex_flags = xnu_ulock_op_is_shared(op) ? 0 : FUTEX_PRIVATE_FLAG;
		bool cancel_point = (operation & XNU_ULF_WAIT_CANCEL_POINT) != 0;
		// (upstream Darling) waiters in other processes can't be counted here: a wait on shared memory reports that
		// there may be others (below), the safe answer for a lock's waiters flag
		bool counted = !xnu_ulock_op_is_shared(op) && ulock_waiter_add(addr);

		ret = -LINUX_ENOSYS;
		if (xnu_ulock_op_is_64bit(op))
			ret = ulock_wait64(addr, value, timeout, futex_flags, cancel_point);

		if (ret == -LINUX_ENOSYS)
		{
			// (Also the fallback of 64-bit waits on hosts older than Linux 5.16, which lack
			// futex_waitv: they wait on the low half only, after checking the high half.)
			if (xnu_ulock_op_is_64bit(op) && *(volatile uint32_t*) ((char*) addr + 4) != (uint32_t) (value >> 32))
				ret = -LINUX_EAGAIN;
			// like xnu's ulock_wait, a cancellation point wait acts on a pending cancel first,
			// and is interrupted (with EINTR) when the thread is marked for cancellation while it waits
			else
				ret = ulock_wait32(addr, value, timeout, futex_flags, cancel_point);
		}

		uint32_t left = counted ? ulock_waiter_remove(addr) : 0;

		// as XNU does, a wait that ended (or found the value changed: EAGAIN) returns how many other threads still
		// wait. With the table full (or shared memory), say there are some: userspace then takes the slow path,
		// always safe for a lock.
		if (ret >= 0 || ret == -LINUX_EAGAIN)
			ret = counted ? (int) left : 1;
	}
	else
		return -EINVAL;

	// x86Sim: returned verbatim to ULF_NO_ERRNO callers, which switch on the exact -errno; the libsyscall stubs
	// pass it through for them (ported from VibeDarling/darling-xnu#15)
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
