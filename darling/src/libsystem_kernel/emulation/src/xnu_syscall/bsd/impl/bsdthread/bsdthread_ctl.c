#define PRIVATE 1
#define __PTHREAD_EXPOSE_INTERNALS__

#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/bsdthread_ctl.h>
#include <darling/emulation/linux_premigration/resources/dserver-rpc-ring.h>
#include <darling/emulation/common/tsd.h>

#include <mach/kern_return.h>
#include <mach/thread_policy.h>
#include <pthread/qos_private.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/errno.h>

#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/sysctl.h>
#include <darling/emulation/xnu_syscall/mach/impl/mach_sq.h>
#include <darlingserver/rpc.h>

#include <pthread/bsdthread_private.h>
#include <pthread/priority_private.h>

#if defined(__LP64__) && !defined(VARIANT_DYLD) && !defined(LINUX_ABI_GUEST_BIG_ENDIAN)
extern _Bool __dserver_rpc_self_voucher_unsent; // dserver-rpc-defs.c
#endif

// libdispatch also sets the voucher the thread has already. Then there is nothing to do as long as the name has been a
// send right all the time since: it still names the voucher darlingserver keeps for the thread.
static long set_self_voucher(mach_port_name_t voucher)
{
	const uint32_t* ended = mach_sq_name_ended(voucher);
	const uintptr_t count = ended != NULL ? (uintptr_t)__atomic_load_n(ended, __ATOMIC_ACQUIRE) + 1 : 0;
	if (count != 0 && (uintptr_t)_pthread_getspecific_direct(__PTK_DARLING_SELF_VOUCHER_COUNT) == count &&
			(uintptr_t)_pthread_getspecific_direct(__PTK_DARLING_SELF_VOUCHER) == voucher)
		return 0;

#if defined(__LP64__) && !defined(VARIANT_DYLD) && !defined(LINUX_ABI_GUEST_BIG_ENDIAN)
	// Only the thread itself can ask for its voucher, with an RPC, and libdispatch sets one or two for each work item. So a set
	// that can't fail waits for the thread's next RPC, which takes it along (dserver-rpc-defs.c). The thread
	// keeps the right meanwhile, as libdispatch does: a voucher whose last right another thread releases before is not set.
	if (voucher == MACH_PORT_NULL || mach_sq_is_voucher(voucher)) {
		__atomic_store_n(&__dserver_rpc_self_voucher_unsent, true, __ATOMIC_RELAXED);
		_pthread_setspecific_direct(__PTK_DARLING_SELF_VOUCHER, (void*)(uintptr_t)voucher);
		_pthread_setspecific_direct(__PTK_DARLING_SELF_VOUCHER_COUNT, (void*)count);
		_pthread_setspecific_direct(__PTK_DARLING_SELF_VOUCHER_UNSENT, (void*)(1ul << 32 | voucher));
		return 0;
	}
#endif
	// (an unsent one goes along: the thread keeps it when this one is refused)

	int status = dserver_rpc_thread_set_voucher(voucher);
	if (status < 0)
		return errno_linux_to_bsd(status);
	if (status != KERN_SUCCESS)
		return -ENOENT;
	_pthread_setspecific_direct(__PTK_DARLING_SELF_VOUCHER, (void*)(uintptr_t)voucher);
	_pthread_setspecific_direct(__PTK_DARLING_SELF_VOUCHER_COUNT, (void*)count);
	return 0;
}

// libdispatch calls this for most work items, and mostly with the QoS the thread has already. Only this call changes
// what darlingserver keeps, so the thread remembers it and asks only for another one.
static long set_self_qos(pthread_priority_t priority)
{
	const thread_qos_t qos = _pthread_priority_thread_qos(priority);
	const int relpri = _pthread_priority_relpri(priority);
	void* const wanted = (void*)(uintptr_t)(1u << 16 | qos << 8 | (uint8_t)relpri); // never 0, a new thread's value
	if (_pthread_getspecific_direct(__PTK_DARLING_SELF_QOS) == wanted)
		return 0;

	int status = dserver_rpc_thread_set_requested_qos(qos, relpri);
	if (status < 0)
		return errno_linux_to_bsd(status);
	if (status == KERN_TERMINATED)
		return -ESRCH;
	if (status != KERN_SUCCESS)
		return -EINVAL;
	_pthread_setspecific_direct(__PTK_DARLING_SELF_QOS, wanted);
	return 0;
}

static long qos_max_parallelism(thread_qos_t qos, uintptr_t flags)
{
	const uintptr_t valid_flags = _PTHREAD_QOS_PARALLELISM_COUNT_LOGICAL |
		_PTHREAD_QOS_PARALLELISM_REALTIME;
	if (flags & ~valid_flags)
		return -EINVAL;

	if (flags & _PTHREAD_QOS_PARALLELISM_REALTIME) {
		if (qos != THREAD_QOS_UNSPECIFIED)
			return -EINVAL;
	} else if (qos == THREAD_QOS_UNSPECIFIED || qos >= THREAD_QOS_LAST) {
		return -EINVAL;
	}

	int active;
	unsigned long size = sizeof(active);
	long status = sys_sysctlbyname("hw.activecpu", sizeof("hw.activecpu") - 1,
		&active, &size, NULL, 0);
	if (status != 0)
		return status;
	if (flags & _PTHREAD_QOS_PARALLELISM_COUNT_LOGICAL)
		return active;

	int physical;
	size = sizeof(physical);
	status = sys_sysctlbyname("hw.physicalcpu", sizeof("hw.physicalcpu") - 1,
		&physical, &size, NULL, 0);
	if (status != 0)
		return status;

	// Physical parallelism cannot exceed the number of logical CPUs available
	// to this process.
	return physical < active ? physical : active;
}

long sys_bsdthread_ctl(long command, void* arg1, void* arg2, void* arg3)
{
	if (command == BSDTHREAD_CTL_DARLING_RPC_RING_CLEANUP) {
		dserver_ring_thread_exit();
	} else if (command == BSDTHREAD_CTL_DARLING_RPC_RING_ENABLE) {
		dserver_ring_enable();
	}
	if (command == BSDTHREAD_CTL_QOS_MAX_PARALLELISM) {
		if (arg3 != NULL)
			return -EINVAL;
		return qos_max_parallelism((thread_qos_t)(uintptr_t)arg1, (uintptr_t)arg2);
	}
	if (command != BSDTHREAD_CTL_SET_SELF)
		return 0;

	uintptr_t flags = (uintptr_t)arg3;
	long qos_error = 0;
	long voucher_error = 0;
	if (flags & _PTHREAD_SET_SELF_QOS_FLAG)
		qos_error = set_self_qos((pthread_priority_t)(uintptr_t)arg1);
	if (flags & _PTHREAD_SET_SELF_VOUCHER_FLAG)
		voucher_error = set_self_voucher((mach_port_name_t)(uintptr_t)arg2);
	if (qos_error && voucher_error)
		return -EBADMSG;
	return qos_error ? qos_error : voucher_error;
}
