#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kqueue.h>
#include <darling/emulation/other/mach/foreign_hook.h>

// The static dyld and PPC variants do not include libkqueue.
int kqueue_impl(void);
// x86Sim: libkqueue overrides these; a foreign libSystem's (the iOS simulator's) libkqueue_sim is reached by its
// foreign hook
__attribute__((weak, visibility("default")))
int kqueue_close(int fd)
{
	FOREIGN_HOOK(int (*)(int), foreign, "__darling_sim_kqueue_close");
	return foreign ? foreign(fd) : 0;
}

__attribute__((weak, visibility("default")))
void kqueue_closed_fd(int fd)
{
	FOREIGN_HOOK(void (*)(int), foreign, "__darling_sim_kqueue_closed_fd");
	if (foreign)
		foreign(fd);
}

__attribute__((weak, visibility("default")))
void kqueue_atfork(void)
{
}

// libkqueue provides the kqueue whose descriptor stays in the internal range (libdispatch's own); without libkqueue
// there is only the ordinary one
__attribute__((weak, visibility("default")))
int __darling_kqueue_internal(void)
{
	return kqueue_impl();
}

#include <stddef.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

int __attribute__((weak)) __attribute__((visibility("default"))) kqueue_impl(void)
{
	__simple_printf("No kqueue implementation?!\n");
	return -ENOSYS;
}

long sys_kqueue(void)
{
	FOREIGN_HOOK(int (*)(void), foreign, "__darling_sim_kqueue_impl");
	int ret = foreign ? foreign() : kqueue_impl();
	if (ret < 0)
		ret = -errno;
	else if (nofile_limit_exceeded(ret)) {
		// through libkqueue, which owns the descriptor
		sys_close_nocancel(ret);
		ret = -EMFILE;
	}
	return ret;
}
