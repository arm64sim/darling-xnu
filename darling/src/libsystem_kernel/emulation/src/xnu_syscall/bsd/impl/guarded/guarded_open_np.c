#include <darling/emulation/xnu_syscall/bsd/impl/guarded/guarded_open_np.h>

#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/common/guarded/guard_args.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/openat.h>

long sys_guarded_open_np(const char* filename, const uint64_t* guardid, unsigned int guardflags, int flags, unsigned int mode)
{
	long error = guard_args_validate(guardid, guardflags);
	if (error)
		return error;
	if (!dprotected_path_readable(filename))  // arm64sim: as open_dprotected_np (openat.c)
		return -EFAULT;

	return sys_open_nocancel(filename, flags, mode);
}
