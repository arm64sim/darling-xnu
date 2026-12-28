#include <darling/emulation/xnu_syscall/bsd/impl/unistd/write.h>

#include <stddef.h>
#include <sys/errno.h>
#include <sys/uio.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/signal/sigexc.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/route.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/socktables.h>

#include <sys/uio.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/nosigpipe.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/sendto.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/writev.h>

static long sys_write_common(int fd, const void* mem, int len, bool cancelable);

long sys_write(int fd, const void* mem, int len)
{
	CANCELATION_POINT();
	return sys_write_common(fd, mem, len, true);
}

__attribute__((visibility("default")))
long __write_for_xtrace(int fd, const void* mem, int len)
{
	return sys_write_nocancel(fd, mem, len);
}


long sys_write_nocancel(int fd, const void* mem, int len)
{
	return sys_write_common(fd, mem, len, false);
}

static long sys_write_common(int fd, const void* mem, int len, bool cancelable)
{
	uintptr_t interruptions = sigexc_interruptions();
	long ret = sys_write_once(fd, mem, len, cancelable);

	if (ret > 0 && ret < len)
	{
		struct iovec all = { (void*) mem, len };
		ret = iovec_write_rest(fd, &all, 1, ret, IOVEC_NO_SOCKET, cancelable, interruptions);
	}
	return ret;
}

long sys_write_once(int fd, const void* mem, int len, bool cancelable)
{
	int ret;
	long route_ret;

	if (ROUTE_SOCKET_ACTIVE() && route_socket_write(fd, mem, len, 0, &route_ret))
		return route_ret;

	// a socket with SO_NOSIGPIPE (nosigpipe.h)
	if (NOSIGPIPE_ACTIVE()) {
		struct iovec iov = { (void*) mem, len };
		long sent;
		int how = socket_nosigpipe_write(fd, &iov, 1, &sent);
		if (how == 2)   // a pipe or other file with F_SETNOSIGPIPE: final (EPIPE without SIGPIPE)
			return sent;
		if (how)
			return sent < 0 ? socket_send_failed(fd, sent, 0, 0) : sent;
	}
	long bpf_ret;

	if (bpf_device_fd_count && bpf_device_write(fd, mem, len, &bpf_ret))
		return bpf_ret;

	ret = LINUX_SYSCALL_C(cancelable, __NR_write, fd, mem, len);
	if (ret < 0) {
		// Linux raised SIGPIPE itself for its own EPIPE; a socket error made EPIPE gets XNU's (sostate.h)
		int linux_raised = ret == -LINUX_EPIPE;
		ret = errno_linux_to_bsd(ret);
		return socket_send_failed(fd, ret, 0, linux_raised);
	}

	return ret;
}
