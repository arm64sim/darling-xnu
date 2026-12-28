#include <darling/emulation/xnu_syscall/bsd/impl/unistd/writev.h>

#include <stddef.h>
#include <sys/errno.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/iovec.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/signal/sigexc.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/route.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/socktables.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/getsockopt.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/sendto.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/write.h>

static long sys_writev_common(int fd, struct iovec* iovp, unsigned int len, bool cancelable);

long sys_writev(int fd, struct iovec* iovp, unsigned int len)
{
	CANCELATION_POINT();
	return sys_writev_common(fd, iovp, len, true);
}

long sys_writev_nocancel(int fd, struct iovec* iovp, unsigned int len)
{
	return sys_writev_common(fd, iovp, len, false);
}

static bool has_send_timeout(int fd)
{
	struct timeval timeout = { 0, 0 };
	int length = sizeof(timeout);

	return sys_getsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, &length) == 0
		&& (timeout.tv_sec != 0 || timeout.tv_usec != 0);
}

long iovec_write_rest(int fd, const struct iovec* iov, long count, long done, int flags, bool cancelable,
		uintptr_t interruptions)
{
	size_t skip = done;

	// a send timeout would start again with every attempt: the caller gets the part, as when the time is up
	if (!sigexc_only_unseen_since(interruptions) || has_send_timeout(fd))
		return done;

	for (long i = 0; i < count; i++)
	{
		while (skip < iov[i].iov_len)
		{
			const char* rest = (const char*) iov[i].iov_base + skip;
			size_t left = iov[i].iov_len - skip;

			interruptions = sigexc_interruptions();
			long written = flags == IOVEC_NO_SOCKET ? sys_write_once(fd, rest, left, cancelable)
				: sys_sendto_once(fd, rest, left, flags, NULL, 0, cancelable);
			if (written <= 0)
				return done;
			done += written;
			skip += written;
			if (written < left && !sigexc_only_unseen_since(interruptions))
				return done;
		}
		skip -= iov[i].iov_len;
	}
	return done;
}

static long sys_writev_common(int fd, struct iovec* iovp, unsigned int len, bool cancelable)
{
	int ret;
	uintptr_t interruptions = sigexc_interruptions();
	long route_ret;

	if (ROUTE_SOCKET_ACTIVE() && route_socket_writev(fd, iovp, len, 0, EINVAL, &route_ret))
		return route_ret;

	// a socket with SO_NOSIGPIPE (nosigpipe.h); an iovec count writev() refuses is left to it
	if (NOSIGPIPE_ACTIVE() && len <= 1024 /* UIO_MAXIOV */) {
		long sent;
		int how = socket_nosigpipe_write(fd, iovp, len, &sent);
		if (how == 2)   // a pipe or other file with F_SETNOSIGPIPE: final (EPIPE without SIGPIPE)
			return sent > 0 ? iovec_write_rest(fd, iovp, len, sent, IOVEC_NO_SOCKET, cancelable, interruptions) : sent;
		if (how)
			return sent < 0 ? socket_send_failed(fd, sent, 0, 0) : iovec_write_rest(fd, iovp, len, sent, IOVEC_NO_SOCKET, cancelable, interruptions);
	}

	struct linux_iovec_copy copy;
	void* liov;

	ret = iovec_to_linux(iovp, len, &copy, &liov);
	if (ret < 0)
		return ret;

	ret = LINUX_SYSCALL_C(cancelable, __NR_writev, fd, liov, len);
	iovec_linux_release(&copy);
	if (ret < 0) {
		// Linux raised SIGPIPE itself for its own EPIPE; a socket error made EPIPE gets XNU's (sostate.h)
		int linux_raised = ret == -LINUX_EPIPE;
		ret = errno_linux_to_bsd(ret);
		return socket_send_failed(fd, ret, 0, linux_raised);
	}

	if (ret > 0)
		ret = iovec_write_rest(fd, iovp, len, ret, IOVEC_NO_SOCKET, cancelable, interruptions);
	return ret;
}
