#include <darling/emulation/xnu_syscall/bsd/impl/network/sendto.h>

#include <sys/errno.h>
#include <sys/uio.h>
#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/network/duct.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/signal/sigexc.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/route.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/socktables.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sockextra.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/writev.h>

extern void *memcpy(void *dest, const void *src, __SIZE_TYPE__ n);

static long sys_sendto_common(int fd, const void* buffer, unsigned long length,
		int flags, const void* sockaddr, int socklen, bool cancelable);

long sys_sendto(int fd, const void* buffer, unsigned long length,
		int flags, const void* sockaddr, int socklen)
{
	CANCELATION_POINT();
	return sys_sendto_common(fd, buffer, length, flags, sockaddr, socklen, true);
}

long sys_sendto_nocancel(int fd, const void* buffer, unsigned long length,
		int flags, const void* sockaddr, int socklen)
{
	return sys_sendto_common(fd, buffer, length, flags, sockaddr, socklen, false);
}

static long sys_sendto_common(int fd, const void* buffer, unsigned long length,
		int flags, const void* sockaddr, int socklen, bool cancelable)
{
	uintptr_t interruptions = sigexc_interruptions();
	long ret = sys_sendto_once(fd, buffer, length, flags, sockaddr, socklen, cancelable);

	if (ret > 0 && ret < length) {
		struct iovec all = { (void*) buffer, length };
		ret = iovec_write_rest(fd, &all, 1, ret, flags, cancelable, interruptions);
	}
	return ret;
}

long sys_sendto_once(int fd, const void* buffer, unsigned long length,
		int flags, const void* sockaddr, int socklen, bool cancelable)
{
	int ret, linux_flags, dirfd = -1;

	struct sockaddr_fixup* fixed = NULL;
	long route_ret;

	// x86Sim: PF_ROUTE sockets (willi/darling-xnu#7) are answered in the writer's thread
	if (ROUTE_SOCKET_ACTIVE() && route_socket_write(fd, buffer, length, sockaddr != NULL, &route_ret))
		return route_ret;

	if (socklen > 512)
		return -EINVAL;

	if (sockaddr != NULL) {
		fixed = __builtin_alloca(sockaddr_fixup_size_from_bsd(sockaddr, socklen));
		ret = socklen = sockaddr_fixup_from_bsd_fd(fixed, sockaddr, socklen, &dirfd);
		if (ret < 0)
			return ret;
	}

	// x86Sim: willi/darling-xnu#8: Linux never raises SIGPIPE; XNU's is raised below unless SO_NOSIGPIPE/MSG_NOSIGNAL
	linux_flags = msgflags_bsd_to_linux(flags) | LINUX_MSG_NOSIGNAL;
	// a local datagram send never blocks, as on XNU: a full receiver fails it with ENOBUFS (uipc_send()'s
	// sbappendaddr()), where Linux sleeps until there is room. x86Sim: launchd_sim's dispatch workers log
	// (os_log_simple_send()) into launchd_sim's own CoreSimulator log socket; on a first boot they filled it, slept in
	// sendto() with no worker left to drain it, and launchd_sim stopped answering bootstrap check-ins: every process
	// hung in libxpc's initializer (also sendmsg.c)
	bool local_datagram = socket_is_local_datagram(fd);
	if (local_datagram)
		linux_flags |= LINUX_MSG_DONTWAIT;

#ifdef __NR_socketcall
	ret = LINUX_SOCKETCALL_C(cancelable, LINUX_SYS_SENDTO, fd, buffer, length, linux_flags, fixed, socklen);
#else
	ret = LINUX_SYSCALL_C(cancelable, __NR_sendto, fd, buffer, length,
			linux_flags, fixed, socklen);
#endif
	if (dirfd >= 0)   // (a long path, reached through its directory's descriptor: duct.c)
		LINUX_SYSCALL1(__NR_close, dirfd);

	if (ret < 0) {
		ret = errno_linux_to_bsd(ret);
		if (local_datagram && ret == -EAGAIN)
			ret = -ENOBUFS;
		// XNU's error, and its SIGPIPE: Linux raised none (socktables.h)
		ret = socket_send_failed(fd, ret, flags & BSD_MSG_NOSIGNAL, 0);
	}

	return ret;
}
