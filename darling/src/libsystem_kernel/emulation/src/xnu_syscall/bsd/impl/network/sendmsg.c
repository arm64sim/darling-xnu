#include <darling/emulation/xnu_syscall/bsd/impl/network/sendmsg.h>

#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <sys/errno.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/network/duct.h>
#include <darling/emulation/conversion/network/getsockopt.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/signal/sigexc.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/route.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/socktables.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sockextra.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/writev.h>

extern void *malloc(__SIZE_TYPE__ size);
extern void free(void* ptr);
extern void* memcpy(void* dest, const void* src, __SIZE_TYPE__ len);

static long sys_sendmsg_common(int socket, const struct bsd_msghdr* msg, int flags, bool cancelable);

long sys_sendmsg(int socket, const struct bsd_msghdr* msg, int flags)
{
	CANCELATION_POINT();
	return sys_sendmsg_common(socket, msg, flags, true);
}

long sys_sendmsg_nocancel(int socket, const struct bsd_msghdr* msg, int flags)
{
	return sys_sendmsg_common(socket, msg, flags, false);
}

static long sys_sendmsg_common(int socket, const struct bsd_msghdr* msg, int flags, bool cancelable)
{
	int ret, linux_flags;
	uintptr_t interruptions = sigexc_interruptions();
	struct linux_msghdr lmsg;
	struct linux_cmsghdr* lchdr = NULL;
	struct bsd_sockaddr* xname;
	long route_ret;

	if (ROUTE_SOCKET_ACTIVE() && route_socket_writev(socket, msg->msg_iov, msg->msg_iovlen, msg->msg_name != NULL, EMSGSIZE,
			&route_ret))
		return route_ret;

	if (msg->msg_name != NULL && msg->msg_namelen > 0)
	{
		struct sockaddr_fixup* saddr = __builtin_alloca(msg->msg_namelen);
		memcpy(saddr, msg->msg_name, msg->msg_namelen);
		saddr->linux_family = sfamily_bsd_to_linux(saddr->bsd_family);
		lmsg.msg_name = saddr;
	}
	else if (msg->msg_namelen == 0)
	{
		lmsg.msg_name = NULL;
	}

	lmsg.msg_namelen = msg->msg_namelen;
	lmsg.msg_iov = msg->msg_iov;
	lmsg.msg_iovlen = msg->msg_iovlen;

	if (sizeof(unsigned long) == 4)
	{
		lmsg.msg_control = msg->msg_control;
		lmsg.msg_controllen = msg->msg_controllen;
	}
	else if (msg->msg_control != NULL && msg->msg_controllen > 0)
	{
		struct bsd_cmsghdr* bchdr;

		bchdr = (struct bsd_cmsghdr*) msg->msg_control;

		lmsg.msg_controllen = LINUX_CMSG_ALIGN(msg->msg_controllen + LINUX_BSD_CMSGHDR_SIZE_DIFFERENCE);

		lchdr = (struct linux_cmsghdr*)malloc(lmsg.msg_controllen);
		if (lchdr == NULL)
		{
			return -ENOMEM;
		}

		lmsg.msg_control = lchdr;

		lchdr->cmsg_len = bchdr->cmsg_len + LINUX_BSD_CMSGHDR_SIZE_DIFFERENCE;
		lchdr->cmsg_level = socket_level_bsd_to_linux(bchdr->cmsg_level);
		lchdr->cmsg_type = cmsg_type_bsd_to_linux(bchdr->cmsg_level, bchdr->cmsg_type);

		memcpy(lchdr->cmsg_data, bchdr->cmsg_data,
				bchdr->cmsg_len - sizeof(struct bsd_cmsghdr));
	}
	else
	{
		lmsg.msg_control = NULL;
		lmsg.msg_controllen = 0;
	}

	lmsg.msg_flags = 0; // ignored

	// x86Sim: willi/darling-xnu#8: Linux never raises SIGPIPE; XNU's is raised below unless SO_NOSIGPIPE/MSG_NOSIGNAL
	linux_flags = msgflags_bsd_to_linux(flags) | LINUX_MSG_NOSIGNAL;
	// a local datagram send never blocks, as on XNU
	bool local_datagram = socket_is_local_datagram(socket);
	if (local_datagram)
		linux_flags |= LINUX_MSG_DONTWAIT;

#ifdef __NR_socketcall
	ret = LINUX_SOCKETCALL_C(cancelable, LINUX_SYS_SENDMSG, socket, &lmsg, linux_flags);
#else
	ret = LINUX_SYSCALL_C(cancelable, __NR_sendmsg, socket, &lmsg, linux_flags);
#endif

	if (ret < 0) {
		ret = errno_linux_to_bsd(ret);
		if (local_datagram && ret == -EAGAIN)
			ret = -ENOBUFS;
		// XNU's error, and its SIGPIPE: Linux raised none (socktables.h)
		ret = socket_send_failed(socket, ret, flags & BSD_MSG_NOSIGNAL, 0);
	}

	// (the first part has carried the control data)
	if (ret > 0)
		ret = iovec_write_rest(socket, msg->msg_iov, msg->msg_iovlen, ret, flags, cancelable, interruptions);

	if (lchdr != NULL)
		free(lchdr);

	return ret;
}
