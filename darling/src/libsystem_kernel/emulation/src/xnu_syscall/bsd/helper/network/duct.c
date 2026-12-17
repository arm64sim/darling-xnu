#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>

#include <sys/socket.h>

#include <darling/emulation/conversion/network/duct.h>
#include <darling/emulation/conversion/network/getsockopt.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

#include <stddef.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/common_at.h>

static int linux_socket_option(int fd, int option)
{
	int value;
	unsigned int size = sizeof(value);
#ifdef __NR_socketcall
	long result = LINUX_SOCKETCALL(LINUX_SYS_GETSOCKOPT, fd, LINUX_SOL_SOCKET, option, (long)&value, (long)&size, 0);
#else
	long result = LINUX_SYSCALL(__NR_getsockopt, fd, LINUX_SOL_SOCKET, option, &value, &size);
#endif
	return result == 0 && size == sizeof(value) ? value : -1;
}

bool socket_is_local_datagram(int fd)
{
	return linux_socket_option(fd, LINUX_SO_TYPE) == LINUX_SOCK_DGRAM &&
		linux_socket_option(fd, LINUX_SO_DOMAIN) == LINUX_PF_LOCAL;
}

unsigned long sockaddr_fixup_size_from_bsd(const void* bsd_sockaddr, int bsd_sockaddr_len) {
	unsigned long size = bsd_sockaddr_len;

	/* A PF_LOCAL sockaddr is rewritten in place, so the buffer has to hold the
	 * host's struct sockaddr_un on top of whatever the guest passed, and
	 * sockaddr_fixup_from_bsd() copies all bsd_sockaddr_len bytes into it. The
	 * callers accept a socklen of up to 512, so without this floor a guest
	 * asking for a long AF_LOCAL address would write past the allocation. */
	if (((const struct sockaddr_fixup*) bsd_sockaddr)->bsd_family == PF_LOCAL && size < sizeof(struct sockaddr_fixup))
		size = sizeof(struct sockaddr_fixup);

	return size;
}

/* Copies a path out of a fixed-up sockaddr into a NUL-terminated buffer, reading
 * no further than the address actually covers. The guest need not NUL-terminate
 * sun_path within socklen (Darwin's SUN_LEN is offsetof(sun_path) + strlen,
 * with no terminator) and the tail of the buffer past that is uninitialised
 * stack, so a plain strcpy() both overruns the source and turns a short address
 * into a garbage path. */
static void copy_path(char* dest, __SIZE_TYPE__ dest_size, const struct sockaddr_fixup* in, int in_len) {
	const int path_off = (int) offsetof(struct sockaddr_fixup, sun_path);
	__SIZE_TYPE__ max;

	if (in_len <= path_off) {
		/* An address that does not even reach the path carries no path. */
		dest[0] = '\0';
		return;
	}

	/* Never read past sun_path itself, whatever the destination allows. */
	max = sizeof(in->sun_path);
	if (max > dest_size - 1)
		max = dest_size - 1;
	if (in_len < (int) sizeof(*in) && (in_len - path_off) < (int) max)
		max = in_len - path_off;

	strncpy(dest, in->sun_path, max);
	dest[max] = '\0';
}

int sockaddr_fixup_from_bsd(struct sockaddr_fixup* out, const void* bsd_sockaddr, int bsd_sockaddr_len) {
	return sockaddr_fixup_from_bsd_fd(out, bsd_sockaddr, bsd_sockaddr_len, NULL);
}

/* x86Sim: a path that fits Darwin's 104-byte sun_path can be longer than Linux's 108 once vchroot_expand() puts the
 * prefix in front of it (launchd_sim's SecureSocketWithKey sockets: /private/var/tmp/com.apple.launchd.<rand>/
 * com.apple.testmanagerd.unix-domain.socket). It was cut to fit, so bind() made a socket at another path, launchd_sim's
 * next step on the real path failed ("error = 1", never listened) and every connect() to it was refused. Such a path
 * goes through a short alias of its directory instead: /tmp/.x86sim-afu/<hash of the directory>, a symlink to it,
 * made once (the kernel resolves the alias to the same socket; the hash is of the whole host path, so phones and users
 * have their own). The alias is a path that stays valid, so the
 * address the kernel keeps for the socket (getsockname, accept, getpeername, recvfrom) means the same socket: the
 * way back, sockaddr_fixup_from_linux(), turns it into the program's own path again. (An O_PATH descriptor's
 * /proc/self/fd/<n>/<name> did the same for bind and connect, but the kept address then named a closed descriptor.)
 * *dirfd: always -1 (kept for the callers). */
#define AFU_BASE "/tmp/.x86sim-afu"
static int afu_base(char* out, int size) {
	return __simple_snprintf(out, size, "%s", AFU_BASE);
}
// the alias of a host directory: <base>/<16 hex digits of its FNV-1a hash>, made (a symlink) if missing; 0 or -1
static int afu_alias(const char* dir, char* out, int size) {
	unsigned long long h = 1469598103934665603ULL;
	char base[64], link[1024];
	for (const char* c = dir; *c; c++)
		h = (h ^ (unsigned char) *c) * 1099511628211ULL;
	afu_base(base, sizeof(base));
	if (LINUX_SYSCALL(__NR_mkdirat, LINUX_AT_FDCWD, base, 01777) == 0)
		LINUX_SYSCALL(__NR_fchmodat, LINUX_AT_FDCWD, base, 01777);   // (as /tmp: every user's aliases, each its own)
	// (__simple_snprintf has no %llx nor field widths: two halves)
	__simple_snprintf(out, size, "%s/%x-%x", base, (unsigned) (h >> 32), (unsigned) h);
	int n = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, out, link, sizeof(link) - 1);
	if (n > 0) {
		link[n] = '\0';
		return strcmp(link, dir) == 0 ? 0 : -1;   // (another directory with the same hash: not this one's)
	}
	if (LINUX_SYSCALL(__NR_symlinkat, dir, LINUX_AT_FDCWD, out) == 0)
		return 0;
	n = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, out, link, sizeof(link) - 1);   // (made meanwhile by another process)
	if (n > 0) {
		link[n] = '\0';
		return strcmp(link, dir) == 0 ? 0 : -1;
	}
	return -1;
}
// an alias path back to the directory's own (in place): 1 if it was one
static int afu_resolve(char* path, int size) {
	char base[64], alias[128], link[1024];
	int bl = afu_base(base, sizeof(base));
	if (strncmp(path, base, bl) != 0 || path[bl] != '/')
		return 0;
	const char* name = path + bl + 1;
	while (*name && *name != '/')
		name++;
	if (*name != '/' || name - path >= (int) sizeof(alias))
		return 0;
	memcpy(alias, path, name - path);
	alias[name - path] = '\0';
	int n = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, alias, link, sizeof(link) - 1);
	if (n <= 0)
		return 0;
	link[n] = '\0';
	char full[1024];
	__simple_snprintf(full, sizeof(full), "%s%s", link, name);
	__simple_snprintf(path, size, "%s", full);
	return 1;
}

int sockaddr_fixup_from_bsd_fd(struct sockaddr_fixup* out, const void* bsd_sockaddr, int bsd_sockaddr_len, int* dirfd) {
	int ret = bsd_sockaddr_len;

	if (dirfd)
		*dirfd = -1;

	memcpy(out, bsd_sockaddr, bsd_sockaddr_len);

	// the Linux family is an integer the kernel reads in its byte order
	out->linux_family = linux_le16(sfamily_bsd_to_linux(out->bsd_family));

	// the scope of an IPv6 address (at offset 24 in both layouts) is an integer in the host's byte order
	if (out->bsd_family == 30 /* AF_INET6 */ && bsd_sockaddr_len >= 28)
		linux_le32_array((unsigned char*) out + 24, 1);

	if (linux_le16(out->linux_family) == LINUX_PF_LOCAL) {
		struct vchroot_expand_args vc;
		vc.flags = VCHROOT_FOLLOW;
		vc.dfd = get_perthread_wd();

		copy_path(vc.path, sizeof(vc.path), out, bsd_sockaddr_len);

		ret = vchroot_expand(&vc);
		if (ret < 0)
			return errno_linux_to_bsd(ret);

		if (dirfd && strlen(vc.path) >= sizeof(out->sun_path) && vc.path[0] == '/') {
			char* slash = vc.path + strlen(vc.path);
			while (slash > vc.path && *slash != '/')
				slash--;
			char alias[128];
			if (slash > vc.path && strlen(slash + 1) + 48 < sizeof(out->sun_path)) {
				int ok;
				*slash = '\0';
				ok = afu_alias(vc.path, alias, sizeof(alias));
				*slash = '/';
				if (ok == 0) {
					__simple_snprintf(out->sun_path, sizeof(out->sun_path), "%s/%s", alias, slash + 1);
					return (int) (offsetof(struct sockaddr_fixup, sun_path) + strlen(out->sun_path) + 1);
				}
			}
		}
		strncpy(out->sun_path, vc.path, sizeof(out->sun_path) - 1);
		out->sun_path[sizeof(out->sun_path) - 1] = '\0';
		/* + 1 for the NUL terminator: a sockaddr length is the offset of the
		 * path plus the path plus its terminator, and Linux's connect() reads
		 * exactly that many bytes, so omitting it truncates the path by one and
		 * the call fails on a socket that exists. The reverse direction,
		 * sockaddr_fixup_from_linux, has always had the + 1; this one did not. */
		ret = (int) (offsetof(struct sockaddr_fixup, sun_path) + strlen(out->sun_path) + 1);
	}

	return ret;
}

// x86Sim: converted in a local copy and written back bounded by cap, the size of the caller's buffer (the kernel's
// length can exceed it: the address was truncated). The in-place version wrote a whole sun_path (strncpy pads all 104
// bytes) into whatever buffer the caller had, and strcpy'd a path an unnamed socket (a socketpair end: length 2) never
// had: RealityKit's getsockname on a socketpair into a small sockaddr smashed its stack (__stack_chk_fail).
// Returns the BSD length written (as XNU: min(address length, cap)), or a BSD errno.
int sockaddr_fixup_from_linux(struct sockaddr_fixup* out, const void* linux_sockaddr, int linux_sockaddr_len, int cap) {
	struct {
		struct sockaddr_fixup sa;
		char extra[16];  // Linux's sun_path is 108 bytes, BSD's 104
	} tmp;
	int ret, n = linux_sockaddr_len;

	if (cap < 0) cap = 0;
	if (n > cap) n = cap;
	if (n > (int)sizeof(tmp)) n = sizeof(tmp);
	if (n < 0) n = 0;
	memset(&tmp, 0, sizeof(tmp));
	memcpy(&tmp, linux_sockaddr, n);
	ret = linux_sockaddr_len;

	tmp.sa.bsd_family = sfamily_linux_to_bsd(linux_le16(tmp.sa.linux_family));
	if (tmp.sa.bsd_family == 30 /* AF_INET6 */ && n >= 28)
		linux_le32_array((unsigned char*) &tmp + 24, 1);  // sin6_scope_id, the kernel's byte order

	if (tmp.sa.bsd_family == PF_LOCAL) {
		int plen = n - (int)(sizeof(tmp.sa) - sizeof(tmp.sa.sun_path));
		if (plen > 0 && tmp.sa.sun_path[0] != '\0') {
			struct vchroot_unexpand_args vc;
			if (plen >= (int)sizeof(vc.path)) plen = sizeof(vc.path) - 1;
			memcpy(vc.path, tmp.sa.sun_path, plen);
			vc.path[plen] = '\0';
			afu_resolve(vc.path, sizeof(vc.path));   // (a long path's alias: the path the program used)

			ret = vchroot_unexpand(&vc);
			if (ret < 0)
				return errno_linux_to_bsd(ret);

			memset(tmp.sa.sun_path, 0, sizeof(tmp.sa.sun_path));
			strncpy(tmp.sa.sun_path, vc.path, sizeof(tmp.sa.sun_path) - 1);
			ret = sizeof(tmp.sa) - sizeof(tmp.sa.sun_path) + strlen(tmp.sa.sun_path) + 1;
		} else if (plen > 0) {
			ret = linux_sockaddr_len;  // abstract name: kept as is
		} else {
			ret = sizeof(tmp.sa) - sizeof(tmp.sa.sun_path);  // unnamed
		}
	}

	if (ret > (int)sizeof(tmp.sa)) ret = sizeof(tmp.sa);
	tmp.sa.bsd_length = ret;
	if (ret > cap) ret = cap;
	memcpy(out, &tmp, ret);
	return ret;
}
