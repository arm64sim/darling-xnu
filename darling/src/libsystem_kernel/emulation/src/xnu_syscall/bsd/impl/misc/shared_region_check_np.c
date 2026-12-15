#include <darling/emulation/xnu_syscall/bsd/impl/misc/shared_region_check_np.h>

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#if (defined(__aarch64__) || defined(__arm64__)) && !defined(VARIANT_DYLD)
// arm64sim: shared_region_check_np(uint64_t *start) stores the address of the process's shared cache and returns 0
// (XNU vm_unix.c; EINVAL without a shared region, EFAULT for a bad pointer); a Unity player asks in its device checks,
// with a raw svc #0x80. A simulator process on a Mac gets the base of the cache the kernel mapped; here the only one
// is the runtime's, which dyld_sim maps itself (DYLD_SHARED_CACHE_DIR): its base, as libarm64jit answers on x86-64
// (handlers.cpp h_shared_region_check, from dyld_all_image_infos' sharedCacheBaseAddress). That is the lowest mapping
// of the cache's files, whose header starts with "dyld_v1". Before dyld_sim has mapped it (Darling's dyld asks first),
// and in Darling's own processes, there is none: EINVAL, as before.
extern bool darling_x86sim_arm64;

static uint64_t sim_cache_base;

static bool read_self(uint64_t at, void* to, unsigned long n)
{
	struct { void* base; unsigned long len; } local = { to, n }, remote = { (void*) at, n };
	return LINUX_SYSCALL(__NR_process_vm_readv, LINUX_SYSCALL0(__NR_getpid), &local, 1, &remote, 1, 0) == (long) n;
}

static uint64_t hex(const char** p)
{
	uint64_t v = 0;
	for (;; (*p)++) {
		const char c = **p;
		const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
		if (d < 0)
			return v;
		v = v << 4 | (uint64_t) d;
	}
}

static bool contains(const char* s, const char* end, const char* what)
{
	for (; s < end; s++) {
		const char* a = s;
		const char* w = what;
		while (*w && a < end && *a == *w)
			a++, w++;
		if (!*w)
			return true;
	}
	return false;
}

// a line of /proc/self/maps: "start-end perms offset dev inode   path"
static void maps_line(const char* s, const char* end, uint64_t* lowest)
{
	const char* p = s;
	const uint64_t start = hex(&p);
	int field = 0;
	while (p < end && field < 2) {  // to the offset
		if (*p++ == ' ')
			field++;
	}
	if (p < end && hex(&p) == 0 && start < *lowest && contains(p, end, "/dyld_sim_shared_cache_"))
		*lowest = start;
}

static uint64_t find_sim_cache_base(void)
{
	long fd = LINUX_SYSCALL(__NR_openat, -100 /* AT_FDCWD */, "/proc/self/maps", 02000000 /* O_RDONLY|O_CLOEXEC */, 0);
	if (fd < 0)
		return 0;
	char buf[4096];
	unsigned long have = 0;
	uint64_t lowest = UINT64_MAX;
	for (;;) {
		long n = LINUX_SYSCALL(__NR_read, fd, buf + have, sizeof(buf) - have);
		if (n <= 0)
			break;
		have += (unsigned long) n;
		unsigned long used = 0;
		for (unsigned long i = 0; i < have; i++) {
			if (buf[i] == '\n') {
				maps_line(buf + used, buf + i, &lowest);
				used = i + 1;
			}
		}
		if (used == 0 && have == sizeof(buf))
			used = have;  // a line longer than the buffer (a very long path): not one of the cache's
		for (unsigned long i = used; i < have; i++)
			buf[i - used] = buf[i];
		have -= used;
	}
	LINUX_SYSCALL(__NR_close, fd);
	char magic[7];
	return lowest != UINT64_MAX && read_self(lowest, magic, sizeof(magic))
		&& __builtin_memcmp(magic, "dyld_v1", sizeof(magic)) == 0 ? lowest : 0;
}

uint64_t darling_sim_cache_base(void)
{
	uint64_t base = __atomic_load_n(&sim_cache_base, __ATOMIC_RELAXED);
	if (base == 0 && darling_x86sim_arm64) {
		base = find_sim_cache_base();
		__atomic_store_n(&sim_cache_base, base, __ATOMIC_RELAXED);
	}
	return base;
}
#endif

long sys_shared_region_check_np(void* addr)
{
#if (defined(__aarch64__) || defined(__arm64__)) && !defined(VARIANT_DYLD)
	if (darling_x86sim_arm64) {
		uint64_t base = darling_sim_cache_base();
		if (base != 0) {
			struct { void* base; unsigned long len; } local = { &base, sizeof(base) }, remote = { addr, sizeof(base) };
			if (LINUX_SYSCALL(__NR_process_vm_writev, LINUX_SYSCALL0(__NR_getpid), &local, 1, &remote, 1, 0)
					!= (long) sizeof(base))
				return -EFAULT;
			return 0;
		}
	}
#endif
	return -EINVAL; // means: no shared region
}
