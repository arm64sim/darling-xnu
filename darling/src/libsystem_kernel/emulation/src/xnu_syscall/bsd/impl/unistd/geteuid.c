#include <darling/emulation/xnu_syscall/bsd/impl/unistd/geteuid.h>

#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>

#include <darlingserver/rpc.h>

#if (defined(__aarch64__) || defined(__arm64__)) && !defined(VARIANT_DYLD)
#include <stdbool.h>
#include <stdint.h>
#include <mach-o/loader.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/shared_region_check_np.h>

// arm64sim: geteuid() as libAccessibility sees it: the Mac user (501), not root, as libarm64jit's h_geteuid answers on
// x86-64. A simulator process runs as the Mac user, but Darling answers 0 for every process (its task's audit token).
// iOS 27's libAccessibility reads its preferences directly unless the caller is root; then it asks the AX server in
// backboardd over IPC with a 1 s timeout. backboardd is "root" too, so it blocked on its own server, and every app's
// AX preference read (a dozen at Settings' launch: button shapes, reduce motion, ...) waited out the timeout. Only
// calls made from libAccessibility's code: launchd_sim's domain is uid 0, and a non-root launchd refused to bootstrap
// any job. And fileproviderd, which denies all IPCs when geteuid() == 0 ("Running as euid 0. We will keep running, but
// deny all IPCs."): PHPicker item transfers and FileProvider domains failed.
// X86SIM_A64_AX_EUID overrides the 501, as on x86-64 (0: Darling's answer everywhere, as before).

extern bool darling_x86sim_arm64;
extern bool sigexc_proc_entry(const char* name, const char* prefix, char* out, size_t outlen); // sigexc.c
extern const struct mach_header_64 __dso_handle;

static uint64_t self_lo, self_hi; // this library's __TEXT
static uint64_t ax_lo, ax_hi;     // libAccessibility's __TEXT in the runtime's cache; ax_hi 1: not found there
static int nonroot_process = -1;  // fileproviderd
static int64_t ax_euid = -1;      // X86SIM_A64_AX_EUID, default 501

static uint32_t sim_user_euid_value(void)
{
	if (ax_euid < 0) {
		char v[16];
		int64_t n = 501;
		if (sigexc_proc_entry("environ", "X86SIM_A64_AX_EUID=", v, sizeof(v))) {
			n = 0;
			for (const char* p = v; *p >= '0' && *p <= '9'; p++)
				n = n * 10 + (*p - '0');
		}
		ax_euid = n;
	}
	return (uint32_t) ax_euid;
}

// an image's __TEXT, which starts at its header
static bool text_range(const struct mach_header_64* mh, uint64_t* lo, uint64_t* hi)
{
	if (mh->magic != MH_MAGIC_64)
		return false;
	const struct load_command* lc = (const struct load_command*) (mh + 1);
	for (uint32_t i = 0; i < mh->ncmds; i++) {
		if (lc->cmd == LC_SEGMENT_64) {
			const struct segment_command_64* seg = (const struct segment_command_64*) lc;
			if (__builtin_memcmp(seg->segname, "__TEXT", 7) == 0) {
				*lo = (uint64_t) mh;
				*hi = (uint64_t) mh + seg->vmsize;
				return true;
			}
		}
		lc = (const struct load_command*) ((const char*) lc + lc->cmdsize);
	}
	return false;
}

// libAccessibility's image in the runtime's dyld cache (mapped as it was built: the header's first mapping says where)
static void find_libaccessibility(uint64_t base)
{
	static const char path[] = "/usr/lib/libAccessibility.dylib";
	const char* h = (const char*) base;
	const uint32_t mapping_offset = *(const uint32_t*) (h + 0x10);
	const uint64_t slide = base - *(const uint64_t*) (h + mapping_offset);
	uint32_t images = *(const uint32_t*) (h + 0x18), count = *(const uint32_t*) (h + 0x1c);
	if (images == 0) { // imagesOffset / imagesCount of newer caches (iOS 15 on)
		images = *(const uint32_t*) (h + 0x1c0);
		count = *(const uint32_t*) (h + 0x1c4);
	}
	uint64_t lo = 0, hi = 1;
	for (uint32_t i = 0; i < count; i++) {
		const char* info = h + images + 32ul * i; // dyld_cache_image_info: address, modTime, inode, pathFileOffset
		if (__builtin_memcmp(h + *(const uint32_t*) (info + 24), path, sizeof(path)) == 0) {
			if (!text_range((const struct mach_header_64*) (*(const uint64_t*) info + slide), &lo, &hi))
				lo = 0, hi = 1;
			break;
		}
	}
	__atomic_store_n(&ax_lo, lo, __ATOMIC_RELAXED);
	__atomic_store_n(&ax_hi, hi, __ATOMIC_RELEASE);
}

// the address geteuid() returns to in its caller: the first return address up the frame chain outside this library
// (the syscall stub keeps its caller's in the frame record it pushes before __darling_bsd_syscall)
static uint64_t direct_caller(void)
{
	if (self_hi == 0 && !text_range(&__dso_handle, &self_lo, &self_hi))
		return 0;
	const uint64_t* fp = (const uint64_t*) __builtin_frame_address(0);
	for (int i = 0; i < 12 && fp != NULL && ((uint64_t) fp & 15) == 0; i++) {
		const uint64_t ret = fp[1] & 0x0000ffffffffffffull;
		if (ret < self_lo || ret >= self_hi)
			return ret;
		const uint64_t* next = (const uint64_t*) fp[0];
		if (next <= fp)
			break;
		fp = next;
	}
	return 0;
}

static bool sim_user_euid(void)
{
	if (nonroot_process < 0) {
		char comm[32] = { 0 };
		long fd = LINUX_SYSCALL(__NR_openat, -100 /* AT_FDCWD */, "/proc/self/comm", 02000000 /* O_RDONLY|O_CLOEXEC */, 0);
		if (fd >= 0) {
			LINUX_SYSCALL(__NR_read, fd, comm, sizeof(comm) - 1);
			LINUX_SYSCALL(__NR_close, fd);
		}
		nonroot_process = __builtin_memcmp(comm, "fileproviderd\n", 15) == 0;
	}
	if (nonroot_process)
		return true;
	const uint64_t ret = direct_caller();
	if (ret == 0)
		return false;
	if (__atomic_load_n(&ax_hi, __ATOMIC_ACQUIRE) == 0) {
		const uint64_t base = darling_sim_cache_base();
		if (base == 0)
			return false; // no cache mapped yet: libAccessibility can't be calling
		find_libaccessibility(base);
	}
	return ret >= __atomic_load_n(&ax_lo, __ATOMIC_RELAXED) && ret < __atomic_load_n(&ax_hi, __ATOMIC_RELAXED);
}
#endif

long sys_geteuid(void)
{
	int32_t uid;
	__getuidgid(&uid, NULL);
#if (defined(__aarch64__) || defined(__arm64__)) && !defined(VARIANT_DYLD)
	if (uid == 0 && darling_x86sim_arm64 && sim_user_euid_value() != 0 && sim_user_euid())
		return sim_user_euid_value();
#endif
	// uid_t/gid_t are unsigned: return the value zero-extended, so that
	// ids such as -2 (nobody) are not taken for -errno.
	return (uint32_t) uid;
}
