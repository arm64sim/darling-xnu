#include <darling/emulation/xnu_syscall/bsd/impl/mman/madvise.h>

#include <sys/errno.h>
#include <sys/mman.h>
#include <mach/vm_page_size.h>

#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#define MADV_FREE 5
#define MADV_FREE_REUSABLE 7
#define MADV_FREE_REUSE 8
#define MADV_ZERO 11

// Linux's page: 4K on x86_64; arm64sim: on arm64 the commpage's (mldr takes it from Linux, 16K on Asahi)
#if defined(__aarch64__) || defined(__arm64__)
#define LINUX_PAGE_SIZE (vm_page_size ? (unsigned long) vm_page_size : 4096UL)
#else
#define LINUX_PAGE_SIZE 4096UL
#endif
#define LINUX_MADV_COLD 20

long sys_madvise(void* addr, unsigned long len, int advice)
{
	int ret;

	// XNU's MADV_ZERO (macOS 15 / iOS 18) zero-fills the range, or fails with ENOTSUP where it can't, and callers
	// (libpas' zero fill, libmalloc) then zero it themselves. Returning 0 below without zeroing left stale data in
	// memory the caller treats as zeroed: WebCore's wrapper-map tables in Safari's WebContent came back with old
	// pointers (DOMWrapperWorld::clearWrappers wrote to 0x80000008). ENOTSUP is always correct.
	if (advice == MADV_ZERO)
		return -ENOTSUP;

	// arm64sim (as libarm64jit's h_madvise on x86-64): XNU's MADV_FREE (5) and MADV_FREE_REUSABLE (7) give the kernel
	// the pages of private anonymous memory (contents undefined until written again). libmalloc frees with them (tiny,
	// small and medium madvise_free, nano, xzone's batches, memory-pressure relief), as do libpas/bmalloc and JSC.
	// They were a no-op here, so no freed malloc page went back to the host: a process kept its heap's high water for
	// life. Linux's MADV_FREE is the probe (it takes only private anonymous memory; a range with a file, shared or
	// memfd mapping in it fails with EINVAL, and XNU's vm_map_reusable_pages skips those too), then MADV_DONTNEED so
	// the pages go at once (MADV_FREE alone waits for host pressure and stays in the PSS). Whole pages inside the
	// range only. MADV_FREE_REUSE (8) and MADV_CAN_REUSE (9) are accounting on XNU: 0. Only on arm64: on x86-64 the
	// simulator's calls never come here (libarm64jit answers them; X86SIM_A64_MADV_FREE=0 sends them here as a no-op).
#if defined(__aarch64__) || defined(__arm64__)
	if (advice == MADV_FREE || advice == MADV_FREE_REUSABLE) {
		unsigned long lo = ((unsigned long) addr + LINUX_PAGE_SIZE - 1) & ~(LINUX_PAGE_SIZE - 1);
		unsigned long hi = ((unsigned long) addr + len) & ~(LINUX_PAGE_SIZE - 1);
		if (len <= ~0UL - (unsigned long) addr && hi > lo &&
			LINUX_SYSCALL(__NR_madvise, lo, hi - lo, 8 /* Linux MADV_FREE */) == 0)
			LINUX_SYSCALL(__NR_madvise, lo, hi - lo, 4 /* Linux MADV_DONTNEED */);
		return 0;
	}
#endif

	if (advice == MADV_FREE_REUSABLE || advice == MADV_FREE_REUSE)
		advice = MADV_FREE;

	// advice < 0 are identical between OS X and Linux
	// advice >= 5 are specific to OS X/BSD
	// x86Sim (Align 1): as XNU's madvise (bsd/kern/kern_mman.c): MADV_PAGEOUT (10) is ENOTSUP on release kernels and
	// an advice it doesn't know is EINVAL; this returned 0 for every value >= 5 and passed negative ones to Linux.
	if (advice == 10 /* MADV_PAGEOUT */)
		return -ENOTSUP;
	if (advice < 0 || advice > 11)
		return -EINVAL;
	if (advice >= 5)
		return 0;

	// XNU's MADV_DONTNEED is a hint that keeps the data (VM_BEHAVIOR_DONTNEED deactivates the pages); Linux's
	// discards private pages, so anonymous memory reads back as zeroes. Linux's MADV_COLD is the hint XNU's is.
	int linux_advice = advice == MADV_DONTNEED ? LINUX_MADV_COLD : advice;

	// XNU advises the whole pages the range touches (mach_vm_behavior_set() truncates the start and rounds the end to
	// the page); Linux fails an address that isn't page-aligned with EINVAL. LaunchServices' prewarming
	// (madvise(MADV_WILLNEED) on a property list in its database) failed that way for every record it read.
	unsigned long start = (unsigned long) addr & ~(LINUX_PAGE_SIZE - 1);
	unsigned long off = (unsigned long) addr - start;
	if (len > 0) {
		// a range that wraps past the end of memory is invalid, as on Linux and XNU
		if (len > ~0UL - off)
			return -EINVAL;
		len += off;
	}

	ret = LINUX_SYSCALL(__NR_madvise, start, len, linux_advice);

	// a kernel before 5.4 has no MADV_COLD; the hint is only a hint
	if (ret == -LINUX_EINVAL && linux_advice == LINUX_MADV_COLD)
		ret = 0;
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
