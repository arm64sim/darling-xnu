#include <darling/emulation/xnu_syscall/bsd/impl/misc/x86sim_memfd.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darlingserver/rpc.h>

// x86Sim: Darling-private syscall 599 (unused by XNU): a Linux fd for the memfd behind
// [address, address + size) of this process (darlingserver makes the range a shared memfd mapping first if
// it isn't one). The fd can be passed to native Linux processes with SCM_RIGHTS: spike3/metal's metalhostd
// hands MTLBuffer pages to mtlvk this way. Returns the fd; *out_offset is address's byte offset in the memfd,
// *out_shared 0 if the fd is only a snapshot of the range (a file mapping).
long sys_x86sim_memfd_for_region(uint64_t address, uint64_t size, uint64_t* out_offset, uint32_t* out_shared)
{
	int fd = -1;
	uint64_t offset = 0;
	uint32_t shared = 0;
	int ret = dserver_rpc_x86sim_memfd_for_region(address, size, &fd, &offset, &shared);

	if (ret < 0)
		return errno_linux_to_bsd(ret);
	if (out_offset)
		*out_offset = offset;
	if (out_shared)
		*out_shared = shared;
	return fd;
}
