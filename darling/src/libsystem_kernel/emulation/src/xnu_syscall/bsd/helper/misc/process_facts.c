#include <darling/emulation/xnu_syscall/bsd/helper/misc/process_facts.h>

#include <stddef.h>
#include <string.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/linux_abi.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darlingserver/process-facts.h>
#include <darlingserver/rpc.h>

#if defined(VARIANT_DYLD) || defined(LINUX_ABI_GUEST_BIG_ENDIAN)

// dyld asks once or not at all, and the table is in the server's byte order
static bool read_facts(int pid, bool with_path, dserver_process_facts_t* facts)
{
	return false;
}

#else

#define FACTS_PROT_READ  1
#define FACTS_MAP_SHARED 1

// The table is the same for every process of the server: a forked child keeps its parent's mapping.
static const dserver_process_facts_t* facts_table(void)
{
	static const dserver_process_facts_t* table;
	static int attached;
	int fd = -1;

	const dserver_process_facts_t* known = __atomic_load_n(&table, __ATOMIC_ACQUIRE);
	// tried once: whoever comes meanwhile, or after a failure, asks the server
	if (known != NULL || __atomic_exchange_n(&attached, 1, __ATOMIC_RELAXED) || dserver_rpc_process_facts_attach(&fd) != 0)
		return known;

#ifdef __NR_mmap2
	const long map = LINUX_SYSCALL(__NR_mmap2, NULL, DSERVER_PROCESS_FACTS_SIZE, FACTS_PROT_READ, FACTS_MAP_SHARED, fd, 0);
#else
	const long map = LINUX_SYSCALL(__NR_mmap, NULL, DSERVER_PROCESS_FACTS_SIZE, FACTS_PROT_READ, FACTS_MAP_SHARED, fd, 0);
#endif
	LINUX_SYSCALL(__NR_close, fd);
	if (map < 0 && map > -4096)
		return NULL;
	known = (const dserver_process_facts_t*)map;
	__atomic_store_n(&table, known, __ATOMIC_RELEASE);
	return known;
}

static bool read_facts(int pid, bool with_path, dserver_process_facts_t* facts)
{
	const dserver_process_facts_t* table = facts_table();
	// a process its parent has waited for is gone, even if darlingserver has yet to notice
	return table != NULL && dserver_process_facts_read(table, pid, with_path, facts) &&
		LINUX_SYSCALL(__NR_kill, pid, 0) != -LINUX_ESRCH;
}

#endif

int executable_path(int pid, char* path, unsigned long size)
{
	dserver_process_facts_t facts;
	uint64_t length = 0;

	if (read_facts(pid, true, &facts) && facts.path_size <= size) {
		memcpy(path, facts.path, facts.path_size);
		return 0;
	}
	int rv = dserver_rpc_get_executable_path(pid, path, size, &length);
	if (rv == 0)
		path[size - 1] = '\0';
	return rv;
}

int process_uidgid(int pid, int32_t* uid, int32_t* gid)
{
	dserver_process_facts_t facts;

	if (!read_facts(pid, false, &facts))
		return dserver_rpc_process_uidgid(pid, uid, gid);
	*uid = facts.uid;
	*gid = facts.gid;
	return 0;
}

int process_is_64_bit(int pid, bool* is_64_bit)
{
	dserver_process_facts_t facts;

	if (!read_facts(pid, false, &facts))
		return dserver_rpc_task_is_64_bit(pid, is_64_bit);
	*is_64_bit = facts.is_64_bit;
	return 0;
}

bool process_darling_flags(int pid, uint32_t* flags)
{
	dserver_process_facts_t facts;

	if (!read_facts(pid, false, &facts))
		return false;
	*flags = facts.darling_flags;
	return true;
}
