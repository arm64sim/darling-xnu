#include <sys/errno.h>
#include <stddef.h>
#include <stdint.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/time/utimes.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/crtime.h> // x86Sim
#include <darling/emulation/xnu_syscall/bsd/helper/misc/bsdflags.h>

extern char *strcpy(char *dest, const char *src);
extern void *memcpy(void *dest, const void *src, __SIZE_TYPE__ n);
extern int do_linux_fchmodat(int fd, const char* path, int mode, int flag);

#define ATTR_BIT_MAP_COUNT 5

#define ATTR_CMN_CRTIME 0x200
#define ATTR_CMN_MODTIME 0x400
#define ATTR_CMN_CHGTIME 0x800
#define ATTR_CMN_ACCTIME 0x1000
#define ATTR_CMN_BKUPTIME 0x2000
#define ATTR_CMN_FNDRINFO 0x4000
#define ATTR_CMN_OWNERID 0x8000
#define ATTR_CMN_GRPID 0x10000
#define ATTR_CMN_ACCESSMASK 0x20000
#define ATTR_CMN_FLAGS 0x40000
#define ATTR_CMN_EXTENDED_SECURITY 0x400000
#define ATTR_CMN_UUID 0x800000
#define ATTR_CMN_GRPUUID 0x1000000
#define ATTR_CMN_DATA_PROTECT_FLAGS 0x40000000

// x86Sim: accept (and ignore, Linux cannot set them) creation and change times, which the
// code below already skips over. Foundation sets NSURLCreationDateKey on the new file when
// atomically replacing one; EINVAL made e.g. every lsd database save fail.
// x86Sim: also the Finder info (stored as the com.apple.FinderInfo xattr, as HFS+/APFS expose it; FSNode's
// setFinderInfo: failed with EINVAL, so PosterBoard could not create its poster "scratch" directories and drew no
// wallpaper), the BSD flags (kept as chflags(2) keeps them, see bsdflags.h), and backup time, owner/group and data
// protection class (accepted, ignored)
// x86Sim: and the ACL and owner/group UUIDs (accepted, ignored: Linux files here have no ACLs). installd's
// -[MIFileManager _bulkSetPropertiesForPath:...removeACL:] sets an empty ACL on every staged file; EINVAL failed
// every app install (x86sim install).
#define COMMON_SUPPORTED (ATTR_CMN_EXTENDED_SECURITY|ATTR_CMN_UUID|ATTR_CMN_GRPUUID|ATTR_CMN_CRTIME|ATTR_CMN_MODTIME|ATTR_CMN_CHGTIME|ATTR_CMN_ACCTIME|ATTR_CMN_BKUPTIME|ATTR_CMN_FNDRINFO|ATTR_CMN_OWNERID|ATTR_CMN_GRPID|ATTR_CMN_ACCESSMASK|ATTR_CMN_FLAGS|ATTR_CMN_DATA_PROTECT_FLAGS)
#define VOLUME_SUPPORTED 0
#define DIR_SUPPORTED 0
#define FILE_SUPPORTED 0
#define FORK_SUPPORTED 0

#define FSOPT_NOFOLLOW 1

#define LINUX_UTIME_OMIT	((1l << 30) - 2l)

// the values in the caller's buffer, in its own layout
struct timespec
{
	long tv_sec;
	long tv_nsec;
};

// struct kauth_filesec of the ATTR_CMN_EXTENDED_SECURITY value: a magic number, the GUIDs of the owner and the group
// (null: not set), and the ACL: the number of entries (KAUTH_FILESEC_NOACL: none) and flags, then the entries
// of 24 bytes each (a GUID, flags and rights).
#define KAUTH_FILESEC_MAGIC 0x012CC16DU
#define KAUTH_FILESEC_NOACL 0xffffffffU
#define KAUTH_FILESEC_HEADER_SIZE 44
#define KAUTH_ACE_SIZE 24

static int setattrlist_guid_is_null(const unsigned char* guid)
{
	for (int i = 0; i < 16; i++)
		if (guid[i])
			return 0;
	return 1;
}

// Checks an ATTR_CMN_EXTENDED_SECURITY, ATTR_CMN_UUID or ATTR_CMN_GRPUUID value that is still to be set. macOS 26.7.3
// accepts a filesec without an ACL (KAUTH_FILESEC_NOACL or no entries), with entries, and null GUIDs; it refuses with
// EINVAL a wrong magic number, an empty or too short reference, a reference that does not lie in the buffer, and more
// entries than the data holds, and a GUID that is not null with EPERM (not as root). A file here has no ACL and no
// GUIDs, which is what an empty ACL or a null GUID asks for, so those are accepted. ACL entries cannot be kept:
// ENOTSUP (macOS applies them).
static int setattrlist_check_security(const char* value, int is_reference, const char* buffer, __SIZE_TYPE__ bufferSize)
{
	if (!is_reference)
		return setattrlist_guid_is_null((const unsigned char*) value) ? 0 : -EPERM;

	int32_t offset;
	uint32_t length;
	memcpy(&offset, value, 4);
	memcpy(&length, value + 4, 4);
	if (length < KAUTH_FILESEC_HEADER_SIZE)
		return -EINVAL;
	// the reference's offset is from the reference itself
	long start = (value - buffer) + (long) offset;
	if (start < 0 || (unsigned long) start > bufferSize || length > bufferSize - (unsigned long) start)
		return -EINVAL;

	const unsigned char* filesec = (const unsigned char*) buffer + start;
	uint32_t magic, entries;
	memcpy(&magic, filesec, 4);
	memcpy(&entries, filesec + 36, 4);
	if (magic != KAUTH_FILESEC_MAGIC)
		return -EINVAL;
	if (entries != KAUTH_FILESEC_NOACL && entries > (length - KAUTH_FILESEC_HEADER_SIZE) / KAUTH_ACE_SIZE)
		return -EINVAL;
	if ((entries != KAUTH_FILESEC_NOACL && entries != 0) || !setattrlist_guid_is_null(filesec + 4) ||
		!setattrlist_guid_is_null(filesec + 20))
		return -ENOTSUP;
	return 0;
}

long
FUNC_NAME(int fd,

#if HAS_PATH
const char* path,
#endif

struct xnu_attrlist* alist, void *attributeBuffer, __SIZE_TYPE__ bufferSize, unsigned long options)
{
	int rv;
	char* next;
	int linux_at_flag = 0;

	if (options & FSOPT_NOFOLLOW)
		linux_at_flag |= LINUX_AT_SYMLINK_NOFOLLOW;

	if (!alist)
		return -EFAULT;

#if HAS_PATH
	if (!path)
		return -EFAULT;

	struct vchroot_expand_args vc;
	vc.flags = (options & FSOPT_NOFOLLOW) ? 0 : VCHROOT_FOLLOW;
	vc.dfd = atfd(fd);

	strcpy(vc.path, path);
	rv = vchroot_expand(&vc);
	
	if (rv < 0)
		return errno_linux_to_bsd(rv);
#endif

	if (alist->bitmapcount < ATTR_BIT_MAP_COUNT)
		return -EINVAL;

	if ((alist->commonattr & COMMON_SUPPORTED) != alist->commonattr)
		return -EINVAL;
	if ((alist->volattr & VOLUME_SUPPORTED) != alist->volattr)
		return -EINVAL;
	if ((alist->dirattr & DIR_SUPPORTED) != alist->dirattr)
		return -EINVAL;
	if ((alist->fileattr & FILE_SUPPORTED) != alist->fileattr)
		return -EINVAL;
	if ((alist->forkattr & FORK_SUPPORTED) != alist->forkattr)
		return -EINVAL;

	next = (char*) attributeBuffer;

	// Look at everything that will not be applied before changing anything. The attributes follow each other in the
	// order of their bits: the ACL and GUIDs come after every other common attribute set here. (x86Sim: all of those
	// are skipped, not only the applied ones: installd's -[MIFileManager _bulkSetPropertiesForPath:...] also sets
	// other attributes with its empty ACL, the ACL was read from the wrong place, its magic did not match, and every
	// app install failed in staging with EINVAL.)
	{
		const char* value = next;
		static const struct { unsigned int bit; unsigned int size; } before[] = {
			{ ATTR_CMN_CRTIME, sizeof(struct timespec) }, { ATTR_CMN_MODTIME, sizeof(struct timespec) },
			{ ATTR_CMN_CHGTIME, sizeof(struct timespec) }, { ATTR_CMN_ACCTIME, sizeof(struct timespec) },
			{ ATTR_CMN_BKUPTIME, sizeof(struct timespec) }, { ATTR_CMN_FNDRINFO, 32 }, { ATTR_CMN_OWNERID, 4 },
			{ ATTR_CMN_GRPID, 4 }, { ATTR_CMN_ACCESSMASK, 4 }, { ATTR_CMN_FLAGS, 4 },
		};
		for (unsigned int i = 0; i < sizeof(before) / sizeof(before[0]); i++)
			if (alist->commonattr & before[i].bit)
				value += before[i].size;
		__SIZE_TYPE__ size = bufferSize;
		if (alist->commonattr && !attributeBuffer)
			return -EFAULT;
		if ((__SIZE_TYPE__)(value - next) > size)
			return -EINVAL;
		if (alist->commonattr & ATTR_CMN_EXTENDED_SECURITY)
		{
			if ((__SIZE_TYPE__)(value - next) + 8 > size)
				return -EINVAL;
			rv = setattrlist_check_security(value, 1, next, size);
			if (rv < 0)
				return rv;
			value += 8;
		}
		if (alist->commonattr & ATTR_CMN_UUID)
		{
			if ((__SIZE_TYPE__)(value - next) + 16 > size)
				return -EINVAL;
			rv = setattrlist_check_security(value, 0, next, size);
			if (rv < 0)
				return rv;
			value += 16;
		}
		if (alist->commonattr & ATTR_CMN_GRPUUID)
		{
			if ((__SIZE_TYPE__)(value - next) + 16 > size)
				return -EINVAL;
			rv = setattrlist_check_security(value, 0, next, size);
			if (rv < 0)
				return rv;
			value += 16;
		}
		if ((alist->commonattr & ATTR_CMN_DATA_PROTECT_FLAGS) && (__SIZE_TYPE__)(value - next) + 4 > size)
			return -EINVAL;
	}

	if (alist->commonattr & ATTR_CMN_CRTIME)
	{
		// x86Sim: kept as APFS keeps it (helper/misc/crtime.h): it was dropped, and getattrlist read back a made-up
		// one. Where Linux takes no user xattr (a symlink), it is dropped as before.
		struct timespec* ts = (struct timespec*) next;
		struct x86sim_crtime ct = { ts->tv_sec, ts->tv_nsec };
#if HAS_PATH
		LINUX_SYSCALL((linux_at_flag & LINUX_AT_SYMLINK_NOFOLLOW) ? __NR_lsetxattr : __NR_setxattr, vc.path,
			X86SIM_CRTIME_XATTR, &ct, sizeof(ct), 0);
#else
		LINUX_SYSCALL(__NR_fsetxattr, fd, X86SIM_CRTIME_XATTR, &ct, sizeof(ct), 0);
#endif
		next += sizeof(struct timespec);
	}
    if (alist->commonattr & ATTR_CMN_MODTIME)
	{
		struct timespec* ts = (struct timespec*) next;
		struct linux_utimensat_timespec times[2] = {
			{ 0, LINUX_UTIME_OMIT },
			{ ts->tv_sec, ts->tv_nsec }
		};
#if HAS_PATH
		rv = LINUX_SYSCALL(__NR_utimensat, LINUX_AT_FDCWD, vc.path, times, linux_at_flag);
#else
		rv = LINUX_SYSCALL(__NR_utimensat, fd, 0, times, linux_at_flag);
#endif
		if (rv < 0)
			return errno_linux_to_bsd(rv);
		next += sizeof(struct timespec);
	}
	if (alist->commonattr & ATTR_CMN_CHGTIME)
	{
		struct timespec* ts = (struct timespec*) next;
		next += sizeof(struct timespec);
	}
	if (alist->commonattr & ATTR_CMN_ACCTIME)
	{
		struct timespec* ts = (struct timespec*) next;
		struct linux_utimensat_timespec times[2] = {
			{ ts->tv_sec, ts->tv_nsec },
			{ 0, LINUX_UTIME_OMIT }
		};
#if HAS_PATH
		rv = LINUX_SYSCALL(__NR_utimensat, LINUX_AT_FDCWD, vc.path, times, linux_at_flag);
#else
		rv = LINUX_SYSCALL(__NR_utimensat, fd, 0, times, linux_at_flag);
#endif
		if (rv < 0)
			return errno_linux_to_bsd(rv);
		next += sizeof(struct timespec);
	}
	if (alist->commonattr & ATTR_CMN_BKUPTIME)
		next += sizeof(struct timespec);
	if (alist->commonattr & ATTR_CMN_FNDRINFO)
	{
		const char* fi = next;
		int zero = 1;
		for (int i = 0; i < 32; i++)
			if (fi[i])
				zero = 0;
		// all zeroes: no Finder info (remove the attribute; a missing one is fine)
#if HAS_PATH
		if (zero)
			rv = LINUX_SYSCALL((options & FSOPT_NOFOLLOW) ? __NR_lremovexattr : __NR_removexattr, vc.path, "user.com.apple.FinderInfo");
		else
			rv = LINUX_SYSCALL((options & FSOPT_NOFOLLOW) ? __NR_lsetxattr : __NR_setxattr, vc.path, "user.com.apple.FinderInfo", fi, 32, 0);
#else
		if (zero)
			rv = LINUX_SYSCALL(__NR_fremovexattr, fd, "user.com.apple.FinderInfo");
		else
			rv = LINUX_SYSCALL(__NR_fsetxattr, fd, "user.com.apple.FinderInfo", fi, 32, 0);
#endif
		if (rv < 0 && !(zero && rv == -61 /* LINUX_ENODATA */) && rv != -95 /* LINUX_EOPNOTSUPP: fs without xattrs */)
			return errno_linux_to_bsd(rv);
		next += 32;
	}
	if (alist->commonattr & ATTR_CMN_OWNERID)
		next += 4;
	if (alist->commonattr & ATTR_CMN_GRPID)
		next += 4;
    if (alist->commonattr & ATTR_CMN_ACCESSMASK)
	{
		int perms = *((int*) next);
#if HAS_PATH
		rv = do_linux_fchmodat(LINUX_AT_FDCWD, vc.path, perms, linux_at_flag);
#else
		rv = LINUX_SYSCALL(__NR_fchmod, fd, perms);
#endif
		if (rv < 0)
			return errno_linux_to_bsd(rv);
		next += 4;
	}
	if (alist->commonattr & ATTR_CMN_FLAGS)
	{
		uint32_t flags;
		memcpy(&flags, next, 4);
#if HAS_PATH
		rv = darling_bsdflags_set(vc.path, flags);
#else
		char fdpath[32];
		rv = darling_bsdflags_set(darling_bsdflags_fd_path(fd, fdpath), flags);
#endif
		if (rv < 0)
			return errno_linux_to_bsd(rv);
		next += 4;
	}
	// ATTR_CMN_EXTENDED_SECURITY, ATTR_CMN_UUID, ATTR_CMN_GRPUUID, ATTR_CMN_DATA_PROTECT_FLAGS: ignored

	return 0;
}
