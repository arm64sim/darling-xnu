#ifndef LINUX_STATFS_H
#define LINUX_STATFS_H

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

// x86Sim: stat(2) of a Linux path into a struct linux_stat; Linux has no stat(2) on arm64, only fstatat
#ifdef __NR_stat
#define LINUX_STAT_PATH(path, st) LINUX_SYSCALL(__NR_stat, path, st)
#else
#define LINUX_STAT_PATH(path, st) LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, path, st, 0)
#endif

long sys_statfs(const char* path, struct bsd_statfs* buf);
long sys_statfs64(const char* path, struct bsd_statfs64* buf);

// x86Sim: mount lookup shared by statfs, fstatfs and getfsstat (see statfs.c)
// dev: st_dev of linux_path (0 = unknown). When the matched mount point has another st_dev (an unmounted
// btrfs subvolume), f_mntonname is the subvolume root instead (statfs_subvol_root).
void statfs_fill_mount_info(const char* linux_path, unsigned long long dev, struct bsd_statfs64* buf);
int statfs_subvol_root(const char* linux_path, unsigned long long dev, char* out, unsigned long outsize);
// Subvolume roots getfsstat lists after /proc/self/mounts: index i (0-based) into out (Linux path).
int statfs_extra_root(int i, char* out, unsigned long outsize, unsigned long long* dev);
void statfs_unescape_mount_path(char* s);
void statfs_short_mntfrom(char* name, __SIZE_TYPE__ size); // x86Sim
void statfs_mac_fstypename(char* name, __SIZE_TYPE__ size); // x86Sim
void statfs_mount_path_to_darling(const char* linux_path, char* out, unsigned long outsize);
// x86Sim: MNT_ROOTFS for a path on the guest's root volume; to an arm64 iOS-simulator process also MNT_RDONLY unless
// it is on macOS's data volume (after statfs_fill_mount_info / the f_mntonname in the prefix view)
void statfs_root_volume_flags(const char* linux_path, const char* asked, struct bsd_statfs64* buf);

#endif // LINUX_STATFS_H
