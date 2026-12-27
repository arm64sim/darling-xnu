// x86Sim (RAM 2): jetsam bands and dirty tracking, recorded for the Linux-side jetsam (cli/libexec/jetsam.py).
//
// A device's memorystatus keeps each process in a priority band: launchd puts a daemon's band in its spawn attributes
// (posix_spawnattr_setjetsam_ext), RunningBoard moves apps and extensions between bands as they go foreground,
// background or suspended (memorystatus_control MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES), and a daemon that launchd
// lets exit when clean (EnablePressuredExit) is dirty-tracked (proc_track_dirty / proc_set_dirty, PROC_INFO_CALL_DIRTYCONTROL):
// while it is clean with PROC_DIRTY_ALLOWS_IDLE_EXIT the kernel holds it in the idle band, and jetsam kills the idle
// band first when memory runs short. All of this returned 0 and did nothing here, so nothing was ever reclaimed: an
// app in the background that RunningBoard never suspended (Maps) and every daemon a boot's launch events started
// (Siri's, Wallet's, ~1 GB) stayed resident.
//
// Recorded per process as /private/var/run/x86sim-jetsam/<pid>, one line padded with spaces to JS_LEN bytes, written in
// place (never truncated):
//     <priority> <dirty flags> <user_data> <darwin bg> <darwin role>
// Issue #52: a busy daemon flips its dirty bit at every XPC transaction edge, ~40 times a second, and each flip was an
// open + read + close and an open(O_TRUNC) + write + close of this file (each open with Darling's path handling).
// A process now keeps its own record mapped (MAP_SHARED): reading and changing it are memory accesses; other processes
// (RunningBoard's band and priority changes) still write the file, which the mapping shows. mtime is the file's
// creation (or another process's write): jetsam.py only uses it to tell a pid's record from an earlier process's.
// priority -1 = never set; dirty flags = PROC_DIRTY_TRACKED|ALLOWS_IDLE_EXIT|IS_DIRTY as proc_get_dirty reports them;
// darwin bg = 1 while RunningBoard has the process backgrounded (setpriority PRIO_DARWIN_PROCESS, PRIO_DARWIN_BG),
// 0 once it is brought back, -1 never set; darwin role = setpriority(PRIO_DARWIN_ROLE) (UI_FOCAL 1, UI 2, NON_UI 3 =
// off screen, UI_NON_FOCAL 4, TAL_LAUNCH 5, DARWIN_BG 6; -1 never set). (The simulator's RunningBoard sets no jetsam bands: this is how an app that
// is in the background but not suspended, e.g. Maps, is told from the foreground one.)
// jetsam.py applies the policy (which bands to reclaim, when). The directory is cleared at each boot (boot-a64.sh).
#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/openat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/read.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/write.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getpid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/mkdir.h>
#include <stdint.h>
#include <sys/errno.h>

#define JS_DIR "/private/var/run/x86sim-jetsam"
#define JS_LEN 64

// proc_info.h (PRIVATE)
#define DC_TRACK 1
#define DC_SET 2
#define DC_GET 3
#define DC_CLEAR 4
#define PD_TRACK 0x1
#define PD_ALLOW_IDLE_EXIT 0x2
#define PD_DEFER 0x4
#define PD_DEFER_ALWAYS 0x10
#define PD_TRACKED 0x1
#define PD_ALLOWS_IDLE_EXIT 0x2
#define PD_IS_DIRTY 0x4

struct js_state { long priority; long dirty; uint64_t user_data; long bg; long role; };

static void js_path(char* path, int pid)
{
	__simple_sprintf(path, JS_DIR "/%d", pid);
}

static long parse_num(const char** p)
{
	long v = 0, neg = 0;
	while (**p == ' ' || **p == '\n') (*p)++;
	if (**p == '-') { neg = 1; (*p)++; }
	while (**p >= '0' && **p <= '9') { v = v * 10 + (**p - '0'); (*p)++; }
	return neg ? -v : v;
}

static void js_parse(const char* buf, struct js_state* st)
{
	const char* p = buf;
	st->priority = parse_num(&p);
	st->dirty = parse_num(&p);
	st->user_data = (uint64_t)parse_num(&p);
	while (*p == ' ') p++;
	if ((*p >= '0' && *p <= '9') || *p == '-')
		st->bg = parse_num(&p);
	while (*p == ' ') p++;
	if ((*p >= '0' && *p <= '9') || *p == '-')
		st->role = parse_num(&p);
}

static void js_defaults(struct js_state* st)
{
	st->priority = -1;
	st->dirty = 0;
	st->user_data = 0;
	st->bg = -1;
	st->role = -1;
}

static void js_format(char* buf, const struct js_state* st)
{
	__simple_sprintf(buf, "%d %d %d %d %d", (int)st->priority, (int)st->dirty, (int)st->user_data, (int)st->bg,
		(int)st->role);
	int n = (int)__simple_strlen(buf);
	while (n < JS_LEN - 1)
		buf[n++] = ' ';
	buf[JS_LEN - 1] = '\n';
	buf[JS_LEN] = 0;
}

static long js_open(int pid, int flags)
{
	char path[96];
	js_path(path, pid);
	long fd = sys_openat(-2 /* AT_FDCWD */, path, flags, 0644);
	if (fd == -2 /* ENOENT: no directory yet */ && (flags & 0x200 /* O_CREAT */))
	{
		sys_mkdir(JS_DIR, 0755);
		fd = sys_openat(-2, path, flags, 0644);
	}
	return fd;
}

// This process's own record, mapped (NULL: not mapped, e.g. no directory). A fork child maps its own.
static char* self_map;
static int self_map_pid;

static char* js_self(void)
{
	int me = (int)sys_getpid();
	if (self_map_pid == me)
		return self_map;
	self_map_pid = me;
	self_map = 0;
	long fd = js_open(me, 0x2 | 0x200 /* O_RDWR|O_CREAT */);
	if (fd < 0)
		return 0;
	char buf[JS_LEN + 1];
	long n = LINUX_SYSCALL(__NR_pread64, fd, buf, JS_LEN, LL_ARG(0));
	if (n < JS_LEN)
	{
		// new (or an earlier version's short record): rewrite it at full length
		struct js_state st;
		js_defaults(&st);
		if (n > 0) { buf[n] = 0; js_parse(buf, &st); }
		js_format(buf, &st);
		LINUX_SYSCALL(__NR_pwrite64, fd, buf, JS_LEN, LL_ARG(0));
	}
	void* m = (void*)LINUX_SYSCALL6(__NR_mmap, 0, 4096, 0x1 | 0x2 /* PROT_READ|PROT_WRITE */, 0x1 /* MAP_SHARED */, fd, 0);
	sys_close(fd);
	if ((unsigned long)m > (unsigned long)-4096)
		return 0;
	self_map = m;
	return self_map;
}

static void js_read(int pid, struct js_state* st)
{
	char buf[JS_LEN + 1];
	js_defaults(st);
	if (pid == (int)sys_getpid())
	{
		char* m = js_self();
		if (m)
		{
			for (int i = 0; i < JS_LEN; i++)
				buf[i] = ((volatile char*)m)[i];
			buf[JS_LEN] = 0;
			js_parse(buf, st);
			return;
		}
	}
	long fd = js_open(pid, 0 /* O_RDONLY */);
	if (fd < 0)
		return;
	long n = sys_read(fd, buf, JS_LEN);
	sys_close(fd);
	if (n <= 0)
		return;
	buf[n] = 0;
	js_parse(buf, st);
}

static void js_write(int pid, const struct js_state* st)
{
	char buf[JS_LEN + 1];
	js_format(buf, st);
	if (pid == (int)sys_getpid())
	{
		char* m = js_self();
		if (m)
		{
			for (int i = 0; i < JS_LEN; i++)
				((volatile char*)m)[i] = buf[i];
			return;
		}
	}
	long fd = js_open(pid, 0x1 | 0x200 /* O_WRONLY|O_CREAT, never O_TRUNC: the owner may have it mapped */);
	if (fd < 0)
		return;
	LINUX_SYSCALL(__NR_pwrite64, fd, buf, JS_LEN, LL_ARG(0));
	sys_close(fd);
}

// posix_spawn's child (attributes with POSIX_SPAWN_JETSAM_SET): the band launchd gave the job.
void x86sim_jetsam_spawned(int priority)
{
	struct js_state st;
	int pid = (int)sys_getpid();
	js_read(pid, &st);
	st.priority = priority;
	js_write(pid, &st);
}

// x86Sim: memorystatus_control (440). Commands succeed and queries report nothing (0 bytes; failing every one made the
// user containermanagerd crash at startup), but for those below; a band change is recorded.
long sys_memorystatus_control(uint32_t command, int32_t pid, uint32_t flags, void* buffer, unsigned long size)
{
	if (command != 2)
		x86sim_unsupported("memorystatus_control", command); // census: answered 0 / nothing
	// Align 1: the simulator's kernel is macOS's, built without CONFIG_JETSAM: memorystatus_control
	// (bsd/kern/kern_memorystatus.c) has no case for these there and fails them with EINVAL. RunningBoard asks
	// CONVERT_MEMLIMIT_MB (28) for its processes' limits: the 0 we answered read as a 0 MB limit.
	switch (command)
	{
		case 5:  // MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK
		case 6:  // MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT
		case 25: // MEMORYSTATUS_CMD_MARK_PROCESS_COALITION_SWAPPABLE
		case 26: // MEMORYSTATUS_CMD_GET_PROCESS_COALITION_IS_SWAPPABLE
		case 28: // MEMORYSTATUS_CMD_CONVERT_MEMLIMIT_MB
		case 36: // MEMORYSTATUS_CMD_REARM_MEMLIMIT
			return -EINVAL;
		// Success without the caller's buffer written leaves it reading its own stack. WebKit sizes itself by its limit
		// (WTF::availableMemory): a 0 there made every WebAssembly.Memory fail (x86sim#1012). Only a process with
		// com.apple.private.memorystatus may ask; WebKit's have none on a Mac and take its default for that, 896 MB.
		case 8:  // MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES
			return -EPERM;
		case 13: // MEMORYSTATUS_CMD_GET_MEMLIMIT_EXCESS (kbd): the bytes over a limit nothing has here
			if (buffer == 0 || size != sizeof(uint64_t))
				return -EINVAL;
			*(uint64_t*)buffer = 0;
			return 0;
	}
	if (command == 2 /* MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES */ && pid > 0 && buffer != 0 && size >= 16)
	{
		struct { int32_t priority; uint64_t user_data; } const* pp = buffer;
		struct js_state st;
		js_read(pid, &st);
		if (st.priority != pp->priority)
		{
			st.priority = pp->priority;
			st.user_data = pp->user_data;
			js_write(pid, &st);
		}
	}
	return 0;
}

// proc_info(PROC_INFO_CALL_DIRTYCONTROL, pid, flavor, arg, buffer, buffersize): proc_track_dirty, proc_set_dirty,
// proc_get_dirty, proc_clear_dirty.
// A process's own proc_set_dirty runs at each XPC transaction edge: the last value it set is kept (per pid, so a
// fork child starts over), and setting the same value again does no file I/O.
static int self_pid;
static int self_dirty = -1;

long x86sim_dirtycontrol(int32_t pid, uint32_t flavor, uint64_t arg, void* buffer, int32_t bufsize)
{
	struct js_state st;
	int me = (int)sys_getpid();
	if (pid <= 0)
		pid = me;
	if (flavor == DC_SET && pid == me && self_pid == me && self_dirty == (arg ? 1 : 0))
		return 0;
	js_read(pid, &st);
	long was = st.dirty;
	switch (flavor)
	{
		case DC_TRACK:
			st.dirty = (st.dirty & PD_IS_DIRTY) | ((arg & PD_TRACK) ? PD_TRACKED : 0)
				| ((arg & PD_ALLOW_IDLE_EXIT) ? PD_ALLOWS_IDLE_EXIT : 0);
			break;
		case DC_SET:
			// xnu fails this with EINVAL for an untracked process; it always succeeded here, and still does (the
			// bit is recorded, jetsam.py only acts on tracked processes)
			st.dirty = arg ? (st.dirty | PD_IS_DIRTY) : (st.dirty & ~PD_IS_DIRTY);
			if (pid == me)
			{
				self_pid = me;
				self_dirty = arg ? 1 : 0;
			}
			break;
		case DC_GET:
			// XNU returns the flags as the call's value: libproc's proc_get_dirty passes no buffer and reads the
			// return value. Requiring one failed every proc_get_dirty() with EINVAL (launchd_sim asserted at each
			// job's spawn and exit: "launchd_sim + 186336 ... 0x16"). A buffer, when given, still gets them.
			if (buffer != 0 && bufsize >= 4)
				*(uint32_t*)buffer = (uint32_t)st.dirty;
			return (long)(uint32_t)st.dirty;
		case DC_CLEAR:
			st.dirty &= ~(long)(arg & (PD_TRACKED | PD_ALLOWS_IDLE_EXIT | PD_IS_DIRTY));
			break;
		default:
			return -EINVAL;
	}
	if (st.dirty != was)
		js_write(pid, &st);
	return 0;
}

// setpriority(PRIO_DARWIN_PROCESS, pid, prio) (process/setpriority.c): RunningBoard backgrounds (PRIO_DARWIN_BG) and
// foregrounds (0) the processes it manages.
void x86sim_jetsam_darwin_bg(int pid, int prio)
{
	struct js_state st;
	if (pid <= 0)
		pid = (int)sys_getpid();
	js_read(pid, &st);
	long bg = (prio & 0x1000 /* PRIO_DARWIN_BG */) ? 1 : 0;
	if (st.bg != bg)
	{
		st.bg = bg;
		js_write(pid, &st);
	}
}

// setpriority(PRIO_DARWIN_ROLE, pid, role): the task role RunningBoard gives an app (foreground, background, ...).
void x86sim_jetsam_darwin_role(int pid, int role)
{
	struct js_state st;
	if (pid <= 0)
		pid = (int)sys_getpid();
	js_read(pid, &st);
	if (st.role != role)
	{
		st.role = role;
		js_write(pid, &st);
	}
}

// Align 1: syscalls the runtime makes that had no entry ("Unimplemented syscall", ENOSYS; census at boot).
// quotactl (165, searchd): no volume here has quotas: ENOTSUP, as XNU's quotactl for a mount without them.
long sys_x86sim_quotactl(void)
{
	return -ENOTSUP;
}

// proc_rlimit_control (446, coreaudiod & co.): wakeup / CPU / footprint-interval monitors (bsd/kern/kern_resource.c).
// Nothing monitors here: accepted (0), as XNU does for a valid flavor; an unknown flavor is EINVAL.
long sys_x86sim_proc_rlimit_control(int pid, int flavor, void* arg)
{
	if (flavor < 0 || flavor > 7)
		return -EINVAL;
	return 0;
}

// telemetry (451, runningboardd): no telemetry subsystem: ENOTSUP (XNU without CONFIG_TELEMETRY).
long sys_x86sim_telemetry(void)
{
	return -ENOTSUP;
}

// thread_selfusage (482, searchd): the calling thread's CPU time in mach time units (XNU thread_get_runtime_self);
// Darling's mach time is nanoseconds (CLOCK_MONOTONIC), so CLOCK_THREAD_CPUTIME_ID (3) in ns.
uint64_t sys_x86sim_thread_selfusage(void)
{
	struct { long tv_sec; long tv_nsec; } ts;
	if (LINUX_SYSCALL(__NR_clock_gettime, 3, &ts) < 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
