#include <darling/emulation/linux_premigration/resources/dserver-rpc-defs.h>

#include <libsimple/lock.h>

#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/iovec.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pipe.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/read.h>
#include <darling/emulation/linux_premigration/ext/sys/linux_time.h>

#include <darlingserver/rpc.h>

#ifndef DSERVER_RPC_USE_LOG_FILE
	// Logging RPC errors to a hard-coded, unbounded host file is a debugging aid only.
	// Pass -DDSERVER_RPC_USE_LOG_FILE=1 to enable it.
	#define DSERVER_RPC_USE_LOG_FILE 0
#endif

#ifndef DSERVER_RPC_SPIN_DEFAULT
	#define DSERVER_RPC_SPIN_DEFAULT DSERVER_RPC_SPIN_ADAPTIVE
#endif

int __dserver_rpc_spin = DSERVER_RPC_SPIN_DEFAULT;

struct dserver_rpc_spin_state __dserver_rpc_spin_states[DSERVER_RPC_SPIN_SLOTS];

// Only through the vDSO: a system call here would cost about as much as the look it decides about. Before
// mach_driver_init() has found the vDSO, and on architectures without one, an adaptive thread therefore never looks.
_Bool dserver_rpc_spin_now_us(unsigned int* now) {
	struct timespec ts;
	if (__darling_vdso_clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0;
	}
	*now = (unsigned int)ts.tv_sec * 1000000u + (unsigned int)(ts.tv_nsec / 1000);
	return 1;
}

#ifndef VARIANT_DYLD
VISIBLE void (*__darling_server_mapped)(uint64_t address, uint64_t length);
#endif

#ifdef LINUX_ABI_GUEST_BIG_ENDIAN

#define RPC_MAX_IOVECS 4

// Converts the control messages in a buffer between the guest's byte order and Linux's, in place: the headers, and the
// descriptors of SCM_RIGHTS messages. Their layout is the same in both (32-bit words).
static void convert_control(void* control, size_t length, bool to_linux)
{
	char* p = control;
	char* const end = p + length;

	while (p + sizeof(struct bsd_cmsghdr) <= end) {
		struct bsd_cmsghdr* cmsg = (struct bsd_cmsghdr*)p;
		if (to_linux) {
			const uint32_t cmsg_len = cmsg->cmsg_len;
			if (cmsg->cmsg_level == LINUX_SOL_SOCKET && cmsg->cmsg_type == DSERVER_RPC_HOOKS_SCM_RIGHTS && cmsg_len >= sizeof(*cmsg) && p + cmsg_len <= end)
				linux_le32_array(cmsg->cmsg_data, (cmsg_len - sizeof(*cmsg)) / sizeof(uint32_t));
			linux_le32_array(cmsg, 3);
			if (cmsg_len < sizeof(*cmsg))
				break;
			p += BSD_CMSG_ALIGN(cmsg_len);
		} else {
			linux_le32_array(cmsg, 3);
			const uint32_t cmsg_len = cmsg->cmsg_len;
			if (cmsg->cmsg_level == LINUX_SOL_SOCKET && cmsg->cmsg_type == DSERVER_RPC_HOOKS_SCM_RIGHTS && cmsg_len >= sizeof(*cmsg) && p + cmsg_len <= end)
				linux_le32_array(cmsg->cmsg_data, (cmsg_len - sizeof(*cmsg)) / sizeof(uint32_t));
			if (cmsg_len < sizeof(*cmsg))
				break;
			p += BSD_CMSG_ALIGN(cmsg_len);
		}
	}
}

// The Linux copy of a message header in the guest's byte order, with its I/O vectors
static int linux_message(const struct bsd_msghdr* message, struct linux_msghdr* lmessage, struct linux_iovec* liov)
{
	if (message->msg_iovlen < 0 || message->msg_iovlen > RPC_MAX_IOVECS)
		return -LINUX_EINVAL;
	for (int i = 0; i < message->msg_iovlen; i++) {
		liov[i].iov_base = (unsigned long)message->msg_iov[i].iov_base;
		liov[i].iov_len = message->msg_iov[i].iov_len;
	}
	lmessage->msg_name = (unsigned long)message->msg_name;
	lmessage->msg_namelen = message->msg_namelen;
	lmessage->msg_iov = (unsigned long)liov;
	lmessage->msg_iovlen = message->msg_iovlen;
	lmessage->msg_control = (unsigned long)message->msg_control;
	lmessage->msg_controllen = message->msg_controllen;
	lmessage->msg_flags = 0;
	return 0;
}

long __dserver_rpc_guest_sendmsg(int socket, const struct bsd_msghdr* message, int flags)
{
	struct linux_msghdr lmessage;
	struct linux_iovec liov[RPC_MAX_IOVECS];
	long ret = linux_message(message, &lmessage, liov);
	if (ret < 0)
		return ret;

	// the caller may send the same message again (after EINTR), so its control data is restored afterwards
	if (message->msg_control)
		convert_control(message->msg_control, message->msg_controllen, true);
#ifdef __NR_socketcall
	ret = LINUX_SOCKETCALL(LINUX_SYS_SENDMSG, socket, &lmessage, flags);
#else
	ret = LINUX_SYSCALL(__NR_sendmsg, socket, &lmessage, flags);
#endif
	if (message->msg_control)
		convert_control(message->msg_control, message->msg_controllen, false);
	return ret;
}

long __dserver_rpc_guest_recvmsg(int socket, struct bsd_msghdr* message, int flags)
{
	struct linux_msghdr lmessage;
	struct linux_iovec liov[RPC_MAX_IOVECS];
	long ret = linux_message(message, &lmessage, liov);
	if (ret < 0)
		return ret;

#ifdef __NR_socketcall
	ret = LINUX_SOCKETCALL(LINUX_SYS_RECVMSG, socket, &lmessage, flags);
#else
	ret = LINUX_SYSCALL(__NR_recvmsg, socket, &lmessage, flags);
#endif
	if (ret < 0)
		return ret;

	message->msg_controllen = lmessage.msg_controllen;
	message->msg_flags = lmessage.msg_flags;
	if (message->msg_control)
		convert_control(message->msg_control, message->msg_controllen, false);
	return ret;
}

#endif // LINUX_ABI_GUEST_BIG_ENDIAN

// DARLING_RPC_SPIN=<n> (0 to 4096) sets __dserver_rpc_spin for the program: that many looks on every call (read once,
// at libsystem_kernel's start)
void dserver_rpc_spin_init(const char* envp[]) {
	static const char setting[] = "DARLING_RPC_SPIN=";

	for (unsigned long i = 0; envp != NULL && envp[i] != NULL; i++) {
		unsigned long k = 0;
		while (setting[k] != '\0' && envp[i][k] == setting[k])
			k++;
		if (setting[k] != '\0')
			continue;
		int n = 0;
		const char* v = envp[i] + k;
		while (*v >= '0' && *v <= '9' && n <= 4096)
			n = n * 10 + (*v++ - '0');
		if (*v == '\0' && v != envp[i] + k)
			__dserver_rpc_spin = (n > 4096) ? 4096 : n;
	}
}

void __dserver_rpc_hooks_push_reply(int socket, const dserver_rpc_hooks_msghdr_t* reply, size_t size) {
	dserver_rpc_call_push_reply_t call = {
		.header = {
			.architecture = dserver_rpc_hooks_get_architecture(),
			.pid = dserver_rpc_hooks_get_pid(),
			.tid = dserver_rpc_hooks_get_tid(),
			.number = dserver_callnum_push_reply,
		},
		// through uintptr_t: GCC sign-extends a 32-bit pointer converted to a 64-bit integer (ppc)
		.reply = (uintptr_t)reply->msg_iov->iov_base,
		.reply_size = size,
	};
	dserver_rpc_hooks_iovec_t call_data = {
		.iov_base = &call,
		.iov_len = sizeof(call),
	};
	char controlbuf[DSERVER_RPC_HOOKS_CMSG_SPACE(sizeof(int) * (DSERVER_RPC_REPLY_MAX_FD_COUNT + 1))];
	size_t fd_count = ((reply->msg_control && reply->msg_controllen >= sizeof(dserver_rpc_hooks_cmsghdr_t)) ? (((dserver_rpc_hooks_cmsghdr_t*)reply->msg_control)->cmsg_len - LINUX_CMSG_ALIGN(sizeof(dserver_rpc_hooks_cmsghdr_t))) : 0) / sizeof(int);
	dserver_rpc_hooks_msghdr_t callmsg = {
		.msg_name = dserver_rpc_hooks_get_server_address(),
		.msg_namelen = dserver_rpc_hooks_get_server_address_length(),
		.msg_iov = &call_data,
		.msg_iovlen = 1,
		.msg_control = controlbuf,
		.msg_controllen = DSERVER_RPC_HOOKS_CMSG_LEN(sizeof(int) * (fd_count + 1)),
	};
	int pipe_ends[2];
	long int long_status;
	char tmp;
	dserver_rpc_hooks_cmsghdr_t* cmsg = (void*)&controlbuf[0];
	int* fds = (void*)DSERVER_RPC_HOOKS_CMSG_DATA(cmsg);

	cmsg->cmsg_level = DSERVER_RPC_HOOKS_SOL_SOCKET;
	cmsg->cmsg_type = DSERVER_RPC_HOOKS_SCM_RIGHTS;
	cmsg->cmsg_len = DSERVER_RPC_HOOKS_CMSG_LEN(sizeof(int) * (fd_count + 1));

	// copy over the FDs from the reply
	memcpy(fds, DSERVER_RPC_HOOKS_CMSG_DATA((dserver_rpc_hooks_cmsghdr_t*)reply->msg_control), sizeof(int) * fd_count);

	long_status = sys_pipe(pipe_ends);
	if (long_status < 0) {
		dserver_rpc_hooks_printf("*** sys_pipe failed: %ld ***\n", long_status);
		__simple_abort();
	}

	// give the write end to the server and keep the read end
	fds[fd_count] = pipe_ends[1];

	long_status = dserver_rpc_hooks_send_message(socket, &callmsg);

	if (long_status < 0) {
		dserver_rpc_hooks_printf("*** %d:%d: %s: BAD SEND STATUS: %ld ***\n", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status);
		__simple_abort();
	}

	if (long_status != sizeof(call)) {
		dserver_rpc_hooks_printf("*** %d:%d: %s: BAD SEND LENGTH: %ld (expected %zu) ***\n", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status, sizeof(call));
		__simple_abort();
	}

	// close the write end
	close_internal(pipe_ends[1]);

	// and wait for a byte from the server
	sys_read_nocancel(pipe_ends[0], &tmp, sizeof(tmp));

	close_internal(pipe_ends[0]);
}

#if !defined(VARIANT_DYLD) && DSERVER_RPC_USE_LOG_FILE
static int printf_file = -1;
static libsimple_once_t printf_file_token = LIBSIMPLE_ONCE_INITIALIZER;

static void printf_file_init(void* context) {
	printf_file = LINUX_SYSCALL(__NR_openat, -100 /* AT_FDCWD */, "/tmp/dserver-client-rpc.log", LINUX_O_WRONLY | LINUX_O_CREAT | LINUX_O_APPEND, 0644);
}
#endif

void __dserver_rpc_hooks_printf(const char* format, ...) {
	va_list args;
	va_start(args, format);
#if defined(VARIANT_DYLD) || !DSERVER_RPC_USE_LOG_FILE
	__simple_vprintf(format, args);
#else
	libsimple_once(&printf_file_token, printf_file_init, NULL);
	__simple_vfprintf(printf_file, format, args);
#endif
	va_end(args);
}

#ifdef DSERVER_RPC_VOUCHER_WITH_NEXT_CALL
#include <darlingserver/rpc.h>

// The vouchers that wait for their thread's next call: thread id << 32 | name, or 0. They are not in the threads' TSD: a thread
// makes calls before it has one (it starts with its creator's) and after its joiner can have freed it.
#define WAITING_VOUCHERS 512
static uint64_t waiting_vouchers[WAITING_VOUCHERS];
bool __dserver_rpc_vouchers_wait;

static uint64_t* waiting_voucher(uint32_t tid)
{
	return &waiting_vouchers[tid % WAITING_VOUCHERS];
}

bool dserver_rpc_voucher_with_next_call(uint32_t voucher)
{
	const uint32_t tid = dserver_rpc_hooks_get_tid();
	uint64_t* const place = waiting_voucher(tid);
	uint64_t was = __atomic_load_n(place, __ATOMIC_RELAXED);

	do {
		if (was != 0 && was >> 32 != tid) {
			return false;
		}
	} while (!__atomic_compare_exchange_n(place, &was, (uint64_t)tid << 32 | voucher, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED));
	__atomic_store_n(&__dserver_rpc_vouchers_wait, true, __ATOMIC_RELAXED);
	return true;
}

void dserver_rpc_voucher_forget(void)
{
	if (__atomic_load_n(&__dserver_rpc_vouchers_wait, __ATOMIC_RELAXED)) {
		const uint32_t tid = dserver_rpc_hooks_get_tid();
		uint64_t* const place = waiting_voucher(tid);
		if (__atomic_load_n(place, __ATOMIC_RELAXED) >> 32 == tid) {
			__atomic_store_n(place, 0, __ATOMIC_RELAXED);
		}
	}
}

void dserver_rpc_voucher_postfork_child(void)
{
	if (__dserver_rpc_vouchers_wait) {
		for (int i = 0; i < WAITING_VOUCHERS; i++) {
			waiting_vouchers[i] = 0;
		}
		__dserver_rpc_vouchers_wait = false;
	}
}

long int __dserver_rpc_hooks_send_with_voucher(int socket, const dserver_rpc_hooks_msghdr_t* message)
{
	dserver_rpc_callhdr_t* const call = message->msg_iov->iov_base;
	if (message->msg_iovlen != 1 || call->number == dserver_callnum_s2c || call->number == dserver_callnum_push_reply ||
			(call->number & DSERVER_CALL_UNMANAGED_FLAG) != 0) {
		return dserver_rpc_hooks_send_connected(socket, message);
	}
	uint64_t* const place = waiting_voucher(call->tid);
	uint64_t waiting = __atomic_load_n(place, __ATOMIC_RELAXED);
	if (waiting == 0 || waiting >> 32 != (uint32_t)call->tid) {
		return dserver_rpc_hooks_send_connected(socket, message);
	}

	uint32_t voucher = (uint32_t)waiting;
	dserver_rpc_hooks_iovec_t parts[2] = { *message->msg_iov, { .iov_base = &voucher, .iov_len = sizeof(voucher) } };
	dserver_rpc_hooks_msghdr_t both = *message;
	both.msg_iov = parts;
	both.msg_iovlen = 2;
	call->number |= DSERVER_CALL_SELF_VOUCHER_FLAG;
	long int sent = dserver_rpc_hooks_send_connected(socket, &both);
	call->number &= ~DSERVER_CALL_SELF_VOUCHER_FLAG;
	if (sent < 0) {
		return sent;
	}
	// (not one that a signal handler has set meanwhile)
	__atomic_compare_exchange_n(place, &waiting, 0, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
	return sent - (long int)sizeof(voucher);
}
#endif
