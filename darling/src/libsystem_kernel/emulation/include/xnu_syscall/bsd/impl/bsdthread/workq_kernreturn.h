#ifndef WORKQ_KERNRETURN_H
#define WORKQ_KERNRETURN_H

#define PRIVATE 1
#include <sys/event.h>
#include <stdbool.h>

// Darling specific
#define WQOPS_QUEUE_REQTHREAD_FOR_KEVENT  0x100020

// x86Sim: XNU's limits (see workq_kernreturn.c); kern.wq_max_threads and kern.wq_max_constrained_threads report them
#define WQ_MAX_THREADS 512
#define WQ_MAX_CONSTRAINED 64

struct wq_kevent_data
{
	struct kevent_qos_s* events;
	int nevents;
	int sem;
	// x86Sim: deliver to __libdispatch_workloopfunction (WQ_FLAG_THREAD_WORKLOOP);
	// the workloop id must be stored just before `events`
	int workloop;
	// x86Sim: number of kevent_qos_s slots at `events` (the thread may return any pointer inside)
	int capacity;
	// x86Sim: if set, called on the returning thread instead of sem_up(&sem)
	void (*returned)(struct wq_kevent_data* data);
};

struct timespec;

long sys_workq_kernreturn(int options, void* item, int affinity, int prio);
// x86Sim: as a workqueue thread is given a kevent batch (kevent_qos.c): drops the events of knotes deleted meanwhile;
// the late mach messages in it are the thread's until it returns the batch (wq_kevent_returned)
void wq_kevent_handoff(struct wq_kevent_data* data);
void wq_kevent_returned(struct wq_kevent_data* data);

int sem_down(int* sem, int timeout);
void sem_up(int* sem);

// x86Sim: around a workloop sync wait (kevent_qos.c): a workqueue thread's slots are free while it is blocked.
// begin returns whether the caller is a workqueue thread (then call end once woken).
bool wq_sync_wait_begin(void);
void wq_sync_wait_end(void);

#endif // WORKQ_KERNRETURN_H
