#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kevent_qos.h>

#include <stddef.h>
#include <sys/errno.h>
#include <sys/fcntl.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kqueue.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/workq_kernreturn.h>
#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kevent64.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

static int default_kq = -1;

extern void* memmove(void* dst, const void* src, __SIZE_TYPE__ n);

static void kevent_qos_to_64(const struct kevent_qos_s *ev, struct kevent64_s* ev64);
static void kevent_64_to_qos(const struct kevent64_s* ev64, struct kevent_qos_s *ev);

#ifndef VARIANT_DYLD
#include <libsimple/lock.h>
#include <pthread/tsd_private.h>

extern bool darling_foreign_libsystem(void);
extern void* darling_foreign_hook(const char* name);

static long kevent_qos_workq_async(const struct kevent_qos_s* changelist, int nchanges,
		struct kevent_qos_s* eventlist, int nevents, unsigned int flags);
#endif

// x86Sim: NOTE_WL_SYNC_IPC knotes (dispatch's sync IPC handoff) only lend the waiter's
// priority to the servicer of a Mach port; there is no priority inheritance here, so they
// are accepted and ignored (failing them makes libdispatch crash)
static int is_sync_ipc(const struct kevent_qos_s* ch)
{
	return ch->filter == EVFILT_WORKLOOP && (ch->fflags & NOTE_WL_SYNC_IPC);
}

static int drop_sync_ipc(const struct kevent_qos_s* changelist, int nchanges, struct kevent_qos_s* out)
{
	int n = 0;
	for (int i = 0; i < nchanges; i++)
		if (!is_sync_ipc(&changelist[i]))
			out[n++] = changelist[i];
	return n;
}

long sys_kevent_qos(int	kq, const struct kevent_qos_s *changelist, int nchanges,
			struct	kevent_qos_s *eventlist, int nevents,
			void* data_out, unsigned long* data_available, unsigned int flags)
{
	int rv;
	struct kevent64_s* changelist64 = NULL;
	struct kevent64_s* eventlist64 = NULL;
	struct wq_kevent_data wq_kevent;
	struct timespec polling_timeout = {};

	if ((kq == -1) != !!(flags & KEVENT_FLAG_WORKQ))
		return -EINVAL;

	if (changelist != NULL && nchanges > 0)
	{
		struct kevent_qos_s* kept = (struct kevent_qos_s*) __builtin_alloca(nchanges * sizeof(*kept));
		nchanges = drop_sync_ipc(changelist, nchanges, kept);
		changelist = kept;
	}

	if (default_kq == -1)
	{
		default_kq = sys_kqueue();
		sys_fcntl(default_kq, F_SETFD, FD_CLOEXEC);
	}

#ifndef VARIANT_DYLD
	if ((flags & KEVENT_FLAG_WORKQ) && darling_foreign_libsystem())
		return kevent_qos_workq_async(changelist, nchanges, eventlist, nevents, flags);
#endif

	if (changelist != NULL && nchanges > 0)
	{
		int i;

		changelist64 = (struct kevent64_s*) __builtin_alloca(nchanges * sizeof(struct kevent64_s));
		for (i = 0; i < nchanges; i++)
			kevent_qos_to_64(&changelist[i], &changelist64[i]);
	}
	if (eventlist != NULL && nevents > 0)
		eventlist64 = (struct kevent64_s*) __builtin_alloca(nevents * sizeof(struct kevent64_s));
	if (nevents == 0 && (flags & KEVENT_FLAG_WORKQ))
	{
		eventlist = (struct kevent_qos_s*) __builtin_alloca(nevents * sizeof(struct kevent_qos_s));
		nevents = 1;
		eventlist64 = (struct kevent64_s*) __builtin_alloca(nevents * sizeof(struct kevent64_s));
	}

	rv = sys_kevent64(kq, changelist64, nchanges, eventlist64, nevents, flags, (flags & KEVENT_FLAG_IMMEDIATE) ? &polling_timeout : NULL);

	if (rv > 0)
	{
		int i;

		for (i = 0; i < rv; i++)
			kevent_64_to_qos(&eventlist64[i], &eventlist[i]);
	}

	if (flags & KEVENT_FLAG_WORKQ)
	{
		// Pass to workqueue and wait
		wq_kevent.sem = 0;
		wq_kevent.events = eventlist;
		wq_kevent.nevents = rv;

		sys_workq_kernreturn(WQOPS_QUEUE_REQTHREAD_FOR_KEVENT, &wq_kevent, 1, 0);
		
		// __simple_printf("waiting for workq processing\n");
		sem_down(&wq_kevent.sem, -1);

		rv = wq_kevent.nevents;
		memmove(eventlist, wq_kevent.events, rv * sizeof(struct kevent_qos_s));
		// __simple_printf("workq done processing, returning %d to caller\n", rv);
	}
	
	return rv;
}


void kevent_qos_to_64(const struct kevent_qos_s *ev, struct kevent64_s* ev64)
{
	ev64->ident = ev->ident;
	ev64->filter = ev->filter;
	ev64->flags = ev->flags;
	ev64->fflags = ev->fflags;
	ev64->data = ev->data;
	ev64->udata = ev->udata;
	ev64->ext[0] = ev->ext[0];
	ev64->ext[1] = ev->ext[1];
}

void kevent_64_to_qos(const struct kevent64_s* ev64, struct kevent_qos_s *ev)
{
	ev->ident = ev64->ident;
	ev->filter = ev64->filter;
	ev->flags = ev64->flags;
	ev->qos = 0;
	ev->fflags = ev64->fflags;
	ev->data = ev64->data;
	ev->udata = ev64->udata;
	ev->ext[0] = ev64->ext[0];
	ev->ext[1] = ev64->ext[1];
	ev->ext[2] = ev->ext[3] = 0;
}

#ifndef VARIANT_DYLD
/*
 * XNU-style kevent workqueue for foreign libSystems (the iOS simulator's
 * libdispatch requires WORKQ_FEATURE_KEVENT):
 *
 * - KEVENT_FLAG_WORKQ calls only register/modify knotes on the process's
 *   workq kqueue and return immediately (with KEVENT_FLAG_ERROR_EVENTS, only
 *   the errors are returned).
 * - A manager thread waits on that kqueue and hands each batch of fired
 *   events to a workqueue thread (WQ_FLAG_THREAD_KEVENT). The changes that
 *   thread passes back with WQOPS_THREAD_KEVENT_RETURN (re-arming etc.) are
 *   applied before waiting again.
 *
 * Batches run in parallel, as XNU runs them (x86Sim, Input 3: see wq_deliver).
 */

#define WQ_KEVENT_BATCH 16
#define WQ_KEVENT_RETURN_MAX 64
// pthread priority for QOS_CLASS_DEFAULT (thread QoS 4), unspecified relative priority
#define WQ_KEVENT_PRIORITY 0x8ff
#define PTHREAD_PRIORITY_EVENT_MANAGER_FLAG 0x02000000
#define WQ_QOS_TABLE_SIZE 1024

#define WQDBG(...) // __simple_printf(__VA_ARGS__)

static libsimple_once_t wq_manager_once = LIBSIMPLE_ONCE_INITIALIZER;

static void wl_post_event(uint64_t id, const struct kevent_qos_s* ev);
static bool wl_has_pending(uint64_t id, const struct kevent_qos_s* ch);
void wq_dbg_line(const char* what, long a, long b, long c);

// kevent64 has no qos field, so remember each knote's qos (it decides
// whether an event goes to the event manager thread) by (ident, filter, udata)
struct wq_knote_qos
{
	uint64_t ident;
	uint64_t udata;
	int16_t filter;
	bool used;
	uint32_t qos;
	// workloop the knote was registered on with kevent_id (0: the workq kqueue)
	uint64_t workloop;
	// x86Sim: its ident in the shared kqueue (wl_kq_ident: a workloop's timers get one of their own)
	uint64_t kq_ident;
	// x86Sim: which registration this is (a new one after a delete gets another), and how many of its events were
	// copied out of libkqueue and not yet handed to a thread (see wq_knote_hold)
	uint32_t gen;
	uint32_t pending;
	// x86Sim: a delete was answered EINPROGRESS: the registration lasts until the event that ends it (flagged
	// EV_DELETE) was handled, i.e. the thread handed it (acked_by) returned its batch; libkqueue no longer finds it
	// meanwhile (wq_knote_delete_answer)
	bool deferred;
	const struct wq_kevent_data* acked_by;
};

/*
 * x86Sim (2026-11-13): on XNU every workloop is a kqueue of its own, so libdispatch gives the timers of each workloop
 * and the event manager's the same ident (DISPATCH_TIMER_IDENT). Here all of them are knotes of the one workq
 * kqueue, which has one knote per (ident, filter): re-arming the manager's timer took over the knote a workloop had
 * just armed, and that workloop's timers never fired again until something else re-armed them. PineBoard's startup
 * work then waited 25-30 s (the TV's "hot black" stayed up until the 30 s attention timeout) or for good (a boot
 * stuck black). A timer's ident means nothing to the kernel: a workloop's timer gets its own in the shared kqueue,
 * and its events go back to the workloop with the ident it registered (wq_qos_lookup).
 */
static uint64_t wl_kq_ident(uint64_t workloop, const struct kevent_qos_s* ch)
{
	if (workloop == 0 || ch->filter != EVFILT_TIMER)
		return ch->ident;
	return 0x7000000000000000ull | ((workloop << 8) & 0x0fffffffffffff00ull) | (ch->ident & 0xff);
}
static struct wq_knote_qos wq_qos_table[WQ_QOS_TABLE_SIZE];
static libsimple_lock_t wq_qos_lock = LIBSIMPLE_LOCK_INITIALIZER;
static uint32_t wq_qos_gen;
// x86Sim: registrations whose ending event a thread was handed (acked_by), until it returns its batch
static int wq_acks_inflight;
// x86Sim: set once a knote could not be recorded; from then on liveness is unknown
static bool wq_qos_overflow;

static struct wq_knote_qos* wq_qos_find_locked(uint64_t ident, int16_t filter, uint64_t udata)
{
	struct wq_knote_qos* by_ident = NULL;
	int i;

	for (i = 0; i < WQ_QOS_TABLE_SIZE; i++)
	{
		struct wq_knote_qos* e = &wq_qos_table[i];
		if (!e->used || (e->ident != ident && e->kq_ident != ident) || e->filter != filter)
			continue;
		if (e->udata == udata)
			return e;
		by_ident = e;
	}
	return by_ident;
}

static void wq_qos_record(const struct kevent_qos_s* ch, uint64_t workloop)
{
	struct wq_knote_qos* e;
	int i;

	libsimple_lock_lock(&wq_qos_lock);
	e = wq_qos_find_locked(ch->ident, ch->filter, ch->udata);
	if (e != NULL && e->udata != ch->udata)
		e = NULL;

	if (ch->flags & EV_DELETE)
	{
		// x86Sim: see wq_apply_changes: only called once the delete took effect
		if (e != NULL)
		{
			e->used = false;
			if (e->acked_by != NULL)
			{
				e->acked_by = NULL;
				wq_acks_inflight--;
			}
		}
	}
	else if (ch->flags & EV_ADD)
	{
		if (e == NULL)
		{
			for (i = 0; i < WQ_QOS_TABLE_SIZE && wq_qos_table[i].used; i++);
			if (i < WQ_QOS_TABLE_SIZE)
			{
				e = &wq_qos_table[i];
				e->gen = ++wq_qos_gen;
				e->pending = 0;
				e->deferred = false;
				e->acked_by = NULL;
			}
			else
			{
				__simple_printf("kevent workq: qos table full\n");
				wq_qos_overflow = true;
			}
		}
		if (e != NULL)
		{
			// x86Sim: EV_ADD after a deferred delete makes a new knote (libdispatch only reuses the udata
			// once the event that ended the old one reached it)
			e->deferred = false;
			if (e->acked_by != NULL)
			{
				e->acked_by = NULL;
				wq_acks_inflight--;
			}
			e->ident = ch->ident;
			e->kq_ident = wl_kq_ident(workloop, ch);
			e->filter = ch->filter;
			e->udata = ch->udata;
			e->qos = ch->qos;
			if (!e->used || workloop != 0)
				e->workloop = workloop;
			e->used = true;
		}
	}
	else if (e != NULL && ch->qos != 0)
		e->qos = ch->qos;
	libsimple_lock_unlock(&wq_qos_lock);
}

/*
 * x86Sim: is the knote an event was copied out for still registered? The manager thread
 * copies events out of libkqueue (for Mach ports that is when darlingserver hands over the
 * message, or a fake EV_VANISHED once the receive right is destroyed) and only then queues
 * them for a servicer. A knote deleted in between must not get the event: XNU drops a
 * deleted knote's activation with it. Delivered anyway, libdispatch merged it into a freed
 * unote ("API MISUSE: Resurrection of an object", backboardd) or into a mach channel it had
 * disconnected and whose port it had destroyed ("Unexpected EV_VANISHED", Spotlight): libxpc
 * cancels a connection (EV_DELETE succeeds), destroys the port, darlingserver reports it
 * vanished to the still-open kqchan, the manager reads that before the close is seen...
 * Called with wq_qos_lock held.
 */
static bool wq_knote_live_locked(const struct kevent_qos_s* ev)
{
	struct wq_knote_qos* e;

	if (wq_qos_overflow)
		return true;
	e = wq_qos_find_locked(ev->ident, ev->filter, ev->udata);
	if (e == NULL)
		return false;
	return !(ev->flags & EV_UDATA_SPECIFIC) || e->udata == ev->udata;
}

static bool wq_knote_live(const struct kevent_qos_s* ev)
{
	bool live;
	libsimple_lock_lock(&wq_qos_lock);
	live = wq_knote_live_locked(ev);
	libsimple_lock_unlock(&wq_qos_lock);
	return live;
}

/*
 * x86Sim: an event copied out of libkqueue is still the kernel's until a thread is handed it. The manager thread
 * copies events out (libkqueue drops a one-shot knote then) and queues them; an event for the event manager waits
 * while another manager runs (wq_mgr_claim). On XNU the activation stays queued on the knote meanwhile, so an
 * EV_DELETE from the running manager finds the knote, succeeds, and the event is never delivered. libdispatch does
 * that with its timers: the earliest one is due, so it fires them itself and deletes the kernel timer
 * (_dispatch_timers_program); here the delete failed with ENOENT, "BUG in libdispatch client: kevent delete"
 * (runningboardd, Safari; one boot in a few). Such an event counts as pending on its registration (hold), a delete that libkqueue
 * answers ENOENT for a registration with pending events gets XNU's answer (wq_knote_delete_answer, from
 * wq_apply_changes), and the handoff drops the events of a registration deleted meanwhile (wq_kevent_handoff), as
 * XNU's delete drops the activation.
 * Likewise a deferred delete (EINPROGRESS: libkqueue keeps an event that took a mach message, flagged EV_DELETE to end
 * the knote) leaves libkqueue without the knote, while XNU keeps it until that event is delivered. libdispatch probes
 * a mach reply knote's delete again meanwhile (assistantd, axassetsd, siriinferenced: "kevent delete" ENOENT, then
 * the assert at line 1170); the registration is marked (wq_knote_defer_delete) and such a delete gets XNU's
 * answer (wq_knote_delete_answer) until the thread handed the event returns its batch (wq_kevent_returned).
 * Returns whether the knote is live; its registration's generation goes to *gen.
 */
static bool wq_knote_hold(const struct kevent_qos_s* ev, uint32_t* gen)
{
	struct wq_knote_qos* e;
	bool live;

	libsimple_lock_lock(&wq_qos_lock);
	live = wq_knote_live_locked(ev);
	e = live && !wq_qos_overflow ? wq_qos_find_locked(ev->ident, ev->filter, ev->udata) : NULL;
	*gen = e != NULL ? e->gen : 0;
	if (e != NULL)
	{
		e->pending++;
		if (ev->flags & EV_DELETE)
			e->deferred = true;
	}
	libsimple_lock_unlock(&wq_qos_lock);
	return live;
}

// The hold of an event as it is handed to a thread or posted to a workloop, which checks it again as it delivers it;
// false if its knote was deleted meanwhile (the event is not to be delivered then)
static bool wq_knote_release_locked(const struct kevent_qos_s* ev, uint32_t gen)
{
	struct wq_knote_qos* e;

	if (wq_qos_overflow)
		return true;
	if (!wq_knote_live_locked(ev))
		return false;
	e = wq_qos_find_locked(ev->ident, ev->filter, ev->udata);
	if (e == NULL || e->gen != gen)
		return false;
	if (e->pending > 0)
		e->pending--;
	return true;
}

// A thread is handed the event that ends a deferred delete (flagged EV_DELETE): the registration goes as the thread
// returns its batch (wq_kevent_returned), when it has handled the event. Until then a delete still gets EINPROGRESS:
// answered ENOENT, libdispatch disposed of a mach reply the thread then merged the event into (a SIGSEGV in
// _dispatch_mach_reply_unregister, assistantd)
static void wq_knote_ack_handed_locked(const struct kevent_qos_s* ev, const struct wq_kevent_data* data)
{
	struct wq_knote_qos* e;

	if (!(ev->flags & EV_DELETE) || wq_qos_overflow)
		return;
	e = wq_qos_find_locked(ev->ident, ev->filter, ev->udata);
	if (e == NULL || e->udata != ev->udata || !e->deferred || e->acked_by != NULL)
		return;
	e->acked_by = data;
	wq_acks_inflight++;
}

// The hold of an event that goes elsewhere (a workloop's: wl_post_event)
static void wq_knote_unhold(const struct kevent_qos_s* ev, uint32_t gen)
{
	libsimple_lock_lock(&wq_qos_lock);
	wq_knote_release_locked(ev, gen);
	libsimple_lock_unlock(&wq_qos_lock);
}

// What XNU answers an EV_DELETE that libkqueue answered ENOENT, for a knote XNU still has:
// - one whose delete is deferred (a mach reply libdispatch probes again before the event that ends the first delete
//   reached it): EINPROGRESS again, as for a KN_DEFERDELETE knote; libdispatch keeps the reply until that event.
//   With EV_ENABLE, 0: deleted at once, the event is dropped. Answering 0 without it let libdispatch dispose of the
//   reply while a workloop thread was already handed that event (a SIGSEGV in _dispatch_mach_reply_unregister);
// - one with an event on its way to a thread (see wq_knote_hold): 0, found and deleted; the caller records the
//   delete, so the event is dropped wherever it is (wq_knote_hold, wq_kevent_handoff, wl_post_event, a workloop's
//   queue is purged);
// else ENOENT
static int wq_knote_delete_answer(const struct kevent_qos_s* ch)
{
	struct wq_knote_qos* e;
	int answer = ENOENT;

	libsimple_lock_lock(&wq_qos_lock);
	e = wq_qos_overflow || !wq_knote_live_locked(ch) ? NULL : wq_qos_find_locked(ch->ident, ch->filter, ch->udata);
	if (e != NULL && e->udata == ch->udata)
	{
		if (e->deferred)
			answer = (ch->flags & EV_ENABLE) ? 0 : EINPROGRESS;
		else if (e->pending > 0)
			answer = 0;
	}
	libsimple_lock_unlock(&wq_qos_lock);
	return answer;
}

// A delete was answered EINPROGRESS (by libkqueue or wq_knote_delete_answer)
static void wq_knote_defer_delete(const struct kevent_qos_s* ch)
{
	struct wq_knote_qos* e;

	libsimple_lock_lock(&wq_qos_lock);
	e = wq_qos_overflow ? NULL : wq_qos_find_locked(ch->ident, ch->filter, ch->udata);
	if (e != NULL && e->udata == ch->udata)
		e->deferred = true;
	libsimple_lock_unlock(&wq_qos_lock);
}

static uint32_t wq_qos_lookup(struct kevent_qos_s* ev, uint64_t* workloop)
{
	struct wq_knote_qos* e;
	uint32_t qos = 0;

	*workloop = 0;
	libsimple_lock_lock(&wq_qos_lock);
	e = wq_qos_find_locked(ev->ident, ev->filter, ev->udata);
	if (e != NULL)
	{
		qos = e->qos;
		*workloop = e->workloop;
		ev->ident = e->ident; // x86Sim: as registered (wl_kq_ident)
	}
	libsimple_lock_unlock(&wq_qos_lock);
	return qos;
}

// Apply a changelist to the workq kqueue; with `receipts`, errors come back in it
static int wq_apply_changes(const struct kevent_qos_s* changelist, int nchanges, struct kevent64_s* receipts, uint64_t workloop)
{
	struct kevent64_s* ch64 = __builtin_alloca(nchanges * sizeof(struct kevent64_s));
	struct kevent64_s* rc = receipts ? receipts : __builtin_alloca(nchanges * sizeof(struct kevent64_s));
	struct timespec zero = {};
	int i, nr;

	for (i = 0; i < nchanges; i++)
	{
		if (!(changelist[i].flags & EV_DELETE))
			wq_qos_record(&changelist[i], workloop);
		kevent_qos_to_64(&changelist[i], &ch64[i]);
		ch64[i].ident = wl_kq_ident(workloop, &changelist[i]); // x86Sim
		ch64[i].flags |= EV_RECEIPT;
		if (changelist[i].filter == EVFILT_TIMER)
			wq_dbg_line("timer-change", (long) changelist[i].ident, ((long) (uint16_t) changelist[i].flags << 32) | changelist[i].fflags, (long) changelist[i].data);
	}
	nr = sys_kevent64(default_kq, ch64, nchanges, rc, nchanges, 0, &zero);
	// x86Sim: receipts carry the ident the caller registered (wl_kq_ident)
	for (i = 0; i < nr && i < nchanges; i++)
		if (rc[i].ident == ch64[i].ident && ch64[i].ident != changelist[i].ident)
			rc[i].ident = changelist[i].ident;
	// x86Sim: a knote whose event is on its way to a thread is still there for XNU (see wq_knote_hold)
	for (i = 0; i < nr && i < nchanges; i++)
		if ((changelist[i].flags & EV_DELETE) && (rc[i].flags & EV_ERROR) && rc[i].data == ENOENT)
		{
			rc[i].data = wq_knote_delete_answer(&changelist[i]);
			// an event queued on the workloop (it is being serviced) is one on its way too: the caller
			// (sys_kevent_id) purges it
			if (rc[i].data == ENOENT && workloop != 0 && wl_has_pending(workloop, &changelist[i]))
				rc[i].data = 0;
			if (rc[i].data != ENOENT)
				wq_dbg_line("delete-pending", (long) changelist[i].ident, changelist[i].filter, rc[i].data);
		}
	for (i = 0; i < nr && i < nchanges; i++)
		if ((changelist[i].flags & EV_DELETE) && (rc[i].flags & EV_ERROR) && rc[i].data == EINPROGRESS)
			wq_knote_defer_delete(&changelist[i]);
	// x86Sim: a knote stays live until its delete succeeds (or it is not there at all): a
	// deferred delete (EINPROGRESS) still has its in-flight event to deliver
	for (i = 0; i < nchanges; i++)
	{
		if (!(changelist[i].flags & EV_DELETE) || nr < 0)
			continue;
		if (i < nr && (rc[i].flags & EV_ERROR) && rc[i].data != 0 && rc[i].data != ENOENT)
			continue;
		wq_qos_record(&changelist[i], workloop);
	}
	// callers without receipts get no results, as before
	return receipts == NULL && nr > 0 ? 0 : nr;
}

// x86Sim (Input 3): batches run asynchronously. The manager handed a batch to a workqueue thread and waited for it
// to return before it looked at the kqueue again, so while one kevent thread's handler blocked, no other event of the
// process was delivered. A handler that blocks on something only another event brings deadlocked the process: an
// iPad SpringBoard's kevent thread waited in a dispatch_sync on a workloop whose servicer was rendering a killed
// app's switcher snapshot, which waited in -[MTLSimCommandBuffer waitUntilCompleted] for metalhostd's "completed"
// message; that message (and every later one: touches, launches, SBS calls) sat queued on its port, its kqchan
// notification sent but never read. XNU requests a thread per batch and never waits for one. Now each batch gets
// a slot and the changes come back on the returning thread (wq_batch_returned), as workloop batches do; knotes
// stay quiet meanwhile as before (EV_DISPATCH / EV_ONESHOT / EV_CLEAR, the event manager runs one at a time:
// wq_mgr_claim). With every slot in use the manager waits for one as it waited for each batch before.
#define WQ_BATCH_SLOTS 48
struct wq_batch_slot
{
	struct wq_kevent_data data;
	struct kevent_qos_s events[WQ_KEVENT_RETURN_MAX];
	uint32_t gens[WQ_KEVENT_RETURN_MAX]; // x86Sim: of each event's registration (wq_knote_hold)
	bool used;
};
static struct wq_batch_slot wq_batch_slots[WQ_BATCH_SLOTS];
static libsimple_lock_t wq_batch_lock = LIBSIMPLE_LOCK_INITIALIZER;
static int wq_batch_free_sem = WQ_BATCH_SLOTS;

static void wq_batch_returned(struct wq_kevent_data* data)
{
	struct wq_batch_slot* slot = (struct wq_batch_slot*) ((char*) data - offsetof(struct wq_batch_slot, data));
	int n = data->nevents;
	WQDBG("kevent thread returned %d changes\n", n);
	if (n > WQ_KEVENT_RETURN_MAX)
	{
		__simple_printf("kevent workq: %d returned changes, only %d applied\n", n, WQ_KEVENT_RETURN_MAX);
		n = WQ_KEVENT_RETURN_MAX;
	}
	if (n > 0)
		wq_apply_changes(slot->events, n, NULL, 0);
	libsimple_lock_lock(&wq_batch_lock);
	slot->used = false;
	libsimple_lock_unlock(&wq_batch_lock);
	sem_up(&wq_batch_free_sem);
}

// x86Sim: called as a workqueue thread is given a batch (workq_kernreturn.c, wq_start_one): the events of knotes deleted
// since they were copied out are dropped, as XNU's delete drops a pending activation (see wq_knote_hold). A batch may
// end up empty; libdispatch takes that as one "cancelled before point of no return" (_dispatch_kevent_worker_thread).
/*
 * x86Sim: a mach port event's message (ext[1] bytes at ext[0], then ext[3] bytes of auxiliary data, as XNU's
 * filt_machportprocess fills them) is in its knote's receive buffer: libkqueue receives there when the caller gives no
 * data area, and this workqueue gives none. It stays there only until the knote receives its next message, and the
 * thread the event is handed to reads it later. The next message could replace it meanwhile: libdispatch then took the
 * voucher out of one message's header and copied the next message's header, voucher included, into its
 * dispatch_mach_msg; destroying that released the voucher a second time, and metalhostd's next send with it trapped
 * ("Voucher port corruption", x86sim#765). The last event of a deleted knote had the same problem, its buffer freed
 * meanwhile (a SIGSEGV in _dispatch_kevent_mach_msg_recv: assistant_cdmd, siriinferenced). XNU receives into the
 * servicing thread's own data area. So the manager copies every message an event carries (wq_msg_copy); the copy
 * belongs to the batch the event is handed in (wq_kevent_handoff, or sys_kevent_id when a workloop's servicer takes
 * queued events) and is freed as the thread returns that batch (wq_kevent_returned), or as the event is dropped before
 * (wq_msg_drop).
 */
struct wq_msg
{
	void* buf;
	const struct wq_kevent_data* owner;
};
static struct wq_msg* wq_msgs;
static int wq_msgs_cap;
static libsimple_lock_t wq_msgs_lock = LIBSIMPLE_LOCK_INITIALIZER;

void* __darling_kqueue_malloc(size_t size);
void* __darling_kqueue_realloc(void* ptr, size_t size);
void __darling_kqueue_free(void* ptr);

static bool wq_msg_is(const struct kevent_qos_s* ev)
{
	return ev->filter == EVFILT_MACHPORT && ev->fflags == 0 /* MACH_MSG_SUCCESS */ && ev->ext[0] != 0 && ev->ext[1] != 0;
}

// The manager, before its next kevent call: the message goes to a copy of its own
static void wq_msg_copy(struct kevent_qos_s* ev)
{
	size_t size;
	void* buf;
	int i;

	if (!wq_msg_is(ev))
		return;
	size = (size_t) (uint32_t) ev->ext[1] + (uint32_t) ev->ext[3];
	buf = __darling_kqueue_malloc(size);
	if (buf == NULL)
		return;
	libsimple_lock_lock(&wq_msgs_lock);
	for (i = 0; i < wq_msgs_cap && wq_msgs[i].buf != NULL; i++);
	if (i == wq_msgs_cap)
	{
		int cap = wq_msgs_cap ? wq_msgs_cap * 2 : 64;
		struct wq_msg* grown = __darling_kqueue_realloc(wq_msgs, cap * sizeof(*grown));
		if (grown != NULL)
		{
			memset(&grown[wq_msgs_cap], 0, (cap - wq_msgs_cap) * sizeof(*grown));
			wq_msgs = grown;
			wq_msgs_cap = cap;
		}
	}
	if (i < wq_msgs_cap)
		wq_msgs[i] = (struct wq_msg) { .buf = buf };
	libsimple_lock_unlock(&wq_msgs_lock);
	if (i == wq_msgs_cap)
	{
		__simple_printf("kevent workq: no memory to copy a mach message\n");
		__darling_kqueue_free(buf);
		return;
	}
	memcpy(buf, (const void*) (uintptr_t) ev->ext[0], size);
	ev->ext[0] = (uint64_t) (uintptr_t) buf;
}

// The copy of an event that no thread will be handed
static void wq_msg_drop(const struct kevent_qos_s* ev)
{
	void* buf = NULL;
	int i;

	if (!wq_msg_is(ev))
		return;
	libsimple_lock_lock(&wq_msgs_lock);
	for (i = 0; i < wq_msgs_cap; i++)
	{
		if (wq_msgs[i].buf == (void*) (uintptr_t) ev->ext[0] && wq_msgs[i].owner == NULL)
		{
			buf = wq_msgs[i].buf;
			wq_msgs[i].buf = NULL;
			break;
		}
	}
	libsimple_lock_unlock(&wq_msgs_lock);
	__darling_kqueue_free(buf);
}

// The copies of the messages of events handed to the thread of `owner` are its until it returns that batch
static void wq_msgs_hand(const struct kevent_qos_s* events, int n, const struct wq_kevent_data* owner)
{
	int i, m;

	libsimple_lock_lock(&wq_msgs_lock);
	for (i = 0; i < n; i++)
	{
		if (!wq_msg_is(&events[i]))
			continue;
		for (m = 0; m < wq_msgs_cap; m++)
			if (wq_msgs[m].buf == (void*) (uintptr_t) events[i].ext[0] && wq_msgs[m].owner == NULL)
				wq_msgs[m].owner = owner;
	}
	libsimple_lock_unlock(&wq_msgs_lock);
}

// As a thread returns a batch: the registrations whose ending event it was handed go (wq_knote_ack_handed_locked),
// and the copies of the messages handed in it are freed
void wq_kevent_returned(struct wq_kevent_data* data)
{
	int i;

	libsimple_lock_lock(&wq_qos_lock);
	for (i = 0; i < WQ_QOS_TABLE_SIZE && wq_acks_inflight > 0; i++)
	{
		if (wq_qos_table[i].used && wq_qos_table[i].acked_by == data)
		{
			wq_qos_table[i].used = false;
			wq_qos_table[i].acked_by = NULL;
			wq_acks_inflight--;
		}
	}
	libsimple_lock_unlock(&wq_qos_lock);

	libsimple_lock_lock(&wq_msgs_lock);
	for (i = 0; i < wq_msgs_cap; i++)
	{
		if (wq_msgs[i].buf != NULL && wq_msgs[i].owner == data)
		{
			__darling_kqueue_free(wq_msgs[i].buf);
			wq_msgs[i] = (struct wq_msg) {};
		}
	}
	libsimple_lock_unlock(&wq_msgs_lock);
}

void wq_kevent_handoff(struct wq_kevent_data* data)
{
	struct wq_batch_slot* slot;
	int i, m = 0;

	if (data->returned == wq_batch_returned)
	{
		slot = (struct wq_batch_slot*) ((char*) data - offsetof(struct wq_batch_slot, data));
		libsimple_lock_lock(&wq_qos_lock);
		for (i = 0; i < data->nevents; i++)
		{
			if (!wq_knote_release_locked(&slot->events[i], slot->gens[i]))
			{
				wq_dbg_line("handoff-drop", (long) slot->events[i].ident, slot->events[i].filter, slot->gens[i]);
				wq_msg_drop(&slot->events[i]);
				continue;
			}
			wq_knote_ack_handed_locked(&slot->events[i], data);
			slot->gens[m] = slot->gens[i];
			slot->events[m++] = slot->events[i];
		}
		libsimple_lock_unlock(&wq_qos_lock);
		data->nevents = m;
	}

	else if (data->workloop)
	{
		// a workloop's events were released as they were queued (wl_post_event)
		libsimple_lock_lock(&wq_qos_lock);
		for (i = 0; i < data->nevents; i++)
			wq_knote_ack_handed_locked(&data->events[i], data);
		libsimple_lock_unlock(&wq_qos_lock);
	}

	wq_msgs_hand(data->events, data->nevents, data);
}

// Hand one batch to a workqueue thread; its changes are applied when it returns
static void wq_deliver(struct kevent_qos_s* events, const uint32_t* gens, int n, int priority)
{
	struct wq_batch_slot* slot = NULL;
	int i, m = 0;

	if (wq_batch_free_sem <= 0)
		wq_dbg_line("deliver-wait-slot", n, priority, wq_batch_free_sem);
	sem_down(&wq_batch_free_sem, -1);
	libsimple_lock_lock(&wq_batch_lock);
	for (i = 0; i < WQ_BATCH_SLOTS; i++)
	{
		if (!wq_batch_slots[i].used)
		{
			slot = &wq_batch_slots[i];
			slot->used = true;
			break;
		}
	}
	libsimple_lock_unlock(&wq_batch_lock);

	libsimple_lock_lock(&wq_qos_lock);
	for (i = 0; i < n; i++)
	{
		// x86Sim: deleted meanwhile (see wq_knote_live_locked); still held until the handoff (wq_kevent_handoff)
		if (!wq_knote_live_locked(&events[i]))
		{
			wq_msg_drop(&events[i]);
			continue;
		}
		slot->gens[m] = gens[i];
		slot->events[m++] = events[i];
	}
	libsimple_lock_unlock(&wq_qos_lock);
	if (m == 0)
	{
		libsimple_lock_lock(&wq_batch_lock);
		slot->used = false;
		libsimple_lock_unlock(&wq_batch_lock);
		sem_up(&wq_batch_free_sem);
		return;
	}

	slot->data = (struct wq_kevent_data) {
		.events = slot->events,
		.nevents = m,
		.sem = 0,
		.capacity = WQ_KEVENT_RETURN_MAX,
		.returned = wq_batch_returned,
	};
	sys_workq_kernreturn(WQOPS_QUEUE_REQTHREAD_FOR_KEVENT, &slot->data, 1, priority);
}

extern void sigexc_setup2(void);
extern long sys_open(const char* filename, int flags, unsigned int mode);
extern long sys_getpid(void);
extern void __simple_fprintf(int fd, const char* format, ...);

// x86Sim (debug): if /private/var/tmp/x86sim-wqdbg exists, the manager logs the events it receives to
// /private/tmp/x86sim-wqmgr.<pid>.log: the first 300, then one in 20000 (finds a knote that fires nonstop)
static int wq_dbg_fd = -2; // -2: not looked up yet
static unsigned long wq_dbg_n;

// Whether the trace is on (looked up by the first caller). Test it before formatting anything for the trace
static bool wq_dbg_on(void)
{
	if (wq_dbg_fd == -2)
	{
		int probe = sys_open("/private/var/tmp/x86sim-wqdbg", O_RDONLY, 0);
		wq_dbg_fd = -1;
		if (probe >= 0)
		{
			char path[64];
			close_internal(probe);
			__simple_sprintf(path, "/private/tmp/x86sim-wqmgr.%d.log", (int) sys_getpid());
			wq_dbg_fd = sys_open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
		}
	}
	return wq_dbg_fd >= 0;
}

static void wq_dbg_event(const struct kevent64_s* ev, bool live, uint32_t qos, uint64_t workloop)
{
	if (!wq_dbg_on())
		return;
	wq_dbg_n++;
	if (wq_dbg_n > 20000)
		return;
	struct { long s; long ns; } ts = {0, 0};
	LINUX_SYSCALL(__NR_clock_gettime, 0 /* CLOCK_REALTIME */, &ts);
	__simple_fprintf(wq_dbg_fd, "%ld.%ld ev #%lu ident=%llx filter=%d flags=0x%x fflags=0x%x data=%lld udata=%llx ext0=%llx ext1=%llx live=%d qos=0x%x wl=%llx\n",
		ts.s, ts.ns / 1000000 + 1000, wq_dbg_n, (unsigned long long) ev->ident, ev->filter, ev->flags, ev->fflags, (long long) ev->data,
		(unsigned long long) ev->udata, (unsigned long long) ev->ext[0], (unsigned long long) ev->ext[1], live, qos,
		(unsigned long long) workloop);
}

// x86Sim (debug, same switch): one timestamped line (ms field is 1000 + ms)
void wq_dbg_line(const char* what, long a, long b, long c)
{
	if (!wq_dbg_on())
		return;
	struct { long s; long ns; } ts = {0, 0};
	LINUX_SYSCALL(__NR_clock_gettime, 0 /* CLOCK_REALTIME */, &ts);
	__simple_fprintf(wq_dbg_fd, "%ld.%ld %s %lx %lx %lx\n", ts.s, ts.ns / 1000000 + 1000, what, a, b, c);
}

static void* wq_kevent_manager(void* unused)
{
	struct kevent64_s ev64[WQ_KEVENT_BATCH];
	struct kevent_qos_s mgr[WQ_KEVENT_BATCH], work[WQ_KEVENT_BATCH];
	uint32_t mgr_gen[WQ_KEVENT_BATCH], work_gen[WQ_KEVENT_BATCH];

	// This thread is created from inside a syscall and inherits its signal mask.
	// darlingserver interrupts a thread with SIGNAL_S2C when it needs the process to
	// act for it (e.g. map out-of-line data of a Mach message this thread receives
	// through a kqueue); blocked, that deadlocks the server and the process.
	sigexc_setup2();

	for (;;)
	{
		int i, nmgr = 0, nwork = 0;
		int n = sys_kevent64(default_kq, NULL, 0, ev64, WQ_KEVENT_BATCH, 0, NULL);
		if (n <= 0)
		{
			if (n < 0 && n != -EINTR)
				__simple_printf("wq_kevent_manager: kevent64 failed: %d\n", n);
			continue;
		}

		for (i = 0; i < n; i++)
		{
			struct kevent_qos_s ev;
			uint64_t workloop;
			uint32_t gen = 0;
			kevent_64_to_qos(&ev64[i], &ev);
			// x86Sim: drop events of knotes deleted since the copyout (see wq_knote_live_locked); hold the others
			// (wq_knote_hold)
			if (!wq_knote_hold(&ev, &gen))
			{
				wq_dbg_event(&ev64[i], false, 0, 0);
				continue;
			}
			wq_msg_copy(&ev);
			ev.qos = wq_qos_lookup(&ev, &workloop);
			wq_dbg_event(&ev64[i], true, ev.qos, workloop);
			if (workloop != 0)
			{
				wq_knote_unhold(&ev, gen);
				wl_post_event(workloop, &ev);
				continue;
			}
			WQDBG("manager: event ident=%llu filter=%d flags=0x%x qos=0x%x\n", (unsigned long long) ev.ident, ev.filter, ev.flags, ev.qos);
			if (ev.qos & PTHREAD_PRIORITY_EVENT_MANAGER_FLAG)
			{
				mgr_gen[nmgr] = gen;
				mgr[nmgr++] = ev;
			}
			else
			{
				work_gen[nwork] = gen;
				work[nwork++] = ev;
			}
		}

		if (nmgr > 0)
			wq_deliver(mgr, mgr_gen, nmgr, PTHREAD_PRIORITY_EVENT_MANAGER_FLAG);
		if (nwork > 0)
			wq_deliver(work, work_gen, nwork, WQ_KEVENT_PRIORITY);
	}
	return NULL;
}

static void wq_start_manager(void* context)
{
	int (*create)(void** thread, const void* attr, void* (*start)(void*), void* arg)
		= darling_foreign_hook("pthread_create");
	void* thread;

	if (create == NULL || create(&thread, NULL, wq_kevent_manager, NULL) != 0)
		__simple_printf("kevent workq: failed to start the manager thread\n");
}

static long kevent_qos_workq_async(const struct kevent_qos_s* changelist, int nchanges,
		struct kevent_qos_s* eventlist, int nevents, unsigned int flags)
{
	struct timespec zero = {};
	int i, nout = 0;

	libsimple_once(&wq_manager_once, wq_start_manager, NULL);
	WQDBG("workq kevent: nchanges=%d nevents=%d flags=0x%x\n", nchanges, nevents, flags);

	if (changelist != NULL && nchanges > 0)
	{
		// EV_RECEIPT makes every change produce a result, so no ready event is consumed here
		struct kevent64_s* rc64 = __builtin_alloca(nchanges * sizeof(struct kevent64_s));
		int nr = wq_apply_changes(changelist, nchanges, rc64, 0);

		if (nr < 0)
			return nr;

		for (i = 0; i < nr; i++)
		{
			if (!(rc64[i].flags & EV_ERROR) || rc64[i].data == 0)
				continue;
			if (eventlist == NULL || nout >= nevents)
				return -rc64[i].data;
			kevent_64_to_qos(&rc64[i], &eventlist[nout++]);
		}
	}

	// Only errors were requested, or the thread is about to park: events go to the manager
	if (flags & (KEVENT_FLAG_ERROR_EVENTS | KEVENT_FLAG_PARKING))
		return nout;

	if (eventlist != NULL && nevents > nout)
	{
		struct kevent64_s* ev64 = __builtin_alloca((nevents - nout) * sizeof(struct kevent64_s));
		int n = sys_kevent64(default_kq, NULL, 0, ev64, nevents - nout, 0, &zero);

		for (i = 0; i < n; i++)
			kevent_64_to_qos(&ev64[i], &eventlist[nout++]);
	}
	return nout;
}
#endif

extern long sys_open(const char* filename, int flags, unsigned int mode);
extern void __simple_fprintf(int fd, const char* format, ...);

#ifndef VARIANT_DYLD
/*
 * x86Sim: workloop kqueues (kevent_id, KEVENT_FLAG_WORKLOOP) for foreign
 * libSystems. libdispatch drives every serial queue hierarchy through one.
 *
 * Emulated subset, following XNU's kern_event.c:
 * - NOTE_WL_THREAD_REQUEST knotes (with debounce): while one exists, or events
 *   are queued, and no thread is servicing the workloop, a workqueue thread is
 *   started with WQ_FLAG_THREAD_WORKLOOP. Its batch is the thread request event
 *   followed by the queued events; the workloop id sits just before the batch.
 * - Other filters are registered on the workq kqueue and tagged with their
 *   workloop; the manager thread queues their events on it.
 * - Sync knotes (dispatch_sync): NOTE_WL_SYNC_WAIT blocks until the knote is
 *   woken by NOTE_WL_SYNC_WAKE (which with EV_ADD may create it already woken)
 *   or deleted; the knote lives until EV_DELETE. No priority inheritance or
 *   ownership tracking.
 * A servicer that calls kevent_id with an event list receives queued events.
 */
#define WL_MAX 256
// the events a servicer is handed at most in one batch (after the thread request)
#define WL_EVENTS 64
// queued events of one workloop past which this is logged (once): with one event per knote (wl_merge_locked), only a
// workloop with that many knotes firing while its servicer is busy gets there
#define WL_PENDING_WARN 1024
#define WL_WAITERS 64

struct wl_batch
{
	uint64_t id; // libpthread reads keventlist[-1]
	struct kevent_qos_s events[WL_EVENTS + 1];
};

struct workloop
{
	uint64_t id;
	bool used;
	bool servicing;
	bool has_request;
	// x86Sim: as in XNU the thread request knote is EV_CLEAR: delivering it to a
	// servicer consumes it until it is touched again (EV_ADD/EV_ENABLE). It was
	// redelivered on every bind, waking servicers for a workloop nobody enqueued.
	bool request_active;
	// x86Sim: kqwl_owner: port name (low 2 bits masked) of the thread that owns the
	// workloop (uncontended dispatch_sync), learnt from NOTE_WL_DISCOVER_OWNER and
	// cleared by NOTE_WL_END_OWNERSHIP from that thread. No servicer runs while set.
	uint32_t owner;
	struct kevent_qos_s request;
	// x86Sim (#724): the events queued for the next servicer, as many as come. This was a fixed array of WL_EVENTS
	// and the manager dropped every event past it: a burst of process exits (jetsam SIGKILLing ~40 idle daemons in
	// one sweep, two EVFILT_PROC knotes on each) overflowed launchd_sim's workloop while it was being serviced, the
	// NOTE_EXITs past 64 were lost, and the daemons whose exits launchd_sim never saw stayed zombies it still called
	// running, whose Mach services hung their clients' sync XPC. XNU queues a knote's activation on the knote itself,
	// with no limit. The array grows (wl_pending_room_locked); a batch still takes at most WL_EVENTS (wl_bind_locked)
	// and the rest waits for the next one.
	int npending;
	int pending_cap;
	struct kevent_qos_s* pending;
	// the queue passed WL_PENDING_WARN once (logged once per workloop)
	bool pending_warned;
	struct wq_kevent_data data;
	struct wl_batch batch;
};

struct wl_waiter
{
	uint64_t workloop, ident;
	bool used, woken;
	bool blocked, deleted; // a thread waits on it; EV_DELETE came meanwhile
	int sem;
};

static struct workloop wl_table[WL_MAX];
static struct wl_waiter wl_waiters[WL_WAITERS];
static libsimple_lock_t wl_lock = LIBSIMPLE_LOCK_INITIALIZER;
static int wl_log_fd = -1;

extern long sys_getpid(void);

// One log per process: /private/tmp/x86sim-workloop.<pid>.log
#define WLLOG(...) do { \
		if (wl_log_fd < 0) { \
			char wl_log_path[64]; \
			__simple_sprintf(wl_log_path, "/private/tmp/x86sim-workloop.%d.log", (int) sys_getpid()); \
			wl_log_fd = sys_open(wl_log_path, O_WRONLY | O_CREAT | O_APPEND, 0644); \
		} \
		__simple_fprintf(wl_log_fd, __VA_ARGS__); \
	} while (0)

static void wl_returned(struct wq_kevent_data* data);


// x86Sim (#724): room for `n` more queued events on the workloop (its pending array grown as needed); false only
// when that memory can't be had. Called with wl_lock held (the kqueue allocator takes only its own lock).
static bool wl_pending_room_locked(struct workloop* wl, int n)
{
	int cap = wl->pending_cap;
	struct kevent_qos_s* grown;

	if (wl->npending + n <= cap)
		return true;
	if (cap == 0)
		cap = WL_EVENTS;
	while (cap < wl->npending + n)
		cap *= 2;
	grown = __darling_kqueue_realloc(wl->pending, cap * sizeof(struct kevent_qos_s));
	if (grown == NULL)
		return false;
	wl->pending = grown;
	wl->pending_cap = cap;
	return true;
}

// mach_port_name_t of a thread as libdispatch stores it in dq_state, low 2 bits masked
static uint32_t wl_port_mask(uint64_t name)
{
	return (uint32_t) name & ~0x3u;
}

static uint32_t wl_self(void)
{
	return wl_port_mask((uintptr_t) _pthread_getspecific_direct(_PTHREAD_TSD_SLOT_MACH_THREAD_SELF));
}

// x86Sim (debug): with /private/var/tmp/x86sim-wqdbg, the workloop trace goes to the same timestamped log. Every
// kevent_id passes here, in part with wl_lock held, so nothing is formatted while the trace is off
#define WLTRACE(...) do { \
		if (wq_dbg_on()) \
		{ \
			char wl_trace_buf[256]; \
			__simple_snprintf(wl_trace_buf, sizeof(wl_trace_buf), __VA_ARGS__); \
			wq_dbg_line(wl_trace_buf, 0, 0, 0); \
		} \
	} while (0)

static struct workloop* wl_get_locked(uint64_t id)
{
	struct workloop* free_slot = NULL;
	int i;

	// x86Sim: workloops were never freed, so a process that made more than WL_MAX of
	// them over its life (backboardd: an XPC connection, and so a workloop, per Metal
	// reconnect) got ENOMEM from kevent_id, and libdispatch crashed in
	// _dispatch_event_loop_poke ("Unexpected error from kernel"). An idle entry (not
	// serviced, no thread request, no queued events) is the same as no entry, so its
	// slot can be taken by another id; the next use of its own id starts it afresh.
	for (i = 0; i < WL_MAX; i++)
	{
		struct workloop* wl = &wl_table[i];
		if (wl->used && wl->id == id)
			return wl;
		if (free_slot == NULL && (!wl->used || (!wl->servicing && !wl->has_request && wl->npending == 0 && !wl->owner)))
			free_slot = wl;
	}
	if (free_slot == NULL)
	{
		WLLOG("workloop table full (id 0x%llx)\n", (unsigned long long) id);
		return NULL;
	}
	free_slot->id = id;
	free_slot->used = true;
	free_slot->servicing = false;
	free_slot->has_request = false;
	free_slot->request_active = false;
	free_slot->owner = 0;
	free_slot->npending = 0;
	free_slot->pending_warned = false;
	return free_slot;
}

// Called with wl_lock held. Returns true if the caller must request the thread
// (after unlocking) with wl_request_thread.
static bool wl_bind_locked(struct workloop* wl)
{
	int n = 0;
	bool deliver_request = wl->has_request && wl->request_active;

	// x86Sim: no servicer while a thread owns the workloop (XNU kqworkloop_wakeup)
	if (wl->servicing || wl->owner != 0 || (!deliver_request && wl->npending == 0))
		return false;

	if (deliver_request)
	{
		wl->request_active = false;
		struct kevent_qos_s* ev = &wl->batch.events[n++];
		*ev = wl->request;
		ev->flags &= ~(EV_ADD | EV_DELETE | EV_ERROR | EV_RECEIPT);
		ev->data = 0;
	}
	// x86Sim (#724): a batch holds WL_EVENTS; the rest stays queued for the next one (bound when this servicer returns)
	int take = wl->npending < WL_EVENTS ? wl->npending : WL_EVENTS;
	memmove(&wl->batch.events[n], wl->pending, take * sizeof(struct kevent_qos_s));
	memmove(wl->pending, &wl->pending[take], (wl->npending - take) * sizeof(struct kevent_qos_s));
	n += take;
	wl->npending -= take;

	wl->batch.id = wl->id;
	wl->data = (struct wq_kevent_data) {
		.events = wl->batch.events,
		.nevents = n,
		.workloop = 1,
		.capacity = WL_EVENTS + 1,
		.returned = wl_returned,
	};
	wl->servicing = true;
	WLTRACE("bind 0x%llx: %d events (request %d)\n", (unsigned long long) wl->id, n, deliver_request);
	return true;
}

static void wl_request_thread(struct workloop* wl)
{
	uint32_t prio = wl->has_request && wl->request.qos != 0 ? wl->request.qos : WQ_KEVENT_PRIORITY;
	sys_workq_kernreturn(WQOPS_QUEUE_REQTHREAD_FOR_KEVENT, &wl->data, 1, prio & ~PTHREAD_PRIORITY_EVENT_MANAGER_FLAG);
}

// Drop queued events for a knote that was deleted or disabled. x86Sim: an EV_UDATA_SPECIFIC knote is
// (ident, filter, udata), as in libkqueue: two dispatch sources on one target (two DISPATCH_SOURCE_TYPE_PROC
// sources on a child) are two knotes, and the first one's EV_ONESHOT delete or EV_DISPATCH disable dropped the
// other's queued event with it.
static bool wl_event_of(const struct kevent_qos_s* ev, const struct kevent_qos_s* ch)
{
	return ev->ident == ch->ident && ev->filter == ch->filter
		&& (!(ch->flags & EV_UDATA_SPECIFIC) || ev->udata == ch->udata);
}

static void wl_purge_locked(struct workloop* wl, const struct kevent_qos_s* ch)
{
	int i, n = 0;
	for (i = 0; i < wl->npending; i++)
	{
		if (wl_event_of(&wl->pending[i], ch))
		{
			wq_msg_drop(&wl->pending[i]);
			continue;
		}
		wl->pending[n++] = wl->pending[i];
	}
	wl->npending = n;
}

// x86Sim: whether the workloop has an event queued for the knote of change `ch` (see wq_apply_changes). A workloop
// timer fired while its workloop was serviced, and the servicer then deleted it to reprogram it: libkqueue had
// dropped the one-shot knote at the copyout, the delete failed with ENOENT ("BUG in libdispatch client: kevent
// delete", runningboardd), where XNU finds the knote and drops its activation
static bool wl_has_pending(uint64_t id, const struct kevent_qos_s* ch)
{
	bool found = false;
	int i, j;

	libsimple_lock_lock(&wl_lock);
	for (i = 0; i < WL_MAX && !found; i++)
	{
		struct workloop* wl = &wl_table[i];
		if (!wl->used || wl->id != id)
			continue;
		for (j = 0; j < wl->npending && !found; j++)
			found = wl_event_of(&wl->pending[j], ch);
	}
	libsimple_lock_unlock(&wl_lock);
	return found;
}

// x86Sim (#724): XNU keeps one activation per knote. A knote that fires again before its queued event reached a
// servicer updates that event (its filter's f_event: EV_CLEAR filters accumulate fflags, a timer or signal counts the
// firings, a user event or a fd reports its latest state), so a workloop's queue never holds more events than it has
// knotes. Here each firing the manager copied out was queued again: a knote that keeps firing (a repeating timer, an
// EV_CLEAR user or proc event) while the servicer is held (owned through dispatch_sync, say) grew the queue without
// bound, and the servicer then got N copies of it. A firing is merged into the queued event of its knote (ident,
// filter, udata: two EV_UDATA_SPECIFIC knotes on one process, as launchd_sim has, stay apart). Not a mach port's: each
// of those events carries its own message. Not into a queued EV_ONESHOT event either: that one ends its registration,
// so a later firing is a new registration's. Called with wl_lock held; false when the event is to be queued.
static bool wl_merge_locked(struct workloop* wl, const struct kevent_qos_s* ev)
{
	int i;

	if (ev->filter == EVFILT_MACHPORT || (ev->flags & (EV_ERROR | EV_DELETE)))
		return false;
	for (i = 0; i < wl->npending; i++)
	{
		struct kevent_qos_s* queued = &wl->pending[i];
		if (queued->ident != ev->ident || queued->filter != ev->filter || queued->udata != ev->udata
				|| (queued->flags & (EV_ERROR | EV_DELETE | EV_ONESHOT)))
			continue;
		queued->flags |= ev->flags;
		switch (ev->filter)
		{
			case EVFILT_TIMER:
			case EVFILT_SIGNAL:
				// expirations / deliveries since the last event
				queued->data += ev->data;
				queued->fflags |= ev->fflags;
				break;
			case EVFILT_USER:
				// the knote's current fflags and data
				queued->fflags = ev->fflags;
				queued->data = ev->data;
				break;
			case EVFILT_PROC:
				// the events so far; data is the exit status once NOTE_EXIT is among them
				queued->fflags |= ev->fflags;
				if (ev->fflags & NOTE_EXIT)
					queued->data = ev->data;
				break;
			default:
				// fds, vnodes, ...: what happened so far and the latest state
				queued->fflags |= ev->fflags;
				queued->data = ev->data;
				break;
		}
		memcpy(queued->ext, ev->ext, sizeof(queued->ext));
		return true;
	}
	return false;
}

static void wl_post_event(uint64_t id, const struct kevent_qos_s* ev)
{
	struct workloop* wl;
	bool request = false;

	WLTRACE("event 0x%llx: ident=0x%llx filter=%d flags=0x%x fflags=0x%x data=0x%llx ext=%llx,%llx\n",
		(unsigned long long) id, (unsigned long long) ev->ident, ev->filter, ev->flags, ev->fflags,
		(unsigned long long) ev->data, (unsigned long long) ev->ext[0], (unsigned long long) ev->ext[1]);
	libsimple_lock_lock(&wl_lock);
	// x86Sim: a delete recorded before this is skipped here; one recorded after purges it
	if (!wq_knote_live(ev))
	{
		libsimple_lock_unlock(&wl_lock);
		wq_msg_drop(ev);
		return;
	}
	wl = wl_get_locked(id);
	if (wl != NULL)
	{
		if (wl_merge_locked(wl, ev))
			;
		else if (wl_pending_room_locked(wl, 1))
		{
			wl->pending[wl->npending++] = *ev;
			if (wl->npending >= WL_PENDING_WARN && !wl->pending_warned)
			{
				wl->pending_warned = true;
				WLLOG("workloop 0x%llx: %d events queued (servicing %d, owner 0x%x)\n", (unsigned long long) id,
					wl->npending, wl->servicing, wl->owner);
			}
		}
		else
		{
			WLLOG("workloop 0x%llx: no memory to queue an event (%d queued)\n", (unsigned long long) id, wl->npending);
			wq_msg_drop(ev);
		}
		request = wl_bind_locked(wl);
	}
	else
		wq_msg_drop(ev);
	libsimple_lock_unlock(&wl_lock);

	if (request)
		wl_request_thread(wl);
}

// The servicing thread returned (WQOPS_THREAD_WORKLOOP_RETURN)
static void wl_returned(struct wq_kevent_data* data)
{
	struct workloop* wl = (struct workloop*) ((char*) data - offsetof(struct workloop, data));
	int n = data->nevents, nerr = 0;
	struct kevent_qos_s errors[WL_EVENTS];
	bool request;

	WLTRACE("return 0x%llx: %d changes\n", (unsigned long long) wl->id, n);
	// x86Sim: XNU applies the changes a servicer returns (KEVENT_FLAG_PARKING) and hands
	// their errors back to it, e.g. an ESTALE "leave" that libdispatch then redrives. They
	// were dropped, and the first error also stopped the remaining changes.
	if (n > 0)
		nerr = sys_kevent_id(wl->id, data->events, n < WL_EVENTS ? n : WL_EVENTS, errors, WL_EVENTS, NULL, NULL,
			KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_ERROR_EVENTS);
	if (nerr < 0)
		nerr = 0;

	libsimple_lock_lock(&wl_lock);
	// the servicer is never the owner (XNU kqueue_threadreq_bind)
	if (wl->owner == wl_self())
		wl->owner = 0;
	if (nerr > 0)
	{
		if (!wl_pending_room_locked(wl, nerr))
		{
			int room = wl->pending_cap - wl->npending;
			WLLOG("workloop 0x%llx: no memory to queue the errors of returned changes: %d of %d dropped\n",
				(unsigned long long) wl->id, nerr - room, nerr);
			nerr = room;
		}
		memmove(&wl->pending[nerr], wl->pending, wl->npending * sizeof(struct kevent_qos_s));
		memmove(wl->pending, errors, nerr * sizeof(struct kevent_qos_s));
		wl->npending += nerr;
	}
	wl->servicing = false;
	request = wl_bind_locked(wl);
	libsimple_lock_unlock(&wl_lock);

	if (request)
		wl_request_thread(wl);
}

// Debounce: the change only applies if (*addr & mask) == (value & mask)
// x86Sim: like filt_wlupdate, the loaded value goes back in ext[VALUE] (libdispatch redrives
// an ESTALE error from it), and ownership is discovered/ended here
static bool wl_stale(struct workloop* wl, struct kevent_qos_s* ch)
{
	const uint64_t* addr = (const uint64_t*) ch->ext[EV_EXTIDX_WL_ADDR];
	uint32_t new_owner = wl->owner;
	bool stale = false;

	if (addr != NULL)
	{
		uint64_t value = __atomic_load_n(addr, __ATOMIC_ACQUIRE);
		stale = ((value ^ ch->ext[EV_EXTIDX_WL_VALUE]) & ch->ext[EV_EXTIDX_WL_MASK]) != 0;
		ch->ext[EV_EXTIDX_WL_VALUE] = value;
		if (!stale && (ch->fflags & NOTE_WL_DISCOVER_OWNER) && wl_port_mask(value) != 0)
			new_owner = wl_port_mask(value);
	}
	if ((ch->fflags & NOTE_WL_END_OWNERSHIP) && new_owner == wl_self())
		new_owner = 0;
	if (new_owner != wl->owner)
		WLTRACE("  owner 0x%llx: 0x%x -> 0x%x\n", (unsigned long long) wl->id, wl->owner, new_owner);
	wl->owner = new_owner;
	return stale;
}

// Apply one EVFILT_WORKLOOP change; returns 0 or a (positive) errno
static int wl_change(uint64_t id, struct kevent_qos_s* ch)
{
	uint32_t cmd = ch->fflags & NOTE_WL_COMMANDS_MASK;
	struct workloop* wl;
	struct wl_waiter* waiter = NULL;
	bool request = false;
	int err = 0, i;

	libsimple_lock_lock(&wl_lock);
	wl = wl_get_locked(id);
	if (wl == NULL)
		err = ENOMEM;
	else if (wl_stale(wl, ch))
	{
		err = (ch->fflags & NOTE_WL_IGNORE_ESTALE) ? 0 : ESTALE;
		// ending ownership may let a pending thread request run
		request = wl_bind_locked(wl);
	}
	else if (cmd == NOTE_WL_THREAD_REQUEST)
	{
		if (ch->flags & (EV_DELETE | EV_DISABLE))
		{
			wl->has_request = false;
			wl->request_active = false;
			request = wl_bind_locked(wl);
		}
		else if ((ch->flags & EV_ADD) || wl->has_request)
		{
			uint32_t qos = wl->request.qos;
			wl->request = *ch;
			if (wl->has_request && !(ch->fflags & NOTE_WL_UPDATE_QOS) && !(ch->flags & EV_ADD))
				wl->request.qos = qos;
			wl->has_request = true;
			wl->request_active = true;
			request = wl_bind_locked(wl);
		}
		else
			err = ENOENT;
	}
	else if (cmd == NOTE_WL_SYNC_WAIT || cmd == NOTE_WL_SYNC_WAKE)
	{
		struct wl_waiter* w = NULL;
		for (i = 0; i < WL_WAITERS; i++)
		{
			if (wl_waiters[i].used && !wl_waiters[i].deleted && wl_waiters[i].workloop == id && wl_waiters[i].ident == ch->ident)
			{
				w = &wl_waiters[i];
				break;
			}
		}
		if (w == NULL && (ch->flags & EV_ADD) && !(ch->flags & EV_DELETE))
		{
			for (i = 0; i < WL_WAITERS && wl_waiters[i].used; i++);
			if (i < WL_WAITERS)
			{
				w = &wl_waiters[i];
				*w = (struct wl_waiter) { .workloop = id, .ident = ch->ident, .used = true };
			}
			else
				WLLOG("workloop: too many sync waiters\n");
		}

		if (w == NULL)
			err = (ch->flags & EV_ADD) ? ENOMEM : ENOENT;
		else if (ch->flags & EV_DELETE)
		{
			// a blocked waiter is released and frees the entry itself
			if (!w->woken)
			{
				w->woken = true;
				sem_up(&w->sem);
			}
			if (w->blocked)
				w->deleted = true;
			else
				w->used = false;
		}
		else if (cmd == NOTE_WL_SYNC_WAKE)
		{
			if (!w->woken)
			{
				w->woken = true;
				sem_up(&w->sem);
			}
		}
		else if (!w->woken)
		{
			waiter = w;
			w->blocked = true;
		}
		if (err == 0)
			request = wl_bind_locked(wl);
	}
	else if (cmd != 0)
	{
		WLLOG("workloop 0x%llx: unhandled fflags 0x%x flags 0x%x\n", (unsigned long long) id, ch->fflags, ch->flags);
		err = ENOTSUP;
	}
	libsimple_lock_unlock(&wl_lock);

	if (request)
		wl_request_thread(wl);
	if (waiter != NULL)
	{
		WLTRACE("  sync wait 0x%llx\n", (unsigned long long) ch->ident);
		// x86Sim: blocked, a workqueue thread doesn't hold a workqueue slot (workq_kernreturn.c)
		const bool wq_thread = wq_sync_wait_begin();
		while (!__atomic_load_n(&waiter->woken, __ATOMIC_ACQUIRE))
			sem_down(&waiter->sem, -1);
		if (wq_thread)
			wq_sync_wait_end();
		libsimple_lock_lock(&wl_lock);
		waiter->blocked = false;
		if (waiter->deleted)
			waiter->used = false;
		libsimple_lock_unlock(&wl_lock);
	}
	return err;
}

long sys_kevent_id(unsigned long long id, const struct kevent_qos_s *changelist, int nchanges,
			struct kevent_qos_s *eventlist, int nevents,
			void* data_out, unsigned long* data_available, unsigned int flags)
{
	int i, nout = 0;

	if (!darling_foreign_libsystem())
		return -ENOSYS;
	libsimple_once(&wq_manager_once, wq_start_manager, NULL);
	WLTRACE("kevent_id 0x%llx: nchanges=%d nevents=%d flags=0x%x\n", id, nchanges, nevents, flags);

	for (i = 0; i < nchanges; i++)
	{
		struct kevent_qos_s chcopy = changelist[i];
		struct kevent_qos_s* ch = &chcopy;
		int err;

		WLTRACE("  ident=0x%llx filter=%d flags=0x%x fflags=0x%x qos=0x%x ext=%llx,%llx,%llx,%llx\n",
			(unsigned long long) ch->ident, ch->filter, ch->flags, ch->fflags, ch->qos,
			(unsigned long long) ch->ext[0], (unsigned long long) ch->ext[1],
			(unsigned long long) ch->ext[2], (unsigned long long) ch->ext[3]);

		if (is_sync_ipc(ch))
			err = 0;
		else if (ch->filter == EVFILT_WORKLOOP)
			err = wl_change(id, ch);
		else
		{
			struct kevent64_s rc;
			int nr = wq_apply_changes(ch, 1, &rc, id);
			err = nr < 0 ? -nr : ((nr > 0 && (rc.flags & EV_ERROR)) ? rc.data : 0);
			if (ch->flags & (EV_DELETE | EV_DISABLE))
			{
				libsimple_lock_lock(&wl_lock);
				struct workloop* wl = wl_get_locked(id);
				if (wl != NULL)
					wl_purge_locked(wl, ch);
				libsimple_lock_unlock(&wl_lock);
			}
		}

		if (err == 0)
			continue;
		WLTRACE("  -> error %d\n", err);
		if (eventlist == NULL || nout >= nevents)
			return -err;
		eventlist[nout] = *ch;
		eventlist[nout].flags = ch->flags | EV_ERROR; // x86Sim: XNU keeps the flags
		eventlist[nout].data = err;
		nout++;
	}

	if (flags & KEVENT_FLAG_ERROR_EVENTS)
		return nout;

	// The servicer (or a thread about to park) picks up events queued meanwhile
	if (eventlist != NULL && nevents > nout)
	{
		libsimple_lock_lock(&wl_lock);
		struct workloop* wl = wl_get_locked(id);
		if (wl != NULL && wl->npending > 0)
		{
			int n = wl->npending < nevents - nout ? wl->npending : nevents - nout;
			memmove(&eventlist[nout], wl->pending, n * sizeof(struct kevent_qos_s));
			// x86Sim: their messages are the servicer's until it returns its batch, as its bound ones (wq_msg_copy)
			wq_msgs_hand(&eventlist[nout], n, &wl->data);
			memmove(wl->pending, &wl->pending[n], (wl->npending - n) * sizeof(struct kevent_qos_s));
			wl->npending -= n;
			nout += n;
		}
		libsimple_lock_unlock(&wl_lock);
	}
	return nout;
}
#else
long sys_kevent_id(unsigned long long id, const struct kevent_qos_s *changelist, int nchanges,
			struct kevent_qos_s *eventlist, int nevents,
			void* data_out, unsigned long* data_available, unsigned int flags)
{
	return -ENOSYS;
}
#endif
