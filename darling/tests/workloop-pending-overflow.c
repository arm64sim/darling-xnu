/* Copyright (C) 2026 Lubos Dolezel */

/*
 * x86Sim (#724): a workloop being serviced queues the events that fire meanwhile for its next servicer: every knote's,
 * however many there are, and one event per knote, as XNU does. The queue was a fixed array of 64 and the rest were
 * dropped: a burst of process exits (jetsam SIGKILLing ~40 idle daemons at once, two EVFILT_PROC knotes on each) lost
 * NOTE_EXITs on launchd_sim's workloop, and the daemons it never reaped stayed zombies it still called running.
 *
 * Runs in a simulator process (kevent_id's workloops are only there for a foreign libSystem); run-workloop-pending-
 * overflow.sh builds it for the arm64 iOS simulator and runs each mode on a booted x86Sim phone. The servicer of one
 * workloop is held while its knotes fire, then released:
 *   overflow  200 EVFILT_USER knotes fire once each: all 200 events reach a servicer
 *   errors    as overflow, and the held servicer returns 40 changes that fail (deletes of knotes that don't exist):
 *             the next servicers get all 200 events and all 40 errors
 *   merge     one knote fires 20 times and another once: each reaches a servicer once
 * The firings are known to be queued before the release: a sentinel knote on a second workloop fires after them, and
 * the manager thread takes the kqueue's events in the order they fired and queues them in that order.
 * Exit 0 on success, 1 when events were lost or duplicated (the counts are printed), 2-8 for a setup failure.
 */
#define PRIVATE 1
#include <dlfcn.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <unistd.h>

#ifndef EVFILT_WORKLOOP
/* the simulator SDK's sys/event.h has none of the private part (bsd/sys/event.h) */
struct kevent_qos_s {
    uint64_t ident;
    int16_t filter;
    uint16_t flags;
    int32_t qos;
    uint64_t udata;
    uint32_t fflags;
    uint32_t xflags;
    int64_t data;
    uint64_t ext[4];
};
#define EVFILT_WORKLOOP (-17)
#define NOTE_WL_THREAD_REQUEST 0x00000001
#define KEVENT_FLAG_IMMEDIATE 0x000001
#define KEVENT_FLAG_ERROR_EVENTS 0x000002
#define KEVENT_FLAG_WORKLOOP 0x000400
#endif
#ifndef KEVENT_FLAG_WORKQ
#define KEVENT_FLAG_WORKQ 0x000020
#endif

enum {
    EventCount = 200,  /* knotes 1..EventCount */
    ErrorCount = 40,   /* failing changes the held servicer returns: deletes of knotes ErrorBase+1.. */
    ErrorBase = 100000,
    RepeatIdent = 500, /* merge: fires Repeats times */
    OnceIdent = 501,   /* merge: fires once */
    Repeats = 20,
    /* the sentinel, on sync_id. Its own ident: here every workloop's knotes are in one kqueue, keyed by ident and
       filter (only timers get one per workloop), so a knote 1 on loop_id would take over a sentinel 1 */
    SyncIdent = 900000,
};
static const uint64_t loop_id = 0x90002a000;
static const uint64_t sync_id = 0x90002b000;
static enum { Overflow, Errors, Merge } mode;
static atomic_int binds;
static atomic_int delivered;
static atomic_int repeat_delivered;
static atomic_int once_delivered;
static atomic_int errors_delivered;
static atomic_int error_count;
static atomic_int synced;
static atomic_bool held;
static atomic_bool release;
static int (*submit)(uint64_t, const struct kevent_qos_s *, int, struct kevent_qos_s *,
                     int, void *, size_t *, unsigned);

static int change(uint64_t loop, const struct kevent_qos_s *note)
{
    struct kevent_qos_s result;
    int count = submit(loop, note, 1, &result, 1, NULL, NULL,
                       KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_IMMEDIATE | KEVENT_FLAG_ERROR_EVENTS);
    return count < 0 ? errno : count ? (int)result.data : 0;
}

static int add_user(uint64_t loop, uint64_t ident)
{
    struct kevent_qos_s note = {
        .ident = ident, .filter = EVFILT_USER, .flags = EV_ADD | EV_CLEAR, .qos = 0x4ff,
    };
    return change(loop, &note);
}

static int trigger(uint64_t loop, uint64_t ident)
{
    struct kevent_qos_s note = {
        .ident = ident, .filter = EVFILT_USER, .fflags = NOTE_TRIGGER, .qos = 0x4ff,
    };
    return change(loop, &note);
}

/* fires the sentinel and waits for its servicer: every knote that fired before it is queued by then */
static bool sync_queued(void)
{
    int want = atomic_load(&synced) + 1;
    if (trigger(sync_id, SyncIdent))
        return false;
    for (int i = 0; i < 500 && atomic_load(&synced) < want; ++i)
        usleep(10000);
    return atomic_load(&synced) >= want;
}

static void worker(unsigned long priority)
{
    (void)priority;
}

static void kevent_worker(void **events, int *count)
{
    (void)events;
    *count = 0;
}

static void workloop_worker(uint64_t *id, void **events, int *count)
{
    struct kevent_qos_s *event = *events;
    if (*id == sync_id) {
        for (int i = 0; i < *count; ++i) {
            if (event[i].filter == EVFILT_USER && event[i].ident == SyncIdent)
                atomic_fetch_add(&synced, 1);
            else
                atomic_fetch_add(&error_count, 1);
        }
        *count = 0;
        return;
    }
    if (*id != loop_id)
        atomic_fetch_add(&error_count, 1);
    for (int i = 0; i < *count; ++i) {
        if (event[i].filter == EVFILT_USER && (event[i].flags & EV_ERROR)) {
            if (event[i].ident > ErrorBase && event[i].ident <= ErrorBase + ErrorCount && event[i].data == ENOENT)
                atomic_fetch_add(&errors_delivered, 1);
            else
                atomic_fetch_add(&error_count, 1);
        } else if (event[i].filter == EVFILT_USER) {
            if (event[i].ident == RepeatIdent)
                atomic_fetch_add(&repeat_delivered, 1);
            else if (event[i].ident == OnceIdent)
                atomic_fetch_add(&once_delivered, 1);
            else
                atomic_fetch_add(&delivered, 1);
        } else if (event[i].filter != EVFILT_WORKLOOP) {
            atomic_fetch_add(&error_count, 1);
        }
    }
    *count = 0;
    // the first servicer (the thread request's) is held while the knotes fire
    if (atomic_fetch_add(&binds, 1) == 0) {
        atomic_store(&held, true);
        while (!atomic_load(&release))
            usleep(1000);
        if (mode == Errors) {
            // changes go back in the event list, as libdispatch returns them
            for (int i = 0; i < ErrorCount; ++i)
                event[i] = (struct kevent_qos_s){
                    .ident = ErrorBase + 1 + i, .filter = EVFILT_USER, .flags = EV_DELETE, .qos = 0x4ff,
                };
            *count = ErrorCount;
        }
    }
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    if (!strcmp(argv[1], "overflow"))
        mode = Overflow;
    else if (!strcmp(argv[1], "errors"))
        mode = Errors;
    else if (!strcmp(argv[1], "merge"))
        mode = Merge;
    else
        return 2;
    int (*init)(void (*)(unsigned long), void (*)(void **, int *),
                void (*)(uint64_t *, void **, int *), int, int) =
        dlsym(RTLD_DEFAULT, "_pthread_workqueue_init_with_workloop");
    int (*workq_kevent)(int, const struct kevent_qos_s *, int, struct kevent_qos_s *, int,
                        void *, size_t *, unsigned) = dlsym(RTLD_DEFAULT, "kevent_qos");
    submit = dlsym(RTLD_DEFAULT, "kevent_id");
    if (!init || !submit || !workq_kevent)
        return 2;
    if (init(worker, kevent_worker, workloop_worker, 0, 0))
        return 3;
    // as libdispatch's first kevent (_dispatch_kevent_workqueue_init): sets up the process's workq kqueue
    if (workq_kevent(-1, NULL, 0, NULL, 0, NULL, NULL,
                     KEVENT_FLAG_WORKQ | KEVENT_FLAG_IMMEDIATE | KEVENT_FLAG_ERROR_EVENTS) < 0)
        return 2;

    if (add_user(sync_id, SyncIdent))
        return 4;
    if (mode == Merge) {
        if (add_user(loop_id, RepeatIdent) || add_user(loop_id, OnceIdent))
            return 4;
    } else {
        for (unsigned i = 1; i <= EventCount; ++i)
            if (add_user(loop_id, i))
                return 4;
    }

    struct kevent_qos_s request = {
        .ident = loop_id, .filter = EVFILT_WORKLOOP, .flags = EV_ADD | EV_ENABLE,
        .fflags = NOTE_WL_THREAD_REQUEST, .qos = 0x4ff,
    };
    if (change(loop_id, &request))
        return 5;
    for (int i = 0; i < 250 && !atomic_load(&held); ++i)
        usleep(20000);
    if (!atomic_load(&held))
        return 6;

    if (mode == Merge) {
        // each firing is taken by the manager before the next (sync_queued), so each is a separate event
        for (int i = 0; i < Repeats; ++i)
            if (trigger(loop_id, RepeatIdent) || !sync_queued())
                return 7;
        if (trigger(loop_id, OnceIdent))
            return 7;
    } else {
        for (unsigned i = 1; i <= EventCount; ++i)
            if (trigger(loop_id, i))
                return 7;
    }
    if (!sync_queued())
        return 8;
    atomic_store(&release, true);

    int want = mode == Merge ? 2 : EventCount + (mode == Errors ? ErrorCount : 0);
    for (int i = 0; i < 250; ++i) {
        int got = atomic_load(&delivered) + atomic_load(&repeat_delivered) + atomic_load(&once_delivered) +
                  atomic_load(&errors_delivered);
        if (got >= want)
            break;
        usleep(20000);
    }
    // more batches (duplicates) would show up as more than expected
    usleep(200000);

    printf("%s: delivered=%d errors delivered=%d repeat delivered=%d once delivered=%d binds=%d unexpected=%d\n",
           argv[1], atomic_load(&delivered), atomic_load(&errors_delivered), atomic_load(&repeat_delivered),
           atomic_load(&once_delivered), atomic_load(&binds), atomic_load(&error_count));
    bool ok = !atomic_load(&error_count);
    if (mode == Merge)
        ok = ok && atomic_load(&repeat_delivered) == 1 && atomic_load(&once_delivered) == 1;
    else
        ok = ok && atomic_load(&delivered) == EventCount &&
             atomic_load(&errors_delivered) == (mode == Errors ? ErrorCount : 0);
    return ok ? 0 : 1;
}
