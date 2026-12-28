/*
 * Every request for a workqueue thread wakes one. A parked thread that misses its wake finds the request only when
 * its idle timeout (15 s) ends, and a request that misses the end of another thread's run waits for good, so each
 * work item's time from the request to its start is taken:
 *  - many short items on serial queues, from several threads: threads park and are woken all the time
 *  - more items that sleep than the workqueue may have threads
 *  - one item at a time, with all threads parked
 *
 * Compile with the Darling SDK, the iOS simulator SDK or on macOS; prints "ok" and returns 0.
 */
#include <dispatch/dispatch.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define LONGEST_MS 5000
#define PRODUCERS 4
#define QUEUES 200

struct item {
    uint64_t requested;
    useconds_t sleep;
};

static dispatch_queue_t queues[QUEUES];
static dispatch_group_t group;
static _Atomic uint64_t longest;
static _Atomic long ran;

static void run(void *context)
{
    struct item *item = context;
    uint64_t waited = mach_absolute_time() - item->requested;
    uint64_t most = atomic_load(&longest);

    while (waited > most && !atomic_compare_exchange_weak(&longest, &most, waited))
        ;
    if (item->sleep)
        usleep(item->sleep);
    free(item);
    atomic_fetch_add(&ran, 1);
}

static void request(int queue, useconds_t sleep)
{
    struct item *item = malloc(sizeof(*item));

    item->requested = mach_absolute_time();
    item->sleep = sleep;
    dispatch_group_async_f(group, queues[queue], item, run);
}

static void *produce(void *first)
{
    for (int i = 0; i < 20000; i++)
        request((int)(intptr_t)first + i % 8, 0);
    return NULL;
}

static int report(const char *what, long requested)
{
    mach_timebase_info_data_t timebase;
    int late = dispatch_group_wait(group, dispatch_time(DISPATCH_TIME_NOW, 60 * NSEC_PER_SEC)) != 0;

    mach_timebase_info(&timebase);
    uint64_t ms = atomic_load(&longest) * timebase.numer / timebase.denom / 1000000;
    late |= ms > LONGEST_MS;
    printf("%s: %ld of %ld items ran, longest wait %llu ms%s\n", what, atomic_load(&ran), requested,
           (unsigned long long)ms, late ? " FAIL" : "");
    atomic_store(&longest, 0);
    atomic_store(&ran, 0);
    return late;
}

int main(void)
{
    pthread_t threads[PRODUCERS];
    int failures = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    group = dispatch_group_create();
    for (int i = 0; i < QUEUES; i++)
        queues[i] = dispatch_queue_create("workqueue-wake", NULL);

    for (int i = 0; i < PRODUCERS; i++)
        if (pthread_create(&threads[i], NULL, produce, (void *)(intptr_t)(i * 8)))
            return 2;
    for (int i = 0; i < PRODUCERS; i++)
        pthread_join(threads[i], NULL);
    failures += report("short items", PRODUCERS * 20000);

    for (int i = 0; i < 5 * QUEUES; i++)
        request(i % QUEUES, 2000);
    failures += report("more items than threads", 5 * QUEUES);

    for (int i = 0; i < 2000 && !failures; i++) {
        request(i % QUEUES, 0);
        dispatch_group_wait(group, dispatch_time(DISPATCH_TIME_NOW, 60 * NSEC_PER_SEC));
    }
    failures += report("one item at a time", 2000);

    if (!failures)
        printf("ok\n");
    return failures != 0;
}
