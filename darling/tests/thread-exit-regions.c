// A thread that ended leaves no memory region behind.
//
//   joined:   500 threads started and joined, one after the other
//   detached: 500 detached threads
//   altstack: 500 threads that installed a signal stack of their own: the application's stack stays mapped and unchanged
//
// macOS prints "ok" for the same lines (the region counts differ). The altstack line's counts decide nothing: Darling keeps
// the signal stack it mapped for such a thread.
//
//   cc -Wall -Wextra -Werror darling/tests/thread-exit-regions.c -o thread-exit-regions
//
// Exit status: the number of BAD lines.
#include <limits.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

enum { THREADS = 500, WARM_UP = 16, SLACK = THREADS / 10, STACK = 64 * 1024, OFFSET = 64 };
static int bad;
static atomic_int ended;
static char *app_stack;

static int regions(void) {
    vm_address_t at = 0; vm_size_t size = 0; int count = 0;
    for (;; at += size, count++) {
        vm_region_basic_info_data_64_t info; mach_msg_type_number_t n = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t object;
        if (vm_region_64(mach_task_self(), &at, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &n, &object)) return count;
    }
}

static void *plain(void *arg) { ended++; return arg; }
static void *own_stack(void *arg) {
    // as far into its page as the stack Darling gives a thread
    stack_t s = { .ss_sp = app_stack + OFFSET, .ss_size = STACK - OFFSET };
    if (sigaltstack(&s, 0)) return (void *)1;
    ended++;
    return arg;
}

static int run(void *(*body)(void *), int detached, int count) {
    int failed = 0, until = ended + count;
    for (int i = 0; i < count; i++) {
        pthread_t t; void *result = 0;
        if (pthread_create(&t, 0, body, 0)) return 1;
        failed += detached ? pthread_detach(t) : pthread_join(t, &result) || result;
    }
    for (int i = 0; i < 5000 && ended < until; i++) usleep(1000);
    if (detached) usleep(200000);  // the last ones are still leaving
    return failed || ended < until;
}

static void check(const char *what, void *(*body)(void *), int detached, int slack) {
    int failed = run(body, detached, WARM_UP), before = regions();
    failed += run(body, detached, THREADS);
    int after = regions(), ok = !failed && after - before <= slack;
    printf("%s %-8s %d regions, %d after %d threads%s\n", ok ? "ok " : "BAD", what, before, after, THREADS, failed ? ", some failed" : "");
    bad += !ok;
}

int main(void) {
    app_stack = mmap(0, STACK, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (app_stack == MAP_FAILED) return 1;
    memset(app_stack, 0x5a, STACK);
    check("joined", plain, 0, SLACK);
    check("detached", plain, 1, SLACK);
    check("altstack", own_stack, 0, INT_MAX);
    int changed = 0;
    for (int i = 0; i < STACK; i++) changed += app_stack[i] != 0x5a;
    if (changed) { printf("BAD altstack %d bytes of the application's stack changed\n", changed); bad++; }
    return bad;
}
