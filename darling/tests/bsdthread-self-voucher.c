// Setting the calling thread's voucher with BSDTHREAD_CTL_SET_SELF, which libsystem_kernel answers itself when the thread
// has that voucher already: the thread's voucher is the named one afterwards, whatever happened to the name or to the
// thread's voucher since the last call, and a name that is no voucher is refused.
#include <dlfcn.h>
#include <errno.h>
#include <mach/mach.h>
#include <mach/mach_voucher.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

enum { set_self = 0x100, set_voucher = 2 }; // XNU bsd/pthread/bsdthread_private.h and workqueue_internal.h
static int (*ctl)(uint32_t, uintptr_t, uintptr_t, uintptr_t);
extern kern_return_t thread_get_mach_voucher(thread_act_t, mach_voucher_selector_t, ipc_voucher_t*);
extern kern_return_t thread_set_mach_voucher(thread_act_t, ipc_voucher_t);
static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static int set(mach_port_name_t name)
{
    return ctl(set_self, 0, name, set_voucher) == 0 ? 0 : errno;
}

// the name of the thread's voucher as the kernel has it
static mach_port_name_t get(void)
{
    thread_t self = mach_thread_self();
    ipc_voucher_t voucher = MACH_PORT_NULL;
    kern_return_t kr = thread_get_mach_voucher(self, 0, &voucher);
    CHECK(kr == KERN_SUCCESS, "thread_get_mach_voucher: %d", kr);
    if (voucher != MACH_PORT_NULL)
        mach_port_deallocate(mach_task_self(), voucher);
    mach_port_deallocate(mach_task_self(), self);
    return voucher;
}

static mach_port_name_t create(uint32_t content)
{
    struct { mach_voucher_attr_recipe_data_t recipe; uint32_t content[4]; } data = {0};
    ipc_voucher_t voucher = MACH_PORT_NULL;
    data.recipe.key = MACH_VOUCHER_ATTR_KEY_USER_DATA;
    data.recipe.command = MACH_VOUCHER_ATTR_USER_DATA_STORE;
    data.recipe.content_size = sizeof(data.content);
    data.content[0] = content;
    data.content[1] = (uint32_t)getpid();
    kern_return_t kr = host_create_mach_voucher(mach_host_self(), (mach_voucher_attr_raw_recipe_array_t)&data, sizeof(data), &voucher);
    if (kr != KERN_SUCCESS)
        printf("host_create_mach_voucher: 0x%x\n", kr);
    return voucher;
}

static void* first_set(void* voucher)
{
    const mach_port_name_t name = (mach_port_name_t)(uintptr_t)voucher;
    CHECK(get() == MACH_PORT_NULL, "a new thread has a voucher");
    for (int i = 0; i < 3; i++) {
        CHECK(set(name) == 0, "set in a new thread");
        CHECK(get() == name, "a new thread's voucher, try %d", i);
    }
    return NULL;
}

static void* release(void* name)
{
    CHECK(mach_port_deallocate(mach_task_self(), (mach_port_name_t)(uintptr_t)name) == KERN_SUCCESS, "deallocate");
    return NULL;
}

static void in_thread(void* (*body)(void*), mach_port_name_t name)
{
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, body, (void*)(uintptr_t)name) == 0 && pthread_join(thread, NULL) == 0, "thread");
}

int main(void)
{
    ctl = (int (*)(uint32_t, uintptr_t, uintptr_t, uintptr_t))dlsym(RTLD_DEFAULT, "__bsdthread_ctl");
    if (ctl == NULL)
        return 2;
    mach_port_options_t options = { .flags = MPO_INSERT_SEND_RIGHT };
    mach_port_name_t port;
    CHECK(mach_port_construct(mach_task_self(), &options, 0, &port) == KERN_SUCCESS, "construct");
    mach_port_name_t a = create(1), b = create(2);
    if (a == MACH_PORT_NULL || b == MACH_PORT_NULL || a == b) {
        printf("no vouchers to test with (0x%x, 0x%x)\n", a, b);
        return 3;
    }

    for (int i = 0; i < 3; i++) {
        CHECK(set(a) == 0 && get() == a, "a, try %d", i);
    }
    CHECK(set(b) == 0 && get() == b, "b after a");
    CHECK(set(a) == 0 && get() == a, "a again");
    for (int i = 0; i < 2; i++)
        CHECK(set(MACH_PORT_NULL) == 0 && get() == MACH_PORT_NULL, "none, try %d", i);
    CHECK(set(port) == ENOENT && set(MACH_PORT_DEAD) == ENOENT, "a name that is no voucher");
    CHECK(set(a) == 0 && set(port) == ENOENT && get() == a, "a refused set changes nothing");

    // a set that waits for the thread's next call: the last one counts, a refused one after it changes nothing, and the thread
    // keeps a voucher whose name it releases right after
    CHECK(set(a) == 0 && set(MACH_PORT_NULL) == 0 && set(b) == 0 && get() == b, "the last of three");
    CHECK(set(b) == 0 && set(a) == 0 && set(port) == ENOENT && get() == a, "a set, then a refused one");
    CHECK(set(b) == 0 && set(MACH_PORT_NULL) == 0 && set(port) == ENOENT && get() == MACH_PORT_NULL, "none, then a refused one");
    mach_port_name_t own = create(3);
    CHECK(set(own) == 0 && set(MACH_PORT_NULL) == 0 && set(own) == 0, "a voucher of its own");
    release((void*)(uintptr_t)own);
    CHECK(get() != MACH_PORT_NULL, "the thread's voucher went with its name");

    // the thread's voucher changed another way
    thread_t self = mach_thread_self();
    CHECK(thread_set_mach_voucher(self, b) == KERN_SUCCESS && get() == b, "thread_set_mach_voucher");
    CHECK(set(a) == 0 && get() == a, "a after thread_set_mach_voucher");
    CHECK(thread_set_mach_voucher(self, MACH_PORT_NULL) == KERN_SUCCESS, "thread_set_mach_voucher(none)");
    CHECK(set(a) == 0 && get() == a, "a after thread_set_mach_voucher(none)");
    CHECK(set(MACH_PORT_NULL) == 0 && thread_set_mach_voucher(self, b) == KERN_SUCCESS && set(MACH_PORT_NULL) == 0 &&
        get() == MACH_PORT_NULL, "none after thread_set_mach_voucher");

    // the name stops being a voucher, and then names another one, released here and by another thread
    for (int round = 0; round < 2; round++) {
        mach_port_name_t old = create(10 + round);
        CHECK(set(old) == 0 && get() == old, "old");
        if (round)
            in_thread(release, old);
        else
            release((void*)(uintptr_t)old);
        CHECK(set(old) == ENOENT, "a name that is gone");
        mach_port_name_t reused = MACH_PORT_NULL, held[600];
        int count = 0;
        for (int i = 0; i < 5000 && count < 600; i++) {
            mach_port_name_t name = create(100 + i % 7);
            if (name == old) {
                reused = name;
                break;
            }
            if (name >> 8 == old >> 8 || count >= 40)
                mach_port_deallocate(mach_task_self(), name);
            else
                held[count++] = name;
        }
        for (int i = 0; i < count; i++)
            mach_port_deallocate(mach_task_self(), held[i]);
        printf("round %d: name reused %d\n", round, reused != MACH_PORT_NULL);
        if (reused != MACH_PORT_NULL)
            CHECK(set(reused) == 0 && get() == reused, "a reused name");
    }

    CHECK(set(a) == 0, "a");
    for (int i = 0; i < 20; i++)
        in_thread(first_set, i % 2 ? a : b);
    CHECK(get() == a, "other threads changed this thread's voucher");

    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        failures = 0;
        CHECK(get() == MACH_PORT_NULL, "a forked child has a voucher");
        CHECK(set(a) == ENOENT, "the parent's name in a forked child");
        CHECK(set(MACH_PORT_NULL) == 0, "none in a forked child");
        fflush(stdout);
        _exit(failures != 0);
    }
    int status = -1;
    CHECK(child > 0 && waitpid(child, &status, 0) == child && status == 0, "child status 0x%x", status);
    CHECK(set(a) == 0 && get() == a, "a after fork");
    printf("%s, %d failures\n", failures ? "FAILED" : "passed", failures);
    return failures != 0;
}
