// vm_protect with set_maximum lowers every mapping of its range to what the new maximum allows, and grants nothing. CoreGraphics
// calls it for every picture it wraps, on a range that may hold several mappings.
//
//   mixed:  pages that are readable, writable, both or neither, one call over all of them: each keeps its own rights & the maximum
//   inside: a range that starts and ends inside a mapping leaves the pages around it alone
//   hole:   a range with an unmapped page is KERN_INVALID_ADDRESS
//   many:   2,000 mappings in one range
//
// macOS prints the same. It also prints the time of a call beside those 2,000 mappings, which decides nothing: 0.3 us on a Mac
// (Apple M1 Pro), and here about as much with 2,000 mappings as with none.
//
//   cc -Wall -Wextra -Werror darling/tests/vm-protect-set-maximum.c -o vm-protect-set-maximum
//
// Exit status: the number of BAD lines.
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <stdio.h>
#include <sys/mman.h>

enum { R = VM_PROT_READ, W = VM_PROT_WRITE, MANY = 2000, CALLS = 200 };
extern vm_size_t vm_page_size;
static int bad;
static void line(int ok, const char *what, int wrong, kern_return_t kr) { printf("%s %-6s answer %d, %d pages wrong\n", ok ? "ok " : "BAD", what, kr, wrong); bad += !ok; }

static vm_address_t map(int pages) { return (vm_address_t)mmap(0, pages * vm_page_size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0); }
static void set(vm_address_t a, int page, int prot) { mprotect((void *)(a + page * vm_page_size), vm_page_size, prot); }
static kern_return_t lower(vm_address_t a, int page, int pages, vm_prot_t max) { return vm_protect(mach_task_self(), a + page * vm_page_size, pages * vm_page_size, 1, max); }
static int prot(vm_address_t a, int page) {  // -1: not mapped
    vm_address_t at = a + page * vm_page_size, p = at; vm_size_t size; vm_region_basic_info_data_64_t i; mach_msg_type_number_t n = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t o;
    return vm_region_64(mach_task_self(), &p, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&i, &n, &o) || p > at ? -1 : i.protection;
}

int main(void) {
    static const int mix[] = { R, R | W, 0, R | W, R, 0 };
    vm_address_t a = map(6); int wrong = 0;
    for (int k = 0; k < 6; k++) set(a, k, mix[k]);
    kern_return_t kr = lower(a, 0, 6, R);
    for (int k = 0; k < 6; k++) wrong += prot(a, k) != (mix[k] & R);
    line(!kr && !wrong, "mixed", wrong, kr);

    a = map(6); wrong = 0; kr = lower(a, 2, 2, R);
    for (int k = 0; k < 6; k++) wrong += prot(a, k) != (k == 2 || k == 3 ? R : R | W);
    line(!kr && !wrong, "inside", wrong, kr);

    a = map(6); munmap((void *)(a + 3 * vm_page_size), vm_page_size); kr = lower(a, 0, 6, R);
    line(kr == KERN_INVALID_ADDRESS, "hole", 0, kr);

    a = map(MANY); wrong = 0;
    for (int k = 0; k < MANY; k += 2) set(a, k, R);
    vm_address_t b = map(1); mach_timebase_info_data_t tb; mach_timebase_info(&tb); uint64_t t = mach_absolute_time();
    for (int k = 0; k < CALLS; k++) lower(b, 0, 1, R);
    t = (mach_absolute_time() - t) * tb.numer / tb.denom;
    kr = lower(a, 0, MANY, W);  // reading goes everywhere, writing stays where it was
    for (int k = 0; k < MANY; k++) wrong += prot(a, k) != (k % 2 ? W : 0);
    line(!kr && !wrong, "many", wrong, kr);
    printf("a call: %.1f us\n", t / 1e3 / CALLS);
    return bad;
}
