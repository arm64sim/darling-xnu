#ifndef LINUX_SHARED_REGION_CHECK_NP_H
#define LINUX_SHARED_REGION_CHECK_NP_H

long sys_shared_region_check_np(void* addr);

#if (defined(__aarch64__) || defined(__arm64__)) && !defined(VARIANT_DYLD)
#include <stdint.h>
// arm64sim: where the runtime's dyld cache is mapped in a simulator process (its header, "dyld_v1"), 0 before
// dyld_sim has mapped it
uint64_t darling_sim_cache_base(void);
#endif

#endif // LINUX_SHARED_REGION_CHECK_NP_H
