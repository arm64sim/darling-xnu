#ifndef DSERVER_RPC_VOUCHER_H
#define DSERVER_RPC_VOUCHER_H

#include <stdbool.h>
#include <stdint.h>

// The voucher a thread sets with bsdthread_ctl goes along with the thread's next RPC (dserver-rpc-defs.c).

#if defined(__LP64__) && !defined(VARIANT_DYLD) && !defined(LINUX_ABI_GUEST_BIG_ENDIAN)
#define DSERVER_RPC_VOUCHER_WITH_NEXT_CALL 1

// false: there is no room for this thread's voucher; set it with an RPC of its own
bool dserver_rpc_voucher_with_next_call(uint32_t voucher);
// the calling thread starts or ends: it has set none
void dserver_rpc_voucher_forget(void);
// in a fork's child
void dserver_rpc_voucher_postfork_child(void);
#else
static inline bool dserver_rpc_voucher_with_next_call(uint32_t voucher) { (void) voucher; return false; }
static inline void dserver_rpc_voucher_forget(void) {}
static inline void dserver_rpc_voucher_postfork_child(void) {}
#endif

#endif
