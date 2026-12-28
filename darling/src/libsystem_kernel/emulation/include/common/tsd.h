#ifndef _DARLING_EMULATION_TSD_H_
#define _DARLING_EMULATION_TSD_H_

#include <pthread/tsd_private.h>

#define __PTK_DARLING_XTRACE_TLS          __PTK_DARLING_KEY0
#define __PTK_DARLING_MACH_SQ             __PTK_DARLING_KEY1 // signals deferred by in-process Mach messaging (mach/impl/mach_sq.c)
#define __PTK_DARLING_PERTHREAD_WD_FD     __PTK_DARLING_KEY2 // this thread's working directory (per_thread_wd.h)
#define __PTK_DARLING_CANCEL_MARKED       __PTK_DARLING_KEY3
#define __PTK_DARLING_SIGEXC_SIGNAL       __PTK_DARLING_KEY4
#define __PTK_DARLING_WQ_FLAGS            __PTK_DARLING_KEY5 // x86Sim: WQ_FLAG_THREAD_* of a workqueue thread's current run
#define __PTK_DARLING_WQ_ENTRY_SP         __PTK_DARLING_KEY6 // x86Sim: rsp at a workqueue thread's first entry
#define __PTK_DARLING_SIGNAL_HANDLERS_RUN __PTK_DARLING_KEY7 // how many guest signal handlers this thread has run
#define __PTK_DARLING_IOPOL               __PTK_DARLING_KEY8 // x86Sim: the thread's iopolicysys policies (4 bits per type)
#define __PTK_DARLING_PSYNCH              __PTK_DARLING_KEY9 // this thread's in-process psynch state (psynch/ksyn)

// Past Darling's ten keys and the simulator's (210 - 229); 230 is libpthread's __PTK_DARLING_RPC_RING.
#define __PTK_DARLING_SELF_QOS            231 // the QoS bsdthread_ctl last gave this thread (bsdthread_ctl.c)
#define __PTK_DARLING_SELF_VOUCHER        232 // the voucher name bsdthread_ctl last gave this thread, and
#define __PTK_DARLING_SELF_VOUCHER_COUNT  233 // its mach_sq_name_ended() count at that time plus one; 0: not known
#define __PTK_DARLING_SELF_VOUCHER_UNSENT 234 // the same name with bit 32 set, until the thread's next RPC takes it to darlingserver

#endif // _DARLING_EMULATION_TSD_H_
