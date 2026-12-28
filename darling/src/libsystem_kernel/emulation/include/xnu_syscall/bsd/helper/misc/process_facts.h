#ifndef X86SIM_PROCESS_FACTS_H
#define X86SIM_PROCESS_FACTS_H

#include <stdbool.h>
#include <stdint.h>

// Facts about any process, this one too, from the table darlingserver shares with every process
// (darlingserver/process-facts.h), or from the call for them when it has no entry for the process. All return what the
// dserver_rpc_* call of the same meaning does.

// The path of the executable, with its terminator (cut off at size)
int executable_path(int pid, char* path, unsigned long size);
int process_uidgid(int pid, int32_t* uid, int32_t* gid);
int process_is_64_bit(int pid, bool* is_64_bit);

// The darling_flags of dserver_cs_state_t; false: not in the table
bool process_darling_flags(int pid, uint32_t* flags);

#endif
