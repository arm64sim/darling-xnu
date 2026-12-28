#ifndef _DARLING_EMULATION_MACH_LAZY_SET_H_
#define _DARLING_EMULATION_MACH_LAZY_SET_H_

#include <stdbool.h>
#include <mach/message.h>
#include <mach/port.h>

// Ports that go out of a port set and come back without a call to darlingserver (mach_lazy_set.c). Only for this task's
// own names.

// at libsystem_kernel initialization: reads the switch DARLING_LAZY_PORT_SETS=0
void mach_lazy_set_init(const char* envp[]);

// in the child of a fork
void mach_lazy_set_postfork_child(void);

// mach_port_extract_member() / mach_port_insert_member(): true when nothing is left for the server to do
bool mach_lazy_set_remove(mach_port_name_t port, mach_port_name_t set);
bool mach_lazy_set_insert(mach_port_name_t port, mach_port_name_t set);

// the server has done it
void mach_lazy_set_removed(mach_port_name_t port, mach_port_name_t set);
void mach_lazy_set_inserted(mach_port_name_t port, mach_port_name_t set);

// around every receive on `name`
void mach_lazy_set_receive_begin(mach_port_name_t name);
void mach_lazy_set_receive_end(mach_port_name_t name);

// before every send
void mach_lazy_set_send(const mach_msg_header_t* msg, mach_msg_size_t size);

// before a kqueue watches `name`
void mach_lazy_set_watch(mach_port_name_t name);

// before `name`, a port or a set, ends, moves or is asked about (MACH_PORT_NULL: any may be)
void mach_lazy_set_forget(mach_port_name_t name);

#endif // _DARLING_EMULATION_MACH_LAZY_SET_H_
