/*
 * Copyright (c) 2020 Apple Inc. All rights reserved.
 *
 * @APPLE_OSREFERENCE_LICENSE_HEADER_START@
 *
 * This file contains Original Code and/or Modifications of Original Code
 * as defined in and that are subject to the Apple Public Source License
 * Version 2.0 (the 'License'). You may not use this file except in
 * compliance with the License. The rights granted to you under the License
 * may not be used to create, or enable the creation or redistribution of,
 * unlawful or unlicensed copies of an Apple operating system, or to
 * circumvent, violate, or enable the circumvention or violation of, any
 * terms of an Apple operating system software license agreement.
 *
 * Please obtain a copy of the License at
 * http://www.opensource.apple.com/apsl/ and read it before using this file.
 *
 * The Original Code and all software distributed under the License are
 * distributed on an 'AS IS' basis, WITHOUT WARRANTY OF ANY KIND, EITHER
 * EXPRESS OR IMPLIED, AND APPLE HEREBY DISCLAIMS ALL SUCH WARRANTIES,
 * INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE, QUIET ENJOYMENT OR NON-INFRINGEMENT.
 * Please see the License for the specific language governing rights and
 * limitations under the License.
 *
 * @APPLE_OSREFERENCE_LICENSE_HEADER_END@
 */

#ifdef DARLING
// Temporary workaround until I can figure out where 
// task_internal.h comes from.
#include <mach/task.h>
kern_return_t _kernelrpc_mach_task_is_self(task_name_t task, boolean_t *is_self);
#else
#undef _task_user_
#include <mach/task_internal.h>
#endif

extern mach_port_t      mach_task_self_;

boolean_t
mach_task_is_self(task_name_t task)
{
	boolean_t is_self;
	kern_return_t kr;

	if (task == mach_task_self_) {
		return TRUE;
	}

	kr = _kernelrpc_mach_task_is_self(task, &is_self);

	return kr == KERN_SUCCESS && is_self;
}

#ifdef DARLING
/*
 * x86Sim / Arm64Sim: task_suspend and task_suspend2 of the process's own task through another name than mach_task_self_
 * (a read or inspect port from task_read_for_pid / task_inspect_for_pid of itself) are refused (KERN_FAILURE). XNU takes
 * a task_read_t there and suspends the task, the calling thread included, so on a Mac only another process could ever
 * resume it; nothing in Apple's runtime asks for that, but Dyld.framework does under Darling: its process info
 * (CoreSymbolication, _dyld_process_info_create) reads the compact image info ("atlas") the host dyld keeps on a Mac,
 * and with none it takes the process for one whose dyld has not run yet and "scavenges" it, task_suspend first.
 * CSSymbolicatorCreateWithPid(getpid()) (Kotlin/Native's symbolicated stack traces) then suspended its own process for
 * good. Refused, the scavenger gives up and the caller goes on. The control port (mach_task_self()) and other tasks'
 * ports go to the MIG stubs (libsyscall/CMakeLists.txt renames them) as before. libarm64jit does the same for
 * translated processes (x86Sim 8eaa6de8, handlers.cpp h_task_suspend).
 */
kern_return_t __mig_task_suspend(task_read_t target_task);
kern_return_t __mig_task_suspend2(task_read_t target_task, task_suspension_token_t *suspend_token);

static boolean_t
own_task_other_name(task_read_t task)
{
	return task != MACH_PORT_NULL && task != mach_task_self_ && mach_task_is_self(task);
}

kern_return_t
task_suspend(task_read_t target_task)
{
	if (own_task_other_name(target_task)) {
		return KERN_FAILURE;
	}
	return __mig_task_suspend(target_task);
}

kern_return_t
task_suspend2(task_read_t target_task, task_suspension_token_t *suspend_token)
{
	if (own_task_other_name(target_task)) {
		if (suspend_token != NULL) {
			*suspend_token = MACH_PORT_NULL;
		}
		return KERN_FAILURE;
	}
	return __mig_task_suspend2(target_task, suspend_token);
}
#endif
