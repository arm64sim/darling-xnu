/*
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Lubos Dolezel
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

// A run loop puts the main queue's port into its port set before it sleeps and takes it out again when it wakes: two
// calls to darlingserver in every turn. Nearly always the port comes back into the same set, and nobody has looked at
// the set in between. So taking a port out is only noted here, once the port has been out of that set and back before,
// and putting it back drops the note. darlingserver knows nothing of it: for it, the port never left.
//
// Whatever could tell the difference has the server take the port out first, and then goes on:
//  - a receive on the set (every receive passes through mach_msg_overwrite_aux_trap_impl());
//  - a kqueue that watches the set (_dserver_rpc_kqchan_mach_port_open_4libkqueue());
//  - a call that ends, moves or describes the port or the set, as a trap or as a message to the task (mach_port.defs);
//  - a message that carries a receive right away.
// The last three also forget the pair, so that a name used again for another port is never taken for a member.

#include <darling/emulation/xnu_syscall/mach/impl/mach_lazy_set.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darlingserver/rpc.h>

#include <mach/mach_init.h>

#ifdef VARIANT_DYLD

// dyld has no run loop, and its copy of this library would not see the receives of the other one
void mach_lazy_set_init(const char* envp[]) {}
void mach_lazy_set_postfork_child(void) {}
bool mach_lazy_set_remove(mach_port_name_t port, mach_port_name_t set) { return false; }
bool mach_lazy_set_insert(mach_port_name_t port, mach_port_name_t set) { return false; }
void mach_lazy_set_removed(mach_port_name_t port, mach_port_name_t set) {}
void mach_lazy_set_inserted(mach_port_name_t port, mach_port_name_t set) {}
void mach_lazy_set_receive_begin(mach_port_name_t name) {}
void mach_lazy_set_receive_end(mach_port_name_t name) {}
void mach_lazy_set_send(const mach_msg_header_t* msg, mach_msg_size_t size) {}
void mach_lazy_set_watch(mach_port_name_t name) {}
void mach_lazy_set_forget(mach_port_name_t name) {}

#else

#define PAIRS 16

// port sets and the ports that go in and out of them. All of it is written under `table_lock`; `noted` is read without.
static struct
{
	mach_port_name_t port, set;   // port 0: free
	bool member;                  // the port is in the set, as far as the server knows
	mach_port_name_t noted;       // `set` while the port is out only here, else 0
} pairs[PAIRS];
static int used;                      // a pair was ever kept
static bool off;

// Threads in a receive, by the index in the name (its low 8 bits are the generation). Names that share a count, and a
// thread that was ended in the middle of a receive and never counted itself out, only cost: with anyone counted, a
// removal goes to the server. 32 bits do not wrap with one lost count per dead thread.
#define BUCKETS 1024
#define BUCKET(name) (((name) >> 8) % BUCKETS)
static uint32_t receivers[BUCKETS];
static uint32_t watched[BUCKETS / 32];   // names a kqueue has watched, for good

// Taken with every signal blocked: Darling suspends and cancels threads by signal, so the thread that holds it always
// goes on, and no signal handler of it can want the lock again. A fork's child starts with a new table.
static int table_lock;

static void table_enter(unsigned long long* mask)
{
	unsigned long long all = ~0ull;
	LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* SIG_SETMASK */, &all, mask, sizeof(all));
	while (__atomic_exchange_n(&table_lock, 1, __ATOMIC_ACQUIRE))
		LINUX_SYSCALL0(__NR_sched_yield);
}

static void table_leave(const unsigned long long* mask)
{
	__atomic_store_n(&table_lock, 0, __ATOMIC_RELEASE);
	LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* SIG_SETMASK */, mask, NULL, sizeof(*mask));
}

static int pair_of(mach_port_name_t port, mach_port_name_t set)
{
	for (int i = 0; i < PAIRS; i++)
		if (pairs[i].port == port && pairs[i].set == set)
			return i;
	return -1;
}

// has the server take a noted port out. The note goes last: a receiver that still sees it waits for the lock.
static void settle(int i)
{
	int code = dserver_rpc_mach_port_extract_member(mach_task_self(), pairs[i].port, pairs[i].set);
	if (code < 0)
	{
		__simple_printf("mach_port_extract_member failed (internally): %d\n", code);
		__simple_abort();
	}
	pairs[i].member = false;
	__atomic_store_n(&pairs[i].noted, 0, __ATOMIC_SEQ_CST);
}

// DARLING_LAZY_PORT_SETS=0: every removal goes to the server
void mach_lazy_set_init(const char* envp[])
{
	static const char name[] = "DARLING_LAZY_PORT_SETS=0";

	for (int i = 0; envp != NULL && envp[i] != NULL; i++)
	{
		size_t n = 0;
		while (n < sizeof(name) && envp[i][n] == name[n])
			n++;
		if (n >= sizeof(name) - 1)
			off = true;
	}
}

void mach_lazy_set_postfork_child(void)
{
	// the child has none of the ports, and none of the threads
	__builtin_memset(pairs, 0, sizeof(pairs));
	__builtin_memset(receivers, 0, sizeof(receivers));
	__builtin_memset(watched, 0, sizeof(watched));
	used = 0;
	table_lock = 0;
}

bool mach_lazy_set_remove(mach_port_name_t port, mach_port_name_t set)
{
	unsigned long long mask;
	bool done = false;

	if (off || !__atomic_load_n(&used, __ATOMIC_RELAXED))
		return false;

	table_enter(&mask);
	int i = pair_of(port, set);
	if (i >= 0 && pairs[i].noted)
		settle(i);   // out already: the server answers with its error
	else if (i >= 0 && pairs[i].member)
	{
		// The note is written before the receivers are read, and a receiver counts itself before it reads the notes
		// (mach_lazy_set_receive_begin()), all four sequentially consistent: one of the two sees the other. With
		// weaker orders both could miss, and the receiver would get messages of a port that has left the set.
		__atomic_store_n(&pairs[i].noted, set, __ATOMIC_SEQ_CST);
		done = __atomic_load_n(&receivers[BUCKET(set)], __ATOMIC_SEQ_CST) == 0 &&
			(__atomic_load_n(&watched[BUCKET(set) / 32], __ATOMIC_SEQ_CST) >> (BUCKET(set) % 32) & 1) == 0;
		if (!done)
			__atomic_store_n(&pairs[i].noted, 0, __ATOMIC_SEQ_CST);
	}
	table_leave(&mask);
	return done;
}

bool mach_lazy_set_insert(mach_port_name_t port, mach_port_name_t set)
{
	unsigned long long mask;
	bool done = false;

	if (!__atomic_load_n(&used, __ATOMIC_RELAXED))
		return false;

	table_enter(&mask);
	int i = pair_of(port, set);
	if (i >= 0 && pairs[i].noted)
	{
		__atomic_store_n(&pairs[i].noted, 0, __ATOMIC_SEQ_CST);
		done = true;
	}
	table_leave(&mask);
	return done;
}

// the server has taken `port` out: from now on the pair is known, if there is room beside those that are noted
void mach_lazy_set_removed(mach_port_name_t port, mach_port_name_t set)
{
	unsigned long long mask;
	static int next;

	if (off)
		return;

	table_enter(&mask);
	int i = pair_of(port, set);
	for (int n = 0; i < 0 && n < PAIRS; n++, next = (next + 1) % PAIRS)
		if (!pairs[next].noted)
			i = next;
	if (i >= 0)
	{
		pairs[i].port = port;
		pairs[i].set = set;
		pairs[i].member = false;
		__atomic_store_n(&used, 1, __ATOMIC_RELAXED);
	}
	table_leave(&mask);
}

void mach_lazy_set_inserted(mach_port_name_t port, mach_port_name_t set)
{
	unsigned long long mask;

	if (!__atomic_load_n(&used, __ATOMIC_RELAXED))
		return;

	table_enter(&mask);
	int i = pair_of(port, set);
	if (i >= 0)
		pairs[i].member = true;
	table_leave(&mask);
}

void mach_lazy_set_receive_begin(mach_port_name_t name)
{
	unsigned long long mask;

	__atomic_fetch_add(&receivers[BUCKET(name)], 1, __ATOMIC_SEQ_CST);   // before the notes are read: see mach_lazy_set_remove()
	for (int i = 0; i < PAIRS; i++)
	{
		if (__atomic_load_n(&pairs[i].noted, __ATOMIC_SEQ_CST) != name)
			continue;
		table_enter(&mask);
		if (pairs[i].noted == name)
			settle(i);
		table_leave(&mask);
	}
}

void mach_lazy_set_receive_end(mach_port_name_t name)
{
	__atomic_fetch_sub(&receivers[BUCKET(name)], 1, __ATOMIC_SEQ_CST);
}

// `name` is about to end, move or be asked about, as a port or as a set; MACH_PORT_NULL: any name may be
void mach_lazy_set_forget(mach_port_name_t name)
{
	unsigned long long mask;

	if (!__atomic_load_n(&used, __ATOMIC_RELAXED))
		return;

	table_enter(&mask);
	for (int i = 0; i < PAIRS; i++)
	{
		if (pairs[i].port == MACH_PORT_NULL ||
		    (name != MACH_PORT_NULL && pairs[i].port != name && pairs[i].set != name))
			continue;
		if (pairs[i].noted)
			settle(i);
		pairs[i].port = MACH_PORT_NULL;
		pairs[i].member = false;
	}
	table_leave(&mask);
}

void mach_lazy_set_watch(mach_port_name_t name)
{
	__atomic_fetch_or(&watched[BUCKET(name) / 32], 1u << (BUCKET(name) % 32), __ATOMIC_SEQ_CST);
	mach_lazy_set_forget(name);
}

// A message about to be sent. The task's own calls on its ports (mach_port.defs, 3200 on) are told by their number, not
// by the port they go to: a task has more than one name for itself.
void mach_lazy_set_send(const mach_msg_header_t* msg, mach_msg_size_t size)
{
	if (!__atomic_load_n(&used, __ATOMIC_RELAXED) || msg == NULL || size < sizeof(*msg))
		return;

	if ((uint32_t) msg->msgh_id - 3200u < 100u)
		mach_lazy_set_forget(MACH_PORT_NULL);

	if (!(msg->msgh_bits & MACH_MSGH_BITS_COMPLEX) || size < sizeof(*msg) + sizeof(mach_msg_body_t))
		return;

	const mach_msg_body_t* body = (const mach_msg_body_t*) (msg + 1);
	const uint8_t* d = (const uint8_t*) (body + 1);
	const uint8_t* end = (const uint8_t*) msg + size;
	for (mach_msg_size_t i = 0; i < body->msgh_descriptor_count && end - d >= 12; i++)
	{
		// every descriptor has its type in its 12th byte, and those with rights what happens to them in the 11th
		const uint8_t type = d[11];
		const bool rights = type == MACH_MSG_PORT_DESCRIPTOR || type == MACH_MSG_OOL_PORTS_DESCRIPTOR ||
			type == MACH_MSG_GUARDED_PORT_DESCRIPTOR;
		if (rights && d[10] == MACH_MSG_TYPE_MOVE_RECEIVE)
		{
			mach_lazy_set_forget(MACH_PORT_NULL);
			return;
		}
#ifdef __LP64__
		d += type == MACH_MSG_PORT_DESCRIPTOR ? 12 : 16;
#else
		d += 12;
#endif
	}
}

#endif // !VARIANT_DYLD
