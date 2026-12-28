// A port that leaves a port set and comes back, as every run loop does with the main queue's port (mach_lazy_set.c puts
// the leaving off): who gets its messages meanwhile, and what the calls answer. `expected` is what a Mac prints.
//   mach-port-set-out-and-in                    the cases
//   mach-port-set-out-and-in race SECS          a run loop and a second receiver on its set, with random pauses
//   mach-port-set-out-and-in race SECS suspend  the same with the run loop's thread being suspended and the process forking
#include <errno.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SELF mach_task_self()
typedef struct { mach_msg_header_t h; int v; } Out;
typedef struct { mach_msg_header_t h; int v; mach_msg_trailer_t t; char pad[64]; } In;

static mach_port_t port(void) { mach_port_t p; mach_port_allocate(SELF, MACH_PORT_RIGHT_RECEIVE, &p); mach_port_insert_right(SELF, p, p, MACH_MSG_TYPE_MAKE_SEND); return p; }
static mach_port_t pset(void) { mach_port_t s; mach_port_allocate(SELF, MACH_PORT_RIGHT_PORT_SET, &s); return s; }
static kern_return_t in(mach_port_t p, mach_port_t s) { return mach_port_insert_member(SELF, p, s); }
static kern_return_t out(mach_port_t p, mach_port_t s) { return mach_port_extract_member(SELF, p, s); }
static mach_msg_return_t post(mach_port_t p, int v) {
	Out m = { { MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), sizeof m, p, 0, 0, 77 }, v };
	return mach_msg(&m.h, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof m, 0, 0, 1000, 0);
}
static int get(mach_port_t p, int ms) {   // the value, -1: nothing came, -2: an error
	In m; mach_msg_return_t r = mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, p, ms, 0);
	return r == MACH_MSG_SUCCESS ? m.v : r == MACH_RCV_TIMED_OUT ? -1 : -2;
}
// twice out and in, and in at the end: from here on a library that puts removals off does so
static void warm(mach_port_t p, mach_port_t s) { in(p, s); out(p, s); in(p, s); out(p, s); in(p, s); }
static const char* const expected[] = {
	"out: 0, set gets -1, port gets 1",
	"in again: set gets 2",
	"a message from between: 0, set gets 3",
	"out twice: 12",
	"in twice: 11",
	"a second receiver, later: -1, port gets 4",
	"a second receiver, already waiting: -1, port gets 5",
	"the set's other port: 6",
	"set status: 0, 1 members, the port not",
	"port status: in 0 sets",
	"port status, in: in 1 sets",
	"space info: set gets -1, port gets 7",
	"into another set: 0, first gets -1, second gets 8",
	"in both: 0, one gets 9",
	"moved to another set: 0, first gets -1, second gets 10",
	"and into the first: 0, one gets 11",
	"moved out of all while out: out: 12",
	"and in: set gets 12",
	"kqueue on the set: 0, out: 0 events",
	"in: 1 events, set gets 13",
	"the port has ended: in: 17",
	"new ports in the set: done",
	"the port was destructed: in: 15",
	"the set has ended: in: 15, port gets 15",
	"the right left in a message: 0, in: 17, set: nothing",
	"it came back: 0, in: 0, set gets 16",
	"in a fork's child: ok",
	"the parent after it: set gets 18",
	"40 ports out at once: 0 wrong",
	"and in turn: 0 wrong",
};
static unsigned line, failures;
#define SAY(...) do { \
		char got[200]; snprintf(got, sizeof got, __VA_ARGS__); \
		const char* want = line < sizeof expected / sizeof *expected ? expected[line] : "(nothing more)"; line++; \
		if (strcmp(got, want)) { failures++; printf("FAIL: %s\n      a Mac: %s\n", got, want); } \
	} while (0)

typedef struct { mach_port_t p; int ms, got; } Rcv;
static void* rcv(void* a) { Rcv* r = a; r->got = get(r->p, r->ms); return NULL; }

static void cases(void) {
	mach_port_t p = port(), s = pset(), q = port(); pthread_t t; kern_return_t k;
	warm(p, s); in(q, s);
	k = out(p, s); post(p, 1); SAY("out: %d, set gets %d, port gets %d", k, get(s, 0), get(p, 0));
	out(p, s); in(p, s); post(p, 2); SAY("in again: set gets %d", get(s, 0));
	out(p, s); post(p, 3); k = in(p, s); SAY("a message from between: %d, set gets %d", k, get(s, 0));
	out(p, s); k = out(p, s); SAY("out twice: %d", k); in(p, s); k = in(p, s); SAY("in twice: %d", k);
	warm(p, s); out(p, s); post(p, 4); Rcv r = { s, 100 }; pthread_create(&t, NULL, rcv, &r); pthread_join(t, NULL); SAY("a second receiver, later: %d, port gets %d", r.got, get(p, 0));
	warm(p, s); r = (Rcv){ s, 300 }; pthread_create(&t, NULL, rcv, &r); usleep(80000); out(p, s); post(p, 5); pthread_join(t, NULL); SAY("a second receiver, already waiting: %d, port gets %d", r.got, get(p, 0));
	post(q, 6); SAY("the set's other port: %d", get(s, 0));

	mach_port_name_array_t names = NULL; mach_msg_type_number_t n = 0;
	warm(p, s); out(p, s); k = mach_port_get_set_status(SELF, s, &names, &n); bool there = false; for (unsigned i = 0; i < n; i++) there |= names[i] == p; SAY("set status: %d, %u members, the port %s", k, n, there ? "among them" : "not");
	mach_port_status_t st; n = MACH_PORT_RECEIVE_STATUS_COUNT; warm(p, s); out(p, s); mach_port_get_attributes(SELF, p, MACH_PORT_RECEIVE_STATUS, (mach_port_info_t)&st, &n); SAY("port status: in %u sets", st.mps_pset);
	in(p, s); n = MACH_PORT_RECEIVE_STATUS_COUNT; mach_port_get_attributes(SELF, p, MACH_PORT_RECEIVE_STATUS, (mach_port_info_t)&st, &n); SAY("port status, in: in %u sets", st.mps_pset);
	ipc_info_space_t si; ipc_info_name_array_t it = NULL; ipc_info_tree_name_array_t tr = NULL; mach_msg_type_number_t ni = 0, nt = 0; warm(p, s); out(p, s); k = mach_port_space_info(SELF, &si, &it, &ni, &tr, &nt); post(p, 7); SAY("space info: set gets %d, port gets %d", get(s, 0), get(p, 0));

	mach_port_t s2 = pset();
	warm(p, s); out(p, s); k = in(p, s2); post(p, 8); int a = get(s, 0); SAY("into another set: %d, first gets %d, second gets %d", k, a, get(s2, 0));
	k = in(p, s); post(p, 9); a = get(s, 0); if (a < 0) a = get(s2, 0); SAY("in both: %d, one gets %d", k, a); out(p, s); out(p, s2);
	warm(p, s); out(p, s); k = mach_port_move_member(SELF, p, s2); post(p, 10); a = get(s, 0); SAY("moved to another set: %d, first gets %d, second gets %d", k, a, get(s2, 0));
	k = in(p, s); post(p, 11); a = get(s, 0); if (a < 0) a = get(s2, 0); SAY("and into the first: %d, one gets %d", k, a);
	mach_port_move_member(SELF, p, MACH_PORT_NULL); warm(p, s); out(p, s); mach_port_move_member(SELF, p, MACH_PORT_NULL); SAY("moved out of all while out: out: %d", out(p, s)); in(p, s); post(p, 12); SAY("and in: set gets %d", get(s, 0));

	int kq = kqueue(); struct kevent e; struct timespec z = { 0, 150000000 }; mach_port_t s3 = pset(), p3 = port(); warm(p3, s3); EV_SET(&e, s3, EVFILT_MACHPORT, EV_ADD, 0, 0, 0); k = kevent(kq, &e, 1, NULL, 0, NULL);
	out(p3, s3); post(p3, 13); a = kevent(kq, NULL, 0, &e, 1, &z); SAY("kqueue on the set: %d, out: %d events", k, a); in(p3, s3); a = kevent(kq, NULL, 0, &e, 1, &z); SAY("in: %d events, set gets %d", a, get(s3, 0)); close(kq);

	// the port ends while it is out; new ports take names until one has the old name or 3000 were made
	mach_port_t d = port(), ds = pset(); warm(d, ds); out(d, ds); mach_port_mod_refs(SELF, d, MACH_PORT_RIGHT_RECEIVE, -1); k = in(d, ds); SAY("the port has ended: in: %d", k); mach_port_deallocate(SELF, d);
	bool same = false; for (int i = 0; i < 3000 && !same; i++) { mach_port_t x; mach_port_allocate(SELF, MACH_PORT_RIGHT_RECEIVE, &x); if (x == d || i % 100 == 0) { mach_port_insert_right(SELF, x, x, MACH_MSG_TYPE_MAKE_SEND); in(x, ds); post(x, 14); a = get(ds, 0); if (a != 14) { SAY("BAD: a new port, name %s: set gets %d", x == d ? "used again" : "new", a); } same = x == d; if (same) break; } mach_port_destruct(SELF, x, 0, 0); } SAY("new ports in the set: done");
	d = port(); ds = pset(); warm(d, ds); out(d, ds); mach_port_destruct(SELF, d, -1, 0); k = in(d, ds); SAY("the port was destructed: in: %d", k);
	d = port(); ds = pset(); warm(d, ds); out(d, ds); mach_port_mod_refs(SELF, ds, MACH_PORT_RIGHT_PORT_SET, -1); k = in(d, ds); post(d, 15); SAY("the set has ended: in: %d, port gets %d", k, get(d, 0));

	// the receive right leaves in a message, and comes back
	struct { mach_msg_header_t h; mach_msg_body_t b; mach_msg_port_descriptor_t d; } mv = { { MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), sizeof mv, q, 0, 0, 78 }, { 1 }, { .name = d, .disposition = MACH_MSG_TYPE_MOVE_RECEIVE, .type = MACH_MSG_PORT_DESCRIPTOR } };
	struct { mach_msg_header_t h; mach_msg_body_t b; mach_msg_port_descriptor_t d; char pad[128]; } mg; ds = pset(); warm(d, ds); out(d, ds); k = mach_msg(&mv.h, MACH_SEND_MSG, sizeof mv, 0, 0, 0, 0); int k2 = in(d, ds); mach_msg_return_t mr = mach_msg(&mg.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof mg, ds, 0, 0);
	SAY("the right left in a message: %d, in: %d, set: %s", k, k2, mr == MACH_RCV_TIMED_OUT ? "nothing" : "something"); mach_port_move_member(SELF, q, MACH_PORT_NULL); mr = mach_msg(&mg.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof mg, q, 500, 0); d = mr ? 0 : mg.d.name; k = in(d, ds); post(d, 16); SAY("it came back: %#x, in: %d, set gets %d", mr, k, get(ds, 0));

	pid_t c = fork();
	if (!c) { mach_port_t x = port(), y = pset(); warm(x, y); out(x, y); post(x, 17); int g = get(y, 0); in(x, y); _exit(g == -1 && get(y, 0) == 17 ? 0 : 1); }
	int w = 0; waitpid(c, &w, 0); SAY("in a fork's child: %s", w ? "BAD" : "ok"); mach_port_move_member(SELF, p, MACH_PORT_NULL); warm(p, s); out(p, s); c = fork(); if (!c) _exit(0); waitpid(c, &w, 0); in(p, s); post(p, 18); SAY("the parent after it: set gets %d", get(s, 0));

	enum { N = 40 }; mach_port_t ps[N], ss[N]; int bad = 0; for (int i = 0; i < N; i++) warm(ps[i] = port(), ss[i] = pset());
	for (int i = 0; i < N; i++) { bad += out(ps[i], ss[i]) != 0; post(ps[i], 100 + i); } for (int i = 0; i < N; i++) bad += get(ss[i], 0) != -1; for (int i = 0; i < N; i++) bad += in(ps[i], ss[i]) != 0; for (int i = 0; i < N; i++) bad += get(ss[i], 0) != 100 + i; SAY("%d ports out at once: %d wrong", N, bad);
	for (int k3 = 0; k3 < 3; k3++) for (int i = 0; i < N; i++) { out(ps[i], ss[i]); post(ps[i], 200 + i); bad += get(ss[i], 0) != -1; bad += get(ps[i], 0) != 200 + i; in(ps[i], ss[i]); } SAY("and in turn: %d wrong", bad);
}

// ---- the race
static mach_port_t rp, rs; static _Atomic int got_in, stop, stolen, forks, stops; static _Atomic long turns; static thread_act_t loop_act;
static void pause_ns(unsigned* seed, int max) { int n = rand_r(seed) % max; if (rand_r(seed) % 4 == 0) { struct timespec t = { 0, n }; nanosleep(&t, NULL); } else for (volatile int i = 0; i < n / 8; i++); }
static void* second(void* a) {   // receives on the set: even numbers are sent while the port is in it, odd ones while it is out
	unsigned seed = (unsigned)(uintptr_t)a; while (!stop) { int v = get(rs, rand_r(&seed) % 3); if (v > 0 && v % 2) { stolen++; } else if (v > 0) got_in = v; pause_ns(&seed, 4000); } return NULL;
}
static void* suspender(void* a) { unsigned seed = 9; while (!stop) { pause_ns(&seed, 3000000); if (!thread_suspend(loop_act)) { stops++; pause_ns(&seed, 200000); thread_resume(loop_act); } if (rand_r(&seed) % 40 == 0) { pid_t c = fork(); if (!c) _exit(0); int w; waitpid(c, &w, 0); forks++; } } return NULL; }
static int race(int secs, bool suspend) {
	pthread_t t, u; unsigned seed = 1; rp = port(); rs = pset(); int lost = 0, wrong = 0; loop_act = mach_thread_self(); warm(rp, rs); out(rp, rs); pthread_create(&t, NULL, second, (void*)3); if (suspend) pthread_create(&u, NULL, suspender, NULL);
	time_t end = time(NULL) + secs;
	for (int i = 1; time(NULL) < end && i < 1000000000; i++) {
		int odd = i * 2 + 1, even = i * 2 + 2; wrong += post(rp, odd) != 0; pause_ns(&seed, 3000); int v = get(rp, 0); if (v != odd) wrong++;   // out: ours, and only here
		in(rp, rs); if (i % 3 == 0) { got_in = 0; post(rp, even); struct timespec a, b; clock_gettime(CLOCK_MONOTONIC, &a); int w = suspend ? get(rs, 0) : -1; while (got_in != even && w != even) { if (suspend) { w = get(rs, 0); } clock_gettime(CLOCK_MONOTONIC, &b); if (b.tv_sec - a.tv_sec > 5) { lost++; get(rp, 0); break; } } }
		pause_ns(&seed, 3000); out(rp, rs); turns++;
	}
	stop = 1; pthread_join(t, NULL); if (suspend) pthread_join(u, NULL);
	printf("race: %ld turns, %d stolen, %d lost, %d wrong%s", (long)turns, (int)stolen, lost, wrong, suspend ? "" : "\n"); if (suspend) printf("; %d suspensions, %d forks\n", (int)stops, (int)forks); return stolen || lost || wrong;
}

int main(int argc, char** argv) {
	if (argc > 2 && !strcmp(argv[1], "race")) return race(atoi(argv[2]), argc > 3);
	cases();
	if (line != sizeof expected / sizeof *expected) failures++;
	printf(failures ? "%u of %u failed\n" : "ok\n", failures, line);
	return failures != 0;
}
