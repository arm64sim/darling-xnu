#include <darling/emulation/xnu_syscall/bsd/helper/misc/sysctl_net.h>

#include <sys/errno.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include <darling/emulation/xnu_syscall/bsd/helper/network/ifinfo.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/route.h>

static sysctl_handler(handle_route);
static sysctl_handler(handle_udp_maxdgram);

enum {
	_NET_ROUTE = 17,
};

enum {
	_NET_RT_DUMP = 1,
	_NET_RT_IFLIST = 3,
	_NET_RT_IFLIST2 = 6,
};

// UDPCTL_MAXDGRAM of <netinet/udp_var.h>, and its default on macOS
#define _UDPCTL_MAXDGRAM 3
#define UDP_MAXDGRAM_DEFAULT 9216

static const struct known_sysctl sysctls_net_inet_udp[] = {
	{ .oid = _UDPCTL_MAXDGRAM, .type = CTLTYPE_INT, .exttype = "I", .name = "maxdgram", .handler = handle_udp_maxdgram },
	{ .oid = -1 },
};

static const struct known_sysctl sysctls_net_inet[] = {
	{ .oid = IPPROTO_UDP, .type = CTLTYPE_NODE, .exttype = "", .name = "udp", .subctls = sysctls_net_inet_udp },
	{ .oid = -1 },
};

const struct known_sysctl sysctls_net[] = {
	{ .oid = PF_INET, .type = CTLTYPE_NODE, .exttype = "", .name = "inet", .subctls = sysctls_net_inet },
	// technically a CTLTYPE_NODE in XNU, but for us that means that it has children and isn't a variable in and of itself.
	// the actual value doesn't really matter as long as it's not CTLTYPE_NODE
	{ .oid = _NET_ROUTE, .type = CTLTYPE_OPAQUE, .exttype = "", .name = "route", .handler = handle_route },
	{ .oid = -1 },
};

// tftp of remote_cmds-308 reads it at start and gives up without it (upstream f3fa9614)
static sysctl_handler(handle_udp_maxdgram) {
	// it cannot be changed: the limit of a datagram is the host's
	if (_new || newlen)
		return -EPERM;
	if (!oldlen)
		return 0;

	sysctl_handle_size(sizeof(int));
	*(int*)old = UDP_MAXDGRAM_DEFAULT;
	return 0;
}

static sysctl_handler(handle_route) {
	if (nlen != 6)
		return -EINVAL;

	// net.route.0.<address family>.<operation>.<interface index>
	switch (name[4]) {
		case _NET_RT_IFLIST:
		// x86Sim: NET_RT_IFLIST2 (RTM_IFINFO2 with 64-bit counters: .NET's GetAllNetworkInterfaces(), netstat -i,
		// libtop) was EINVAL. XNU's also lists each interface's multicast memberships (RTM_NEWMADDR2, for
		// getifmaddrs()); those aren't here, so getifmaddrs() finds none.
		case _NET_RT_IFLIST2:
			return ifinfo_iflist(name[3], name[5], name[4] == _NET_RT_IFLIST2, old, oldlen);
		// x86Sim: the routing table (route.h)
		case _NET_RT_DUMP:
			return route_dump(name[3], old, oldlen);
		default:
			return -EINVAL;
	}
}
