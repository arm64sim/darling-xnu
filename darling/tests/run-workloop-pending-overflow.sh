#!/bin/bash
# Usage: darling/tests/run-workloop-pending-overflow.sh PHONE [overflow|errors|merge ...]
#
# Builds darling/tests/workloop-pending-overflow.c for the arm64 iOS simulator with x86Sim's Linux toolchain and runs
# each mode (default: all three) in a process of its own on the booted x86Sim phone PHONE, i.e. against the
# libsystem_kernel of that phone's Darling. Workloops are emulated only for a foreign libSystem, so this can't run on
# the host or in a plain Darling shell. X86SIM is the x86Sim checkout (default: the one this repo is a submodule of);
# it needs `make sdks` there. To see a mode fail before a fix, boot the phone on Darling built from the earlier
# revision.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
x86sim=$(cd "${X86SIM:-$here/../../../../../../..}" && pwd)
phone=${1:?usage: run-workloop-pending-overflow.sh PHONE [overflow|errors|merge ...]}
shift
modes=${*:-overflow errors merge}

X86SIM_ROOT=$x86sim
export X86SIM_ROOT
. "$x86sim/cli/lib/config.sh"
X86SIM_BUILD=linux
export X86SIM_BUILD
. "$x86sim/build/linux-env.sh"

# under x86Sim's scratch: the phone reaches host paths there (not the host's /tmp)
mkdir -p "$X86SIM_SCRATCH"
work=$(mktemp -d "$X86SIM_SCRATCH/workloop-pending-overflow.XXXXXX")
trap 'rm -rf "$work"' EXIT
xcrun -sdk iphonesimulator clang -target arm64-apple-ios17.0-simulator -O1 -Wall -Werror \
	-o "$work/workloop-pending-overflow" "$here/workloop-pending-overflow.c"

dev=$("$x86sim/cli/x86sim" device path "$phone")
fail=0
for mode in $modes; do
	rc=0
	out=$(X86SIM_DEVICE=$dev "$x86sim/cli/x86sim" ctl simctl spawn "$work/workloop-pending-overflow" "$mode" 2>&1) || rc=$?
	printf '%s\n' "$out" | grep "^$mode:" || printf '%s\n' "$out" | tail -5
	echo "$mode: exit $rc"
	[ "$rc" = 0 ] || fail=1
done
exit $fail
