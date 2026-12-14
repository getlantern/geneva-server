#!/bin/sh
# Stop the sidecar before its binary is removed so it restores the NIC
# offloads, gso_max_segs and any fq qdisc it installed on the way out. Its tcx
# programs detach when the process exits whatever happens, so the proxy keeps
# serving either way; what would leak is host settings and the pinned flow
# table, which nothing would use again.
set -e

# Only on real removal. dpkg also runs prerm with "upgrade" before unpacking a
# new version, and stopping there would leave the service down — nothing in the
# package starts it again, and the old process keeps serving until the
# installer restarts it, so an upgrade has no window to protect against. An
# upgrade also keeps the pinned flow table, so open connections stay on their
# generation across the restart.
case "$1" in
    remove | deconfigure)
        if [ -d /run/systemd/system ]; then
            # Failure is not propagated: prerm returning non-zero aborts the
            # removal and leaves a half-removed package, which is a worse state
            # than a service that would not stop. A unit that was never enabled
            # (or is already stopped) also lands here and is not an error.
            deb-systemd-invoke stop geneva-server.service >/dev/null 2>&1 || true
        fi
        rm -rf /sys/fs/bpf/geneva-server
        ;;
esac
