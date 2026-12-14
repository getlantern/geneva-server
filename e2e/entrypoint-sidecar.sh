#!/bin/sh
# Runs as root: creates the pin directory for the service account, as the
# systemd unit's ExecStartPre does, then drops to UID 65534 with only the
# capabilities the datapath needs. bpffs ignores uid/gid mount options
# before Linux 6.9, so the directory cannot be handed over at mount time.
set -eu
install -d -o 65534 -g 65534 -m 0700 /run/geneva-bpf/geneva-server
exec /usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups \
	--inh-caps=+bpf,+net_admin,+perfmon --ambient-caps=+bpf,+net_admin,+perfmon \
	/usr/local/bin/geneva-server "$@"
