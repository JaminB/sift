#!/usr/bin/env bash
# Runs a command where only loopback exists, so a test that reaches for the network fails (SPEC 15, 16.1).
# Linux only, and it needs sudo to make the network namespace; the command itself runs as the caller.
#   scripts/offline.sh cargo test --locked --offline
set -euo pipefail

exec sudo unshare --net -- bash -euo pipefail -c '
  uid=$1 gid=$2 home=$3 path=$4; shift 4
  ip link set lo up
  # Refuse to go on if this is not the empty namespace it should be
  if [ "$(ls /sys/class/net 2>/dev/null | wc -l)" -eq 0 ] || ip -o link | grep -qv "^[0-9]*: lo:"; then
    echo "offline.sh: more than loopback is up here" >&2; exit 97
  fi
  if ip route get 192.0.2.1 >/dev/null 2>&1; then
    echo "offline.sh: there is a route out of here" >&2; exit 97
  fi
  exec setpriv --reuid "$uid" --regid "$gid" --init-groups --no-new-privs \
    env HOME="$home" PATH="$path" "$@"
' offline "$(id -u)" "$(id -g)" "$HOME" "$PATH" "$@"
