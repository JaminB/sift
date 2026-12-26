#!/usr/bin/env bash
# Runs a command where only loopback exists, so a test that reaches for the network fails (SPEC 15, 16.1).
# Linux only, and it needs sudo to make the namespaces; the command itself runs as the caller.
#   scripts/offline.sh cargo test --locked --offline
set -euo pipefail

exec sudo unshare --net --mount -- bash -euo pipefail -c '
  uid=$1 gid=$2 user=$3 home=$4 path=$5; shift 5
  ip link set lo up
  # A network namespace does not cut off sockets that are files: a resolver, dbus or docker under /run would still
  # reach the network for us. (On NixOS programs live under /run too, so this script does not work there.)
  mount -t tmpfs none /run
  # Refuse to go on if this is not the empty place it should be
  links=$(ip -o link)
  if [ "$(wc -l <<<"$links")" -ne 1 ] || [[ "$links" != *": lo:"* ]]; then
    echo "offline.sh: more than loopback is up here" >&2; exit 97
  fi
  if ip route get 192.0.2.1 >/dev/null 2>&1; then
    echo "offline.sh: there is a route out of here" >&2; exit 97
  fi
  # sudo dropped the environment: hand on what cargo reads
  exec setpriv --reuid "$uid" --regid "$gid" --clear-groups --no-new-privs \
    env HOME="$home" PATH="$path" USER="$user" LOGNAME="$user" "$@"
' offline "$(id -u)" "$(id -g)" "$(id -un)" "$HOME" "$PATH" \
  env "CARGO_TERM_COLOR=${CARGO_TERM_COLOR:-auto}" "CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-1}" \
  "CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}" "RUSTFLAGS=${RUSTFLAGS:-}" "$@"
