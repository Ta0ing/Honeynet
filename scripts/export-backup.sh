#!/bin/bash -p
# Run over a pinned SSH connection. Only ciphertext is ever written to stdout.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
dir=$(cd -- "$(dirname -- "$0")" && pwd -P)
source "$dir/backup-honeynet.sh"

(( $# == 0 )) || fail "usage: export-backup.sh"
[[ ! -t 1 ]] || fail "refusing to export to a terminal"
lock_store
for file in "$dir" "$dir/age" "$dir/recipient.txt"; do
  [[ ! -L $file && $(stat -c %u:%g:%a "$file") =~ ^0:0:(600|700)$ ]] || fail "unsafe export installation"
done
[[ -x $dir/age && -f $dir/age && -s $dir/recipient.txt ]] || fail "missing age or recipient"
recipient=$(<"$dir/recipient.txt")
[[ $recipient =~ ^age1(pq1)?[a-z0-9]{50,4000}$ ]] || fail "expected one native age recipient"

snapshots=("$store"/honeynet-*)
(( ${#snapshots[@]} )) || fail "no snapshots"
snapshot=${snapshots[${#snapshots[@]}-1]}
name=${snapshot##*/}
[[ $name =~ $name_pattern ]] && valid_snapshot "$snapshot" "$name" && check_archives "$snapshot" ||
  fail "newest snapshot failed integrity checks"
tar --format=ustar -C "$snapshot" -cf - SNAPSHOT SHA256SUMS mysql.sql.gz state.tar.gz |
  "$dir/age" -e -r "$recipient"
