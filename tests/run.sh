#!/bin/sh
# Usage: tests/run.sh path/to/vimcrypt
#
# tests/samples/*.enc were written by Vim 9.2 using the key "secret", the
# matching *.txt file is the same buffer written without encryption.

prog=$1
samples=$(dirname "$0")/samples
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
fail=0
count=0

result() { # status, name
  count=$((count + 1))
  if [ "$1" -ne 0 ]; then
    fail=$((fail + 1))
    echo "FAILED: $2"
    sed 's/^/    /' "$tmp/err"
  fi
}

decrypts_to() { # name, encrypted, expected, key, [options]
  name=$1 enc=$2 txt=$3 key=$4
  shift 4
  printf '%s\n' "$key" | "$prog" "$@" decrypt "$enc" >"$tmp/out" 2>"$tmp/err" &&
    cmp "$tmp/out" "$txt" >>"$tmp/err" 2>&1
  result $? "$name"
}

fails() { # name, file, key, expected message
  printf '%s\n' "$3" | "$prog" decrypt "$2" >"$tmp/out" 2>"$tmp/err"
  status=$?
  [ $status -eq 1 ] && [ ! -s "$tmp/out" ] && grep -Eq "$4" "$tmp/err"
  result $? "$1"
}

# Files written by Vim
for enc in "$samples"/*.enc; do
  decrypts_to "$(basename "$enc")" "$enc" "${enc%.enc}.txt" secret
done

# Round trip, using sizes around the block size
longkey=$(printf '%0100d' 7)
for size in 0 1 8191 8192 8193 16384 50000; do
  head -c "$size" /dev/urandom >"$tmp/plain"
  for version in 1 2; do
    printf '%s\n' "$longkey" |
      "$prog" -V $version encrypt "$tmp/plain" >/dev/null 2>"$tmp/err"
    result $? "encrypt $size bytes, version $version"
    decrypts_to "round trip $size bytes, version $version" \
      "$tmp/plain.enc" "$tmp/plain" "$longkey"
  done
done
printf 'k\n' | "$prog" -b 100000 encrypt "$tmp/plain" >/dev/null 2>"$tmp/err"
decrypts_to "custom block size" "$tmp/plain.enc" "$tmp/plain" k -b 100000

# Invalid input
fails "wrong key" "$samples/v2-big.enc" wrong "wrong key"
fails "empty key" "$samples/v2-big.enc" "" "must not be empty"
fails "not encrypted" "$samples/v2-big.txt" secret "Not a Vim encrypted file"
fails "missing file" "$tmp/missing" secret "missing"
printf 'VimCrypt~03!12345678123456781234' >"$tmp/bf2"
fails "blowfish2" "$tmp/bf2" secret "Unsupported cryptmethod"
for size in 20 40 60 80 90; do
  head -c $size "$samples/v2-small.enc" >"$tmp/cut"
  fails "truncated to $size bytes" "$tmp/cut" secret \
    "Incomplete|truncated|corrupted"
done

# Showing the parameters, does not read a key
info_shows() { # name, file, expected line...
  name=$1 enc=$2
  shift 2
  "$prog" info "$enc" >"$tmp/out" 2>"$tmp/err" </dev/null
  status=$?
  for line; do
    grep -Fqx "$line" "$tmp/out" || {
      echo "missing: $line" >>"$tmp/err"
      status=1
    }
  done
  result $status "$name"
}

info_fails() { # name, file, expected message
  "$prog" info "$2" >"$tmp/out" 2>"$tmp/err" </dev/null
  status=$?
  [ $status -eq 1 ] && [ ! -s "$tmp/out" ] && grep -q "$3" "$tmp/err"
  result $? "$1"
}

note="(default, not stored in the file)"
info_shows "info version 1" "$samples/v1-small.enc" "Cryptmethod: xchacha20" \
  "OPSLIMIT: 2 $note" "MEMLIMIT: 67108864 $note" "ALG: 2 $note"
info_shows "info version 2" "$samples/v2-small.enc" \
  "Cryptmethod: xchacha20v2" "OPSLIMIT: 2" "MEMLIMIT: 67108864" "ALG: 2"
info_shows "info empty buffer" "$samples/v2-empty.enc" "OPSLIMIT: 2"
# Other values than the defaults: opslimit 3, memlimit 256 MiB, algorithm 1
{
  head -c 36 "$samples/v2-small.enc"
  printf '\003\0\0\0\0\0\0\0\0\0\0\020\0\0\0\0\001\0\0\0'
} >"$tmp/params"
info_shows "info custom parameters" "$tmp/params" \
  "OPSLIMIT: 3" "MEMLIMIT: 268435456" "ALG: 1"
info_fails "info not encrypted" "$samples/v2-small.txt" "Not a Vim encrypted"
head -c 40 "$samples/v2-small.enc" >"$tmp/cut"
info_fails "info truncated" "$tmp/cut" "Incomplete Vim header"

echo "$count tests, $fail failed"
[ $fail -eq 0 ]
