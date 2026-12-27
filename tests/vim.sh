#!/bin/sh
# Usage: tests/vim.sh path/to/vimcrypt [path/to/vim]
#
# Check that Vim can read the files written by vimcrypt.  Requires a Vim with
# the +sodium feature, 9.0.1481 or later.

prog=$1
vim=${2:-vim}
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
fail=0
count=0

run_vim() {
  "$vim" -u NONE -i NONE -n -N -es "$@" </dev/null
}

if ! run_vim -c 'if !has("sodium") || !has("patch-9.0.1481") | cquit | endif' \
    -c 'qall!'; then
  echo "$vim is missing, too old or was built without the +sodium feature"
  exit 1
fi

read_back() { # size, version
  # Lines of different length, the last one may be without end-of-line
  awk 'BEGIN { for (i = 1; i < 2000; i++) printf "%d %0*d\n", i, i % 90, i }' |
    head -c "$1" >"$tmp/plain"
  rm -f "$tmp/plain.enc" "$tmp/out"
  # Setting 'key' first avoids the prompt.  Resetting it writes plain text.
  printf 'secret\n' |
    "$prog" -V "$2" encrypt "$tmp/plain" >/dev/null 2>"$tmp/err" &&
    run_vim --cmd 'set encoding=utf-8 fileencodings= binary key=secret' \
      -c "edit $tmp/plain.enc" -c 'set key=' -c "write! $tmp/out" \
      -c 'qall!' >>"$tmp/err" 2>&1
  status=$?
  cmp "$tmp/plain" "$tmp/out" >>"$tmp/err" 2>&1 || status=1
  count=$((count + 1))
  if [ $status -ne 0 ]; then
    fail=$((fail + 1))
    echo "FAILED: Vim reading $1 bytes, version $2"
    sed 's/^/    /' "$tmp/err"
  fi
}

for size in 0 1 100 8191 8192 8193 8194 8195 8196 16383 16384 16385 24576 50000
do
  for version in 1 2; do
    # Vim cannot read these, not even when it wrote them itself (see README)
    case $version-$size in 1-819[345]) continue ;; esac
    read_back $size $version
  done
done

echo "$count tests, $fail failed"
[ $fail -eq 0 ]
