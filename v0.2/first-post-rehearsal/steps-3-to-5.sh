#!/bin/sh
# Steps 3 to 5 of the first-post rehearsal, run on the files in this folder.
# Steps 1 and 2 (sign, stamp) are already done: see README.md.
#
#   sh steps-3-to-5.sh              a stand-in host is started on 127.0.0.1, and stopped for step 5
#   sh steps-3-to-5.sh <host-url>   a real host that already serves the published folder;
#                                   for step 5 the network is cut off with a dead proxy
#
# Needs python3 and git. Nothing to install. Writes only to a new temporary folder.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
BOX=$(dirname "$HERE")
PY=${PYTHON:-python3}
ID=4753c71f54a01bc39b5bbe0177b6be14ec2a8c5b22c0ef3b776def7c3729705e
FILE="$HERE/release-stand-in.txt"
FP=$("$PY" -c "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" "$FILE")
WORK=$(mktemp -d)
SERVER=""
trap 'if [ -n "$SERVER" ]; then kill "$SERVER" 2>/dev/null || true; fi' EXIT
echo "working folder: $WORK"

# The checker from the clean checkout, alone: no site packages, no environment, no bytecode.
check() { "$PY" -I -S -B "$WORK/clean/v0.2/checker.py" "$@"; }

echo
echo "== 3. check it with the checker from a clean checkout"
git clone -q "$(git -C "$HERE" rev-parse --show-toplevel)" "$WORK/clean"
echo "clean checkout of commit $(git -C "$WORK/clean" rev-parse HEAD)"
check ledger "$HERE/ledger"
check content "$HERE/ledger/entries/$ID.json" "$FILE"

echo
echo "== 4. publish the entry on a host, fetch it back, check the copy offline"
"$PY" "$BOX/host.py" publish --ledger "$HERE/ledger" --to "$WORK/host" "$ID" --content "$FILE"
if [ $# -ge 1 ]; then
    URL=$1
    echo "host: $URL"
else
    PORT=${PORT:-8765}
    "$PY" -m http.server "$PORT" --bind 127.0.0.1 --directory "$WORK/host" >/dev/null 2>&1 &
    SERVER=$!
    URL="http://127.0.0.1:$PORT"
    sleep 1
    echo "host: a stand-in on $URL, serving $WORK/host. Not a real host."
fi
"$PY" "$BOX/host.py" fetch --from "$URL" --to "$WORK/member" "$ID" --content
check ledger "$WORK/member"
check content "$WORK/member/entries/$ID.json" "$WORK/member/content/$FP"

echo
echo "== 5. the host is unreachable; check the same entry from the member's copy"
if [ -n "$SERVER" ]; then
    kill "$SERVER"
    wait "$SERVER" 2>/dev/null || true
    SERVER=""
else
    http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9
    export http_proxy https_proxy
fi
if "$PY" "$BOX/host.py" fetch --from "$URL" --to "$WORK/elsewhere" "$ID" --timeout 5; then
    echo "The host answered. Step 5 was NOT tested."
    exit 1
fi
check ledger "$WORK/member"
check content "$WORK/member/entries/$ID.json" "$WORK/member/content/$FP"
echo
echo "all five steps ran. The date, if any, is on the 'anchor' lines above."
