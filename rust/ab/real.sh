#!/bin/bash
# usage: real.sh rust|go [env...]: TestABReal against the server (no remote remap)
cd "$(dirname "$0")"
w=$1; shift
if [ $w = rust ]; then ./rust-server-dbg 127.0.0.1 51999 > srv-real.log 2>&1 &
else AB_REAL=1 AB_ROLE=server ./go-server.test -test.run '^TestABServer$' > srv-real.log 2>&1 & fi
sp=$!
sleep 1
env AB_ROLE=real "$@" timeout 600 ./client.test -test.run TestABReal 2>&1 | grep -vE "^\s*$|^PASS|^ok"
kill $sp
