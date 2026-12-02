#!/bin/bash
# usage: many.sh <rust-server binary> [env...]   runs TestABMany against it (one device, many connections)
cd "$(dirname "$0")"
b=$1; shift
env TETHER_TEST_REMOTE=198.51.100.7 ${SERVER_ENV:-} "$b" 127.0.0.1 51999 > srv-many.log 2>&1 &
sp=$!
sleep 1
env AB_ROLE=many AB_PID=$sp "$@" timeout 300 ./client.test -test.run TestABMany 2>&1 | grep -E "MANY|FAIL|panic"
kill $sp; wait $sp 2>/dev/null
