#!/bin/bash
# usage: six.sh <server binary> [env...]   runs TestABSix against it
cd "$(dirname "$0")"
b=$1; shift
[ "$b" = go ] && { AB_ROLE=server ./go-server-fixed.test -test.run "^TestABServer$" > srv-six.log 2>&1 & sp=$!; sleep 1; env AB_ROLE=six "$@" timeout 900 ./client.test -test.run TestABSix 2>&1 | grep -E "SIX|FAIL|panic"; kill $sp; exit; }
env TETHER_TEST_REMOTE=198.51.100.7 TETHER_TEST_LOSS=${LOSS:-0} TETHER_TEST_QUEUE=$QUEUE "$b" 127.0.0.1 51999 > srv-six.log 2>&1 &
sp=$!
sleep 1
env AB_ROLE=six "$@" timeout 600 ./client.test -test.run TestABSix 2>&1 | grep -E "SIX|FAIL|panic"
kill $sp
