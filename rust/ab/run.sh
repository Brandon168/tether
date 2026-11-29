#!/bin/bash
# usage: run.sh go|rust [label]   (AB_IDLE=60s by default)
set -u
cd "$(dirname "$0")"
which=$1
label=${2:-$1}
case $which in
  go) AB_ROLE=server ${PIN:+taskset -c $PIN} ./go-server.test -test.run '^TestABServer$' -test.timeout 30m > server-$label.log 2>&1 & ;;
  rust) TETHER_TEST_REMOTE=198.51.100.7 ${PIN:+taskset -c $PIN} ./rust-server 127.0.0.1 51999 > server-$label.log 2>&1 & ;;
esac
sp=$!
sleep 2
${CPIN:+taskset -c $CPIN} env AB_ROLE=client AB_PID=$(pgrep -P $sp || echo $sp) AB_LABEL=$label ./client.test -test.run '^TestABClient$' -test.timeout 15m 2>&1 | grep -E "^AB |FAIL|panic|Error|error"
kill $sp; wait $sp 2>/dev/null
