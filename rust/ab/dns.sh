#!/bin/bash
# usage: unshare -rn ./dns.sh <rust binary>|go   (root in a netns, so the resolver can sit on port 53)
cd "$(dirname "$0")"
ip link set lo up
w=$1; shift
case $w in
  gofix) AB_ROLE=server ./go-server-fixed.test -test.run '^TestABServer$' > srv-dns.log 2>&1 & ;;
  go) AB_ROLE=server ./go-server.test -test.run '^TestABServer$' > srv-dns.log 2>&1 & ;;
  *) TETHER_TEST_REMOTE=198.51.100.7 $w 127.0.0.1 51999 > srv-dns.log 2>&1 & ;;
esac
sp=$!
sleep 1
AB_DNSPORT=${AB_DNSPORT:-53} AB_ROLE=dns timeout 300 ./client.test -test.run TestABDNS 2>&1 | grep -E "DNS|FAIL|panic"
kill $sp
