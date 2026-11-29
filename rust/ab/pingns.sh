#!/bin/bash
ip link set lo up
ip addr add 198.51.100.7/32 dev lo
echo "0 0" > /proc/sys/net/ipv4/ping_group_range
TETHER_TEST_REMOTE=198.51.100.7 ./rust-server 127.0.0.1 51999 > srv-ping.log 2>&1 &
sp=$!
sleep 1
AB_ROLE=ping ./client.test -test.run TestABPing 2>&1 | grep -v "^$"
kill $sp
cat srv-ping.log
