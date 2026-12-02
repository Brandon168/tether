# A/B harness: Go server against Rust server

Measures the extension's two possible cores on a Linux machine, the same way: the server runs alone
in its own process under the extension's limits; the devices (wireguard-go + gVisor netstack, 3 of
them) and the workloads run in another. Memory and CPU come from /proc for either server: RSS, its
peak (VmHWM, reset per phase), utime+stime. The numbers in docs/FINDINGS.md come from it.

Setup, in a scratch directory next to a checkout of this repository:

    cp -r <repo>/WireGuard go && cd go && rm fuzz_test.go && go mod vendor
    # iPhone-sized wireguard-go queues for the Go server: vendor/.../device/queueconstants_default.go
    #   QueueStagedSize 128, MaxSegmentSize 1700, PreallocatedBuffersPerPool 1024
    cp <repo>/rust/ab/ab_test.go <repo>/rust/ab/throughput_extra_test.go .
    go test -c -mod=vendor -o ../go-server.test .   # the Go server, iPhone queues
    go test -c -mod=mod -o ../client.test .         # the devices, stock wireguard-go
    cargo build --release --features test-server --manifest-path <repo>/rust/Cargo.toml   # rust-server
    cp <repo>/rust/ab/*.sh ..

Run: `./run.sh go go1; ./run.sh rust rust1` (AB_IDLE=60s). six.sh runs six parallel downloads, many.sh one device with 600 connections (a router carrying a house; TETHER_TEST_MEMORY_MB=50 in SERVER_ENV for the extension's limit),
dns.sh a DNS burst (in `unshare -rn`), real.sh real hosts. pingns.sh checks ping and its TCP probe
fallback in a user+net namespace, for hosts where unprivileged ICMP sockets are off.
