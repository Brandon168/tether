# Findings: VPN mode, the Rust core, and the Wi-Fi-on cellular cap

What we measured while building this fork, and how, so others can repeat it. All on one phone and
one carrier, so treat the absolute numbers as one data point; the comparisons were made minutes
apart on the same phone.

## Test device

- iPhone 17, iOS 27.0.1
- US Mobile (on T-Mobile's network), eSIM; 5G Auto and Data Mode Standard unless noted
- Builds signed ad hoc and installed over the air; VPN mode (packet-tunnel extension) unless noted

## Methods

- **Router load test.** A router on the same home Wi-Fi uses the phone as a WireGuard gateway in
  Wi-Fi mode (patch 0014). With a host route for speed.cloudflare.com through the tunnel, it runs
  6 parallel `curl` downloads of `https://speed.cloudflare.com/__down?bytes=...` for 15 s (and a
  1-stream run), then 150 parallel DNS lookups to a public resolver through the tunnel. Cloudflare
  answers 403 to requests of 100 MB or more, so keep each request under that.
- **Extension figures.** `http://10.7.0.1/status.json` over the tunnel (patch 0024): footprint
  and peak, CPU, connections, flows, drops; polled every 0.5 s during a run to see the rate's shape.
  CPU percentages are of one core.
- **In-app speed test.** Settings > Debug (patch 0029): the same Cloudflare method, 1 and 6 streams
  for 15 s, run in the app and in the extension, held to cellular.
- **Ookla.** [speedtest-go](https://github.com/showwin/speedtest-go) on the router, with host
  routes for www.speedtest.net and the chosen server through the tunnel; the Speedtest app on the
  phone for direct numbers.
- **Linux A/B harness.** rust/ab/: either core alone in a process under the extension's limits,
  3 simulated devices (wireguard-go + gVisor netstack) in another, memory and CPU from /proc.
- **Radio state.** `pymobiledevice3 syslog live` from a computer, filtered for CommCenter. Field
  Test mode (`*3001#12345#`) failed on this phone and iOS ("Error performing request"), and neither
  Control Center nor the status bar shows the radio type while Wi-Fi is primary.
  `syslog collect --start-time` over Wi-Fi returned empty or truncated archives on iOS 27 that
  `log show` can't open; use `syslog live`.

## Go core vs Rust core in the extension

Same phone, same day, about an hour apart (the cell was about 10% slower for the second build).
Mbit/s, 1 / 6 streams.

| | Go core | Rust core |
|---|---|---|
| In-app test, app | 94.5 / 96.0 | 85.5 / 87.4 |
| In-app test, extension | 93.2 / 100.2 | 86.6 / 82.7 |
| Router through Tether | 67.1 / 106.8 | 79.4 / 80.0 |
| Through Tether vs app, 1 stream | 71% | 93% |
| Extension CPU while downloading | 65-107% | 37-48% |
| Extension footprint, peak | 20.2 MB | 5.6 MB (3.0 idle) |

Later runs on the Rust core:

- Ookla through Tether: 97.0 Mbit/s down, idle ping 50 ms, 393 ms loaded (bufferbloat), extension
  CPU 28-41%, peak 6.5 MB. Upload: speedtest-go misreads low rates; the extension's counters
  showed about 5 Mbit/s up.
- Latest build: 6 streams 92.1 Mbit/s with 6 of 6 streams completing; a 150-flow UDP burst opened
  150 flows with none dropped (the flow cap now makes room, patch 0031: 300 of 300 paced lookups
  answered on Linux, was 64); peak 4.9 MB; connections drained back to 1 after the downloads.
- Ping through the tunnel to a public resolver: median 66 ms idle, 86 ms under a 1-stream load,
  112 ms under 6 streams.

Go-core memory work on Linux (A/B harness, 3 devices x 60 UDP flows + 6 downloads): moving each
UDP flow's 64 KB read buffer off its goroutine stack cut heap+stacks from 37.8 to 27.9 MB (median
of 8), peak 41.0 to 32.4 MB, with throughput and CPU per MB unchanged (patch 0027).

At ~100 Mbit/s neither core is the limit (the Rust core sits near 40% of one core); see the next
section for what is.

## Where the Rust core's CPU goes

On the phone at about 90 Mbit/s, data through Tether costs the extension 37-43 ms of CPU per MB
(about 46% of one core). The extension's own speed test, which downloads directly with no tunnel,
costs 5-7 ms/MB (`GET http://10.7.0.1/speedtest`, patch 0034). The question was whether the core
would become the limit at about 440 Mbit/s (a phone on 5G with Wi-Fi off and a USB uplink) and
what to cut.

Profile: the Linux A/B harness, 6 streams paced to 87 Mbit/s in total, `perf record` on the server
(the server pinned to one core, the devices on others). Share of the server's CPU, and ms/MB at
the harness's ~17 ms/MB:

| | Share | ms/MB |
|---|---|---|
| Kernel UDP send to the devices (one `sendto` per packet) | 39-43% | ~7 |
| ... of it, loopback delivery to the simulated devices (harness only) | ~15% | ~2.5 |
| Encryption and decryption (ChaCha20-Poly1305, ring's AVX2 code) | 14% | ~2.4 |
| Socket reads: device ACKs over WireGuard, remote TCP data | 11% | ~2 |
| Wakeups: `epoll_wait` and scheduling | 10% | ~1.8 |
| smoltcp (TCP state, segmenting, checksums) | 8% | ~1.4 |
| Rest: allocation, copies, the loop itself | ~15% | ~2.5 |

Kernel time is 64% of the total, the core's own code 28%, libc 7%. So encryption is not the cost:
dropping WireGuard's encryption would save at most 14% here, and about 1 ms/MB on Apple cores.
The cost is the per-packet network work in the kernel and the wakeups.

CPU per MB falls as the rate rises, because each wakeup handles more packets:

| Rate (6 streams) | 21 | 44 | 87 | 174 | 425 | 1,220 (unpaced) Mbit/s |
|---|---|---|---|---|---|---|
| ms/MB | 16-17 | 17-19 | 15-17 | 11-14 | 7.0-7.3 | 3.2-3.4 |
| Server CPU, % of one core | 5 | 9-10 | 16-19 | 25-29 | 37-39 | |

At 87 Mbit/s a wakeup carries about 4 packets out. From 87 to 425 Mbit/s the rate goes up 4.9x
and the CPU 2.3x. If the phone scales the same way, the ~46% of one core at 90 Mbit/s becomes
about one core at 440 Mbit/s, not two. That is an extrapolation; measure it on the phone itself.

Batching the sends (`sendmmsg` on Linux, XNU's `sendmsg_x` on Apple, up to 64 packets per call)
cut the send syscalls 26x (138k `sendto` to 5.3k `sendmmsg`), but the CPU per MB didn't change
beyond the noise: 17.2 vs 17.5 ms/MB at 87 Mbit/s (5 alternating runs each), 7.3 vs 7.0 at 425
Mbit/s. Linux's cost is per packet, not per syscall. It stays on branch `batch-send` until a phone
A/B shows whether XNU, where a system call costs more, behaves differently.

## Main finding: with Wi-Fi associated, the modem is LTE-only

With the phone on home Wi-Fi, every path tops out at about 90-100 Mbit/s: app or extension, 1 or 6
streams, Cloudflare or Ookla, either core. With Wi-Fi off, the same in-app test on the same phone
minutes later got **289.9 / 440.4 Mbit/s** (1 / 6 streams), and the Speedtest app 490 down.

What did not change it, with Wi-Fi on:

| Change | Result (Mbit/s) |
|---|---|
| 5G Auto vs 5G On | 85.9 / 97.3 vs 89.4 / 99.5 (in-app, 1 / 6) |
| Data Mode Standard vs Allow More Data on 5G | 69.3 vs 73.5 (router, 6 streams), same flat shape |
| Connectivity Assist off | 87.3 / 95.3 (in-app, 1 / 6) |
| Wi-Fi's internet blocked at the router, so iOS made cellular primary (status bar 5G) with Wi-Fi still associated | 88.5 / 99.1 |

So the cap follows Wi-Fi association, not which interface carries the internet route. Polling
status.json every 0.5 s shows a flat ~72-90 Mbit/s from the first second, not a burst that then
gets shaped. (One 6 x 50 MB run did move ~320-400 Mbit/s for about 4 s with Wi-Fi on, so the cap
isn't absolute; we couldn't repeat it.)

The radio log explains it. With Wi-Fi associated, `syslog live` showed CommCenter on a single LTE
cell and no NR leg:

```
LTE Serving Cells: Index 0, MCC 310 MNC 260, Band info: 66, EARFCN 66487, Bandwidth: 50
No valid NR Neighbor cells
Using inputs for current RAT (kRatLTE)
```

and five QMI NAS signal-info indications (0x0051) with LTE RSRP -105/-106 dBm, SNR 10-15 dB, and
the NR5G RSRP/SNR fields at 0x8000 (invalid) every time: no EN-DC, no SA. About 100 Mbit/s is what
one LTE carrier in band 66 delivers; the 290/440 needs NR. The Wi-Fi radio was on 5 GHz channel
153 at 80 MHz, which has no harmonic or adjacency to T-Mobile's n41/n71/n25/n66/n77, and the
Bluetooth/Wi-Fi coexistence counters were 0, so RF coexistence looks unlikely; an iOS or baseband
policy that keeps the modem on LTE while Wi-Fi is up fits better.

Not yet captured: the same CommCenter readout with Wi-Fi off (to show the NR leg appearing).

What it means for Tether: Wi-Fi mode (sharing over the home Wi-Fi, upstream #60) needs the phone
associated, so about 100 Mbit/s is its practical ceiling on this phone and carrier. An app can't add
an NR leg. Setups where the phone isn't a Wi-Fi client should see NR speeds: Personal Hotspot with
the phone as the access point (in earlier hotspot tests App mode moved 400+ Mbit/s) or USB. Not
measured with the current builds.

## The in-app Cloudflare test reads low

The in-app test (patch 0029) reports total bytes over the longest stream's time, from 1 or 6
connections for 15 s. It reads below Ookla's many-connection test (290 / 440 vs 490 with Wi-Fi
off), misses short bursts (one 6 x 50 MB run through Tether pushed ~320 Mbit/s minutes after the
in-app test read ~87 directly), and its one-stream figure is far below the link. Use it to compare
builds on the same phone minutes apart, and the extension against the app; use Ookla for what the
link can do.

A related caution: an early "93 Mbit/s from the extension" figure was a single URLSession download,
and the "280+ direct" it was compared to was a multi-connection Speedtest run. They aren't
comparable, and 93 is not an extension limit.

## Failover with home Wi-Fi up but its internet down

With the internet blocked at the router, iOS made cellular primary while the phone stayed on Wi-Fi.
VPN mode's on-demand rules matched the primary interface, so iOS stopped the VPN at exactly the
moment a router fails over to the phone; after it restarted, the router's WireGuard got no
handshakes while cellular was primary. Patch 0033 adds an Ignore rule for cellular; with it the VPN
stayed up through the same test, with handshakes every 2 minutes, and 6 streams through Tether moved
88.3 Mbit/s (before: 0 bytes).

Open: in that test, when iOS showed "Wi-Fi Unavailable: <network> is not connected to the
internet", the extension process ended without a stop, a crash or a jetsam report, and on-demand
started it again about 3 minutes later. Cause unknown. In a real outage the phone's own traffic goes
out through the router's failover path, which is the phone itself, so iOS may never reach that
stage; not confirmed.

## A router carrying a house: TCP admission and memory

In a real outage the router failed over to the phone and every TCP connect from the house got a
reset within milliseconds, while ping and DNS worked. The extension had fixed caps per device (64
dials, 96 connections) and 192 in total, and a router is one device: it NATs the whole house to one
tunnel address. Over a cap the SYN went to smoltcp with no listener, which answers with a reset, and
nothing counted it. The house had about 270 TCP flows open at a quiet hour.

The caps were there for memory: each connection had fixed smoltcp buffers (128 KB from the device,
256 KB to it), and a buffer's pages count against the extension's ~50 MB limit once data has passed
through them. The fix replaces counts with memory:

- **Admission by memory.** A SYN is refused only when `os_proc_available_memory` (less buffer bytes
  added in the last second, not yet in the footprint) is under 6 MB. Refusals are counted
  (`tcpRefused`, `lastTcpRefused` in status.json), and so are SYNs dropped while 4,096 dials are in
  flight (`synDropped`, `lastSynDropped`).
- **Buffers that follow the rate.** Each connection starts at 4 KB from the device and 8 KB to it. A
  buffer that moves half its size within 100 ms doubles (so it always holds about 200 ms at the
  connection's rate) up to the old sizes, while more than 12 MB stays available; once a second a
  buffer four times bigger than its last two seconds need, or idle for two seconds, shrinks back.
  smoltcp keeps the data and the out-of-order segments across a resize, and its window scale is
  chosen for the largest size at the SYN-ACK (vendor/smoltcp, marked TETHER).
- **Quiet connections parked.** smoltcp walks every socket on every poll, and idle connections cost
  the busy ones: with 594 idle connections next to 6 streams, CPU per MB rose about 80%. A
  connection with nothing in flight for a second is parked: smoltcp's polls and the core's pump skip
  it until a packet, an iPhone socket event or the next one-second tick (which runs its timers) wakes
  it.

Linux A/B harness, one device opening 600 connections at once (TestABMany, ab/many.sh), the server
under a simulated 50 MB limit (`TETHER_TEST_MEMORY_MB`); 20 streams at 500 KB/s each, 200
connections that download 1 MB and then sit idle, 10 that upload 4 MB, the rest idle after a small
answer:

| | Connected | Server RSS, peak | Buffers at the end |
|---|---|---|---|
| Before (caps) | 96 of 600 | 18.6 MB at 96 | |
| Old fixed buffers, no caps | 600 | 69.8 MB | 222 MB allocated |
| This change | 600 | 33.8 MB (31.0 with glibc returning freed buffers) | 12.1 MB, 7.3 idle |

With the limit set to 12 MB the same run admitted 118 connections and refused 482, all counted.
Throughput didn't change: 6 streams paced to 91 Mbit/s cost 23.8 vs 23.9 ms/MB before and after (3
runs each), 26.4 with 594 idle connections beside them; unpaced, 1 stream 2.8 Gbit/s and 6 streams
2.3 Gbit/s on both builds, within noise.

## Longevity

A test extension (same packet-tunnel setup) ran about 21 hours with the screen off, through 1,166
sleep/wake cycles and Wi-Fi to cellular and back, at 4.3 MB. App updates stop the extension; the app
starts it again at launch.
