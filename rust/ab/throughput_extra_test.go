package main

// Throughput and memory through the full path (device netstack -> WireGuard -> Tether's gVisor ->
// host socket), all in one process over loopback. CPU covers both tunnel ends.

import (
	"context"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"
)

func cpuNow() time.Duration {
	var r syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &r)
	return time.Duration(r.Utime.Nano() + r.Stime.Nano())
}

// source streams forever in 32 KB writes until the client goes away.
func source(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 32<<10)
				for {
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
			}()
		}
	}()
	return viaRemote(l.Addr().String())
}

func sink(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(io.Discard, c); c.Write([]byte("k")) }()
		}
	}()
	return viaRemote(l.Addr().String())
}

func heapMB() float64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.HeapInuse) / (1 << 20)
}

func gcs() uint32 { var m runtime.MemStats; runtime.ReadMemStats(&m); return m.NumGC }

func TestThroughputExtra(t *testing.T) {
	if os.Getenv("EXT_LIMITS") != "" {
		useExtensionLimits()
	}
	_, c := setup(t)
	src, up := source(t), sink(t)
	fetch(t, c, tcpServer(t, 10)) // handshake
	t.Logf("idle heap after start: %.1f MB", heapMB())
	const size = 512 << 20
	for _, streams := range []int{1, 4} {
		start, cpu0, g0 := time.Now(), cpuNow(), gcs()
		var wg sync.WaitGroup
		for i := 0; i < streams; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				conn, err := c.net.DialContext(context.Background(), "tcp", src)
				if err != nil {
					t.Error(err)
					return
				}
				io.CopyN(io.Discard, conn, int64(size/streams))
				conn.Close()
			}()
		}
		wg.Wait()
		el, cpu := time.Since(start), cpuNow()-cpu0
		t.Logf("DOWN streams=%d  %.0f Mbit/s  %.1f cores  %.1f cpu-ms/MB  gc/s %.0f", streams, float64(size*8)/el.Seconds()/1e6,
			cpu.Seconds()/el.Seconds(), cpu.Seconds()*1000/float64(size>>20), float64(gcs()-g0)/el.Seconds())
	}
	start, cpu0, g0 := time.Now(), cpuNow(), gcs()
	conn, err := c.net.DialContext(context.Background(), "tcp", up)
	if err != nil {
		t.Fatal(err)
	}
	io.CopyN(conn, zero{}, size/2)
	conn.(interface{ CloseWrite() error }).CloseWrite()
	io.ReadAll(conn)
	conn.Close()
	el, cpu := time.Since(start), cpuNow()-cpu0
	t.Logf("UP   %.0f Mbit/s  %.1f cores  %.1f cpu-ms/MB  gc/s %.0f", float64(size/2*8)/el.Seconds()/1e6, cpu.Seconds()/el.Seconds(),
		cpu.Seconds()*1000/float64(size/2>>20), float64(gcs()-g0)/el.Seconds())

	// Stalled downloads: the device opens n connections and reads nothing, while the internet side
	// keeps sending. Tether's buffers fill up to the device's window plus its own send buffer.
	n, _ := strconv.Atoi(os.Getenv("STALLED"))
	if n == 0 {
		n = 100
	}
	base := heapMB()
	var conns []net.Conn
	for i := 0; i < n; i++ {
		cc, err := c.net.DialContext(context.Background(), "tcp", src)
		if err != nil {
			t.Logf("connection %d refused: %v", i, err)
			break
		}
		conns = append(conns, cc)
	}
	time.Sleep(8 * time.Second)
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("STALLED %d conns: heap %.0f MB (was %.0f), %.2f MB per conn, Go sys %.0f MB, both ends", len(conns), heapMB(), base,
		(heapMB()-base)/float64(len(conns)), float64(ms.Sys)/(1<<20))
	for _, cc := range conns {
		cc.Close()
	}
}

type zero struct{}

func (zero) Read(p []byte) (int, error) { clear(p); return len(p), nil }
