package main

// A/B harness: the Tether server alone in its own process (AB_ROLE=server runs the Go one under
// extensionLimits; the Rust one is its own binary), the devices and workloads in this one
// (AB_ROLE=client, AB_PID=<server pid>). Memory and CPU are read from /proc for either server, so
// both are measured the same way: RSS, and its peak (VmHWM, reset per phase via clear_refs).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"syscall"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const abPort = 51999

func derive(seed string) (priv, pub [32]byte) {
	priv = sha256.Sum256([]byte(seed))
	priv[0] &= 248
	priv[31] = priv[31]&127 | 64
	p, _ := curve25519.X25519(priv[:], curve25519.Basepoint)
	copy(pub[:], p)
	return
}

func devAddr(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, 7, 0, byte(2 + i)}) }

func TestABServer(t *testing.T) {
	if os.Getenv("AB_ROLE") != "server" {
		t.Skip()
	}
	useExtensionLimits()
	sPriv, _ := derive("server")
	s, err := Start(loopback, abPort, sPriv)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("AB_REAL") == "" {
		viaLoopback(s)
	}
	var peers []Peer
	for i := 0; i < 3; i++ {
		_, pub := derive(fmt.Sprint("dev", i))
		peers = append(peers, Peer{PublicKey: pub, Address: devAddr(i)})
	}
	if err := s.SetPeers(peers); err != nil {
		t.Fatal(err)
	}
	select {}
}

func abClient(t *testing.T, i int) *client {
	priv, _ := derive(fmt.Sprint("dev", i))
	_, sPub := derive("server")
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{devAddr(i)}, nil, MTU)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "client: "))
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\npersistent_keepalive_interval=25\n",
		hex.EncodeToString(priv[:]), hex.EncodeToString(sPub[:]), abPort)); err != nil {
		t.Fatal(err)
	}
	dev.Up()
	t.Cleanup(dev.Close)
	return &client{tnet, dev}
}

// proc reads the server's RSS and peak RSS in MB and its CPU time.
type procSample struct {
	rss, hwm float64
	cpu      time.Duration
}

func readProc(t *testing.T, pid string) procSample {
	var p procSample
	b, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && (f[0] == "VmRSS:" || f[0] == "VmHWM:") {
			kb, _ := strconv.ParseFloat(f[1], 64)
			if f[0] == "VmRSS:" {
				p.rss = kb / 1024
			} else {
				p.hwm = kb / 1024
			}
		}
	}
	st, _ := os.ReadFile("/proc/" + pid + "/stat")
	s := string(st)
	fs := strings.Fields(s[strings.LastIndexByte(s, ')')+2:])
	ut, _ := strconv.ParseInt(fs[11], 10, 64)
	stt, _ := strconv.ParseInt(fs[12], 10, 64)
	p.cpu = time.Duration(ut+stt) * 10 * time.Millisecond // USER_HZ 100
	return p
}

func resetPeak(pid string) { os.WriteFile("/proc/"+pid+"/clear_refs", []byte("5"), 0) }

func abDownload(t *testing.T, c *client, addr string, d time.Duration) int64 {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	conn, err := c.net.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Error(err)
		return 0
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(d))
	n, _ := io.Copy(io.Discard, conn)
	return n
}

func abUpload(t *testing.T, c *client, addr string, d time.Duration) int64 {
	conn, err := c.net.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Error(err)
		return 0
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(d))
	buf := make([]byte, 32<<10)
	var n int64
	for {
		m, err := conn.Write(buf)
		n += int64(m)
		if err != nil {
			return n
		}
	}
}

// streams runs n downloads (or uploads) at once from c for d, and returns bytes moved.
func streams(t *testing.T, c *client, addr string, n int, d time.Duration, up bool) int64 {
	var total atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if up {
				total.Add(abUpload(t, c, addr, d))
			} else {
				total.Add(abDownload(t, c, addr, d))
			}
		}()
	}
	wg.Wait()
	return total.Load()
}

func TestABClient(t *testing.T) {
	if os.Getenv("AB_ROLE") != "client" {
		t.Skip()
	}
	pid := os.Getenv("AB_PID")
	label := os.Getenv("AB_LABEL")
	out := func(phase, format string, args ...any) {
		fmt.Printf("AB %s %-10s %s\n", label, phase, fmt.Sprintf(format, args...))
	}
	src := source(t)
	dst := sink(t)
	echo := udpEcho(t)
	cs := []*client{abClient(t, 0), abClient(t, 1), abClient(t, 2)}
	for _, c := range cs {
		if _, err := fetch(t, c, tcpServer(t, 10)); err != nil {
			t.Fatal(err)
		}
	}
	idle := 60 * time.Second
	if v := os.Getenv("AB_IDLE"); v != "" {
		idle, _ = time.ParseDuration(v)
	}
	time.Sleep(2 * time.Second)
	a := readProc(t, pid)
	time.Sleep(idle)
	b := readProc(t, pid)
	out("idle", "cpu %.3f%% of a core over %v, rss %.1f MB", float64(b.cpu-a.cpu)/float64(idle)*100, idle, b.rss)

	bulk := func(phase string, n, runs int, up bool) {
		target := src
		if up {
			target = dst
		}
		resetPeak(pid)
		a := readProc(t, pid)
		start := time.Now()
		var bytes int64
		for r := 0; r < runs; r++ {
			bytes += streams(t, cs[0], target, n, 8*time.Second, up)
		}
		el := time.Since(start)
		b := readProc(t, pid)
		mbytes := float64(bytes) / 1e6
		out(phase, "%.0f Mbit/s, server cpu %.2f ms/MB (%.0f%% of a core), peak rss %.1f MB", mbytes*8/el.Seconds(),
			float64((b.cpu-a.cpu).Microseconds())/1000/mbytes, float64(b.cpu-a.cpu)/float64(el)*100, b.hwm)
	}
	bulk("down1", 1, 3, false)
	bulk("down6", 6, 2, false)
	bulk("up1", 1, 2, true)

	{ // UDP echo through 4 flows: the cone send and receive paths
		var got atomic.Int64
		var wg2 sync.WaitGroup
		a := readProc(t, pid)
		start := time.Now()
		for f := 0; f < 4; f++ {
			wg2.Add(1)
			go func() {
				defer wg2.Done()
				u, err := cs[0].net.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(echo))
				if err != nil {
					t.Error(err)
					return
				}
				defer u.Close()
				go func() {
					buf := make([]byte, 2048)
					for {
						u.SetReadDeadline(time.Now().Add(time.Second))
						n, err := u.Read(buf)
						if err != nil {
							return
						}
						got.Add(int64(n))
					}
				}()
				q := make([]byte, 1200)
				for k := 0; k < 20000; k++ {
					u.Write(q)
					if k%8 == 7 {
						time.Sleep(100 * time.Microsecond)
					}
				}
				time.Sleep(time.Second)
			}()
		}
		wg2.Wait()
		el := time.Since(start) - time.Second
		b := readProc(t, pid)
		mbU := float64(got.Load()) / 1e6
		out("udp", "echoed %.0f%% of 96 MB at %.0f Mbit/s, server %.2f cpu-ms/MB", mbU/0.96, mbU*8/el.Seconds(), float64((b.cpu-a.cpu).Microseconds())/1000/(mbU*2))
	}

	time.Sleep(3 * time.Second)
	resetPeak(pid)
	var wg sync.WaitGroup
	var total atomic.Int64
	var echoed atomic.Int64
	for _, c := range cs {
		c := c
		for f := 0; f < 60; f++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				u, err := c.net.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(echo))
				if err != nil {
					t.Error(err)
					return
				}
				defer u.Close()
				q := make([]byte, 60)
				buf := make([]byte, 1500)
				for k := 0; k < 5; k++ {
					u.Write(q)
					u.SetReadDeadline(time.Now().Add(2 * time.Second))
					if _, err := u.Read(buf); err == nil {
						echoed.Add(1)
					}
				}
			}()
		}
		for d := 0; d < 2; d++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				total.Add(abDownload(t, c, src, 8*time.Second))
			}()
		}
	}
	wg.Wait()
	m := readProc(t, pid)
	out("manyflows", "peak rss %.1f MB, rss after %.1f MB, 6 downloads %.0f Mbit/s, udp echoes %d/900", m.hwm, m.rss, float64(total.Load())*8/8e6, echoed.Load())
}

func TestABFunc(t *testing.T) {
	if os.Getenv("AB_ROLE") != "func" {
		t.Skip()
	}
	c := abClient(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// status page
	conn, err := c.net.DialContext(ctx, "tcp", "10.7.0.1:80")
	if err != nil {
		t.Fatal("status dial:", err)
	}
	path := os.Getenv("AB_PATH") // /speedtest?streams=6 with rust-server's AB_SPEEDTEST
	if path == "" {
		path = "/status.json"
	}
	conn.Write([]byte("GET " + path + " HTTP/1.1\r\nHost: 10.7.0.1\r\n\r\n"))
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(conn)
	fmt.Printf("FUNC status: %d bytes err=%v\n%s\n", len(b), err, string(b[:min(len(b), 4000)]))
	// refused port: a reset, quickly
	start := time.Now()
	_, err = c.net.DialContext(ctx, "tcp", "198.51.100.7:1")
	fmt.Printf("FUNC refused port: %v after %v\n", err, time.Since(start))
	// a working fetch
	n, err := fetch(t, c, tcpServer(t, 100000))
	fmt.Printf("FUNC fetch 100000: %d %v\n", n, err)
	// ping the server address
	p, err := c.net.DialContext(ctx, "ping4", "10.7.0.1")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		start := time.Now()
		req := []byte{8, 0, 0, 0, 0, 1, 0, byte(i), 'h', 'i'}
		p.Write(req)
		p.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 100)
		n, err := p.Read(buf)
		fmt.Printf("FUNC ping 10.7.0.1 seq %d: %d bytes type %d err=%v %v\n", i, n, buf[0], err, time.Since(start))
	}
	// ping out (needs ICMP datagram sockets on this host)
	p2, err := c.net.DialContext(ctx, "ping4", "127.0.0.1")
	if err == nil {
		req := []byte{8, 0, 0, 0, 0, 1, 0, 9, 'h', 'i'}
		p2.Write(req)
		p2.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 100)
		n, err := p2.Read(buf)
		fmt.Printf("FUNC ping 127.0.0.1 (not forwardable, expect timeout): %d err=%v\n", n, err)
	}
	// UDP through a cone
	echo := udpEcho(t)
	u, _ := c.net.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(echo))
	u.Write([]byte("ping"))
	u.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 100)
	n, err = u.Read(buf)
	fmt.Printf("FUNC udp echo: %q %v\n", buf[:n], err)
	// big UDP (fragmented reply)
	big := make([]byte, 3000)
	u.Write(big)
	buf = make([]byte, 4000)
	u.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = u.Read(buf)
	fmt.Printf("FUNC udp 3000 echo: %d %v\n", n, err)
}

func TestABPing(t *testing.T) {
	if os.Getenv("AB_ROLE") != "ping" {
		t.Skip()
	}
	c := abClient(t, 0)
	fetch(t, c, tcpServer(t, 10))
	p, err := c.net.DialContext(context.Background(), "ping4", "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		start := time.Now()
		req := []byte{8, 0, 0, 0, 0, 7, 0, byte(i), 'h', 'i'}
		p.Write(req)
		p.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		buf := make([]byte, 100)
		n, err := p.Read(buf)
		fmt.Printf("PING seq %d: %d bytes type %d seq %d err=%v %v\n", i, n, buf[0], buf[7], err, time.Since(start).Round(time.Millisecond))
		time.Sleep(200 * time.Millisecond)
	}
	conn, _ := c.net.DialContext(context.Background(), "tcp", "10.7.0.1:80")
	conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	b, _ := io.ReadAll(conn)
	s := string(b)
	if i := strings.Index(s, `"ping"`); i >= 0 {
		fmt.Println(s[i:min(len(s), i+700)])
	}
}

func TestABHalfClose(t *testing.T) {
	if os.Getenv("AB_ROLE") != "halfclose" {
		t.Skip()
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096) })
	}}
	l, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan int64, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		c.(*net.TCPConn).CloseWrite()
		time.Sleep(15 * time.Second)
		n, _ := io.Copy(io.Discard, c)
		got <- n
	}()
	c := abClient(t, 0)
	conn, err := c.net.DialContext(context.Background(), "tcp", viaRemote(l.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, conn) // the remote's EOF
	const size = 100 << 10
	n, err := conn.Write(make([]byte, size))
	conn.(interface{ CloseWrite() error }).CloseWrite()
	// Run with TETHER_TEST_SNDBUF=4096 on the server, so most of the upload is still in smoltcp
	// when the device's FIN ends the connection (TIME-WAIT); round 1 of the close fix lost it at
	// TIME-WAIT's end (8192 of 102400 arrived).
	r := <-got
	fmt.Printf("HALFCLOSE wrote %d (%v); remote got %d of %d\n", n, err, r, size)
	if r != size {
		t.Errorf("the remote got %d of %d bytes the device sent before closing", r, size)
	}
}

// tlsLike answers 3 small exchanges (a TLS handshake's shape), then on the 4th streams size
// bytes at rate bytes/s (0 = as fast as it can) and closes.
func tlsLike(t *testing.T, size int64, rate int64) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var accepted atomic.Int64
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			hold := os.Getenv("AB_HOLD") != "" && accepted.Add(1)%6 == 1
			go func() {
				defer c.Close()
				buf := make([]byte, 512)
				for i := 0; i < 4; i++ {
					if _, err := io.ReadFull(c, buf[:300]); err != nil {
						return
					}
					if i < 3 {
						c.Write(make([]byte, 1400*(i+1)))
					}
				}
				if hold {
					// a throttled request: no answer and no close, whatever the client does
					time.Sleep(10 * time.Minute)
					return
				}
				chunk := make([]byte, 16<<10)
				var sent int64
				start := time.Now()
				for sent < size {
					n, err := c.Write(chunk[:min(int64(len(chunk)), size-sent)])
					sent += int64(n)
					if err != nil {
						return
					}
					if rate > 0 {
						if ahead := time.Duration(float64(sent)/float64(rate)*1e9) - time.Since(start); ahead > 0 {
							time.Sleep(ahead)
						}
					}
				}
				if os.Getenv("AB_KEEPALIVE") != "" {
					// like an HTTP/1.1 server: the connection stays until the client closes it
					io.Copy(io.Discard, c)
				}
			}()
		}
	}()
	return viaRemote(l.Addr().String())
}

func statusConns(c *client) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := c.net.DialContext(ctx, "tcp", "10.7.0.1:80")
	if err != nil {
		return "status: " + err.Error()
	}
	defer conn.Close()
	conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(conn)
	s := string(b)
	out := ""
	for _, k := range []string{`"conns": `, `"dials": `, `"cones": `} {
		if i := strings.Index(s, k); i >= 0 {
			j := strings.IndexAny(s[i+len(k):], ",\n")
			out += k + s[i+len(k):i+len(k)+j] + " "
		}
	}
	return out
}

func TestABSix(t *testing.T) {
	if os.Getenv("AB_ROLE") != "six" {
		t.Skip()
	}
	rounds, _ := strconv.Atoi(os.Getenv("AB_ROUNDS"))
	if rounds == 0 {
		rounds = 10
	}
	rate, _ := strconv.ParseInt(os.Getenv("AB_RATE"), 10, 64) // bytes/s per stream
	size := int64(20 << 20)
	if v := os.Getenv("AB_SIZE"); v != "" {
		size, _ = strconv.ParseInt(v, 10, 64)
	}
	c := abClient(t, 0)
	addr := tlsLike(t, size, rate)
	fmt.Printf("SIX before: %s\n", statusConns(c))
	stalls := 0
	for r := 0; r < rounds; r++ {
		var wg sync.WaitGroup
		got := make([]int64, 6)
		for s := 0; s < 6; s++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				conn, err := c.net.DialContext(ctx, "tcp", addr)
				if err != nil {
					got[s] = -1
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				req := make([]byte, 300)
				buf := make([]byte, 8000)
				for i := 0; i < 3; i++ {
					conn.Write(req)
					if _, err := io.ReadFull(conn, buf[:1400*(i+1)]); err != nil {
						got[s] = -2
						return
					}
				}
				conn.Write(req)
				var n int64
				if os.Getenv("AB_KEEPALIVE") != "" {
					n, _ = io.CopyN(io.Discard, conn, size) // content-length, then TLS close_notify and close
					conn.Write(make([]byte, 31))
				} else {
					n, _ = io.Copy(io.Discard, conn)
				}
				got[s] = n
			}()
		}
		wg.Wait()
		bad := 0
		for _, n := range got {
			if n != size {
				bad++
			}
		}
		stalls += bad
		time.Sleep(500 * time.Millisecond)
		fmt.Printf("SIX round %d: %v  short=%d  %s\n", r, got, bad, statusConns(c))
	}
	time.Sleep(3 * time.Second)
	fmt.Printf("SIX after 3s: %s  total short streams %d\n", statusConns(c), stalls)
	if w, _ := time.ParseDuration(os.Getenv("AB_WAIT")); w > 0 {
		time.Sleep(w)
		fmt.Printf("SIX after %v more: %s\n", w, statusConns(c))
	}
}

// TestABReal is the router's load test through the server: 6 parallel HTTPS downloads from
// speed.cloudflare.com, 15 s each, real dials and TLS.
func TestABReal(t *testing.T) {
	if os.Getenv("AB_ROLE") != "real" {
		t.Skip()
	}
	rounds, _ := strconv.Atoi(os.Getenv("AB_ROUNDS"))
	if rounds == 0 {
		rounds = 3
	}
	n, _ := strconv.Atoi(os.Getenv("AB_STREAMS"))
	if n == 0 {
		n = 6
	}
	c := abClient(t, 0)
	fmt.Printf("REAL before: %s\n", statusConns(c))
	for r := 0; r < rounds; r++ {
		got := make([]string, n)
		var wg sync.WaitGroup
		start := time.Now()
		var total atomic.Int64
		for s := 0; s < n; s++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
					return c.net.DialContext(ctx, "tcp", os.Getenv("AB_IP")+":443")
				}
				tr := &http.Transport{DialContext: dial, ForceAttemptHTTP2: false, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
				defer tr.CloseIdleConnections()
				cl := &http.Client{Transport: tr, Timeout: 15 * time.Second}
				t0 := time.Now()
				resp, err := cl.Get(os.Getenv("AB_URL"))
				if err != nil {
					got[s] = "err:" + err.Error()
					return
				}
				first := time.Since(t0)
				m, err := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				total.Add(m)
				got[s] = fmt.Sprintf("%d %s %.1fs ttfb=%v err=%v", resp.StatusCode, strconv.FormatInt(m/1e6, 10)+"MB", time.Since(t0).Seconds(), first.Round(time.Millisecond), err != nil)
			}()
		}
		wg.Wait()
		el := time.Since(start).Seconds()
		fmt.Printf("REAL round %d: %.0f Mbit/s\n", r, float64(total.Load())*8/el/1e6)
		for _, g := range got {
			fmt.Printf("   %s\n", g)
		}
		time.Sleep(time.Second)
		fmt.Printf("   after: %s\n", statusConns(c))
	}
	time.Sleep(5 * time.Second)
	fmt.Printf("REAL after 5s: %s\n", statusConns(c))
}

// TestABDNS is the router's UDP burst: 150 lookups at once, then 300 paced at 20/s, each from a
// port of its own, to a resolver that answers after 50 ms.
func TestABDNS(t *testing.T) {
	if os.Getenv("AB_ROLE") != "dns" {
		t.Skip()
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:"+os.Getenv("AB_DNSPORT"))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			b := append([]byte(nil), buf[:n]...)
			time.AfterFunc(50*time.Millisecond, func() { pc.WriteTo(b, from) })
		}
	}()
	c := abClient(t, 0)
	fetch(t, c, tcpServer(t, 10))
	lookup := func() bool {
		u, err := c.net.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(remote+":"+os.Getenv("AB_DNSPORT")))
		if err != nil {
			return false
		}
		defer u.Close()
		u.Write([]byte("query"))
		u.SetReadDeadline(time.Now().Add(4 * time.Second))
		buf := make([]byte, 100)
		_, err = u.Read(buf)
		return err == nil
	}
	var ok atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 150; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); if lookup() { ok.Add(1) } }()
	}
	wg.Wait()
	fmt.Printf("DNS parallel: %d/150 answered; %s\n", ok.Load(), statusConns(c))
	ok.Store(0)
	for i := 0; i < 300; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); if lookup() { ok.Add(1) } }()
		time.Sleep(50 * time.Millisecond)
	}
	wg.Wait()
	fmt.Printf("DNS paced: %d/300 answered; %s\n", ok.Load(), statusConns(c))
}

// manyServer: each connection asks for [down bytes, down rate B/s, up bytes] (3 little-endian
// int64s), gets its download at that rate, takes the upload, then stays open until the client
// closes it, like a keep-alive connection.
func manyServer(t *testing.T) string {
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
				var req [24]byte
				if _, err := io.ReadFull(c, req[:]); err != nil {
					return
				}
				le := func(b []byte) int64 {
					var v int64
					for i := 7; i >= 0; i-- {
						v = v<<8 | int64(b[i])
					}
					return v
				}
				size, rate, up := le(req[0:8]), le(req[8:16]), le(req[16:24])
				uploaded := make(chan struct{})
				go func() { io.CopyN(io.Discard, c, up); close(uploaded) }()
				chunk := make([]byte, 16<<10)
				var sent int64
				start := time.Now()
				for sent < size {
					n, err := c.Write(chunk[:min(int64(len(chunk)), size-sent)])
					sent += int64(n)
					if err != nil {
						return
					}
					if rate > 0 {
						if ahead := time.Duration(float64(sent)/float64(rate)*1e9) - time.Since(start); ahead > 0 {
							time.Sleep(ahead)
						}
					}
				}
				<-uploaded
				var one [1]byte
				c.Read(one[:]) // until the client closes
			}()
		}
	}()
	return viaRemote(l.Addr().String())
}

func statusFields(c *client, keys ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := c.net.DialContext(ctx, "tcp", "10.7.0.1:80")
	if err != nil {
		return "status: " + err.Error()
	}
	defer conn.Close()
	conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(conn)
	s := string(b)
	out := ""
	for _, k := range keys {
		q := `"` + k + `": `
		if i := strings.Index(s, q); i >= 0 {
			j := strings.IndexAny(s[i+len(q):], ",\n}")
			out += k + "=" + s[i+len(q):i+len(q)+j] + " "
		}
	}
	return out
}

// TestABMany is a router carrying a house: one device (10.7.0.4, the router's address) opens
// AB_CONNS connections at once. AB_USED of them download AB_USED_SIZE quickly and then sit idle,
// AB_ACTIVE stream at AB_ACTIVE_RATE B/s each for AB_HOLD, AB_UP upload AB_UP_SIZE, the rest get a
// small answer and sit idle. Reports how many connected, the server's RSS and peak, and the
// active streams' throughput; then everything closes and the RSS is read again.
func TestABMany(t *testing.T) {
	if os.Getenv("AB_ROLE") != "many" {
		t.Skip()
	}
	env := func(k string, d int64) int64 {
		if v, err := strconv.ParseInt(os.Getenv(k), 10, 64); err == nil {
			return v
		}
		return d
	}
	n := int(env("AB_CONNS", 600))
	used := int(env("AB_USED", 200))
	active := int(env("AB_ACTIVE", 20))
	ups := int(env("AB_UP", 10))
	usedSize := env("AB_USED_SIZE", 1<<20)
	rate := env("AB_ACTIVE_RATE", 500<<10)
	upSize := env("AB_UP_SIZE", 4<<20)
	hold := time.Duration(env("AB_HOLD", 15)) * time.Second
	pid := os.Getenv("AB_PID")
	keys := []string{"conns", "parked", "dials", "tcpRefused", "synDropped", "tcpBuffersKB", "footprintMB", "availableMB", "dialFailed"}
	c := abClient(t, 2)
	addr := manyServer(t)
	time.Sleep(500 * time.Millisecond)
	fmt.Printf("MANY before: %s\n", statusFields(c, keys...))
	resetPeak(pid)
	before := readProc(t, pid)
	put := func(b []byte, v int64) {
		for i := 0; i < 8; i++ {
			b[i] = byte(v >> (8 * i))
		}
	}
	var connected, failed, answered atomic.Int64
	var activeBytes atomic.Int64
	conns := make([]net.Conn, n)
	var wg sync.WaitGroup
	start := time.Now()
	var activeStart, activeEnd time.Time
	activeStart = start
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			conn, err := c.net.DialContext(ctx, "tcp", addr)
			if err != nil {
				failed.Add(1)
				return
			}
			connected.Add(1)
			conns[i] = conn
			var req [24]byte
			size, r, up := int64(4096), int64(0), int64(0)
			switch {
			case i < active:
				size, r = rate*int64(hold/time.Second), rate
			case i < active+ups:
				up = upSize
			case i < active+ups+used:
				size = usedSize
			}
			put(req[0:8], size)
			put(req[8:16], r)
			put(req[16:24], up)
			conn.Write(req[:])
			if up > 0 {
				chunk := make([]byte, 16<<10)
				for left := up; left > 0; left -= int64(len(chunk)) {
					if _, err := conn.Write(chunk[:min(int64(len(chunk)), left)]); err != nil {
						return
					}
				}
			}
			var w io.Writer = io.Discard
			if i < active {
				w = counter{&activeBytes}
			}
			got, _ := io.CopyN(w, conn, size)
			if got == size {
				answered.Add(1)
			}
		}()
	}
	// sample while the streams run
	peakRSS := 0.0
	var steady procSample
	var steadyBytes int64
	var steadyAt time.Time
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	tick := time.NewTicker(time.Second)
	for running := true; running; {
		select {
		case <-done:
			running = false
		case <-tick.C:
			p := readProc(t, pid)
			peakRSS = max(peakRSS, p.rss)
			if steadyAt.IsZero() && time.Since(start) >= 4*time.Second {
				steady, steadyBytes, steadyAt = p, activeBytes.Load(), time.Now()
			}
			fmt.Printf("MANY t=%2.0fs connected=%d failed=%d answered=%d rss=%.1f  %s\n", time.Since(start).Seconds(), connected.Load(), failed.Load(), answered.Load(), p.rss, statusFields(c, keys...))
		}
	}
	activeEnd = time.Now()
	tick.Stop()
	after := readProc(t, pid)
	fmt.Printf("MANY all done in %.1fs: connected %d/%d, failed %d, answered %d; active %d x %.0f KB/s: %.1f Mbit/s total; server rss %.1f -> %.1f MB (peak %.1f, hwm %.1f), cpu %.2fs\n",
		activeEnd.Sub(start).Seconds(), connected.Load(), n, failed.Load(), answered.Load(), active, float64(rate)/1024,
		float64(activeBytes.Load())*8/1e6/activeEnd.Sub(activeStart).Seconds(), before.rss, after.rss, max(peakRSS, after.rss), after.hwm, (after.cpu-before.cpu).Seconds())
	if !steadyAt.IsZero() && activeBytes.Load() > steadyBytes {
		mb := float64(activeBytes.Load()-steadyBytes) / 1e6
		secs := activeEnd.Sub(steadyAt).Seconds()
		fmt.Printf("MANY steady (from 4s): active %.1f Mbit/s, server cpu %.0f%%, %.1f ms/MB\n", mb*8/secs, (after.cpu-steady.cpu).Seconds()/secs*100, float64((after.cpu-steady.cpu).Milliseconds())/mb)
	}
	time.Sleep(3 * time.Second)
	idle := readProc(t, pid)
	fmt.Printf("MANY held idle 3s: rss %.1f MB  %s\n", idle.rss, statusFields(c, keys...))
	for _, conn := range conns {
		if conn != nil {
			conn.Close()
		}
	}
	time.Sleep(5 * time.Second)
	end := readProc(t, pid)
	fmt.Printf("MANY closed, 5s later: rss %.1f MB  %s\n", end.rss, statusFields(c, keys...))
}

type counter struct{ n *atomic.Int64 }

func (c counter) Write(p []byte) (int, error) { c.n.Add(int64(len(p))); return len(p), nil }
