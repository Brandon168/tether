package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/netip"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Diagnostics (patch 0024): what the server and its process are doing, for a test that can't attach
// a debugger. Any device reads it over its tunnel at http://10.7.0.1/status.json, which works when
// the app is suspended in VPN mode, and Swift reads it with TetherWGDiagnostics. Counters only: no
// keys, no addresses but the tunnel's, nothing a device could connect with.

// statusPort is where serverAddr answers with the diagnostics. Nothing else listens on serverAddr.
const statusPort = 80

// event is the last time something went wrong, and what.
type event struct {
	Text string    `json:"text"`
	At   time.Time `json:"at"`
}

func note(p *atomic.Pointer[event], err error) {
	p.Store(&event{Text: err.Error(), At: time.Now()})
}

// diag counts across servers, since the process start.
var diag struct {
	dialOK, dialFailed atomic.Uint64
	lastDialError      atomic.Pointer[event]
	// The ping socket, see icmp.go.
	pingSent, pingReplies, pingWriteFailed, pingReopened atomic.Uint64
	lastPingError, lastPingReopen                        atomic.Pointer[event]
	// pingReads counts everything the ping socket read; lastPingRead is the last one that
	// answered nothing. The probes answer for the socket while real replies don't come (patch 0025).
	pingReads                            atomic.Uint64
	lastPingRead                         atomic.Pointer[event]
	probeSent, probeReplies, probeFailed atomic.Uint64
	lastProbeError                       atomic.Pointer[event]
	// toDeviceDropped counts packets for a device dropped because wireguard-go was behind.
	toDeviceDropped atomic.Uint64
	// wgSendFailed counts the WireGuard socket's failed sends to a device.
	wgSendFailed    atomic.Uint64
	lastWGSendError atomic.Pointer[event]
	// info is what Swift says about the process, see TetherWGSetInfo.
	info atomic.Pointer[json.RawMessage]
}

var processStart = time.Now()

// cpuSample is the process's CPU time at the last read, for the percent since then.
var cpuSample struct {
	sync.Mutex
	used time.Duration
	at   time.Time
}

func cpuSince() (total time.Duration, percent float64) {
	var u syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &u) != nil {
		return 0, -1
	}
	total = time.Duration(u.Utime.Nano() + u.Stime.Nano())
	now := time.Now()
	cpuSample.Lock()
	defer cpuSample.Unlock()
	percent = -1
	if !cpuSample.at.IsZero() && now.Sub(cpuSample.at) > 100*time.Millisecond {
		percent = round1(float64(total-cpuSample.used) / float64(now.Sub(cpuSample.at)) * 100)
	}
	cpuSample.used, cpuSample.at = total, now
	return total, percent
}

func processCPU() time.Duration {
	var u syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &u) != nil {
		return 0
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

// cpuHistory holds a sample of the process's CPU time at most once a minute, for the last hour,
// taken by Stats (patch 0026), which Swift reads every 30 s in the extension and the app. So the
// idle cost shows over 10 and 60 minutes without a timer of its own.
var cpuHistory struct {
	sync.Mutex
	samples []cpuPoint
}

type cpuPoint struct {
	at   time.Time
	used time.Duration
}

func noteCPU() {
	now := time.Now()
	cpuHistory.Lock()
	defer cpuHistory.Unlock()
	if n := len(cpuHistory.samples); n > 0 && now.Sub(cpuHistory.samples[n-1].at) < time.Minute {
		return
	}
	cpuHistory.samples = append(cpuHistory.samples, cpuPoint{now, processCPU()})
	if len(cpuHistory.samples) > 61 {
		cpuHistory.samples = cpuHistory.samples[1:]
	}
}

// cpuOver is the CPU percent over about the last `window`, from the oldest sample inside it, or
// -1 without one at least half the window old.
func cpuOver(window time.Duration, used time.Duration, now time.Time) float64 {
	cpuHistory.Lock()
	defer cpuHistory.Unlock()
	for _, p := range cpuHistory.samples {
		if age := now.Sub(p.at); age <= window+30*time.Second {
			if age < window/2 {
				return -1
			}
			return round1(float64(used-p.used) / float64(age) * 100)
		}
	}
	return -1
}

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }

func mb(b uint64) float64 { return round1(float64(b) / (1 << 20)) }

type pingDiag struct {
	Sent         uint64 `json:"sent"`
	Replies      uint64 `json:"replies"`
	WriteFailed  uint64 `json:"writeFailed"`
	Reopened     uint64 `json:"reopened"`
	Waiting      int    `json:"waiting"`
	LastError    *event `json:"lastError,omitempty"`
	LastReopen   *event `json:"lastReopen,omitempty"`
	Reads        uint64 `json:"reads"`
	LastRead     *event `json:"lastRead,omitempty"`
	Probing      bool   `json:"probing"`
	ProbeSent    uint64 `json:"probeSent"`
	ProbeReplies uint64 `json:"probeReplies"`
	ProbeFailed  uint64 `json:"probeFailed"`
	LastProbe    *event `json:"lastProbeError,omitempty"`
}

type goDiag struct {
	HeapMB       float64 `json:"heapMB"`
	HeapSysMB    float64 `json:"heapSysMB"`
	SysMB        float64 `json:"sysMB"`
	ReleasedMB   float64 `json:"releasedMB"`
	MemLimitMB   float64 `json:"memLimitMB"`
	NumGC        uint32  `json:"numGC"`
	GCCPUPercent float64 `json:"gcCPUPercent"`
	Goroutines   int     `json:"goroutines"`
	Threads      int     `json:"threads"`
}

type report struct {
	Now            time.Time `json:"now"`
	ProcessStarted time.Time `json:"processStarted"`
	ServerStarted  time.Time `json:"serverStarted"`
	// Egress and Refused are Stats': where Wi-Fi mode sends, and what it refused for want of cellular.
	Egress  string `json:"egress,omitempty"`
	Refused uint64 `json:"refused"`
	// The open TCP connections, the ones being dialed, the UDP cones, for all devices.
	Conns int `json:"conns"`
	Dials int `json:"dials"`
	Cones int `json:"cones"`
	// The caps in use, the app's or the extension's.
	Limits          map[string]int `json:"limits"`
	DialOK          uint64         `json:"dialOK"`
	DialFailed      uint64         `json:"dialFailed"`
	LastDialError   *event         `json:"lastDialError,omitempty"`
	Ping            pingDiag       `json:"ping"`
	ToDeviceDropped uint64         `json:"toDeviceDropped"`
	WGSendFailed    uint64         `json:"wgSendFailed"`
	LastWGSendError *event         `json:"lastWGSendError,omitempty"`
	Up              uint64         `json:"up"`
	Down            uint64         `json:"down"`
	CPUSeconds      float64        `json:"cpuSeconds"`
	CPUPercent      float64        `json:"cpuPercent"` // since the previous read, -1 on the first
	// The idle cost: CPU percent of one core over the last 10 and 60 minutes, -1 until there's
	// enough history, and since the process started.
	CPU10m      float64         `json:"cpu10mPercent"`
	CPU60m      float64         `json:"cpu60mPercent"`
	CPUAvg      float64         `json:"cpuAvgPercent"`
	UptimeHours float64         `json:"uptimeHours"`
	Go          goDiag          `json:"go"`
	Process     processDiag     `json:"process"`
	Info        json.RawMessage `json:"info,omitempty"`
}

// diagnostics is the report as JSON.
func (s *Server) diagnostics() []byte {
	r := report{Now: time.Now(), ProcessStarted: processStart, ServerStarted: s.started}
	st := s.Stats()
	r.Egress, r.Refused, r.Up, r.Down = st.Egress, st.Refused, st.Up, st.Down
	s.mu.Lock()
	for _, n := range s.conns {
		r.Conns += n
	}
	for _, n := range s.dials {
		r.Dials += n
	}
	r.Cones = len(s.cones)
	r.Limits = map[string]int{"cones": s.maxCones, "dials": s.maxDials, "conns": s.maxConns, "totalConns": s.maxTotalConns,
		"tcpBuffer": current.tcpBuffer, "tcpDefault": current.tcpDefault}
	s.mu.Unlock()
	s.pings.mu.Lock()
	r.Ping.Waiting = len(s.pings.waiting)
	s.pings.mu.Unlock()
	r.DialOK, r.DialFailed, r.LastDialError = diag.dialOK.Load(), diag.dialFailed.Load(), diag.lastDialError.Load()
	r.Ping.Sent, r.Ping.Replies = diag.pingSent.Load(), diag.pingReplies.Load()
	r.Ping.WriteFailed, r.Ping.Reopened = diag.pingWriteFailed.Load(), diag.pingReopened.Load()
	r.Ping.LastError, r.Ping.LastReopen = diag.lastPingError.Load(), diag.lastPingReopen.Load()
	r.Ping.Reads, r.Ping.LastRead = diag.pingReads.Load(), diag.lastPingRead.Load()
	r.Ping.Probing = s.probing()
	r.Ping.ProbeSent, r.Ping.ProbeReplies, r.Ping.ProbeFailed = diag.probeSent.Load(), diag.probeReplies.Load(), diag.probeFailed.Load()
	r.Ping.LastProbe = diag.lastProbeError.Load()
	r.ToDeviceDropped = diag.toDeviceDropped.Load()
	r.WGSendFailed, r.LastWGSendError = diag.wgSendFailed.Load(), diag.lastWGSendError.Load()
	used, percent := cpuSince()
	r.CPUSeconds, r.CPUPercent = round1(used.Seconds()), percent
	r.CPU10m, r.CPU60m = cpuOver(10*time.Minute, used, r.Now), cpuOver(time.Hour, used, r.Now)
	if up := r.Now.Sub(processStart); up > 0 {
		r.CPUAvg = round1(float64(used) / float64(up) * 100)
		r.UptimeHours = float64(int64(up.Hours()*100)) / 100
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	threads, _ := runtime.ThreadCreateProfile(nil)
	r.Go = goDiag{HeapMB: mb(m.HeapAlloc), HeapSysMB: mb(m.HeapSys), SysMB: mb(m.Sys), ReleasedMB: mb(m.HeapReleased),
		MemLimitMB: mb(uint64(debug.SetMemoryLimit(-1))), NumGC: m.NumGC, GCCPUPercent: round1(m.GCCPUFraction * 100),
		Goroutines: runtime.NumGoroutine(), Threads: threads}
	r.Process = readProcess()
	if info := diag.info.Load(); info != nil {
		r.Info = *info
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	return append(b, '\n')
}

// serveStatus answers a device's connection to serverAddr:statusPort with the diagnostics, like
// forwardTCP does a real one, without anything leaving the iPhone.
func (s *Server) serveStatus(r *tcp.ForwarderRequest, id stack.TransportEndpointID, a *arrival, src netip.Addr) {
	refuse := func() {
		r.Complete(true)
		s.mu.Lock()
		s.dialed(id, a, false)
		s.mu.Unlock()
	}
	var wq waiter.Queue
	untrackWake, ok := s.track(src, a.owner, a.key, wake{&wq})
	if !ok {
		refuse()
		return
	}
	defer untrackWake()
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		refuse()
		return
	}
	r.Complete(false)
	s.mu.Lock()
	s.dialed(id, a, true)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		release(s.conns, a.owner)
		s.mu.Unlock()
	}()
	conn := gonet.NewTCPConn(&wq, ep)
	defer conn.Close()
	untrack, ok := s.track(src, a.owner, a.key, conn)
	if !ok {
		return
	}
	defer untrack()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	// The request head, up to a blank line. Only that it came matters, not what it asks for.
	head := bufio.NewReaderSize(conn, 4096)
	for range 64 {
		line, err := head.ReadSlice('\n')
		if err != nil || len(line) <= 2 {
			break
		}
	}
	body := s.diagnostics()
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", len(body))
	conn.Write(body)
}
