package main

import (
	"context"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type HostMetrics struct {
	CPUCores    int
	CPUIdle     uint64
	CPUTotal    uint64
	Load1       float64
	Load5       float64
	Load15      float64
	MemTotalMB  uint64
	MemUsedMB   uint64
	MemAvailMB  uint64
	SwapTotalMB uint64
	SwapUsedMB  uint64
	DiskTotalGB float64
	DiskUsedGB  float64
	DiskPercent float64
	NICRxBytes  uint64
	NICTxBytes  uint64
}

type SystemSnapshot struct {
	CPUCores    int     `json:"cpu_cores"`
	CPUPercent  float64 `json:"cpu_percent"`
	Load1M      float64 `json:"load_1m"`
	Load5M      float64 `json:"load_5m"`
	Load15M     float64 `json:"load_15m"`
	MemTotalMB  uint64  `json:"mem_total_mb"`
	MemUsedMB   uint64  `json:"mem_used_mb"`
	MemAvailMB  uint64  `json:"mem_avail_mb"`
	MemPercent  float64 `json:"mem_percent"`
	SwapTotalMB uint64  `json:"swap_total_mb"`
	SwapUsedMB  uint64  `json:"swap_used_mb"`
	DiskTotalGB float64 `json:"disk_total_gb"`
	DiskUsedGB  float64 `json:"disk_used_gb"`
	DiskPercent float64 `json:"disk_percent"`
	GoHeapMB    float64 `json:"go_heap_mb"`
	Goroutines  int     `json:"goroutines"`
	UptimeSec   int64   `json:"uptime_sec"`
}

type TrafficSnapshot struct {
	HTTPBytesIn   uint64  `json:"http_bytes_in"`
	HTTPBytesOut  uint64  `json:"http_bytes_out"`
	UDPBytesIn    uint64  `json:"udp_bytes_in"`
	UDPBytesOut   uint64  `json:"udp_bytes_out"`
	UDPPacketsIn  uint64  `json:"udp_packets_in"`
	UDPPacketsOut uint64  `json:"udp_packets_out"`
	UDPDroppedACL uint64  `json:"udp_dropped_acl"`
	RelayRxBps    float64 `json:"relay_rx_bps"`
	RelayTxBps    float64 `json:"relay_tx_bps"`
	HTTPRxBps     float64 `json:"http_rx_bps"`
	HTTPTxBps     float64 `json:"http_tx_bps"`
	UDPRxBps      float64 `json:"udp_rx_bps"`
	UDPTxBps      float64 `json:"udp_tx_bps"`
	UDPPpsIn      float64 `json:"udp_pps_in"`
	UDPPpsOut     float64 `json:"udp_pps_out"`
	NICRxBps      float64 `json:"nic_rx_bps"`
	NICTxBps      float64 `json:"nic_tx_bps"`
	NICRxBytes    uint64  `json:"nic_rx_bytes"`
	NICTxBytes    uint64  `json:"nic_tx_bytes"`
}

type DeviceTrafficSnapshot struct {
	DeviceID      string `json:"device_id"`
	Hostname      string `json:"hostname,omitempty"`
	VirtualIP     string `json:"virtual_ip,omitempty"`
	Online        bool   `json:"online"`
	IsGateway     bool   `json:"is_gateway"`
	UDPEndpoint   string `json:"udp_endpoint,omitempty"`
	UDPSeenAgoSec int64  `json:"udp_seen_ago_sec"`
	RxBytes       uint64 `json:"rx_bytes"`
	TxBytes       uint64 `json:"tx_bytes"`
	Packets       uint64 `json:"packets"`
}

type UDPFlowSnapshot struct {
	SrcIP   string `json:"src_ip"`
	SrcID   string `json:"src_id,omitempty"`
	SrcHost string `json:"src_host,omitempty"`
	DstIP   string `json:"dst_ip"`
	DstID   string `json:"dst_id,omitempty"`
	DstHost string `json:"dst_host,omitempty"`
	Bytes   uint64 `json:"bytes"`
	Packets uint64 `json:"packets"`
	IdleSec int64  `json:"idle_sec"`
}

type devTrafficRec struct {
	rx      uint64
	tx      uint64
	packets uint64
}

type udpFlowRec struct {
	srcIP    string
	srcID    string
	dstIP    string
	dstID    string
	bytes    uint64
	packets  uint64
	lastSeen time.Time
}

type Telemetry struct {
	startTime     time.Time
	httpBytesIn   uint64
	httpBytesOut  uint64
	udpBytesIn    uint64
	udpBytesOut   uint64
	udpPacketsIn  uint64
	udpPacketsOut uint64
	udpDroppedACL uint64

	devMu      sync.RWMutex
	devTraffic map[string]*devTrafficRec

	flowMu   sync.RWMutex
	udpFlows map[string]*udpFlowRec

	rateMu      sync.RWMutex
	lastSample  time.Time
	lastIdle    uint64
	lastTotal   uint64
	lastRelayRx uint64
	lastRelayTx uint64
	lastHTTPRx  uint64
	lastHTTPTx  uint64
	lastUDPRx   uint64
	lastUDPTx   uint64
	lastUDPPIn  uint64
	lastUDPPOut uint64
	lastNICRx   uint64
	lastNICTx   uint64
	cpuPercent  float64
	relayRxBps  float64
	relayTxBps  float64
	httpRxBps   float64
	httpTxBps   float64
	udpRxBps    float64
	udpTxBps    float64
	udpPpsIn    float64
	udpPpsOut   float64
	nicRxBps    float64
	nicTxBps    float64
}

func NewTelemetry() *Telemetry {
	t := &Telemetry{
		startTime:  time.Now(),
		devTraffic: make(map[string]*devTrafficRec),
		udpFlows:   make(map[string]*udpFlowRec),
	}
	t.sampleOnce()
	return t
}

func (t *Telemetry) RecordHTTPIn(n int, deviceID string) {
	if t == nil || n <= 0 {
		return
	}
	atomic.AddUint64(&t.httpBytesIn, uint64(n))
	if deviceID != "" {
		t.RecordDeviceTraffic(deviceID, uint64(n), 0, 1)
	}
}

func (t *Telemetry) RecordHTTPOut(n int, deviceID string) {
	if t == nil || n <= 0 {
		return
	}
	atomic.AddUint64(&t.httpBytesOut, uint64(n))
	if deviceID != "" {
		t.RecordDeviceTraffic(deviceID, 0, uint64(n), 1)
	}
}

func (t *Telemetry) RecordUDPIn(n int) {
	if t == nil || n <= 0 {
		return
	}
	atomic.AddUint64(&t.udpBytesIn, uint64(n))
	atomic.AddUint64(&t.udpPacketsIn, 1)
}

func (t *Telemetry) RecordUDPOut(n int) {
	if t == nil || n <= 0 {
		return
	}
	atomic.AddUint64(&t.udpBytesOut, uint64(n))
	atomic.AddUint64(&t.udpPacketsOut, 1)
}

func (t *Telemetry) RecordUDPDropACL() {
	if t == nil {
		return
	}
	atomic.AddUint64(&t.udpDroppedACL, 1)
}

func (t *Telemetry) RecordDeviceTraffic(deviceID string, rx, tx, pkts uint64) {
	if t == nil || deviceID == "" {
		return
	}
	t.devMu.Lock()
	rec, ok := t.devTraffic[deviceID]
	if !ok {
		rec = &devTrafficRec{}
		t.devTraffic[deviceID] = rec
	}
	rec.rx += rx
	rec.tx += tx
	rec.packets += pkts
	t.devMu.Unlock()
}

func (t *Telemetry) RecordUDPFlow(srcDev, dstDev, srcIP, dstIP string, n uint64) {
	if t == nil || n == 0 || srcIP == "" || dstIP == "" {
		return
	}
	key := srcIP + "->" + dstIP
	now := time.Now()
	t.flowMu.Lock()
	rec, ok := t.udpFlows[key]
	if !ok {
		rec = &udpFlowRec{
			srcIP: srcIP,
			srcID: srcDev,
			dstIP: dstIP,
			dstID: dstDev,
		}
		t.udpFlows[key] = rec
	}
	if srcDev != "" {
		rec.srcID = srcDev
	}
	if dstDev != "" {
		rec.dstID = dstDev
	}
	rec.bytes += n
	rec.packets++
	rec.lastSeen = now
	if len(t.udpFlows) > 256 {
		for k, f := range t.udpFlows {
			if now.Sub(f.lastSeen) > 120*time.Second {
				delete(t.udpFlows, k)
			}
		}
	}
	t.flowMu.Unlock()
}

func (t *Telemetry) RunSampler(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			t.sampleOnce()
		}
	}
}

func (t *Telemetry) sampleOnce() {
	now := time.Now()
	hm := readHostMetrics()
	httpRx := atomic.LoadUint64(&t.httpBytesIn)
	httpTx := atomic.LoadUint64(&t.httpBytesOut)
	udpRx := atomic.LoadUint64(&t.udpBytesIn)
	udpTx := atomic.LoadUint64(&t.udpBytesOut)
	udpPIn := atomic.LoadUint64(&t.udpPacketsIn)
	udpPOut := atomic.LoadUint64(&t.udpPacketsOut)
	relayRx := httpRx + udpRx
	relayTx := httpTx + udpTx

	t.rateMu.Lock()
	defer t.rateMu.Unlock()
	if !t.lastSample.IsZero() {
		dt := now.Sub(t.lastSample).Seconds()
		if dt > 0.1 {
			if hm.CPUTotal > t.lastTotal {
				dTot := float64(hm.CPUTotal - t.lastTotal)
				var dIdle float64
				if hm.CPUIdle >= t.lastIdle {
					dIdle = float64(hm.CPUIdle - t.lastIdle)
				}
				pct := ((dTot - dIdle) / dTot) * 100.0
				if pct < 0 {
					pct = 0
				}
				if pct > 100 {
					pct = 100
				}
				t.cpuPercent = round1(pct)
			}
			if relayRx >= t.lastRelayRx {
				t.relayRxBps = float64(relayRx-t.lastRelayRx) / dt
			}
			if relayTx >= t.lastRelayTx {
				t.relayTxBps = float64(relayTx-t.lastRelayTx) / dt
			}
			if httpRx >= t.lastHTTPRx {
				t.httpRxBps = float64(httpRx-t.lastHTTPRx) / dt
			}
			if httpTx >= t.lastHTTPTx {
				t.httpTxBps = float64(httpTx-t.lastHTTPTx) / dt
			}
			if udpRx >= t.lastUDPRx {
				t.udpRxBps = float64(udpRx-t.lastUDPRx) / dt
			}
			if udpTx >= t.lastUDPTx {
				t.udpTxBps = float64(udpTx-t.lastUDPTx) / dt
			}
			if udpPIn >= t.lastUDPPIn {
				t.udpPpsIn = float64(udpPIn-t.lastUDPPIn) / dt
			}
			if udpPOut >= t.lastUDPPOut {
				t.udpPpsOut = float64(udpPOut-t.lastUDPPOut) / dt
			}
			if hm.NICRxBytes >= t.lastNICRx {
				t.nicRxBps = float64(hm.NICRxBytes-t.lastNICRx) / dt
			}
			if hm.NICTxBytes >= t.lastNICTx {
				t.nicTxBps = float64(hm.NICTxBytes-t.lastNICTx) / dt
			}
		}
	}
	t.lastSample = now
	t.lastIdle = hm.CPUIdle
	t.lastTotal = hm.CPUTotal
	t.lastRelayRx = relayRx
	t.lastRelayTx = relayTx
	t.lastHTTPRx = httpRx
	t.lastHTTPTx = httpTx
	t.lastUDPRx = udpRx
	t.lastUDPTx = udpTx
	t.lastUDPPIn = udpPIn
	t.lastUDPPOut = udpPOut
	t.lastNICRx = hm.NICRxBytes
	t.lastNICTx = hm.NICTxBytes
}

func (t *Telemetry) SnapshotUDPFlows(store *LanRelayStore) []UDPFlowSnapshot {
	if t == nil {
		return []UDPFlowSnapshot{}
	}
	now := time.Now()
	t.flowMu.Lock()
	for k, f := range t.udpFlows {
		if now.Sub(f.lastSeen) > 120*time.Second {
			delete(t.udpFlows, k)
		}
	}
	out := make([]UDPFlowSnapshot, 0, len(t.udpFlows))
	for _, f := range t.udpFlows {
		idle := int64(now.Sub(f.lastSeen).Seconds())
		if idle < 0 {
			idle = 0
		}
		item := UDPFlowSnapshot{
			SrcIP:   f.srcIP,
			SrcID:   f.srcID,
			DstIP:   f.dstIP,
			DstID:   f.dstID,
			Bytes:   f.bytes,
			Packets: f.packets,
			IdleSec: idle,
		}
		if store != nil {
			if f.srcID != "" {
				if d, ok := store.GetDevice(f.srcID); ok {
					item.SrcHost = d.Hostname
				}
			}
			if f.dstID != "" {
				if d, ok := store.GetDevice(f.dstID); ok {
					item.DstHost = d.Hostname
				}
			}
		}
		out = append(out, item)
	}
	t.flowMu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].IdleSec != out[j].IdleSec {
			return out[i].IdleSec < out[j].IdleSec
		}
		return out[i].Bytes > out[j].Bytes
	})
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

func (t *Telemetry) Snapshot(store *LanRelayStore) (SystemSnapshot, TrafficSnapshot, []DeviceTrafficSnapshot) {
	return t.SnapshotWithOnline(store, nil)
}

func (t *Telemetry) SnapshotWithOnline(store *LanRelayStore, isOnline func(string) bool) (SystemSnapshot, TrafficSnapshot, []DeviceTrafficSnapshot) {
	hm := readHostMetrics()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	t.rateMu.RLock()
	cpuPct := t.cpuPercent
	relayRxBps := t.relayRxBps
	relayTxBps := t.relayTxBps
	httpRxBps := t.httpRxBps
	httpTxBps := t.httpTxBps
	udpRxBps := t.udpRxBps
	udpTxBps := t.udpTxBps
	udpPpsIn := t.udpPpsIn
	udpPpsOut := t.udpPpsOut
	nicRxBps := t.nicRxBps
	nicTxBps := t.nicTxBps
	t.rateMu.RUnlock()

	memPct := 0.0
	if hm.MemTotalMB > 0 {
		memPct = round1(float64(hm.MemUsedMB) / float64(hm.MemTotalMB) * 100.0)
	}
	sysSnap := SystemSnapshot{
		CPUCores:    hm.CPUCores,
		CPUPercent:  cpuPct,
		Load1M:      round2(hm.Load1),
		Load5M:      round2(hm.Load5),
		Load15M:     round2(hm.Load15),
		MemTotalMB:  hm.MemTotalMB,
		MemUsedMB:   hm.MemUsedMB,
		MemAvailMB:  hm.MemAvailMB,
		MemPercent:  memPct,
		SwapTotalMB: hm.SwapTotalMB,
		SwapUsedMB:  hm.SwapUsedMB,
		DiskTotalGB: round1(hm.DiskTotalGB),
		DiskUsedGB:  round1(hm.DiskUsedGB),
		DiskPercent: round1(hm.DiskPercent),
		GoHeapMB:    round1(float64(ms.HeapAlloc) / (1024.0 * 1024.0)),
		Goroutines:  runtime.NumGoroutine(),
		UptimeSec:   int64(time.Since(t.startTime).Seconds()),
	}

	trafSnap := TrafficSnapshot{
		HTTPBytesIn:   atomic.LoadUint64(&t.httpBytesIn),
		HTTPBytesOut:  atomic.LoadUint64(&t.httpBytesOut),
		UDPBytesIn:    atomic.LoadUint64(&t.udpBytesIn),
		UDPBytesOut:   atomic.LoadUint64(&t.udpBytesOut),
		UDPPacketsIn:  atomic.LoadUint64(&t.udpPacketsIn),
		UDPPacketsOut: atomic.LoadUint64(&t.udpPacketsOut),
		UDPDroppedACL: atomic.LoadUint64(&t.udpDroppedACL),
		RelayRxBps:    round1(relayRxBps),
		RelayTxBps:    round1(relayTxBps),
		HTTPRxBps:     round1(httpRxBps),
		HTTPTxBps:     round1(httpTxBps),
		UDPRxBps:      round1(udpRxBps),
		UDPTxBps:      round1(udpTxBps),
		UDPPpsIn:      round1(udpPpsIn),
		UDPPpsOut:     round1(udpPpsOut),
		NICRxBps:      round1(nicRxBps),
		NICTxBps:      round1(nicTxBps),
		NICRxBytes:    hm.NICRxBytes,
		NICTxBytes:    hm.NICTxBytes,
	}

	nowUnix := time.Now().Unix()
	t.devMu.RLock()
	top := make([]DeviceTrafficSnapshot, 0, len(t.devTraffic))
	for id, rec := range t.devTraffic {
		item := DeviceTrafficSnapshot{
			DeviceID:      id,
			RxBytes:       rec.rx,
			TxBytes:       rec.tx,
			Packets:       rec.packets,
			UDPSeenAgoSec: -1,
		}
		if store != nil {
			if d, ok := store.GetDevice(id); ok {
				item.Hostname = d.Hostname
				item.VirtualIP = d.VirtualIP
				item.IsGateway = d.IsGateway
				item.UDPEndpoint = d.UDPEndpoint
				if d.UDPSeenAt > 0 && nowUnix >= d.UDPSeenAt {
					item.UDPSeenAgoSec = nowUnix - d.UDPSeenAt
				}
			}
		}
		if isOnline != nil {
			item.Online = isOnline(id)
		}
		top = append(top, item)
	}
	t.devMu.RUnlock()

	sort.Slice(top, func(i, j int) bool {
		return (top[i].RxBytes + top[i].TxBytes) > (top[j].RxBytes + top[j].TxBytes)
	})
	if len(top) > 20 {
		top = top[:20]
	}
	return sysSnap, trafSnap, top
}

func round1(v float64) float64 {
	return float64(int64(v*10+0.5)) / 10.0
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100.0
}
