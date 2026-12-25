//go:build linux
// +build linux

package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	tunDevicePath   = "/dev/net/tun"
	tunIfaceName    = "lanrelay0"
	tunIfaceCIDR    = "100.64.0.1/10"
	tunIfaceMTU     = 1380
	sysTunsetIFF    = 0x400454ca
	iffTUN          = 0x0001
	iffNoPI         = 0x1000
	chapBeginMark   = "# BEGIN LANDESK-LANRELAY"
	chapEndMark     = "# END LANDESK-LANRELAY"
	transitMaxSize  = 32768
	transitTTLSec   = 300
)

type transitKey struct {
	peerIP   string
	remoteIP string
}

type transitEntry struct {
	vcIP     string
	lastSeen int64
}

func htons16(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}

type VPNBridge struct {
	store       *LanRelayStore
	udpPlane    *UDPPlane
	chapSecrets string

	mu             sync.RWMutex
	tunFile        *os.File
	rawSockFD      int
	activePPPIP    map[string]bool
	activePPPIface map[string]string
	chapMu         sync.Mutex

	transitMu    sync.RWMutex
	transitOwner map[transitKey]transitEntry
}

func NewVPNBridge(store *LanRelayStore, udpPlane *UDPPlane, chapSecretsPath string) (*VPNBridge, error) {
	if strings.TrimSpace(chapSecretsPath) == "" {
		chapSecretsPath = "/etc/ppp/chap-secrets"
	}
	b := &VPNBridge{
		store:          store,
		udpPlane:       udpPlane,
		chapSecrets:    chapSecretsPath,
		rawSockFD:      -1,
		activePPPIP:    make(map[string]bool),
		activePPPIface: make(map[string]string),
		transitOwner:   make(map[transitKey]transitEntry),
	}
	if err := b.openTUN(); err != nil {
		return nil, err
	}
	if fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM, int(htons16(syscall.ETH_P_IP))); err == nil {
		b.rawSockFD = fd
	} else {
		log.Printf("vpn-bridge: warning: AF_PACKET socket open failed (transit inject will retry): %v", err)
	}
	return b, nil
}

func (b *VPNBridge) ensureRawSock() (int, error) {
	b.mu.RLock()
	fd := b.rawSockFD
	b.mu.RUnlock()
	if fd >= 0 {
		return fd, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rawSockFD >= 0 {
		return b.rawSockFD, nil
	}
	newFD, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM, int(htons16(syscall.ETH_P_IP)))
	if err != nil {
		return -1, err
	}
	b.rawSockFD = newFD
	return newFD, nil
}

func (b *VPNBridge) openTUN() error {
	fd, err := syscall.Open(tunDevicePath, syscall.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", tunDevicePath, err)
	}
	var ifr [40]byte
	copy(ifr[:], tunIfaceName)
	flags := uint16(iffTUN | iffNoPI)
	ifr[16] = byte(flags)
	ifr[17] = byte(flags >> 8)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), sysTunsetIFF, uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		_ = syscall.Close(fd)
		return fmt.Errorf("TUNSETIFF %s: %w", tunIfaceName, errno)
	}
	b.tunFile = os.NewFile(uintptr(fd), tunDevicePath)

	cmds := [][]string{
		{"ip", "addr", "replace", tunIfaceCIDR, "dev", tunIfaceName},
		{"ip", "link", "set", "dev", tunIfaceName, "mtu", strconv.Itoa(tunIfaceMTU), "up"},
		{"ip", "route", "replace", "100.64.0.0/10", "dev", tunIfaceName, "table", "200"},
	}
	for _, args := range cmds {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			_ = b.tunFile.Close()
			b.tunFile = nil
			return fmt.Errorf("%s failed: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	// Idempotent policy routing rule: route fwmark 0x64 (PPP -> 100.64.0.0/10) through lanrelay0 so Go enforces group ACL
	_ = exec.Command("ip", "rule", "del", "fwmark", "0x64", "table", "200").Run()
	if out, err := exec.Command("ip", "rule", "add", "fwmark", "0x64", "table", "200", "priority", "100").CombinedOutput(); err != nil {
		log.Printf("vpn-bridge: warning: ip rule add fwmark 0x64 table 200 failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	log.Printf("vpn-bridge: TUN %s UP (%s mtu %d, fwmark 0x64 -> table 200)", tunIfaceName, tunIfaceCIDR, tunIfaceMTU)
	return nil
}

func (b *VPNBridge) IsActive() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.tunFile != nil
}

func (b *VPNBridge) Close() error {
	b.mu.Lock()
	f := b.tunFile
	b.tunFile = nil
	fd := b.rawSockFD
	b.rawSockFD = -1
	b.mu.Unlock()
	if fd >= 0 {
		_ = syscall.Close(fd)
	}
	if f != nil {
		return f.Close()
	}
	return nil
}

func (b *VPNBridge) IsIPOnlineOnPPP(virtualIP string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.activePPPIP[virtualIP]
}

func (b *VPNBridge) getPPPIface(virtualIP string) string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.activePPPIface[virtualIP]
}

func (b *VPNBridge) recordTransit(peerIP, remoteIP, vcIP string) {
	now := time.Now().Unix()
	k := transitKey{peerIP: peerIP, remoteIP: remoteIP}
	b.transitMu.Lock()
	if len(b.transitOwner) >= transitMaxSize {
		if _, exists := b.transitOwner[k]; !exists {
			cutoff := now - transitTTLSec
			for ek, ev := range b.transitOwner {
				if ev.lastSeen < cutoff {
					delete(b.transitOwner, ek)
				}
			}
			if len(b.transitOwner) >= transitMaxSize {
				b.transitMu.Unlock()
				return
			}
		}
	}
	b.transitOwner[k] = transitEntry{vcIP: vcIP, lastSeen: now}
	b.transitMu.Unlock()
}

func (b *VPNBridge) lookupTransit(peerIP, remoteIP string) (string, bool) {
	k := transitKey{peerIP: peerIP, remoteIP: remoteIP}
	now := time.Now().Unix()
	b.transitMu.RLock()
	ev, ok := b.transitOwner[k]
	b.transitMu.RUnlock()
	if !ok || (now-ev.lastSeen) > transitTTLSec {
		return "", false
	}
	return ev.vcIP, true
}

func (b *VPNBridge) pruneTransit() {
	cutoff := time.Now().Unix() - transitTTLSec
	b.transitMu.Lock()
	for k, ev := range b.transitOwner {
		if ev.lastSeen < cutoff {
			delete(b.transitOwner, k)
		}
	}
	b.transitMu.Unlock()
}

func (b *VPNBridge) WriteToTUN(ipPacket []byte) error {
	b.mu.RLock()
	f := b.tunFile
	b.mu.RUnlock()
	if f == nil {
		return fmt.Errorf("tun closed")
	}
	_, err := f.Write(ipPacket)
	return err
}

func (b *VPNBridge) sendDirectToPPP(virtualIP string, ipPacket []byte) error {
	ifaceName := b.getPPPIface(virtualIP)
	if ifaceName == "" {
		b.refreshPPPRoutes()
		ifaceName = b.getPPPIface(virtualIP)
	}
	if ifaceName == "" {
		return fmt.Errorf("ppp interface for %s not found", virtualIP)
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return err
	}
	rawFD, err := b.ensureRawSock()
	if err != nil {
		return err
	}
	sa := &syscall.SockaddrLinklayer{
		Protocol: htons16(syscall.ETH_P_IP),
		Ifindex:  iface.Index,
	}
	return syscall.Sendto(rawFD, ipPacket, 0, sa)
}

// DisconnectVPNClient immediately tears down the active pppX session for virtualIP.
func (b *VPNBridge) DisconnectVPNClient(virtualIP string) {
	vip := strings.TrimSpace(virtualIP)
	if vip == "" {
		return
	}
	iface := b.getPPPIface(vip)
	if iface == "" {
		b.refreshPPPRoutes()
		iface = b.getPPPIface(vip)
	}
	if iface != "" {
		pidPath := filepath.Join("/var/run", iface+".pid")
		if raw, err := os.ReadFile(pidPath); err == nil {
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			if len(lines) > 0 {
				if pid, perr := strconv.Atoi(strings.TrimSpace(lines[0])); perr == nil && pid > 1 {
					_ = syscall.Kill(pid, syscall.SIGTERM)
				}
			}
		}
		_ = exec.Command("ip", "link", "set", "dev", iface, "down").Run()
		log.Printf("vpn-bridge: disconnected %s (%s)", vip, iface)
	}
	b.mu.Lock()
	delete(b.activePPPIP, vip)
	delete(b.activePPPIface, vip)
	b.mu.Unlock()
}

// WriteToVPNClient delivers packets addressed directly to vc.VirtualIP via TUN,
// and injects gateway transit packets (Exit Node / LAN subnets) directly into the client's PPP interface.
func (b *VPNBridge) WriteToVPNClient(vc *VPNClient, ipPacket []byte) error {
	if vc == nil || len(ipPacket) < 20 || (ipPacket[0]>>4) != 4 {
		return fmt.Errorf("invalid ipv4 packet")
	}
	innerSrc := ipv4BytesToString(ipPacket[12:16])
	innerDst := ipv4BytesToString(ipPacket[16:20])
	if innerDst == vc.VirtualIP {
		return b.WriteToTUN(ipPacket)
	}

	b.recordTransit(innerSrc, innerDst, vc.VirtualIP)
	return b.sendDirectToPPP(vc.VirtualIP, ipPacket)
}

func (b *VPNBridge) Serve(ctx context.Context) {
	if err := b.SyncChapSecrets(); err != nil {
		log.Printf("vpn-bridge: initial chap-secrets sync warning: %v", err)
	}
	b.refreshPPPRoutes()

	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				b.refreshPPPRoutes()
				b.pruneTransit()
			}
		}
	}()

	go func() {
		<-ctx.Done()
		_ = b.Close()
	}()

	buf := make([]byte, 2048)
	for {
		b.mu.RLock()
		f := b.tunFile
		b.mu.RUnlock()
		if f == nil {
			return
		}
		n, err := f.Read(buf)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				log.Printf("vpn-bridge: tun read error: %v", err)
				time.Sleep(100 * time.Millisecond)
				continue
			}
		}
		if n < 20 {
			continue
		}
		pkt := buf[:n]
		// Only IPv4 packets
		if (pkt[0] >> 4) != 4 {
			continue
		}
		srcIP := ipv4BytesToString(pkt[12:16])
		dstIP := ipv4BytesToString(pkt[16:20])
		dstDev, ok := b.store.GetDeviceByVirtualIP(dstIP)
		if !ok || dstDev.Blocked {
			continue
		}

		vc, ok := b.store.GetVPNClientByIP(srcIP)
		if !ok {
			// Return transit traffic (e.g. Exit Node 8.8.8.8 or LAN subnet 192.168.x.y -> peer 100.x.x.y)
			if vcIP, tok := b.lookupTransit(dstIP, srcIP); tok {
				vc, ok = b.store.GetVPNClientByIP(vcIP)
			}
			if !ok {
				vc, ok = b.store.FindGatewayVPNClientForPeer(dstDev.DeviceID, srcIP, b.IsIPOnlineOnPPP)
			}
		}
		if !ok || !vc.Enabled || vc.PrivKeyB64 == "" {
			continue
		}
		if !b.store.CanCommunicate(vc.VirtualIP, dstIP) {
			continue
		}
		if dstDev.IsVPNBridge {
			dstVC, dok := b.store.GetVPNClientByDeviceID(dstDev.DeviceID)
			if !dok || !dstVC.Enabled || dstVC.VirtualIP == "" {
				continue
			}
			if srcIP != vc.VirtualIP {
				b.recordTransit(dstIP, srcIP, vc.VirtualIP)
			}
			_ = b.sendDirectToPPP(dstVC.VirtualIP, pkt)
			continue
		}
		if dstDev.PubKey == "" || dstDev.UDPEndpoint == "" {
			continue
		}
		blob, err := BridgeEncrypt(vc.PrivKeyB64, dstDev.PubKey, pkt)
		if err != nil {
			continue
		}
		if b.udpPlane != nil {
			b.udpPlane.SendBridgePacket(vc.DeviceID, dstDev.DeviceID, vc.VirtualIP, dstIP, blob, dstDev.UDPEndpoint)
		}
	}
}

func (b *VPNBridge) refreshPPPRoutes() {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return
	}
	defer f.Close()
	found := make(map[string]bool)
	ifaces := make(map[string]string)
	sc := bufio.NewScanner(f)
	// Skip header
	if sc.Scan() {
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 8 {
				continue
			}
			iface := fields[0]
			if !strings.HasPrefix(iface, "ppp") {
				continue
			}
			maskHex := fields[7]
			if maskHex != "FFFFFFFF" && maskHex != "ffffffff" {
				continue
			}
			ipBytes, err := hex.DecodeString(fields[1])
			if err != nil || len(ipBytes) != 4 {
				continue
			}
			// /proc/net/route is little-endian on x86_64
			ip := fmt.Sprintf("%d.%d.%d.%d", ipBytes[3], ipBytes[2], ipBytes[1], ipBytes[0])
			found[ip] = true
			ifaces[ip] = iface
		}
	}
	b.mu.Lock()
	b.activePPPIP = found
	b.activePPPIface = ifaces
	b.mu.Unlock()
}

func escapeChapField(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return `"` + s + `"`
}

// SyncChapSecrets atomically replaces the managed section in /etc/ppp/chap-secrets (0600).
func (b *VPNBridge) SyncChapSecrets() error {
	b.chapMu.Lock()
	defer b.chapMu.Unlock()

	existing := ""
	if raw, err := os.ReadFile(b.chapSecrets); err == nil {
		existing = string(raw)
	} else if !os.IsNotExist(err) {
		return err
	}

	var kept []string
	inManaged := false
	for _, line := range strings.Split(existing, "\n") {
		trim := strings.TrimSpace(line)
		if trim == chapBeginMark {
			inManaged = true
			continue
		}
		if trim == chapEndMark {
			inManaged = false
			continue
		}
		if !inManaged {
			kept = append(kept, line)
		}
	}
	for len(kept) > 0 && strings.TrimSpace(kept[len(kept)-1]) == "" {
		kept = kept[:len(kept)-1]
	}

	entries := b.store.RenderChapSecretsEntries()
	var sb strings.Builder
	for _, line := range kept {
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	if len(kept) > 0 {
		sb.WriteByte('\n')
	}
	sb.WriteString(chapBeginMark)
	sb.WriteByte('\n')
	for _, e := range entries {
		sb.WriteString(escapeChapField(e.Username))
		sb.WriteString(" * ")
		sb.WriteString(escapeChapField(e.Password))
		sb.WriteByte(' ')
		sb.WriteString(e.VirtualIP)
		sb.WriteByte('\n')
	}
	sb.WriteString(chapEndMark)
	sb.WriteByte('\n')

	dir := filepath.Dir(b.chapSecrets)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp := b.chapSecrets + ".tmp"
	if err := os.WriteFile(tmp, []byte(sb.String()), 0600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, b.chapSecrets)
}
