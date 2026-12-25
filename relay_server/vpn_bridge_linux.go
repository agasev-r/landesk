//go:build linux
// +build linux

package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"log"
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
	tunDevicePath  = "/dev/net/tun"
	tunIfaceName   = "lanrelay0"
	tunIfaceCIDR   = "100.64.0.1/10"
	tunIfaceMTU    = 1380
	sysTunsetIFF   = 0x400454ca
	iffTUN         = 0x0001
	iffNoPI        = 0x1000
	chapBeginMark  = "# BEGIN LANDESK-LANRELAY"
	chapEndMark    = "# END LANDESK-LANRELAY"
)

type VPNBridge struct {
	store       *LanRelayStore
	udpPlane    *UDPPlane
	chapSecrets string

	mu          sync.RWMutex
	tunFile     *os.File
	activePPPIP map[string]bool
	chapMu      sync.Mutex
}

func NewVPNBridge(store *LanRelayStore, udpPlane *UDPPlane, chapSecretsPath string) (*VPNBridge, error) {
	if strings.TrimSpace(chapSecretsPath) == "" {
		chapSecretsPath = "/etc/ppp/chap-secrets"
	}
	b := &VPNBridge{
		store:       store,
		udpPlane:    udpPlane,
		chapSecrets: chapSecretsPath,
		activePPPIP: make(map[string]bool),
	}
	if err := b.openTUN(); err != nil {
		return nil, err
	}
	return b, nil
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
	}
	for _, args := range cmds {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			_ = b.tunFile.Close()
			b.tunFile = nil
			return fmt.Errorf("%s failed: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	log.Printf("vpn-bridge: TUN %s UP (%s mtu %d)", tunIfaceName, tunIfaceCIDR, tunIfaceMTU)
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
	b.mu.Unlock()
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

func (b *VPNBridge) Serve(ctx context.Context) {
	if err := b.SyncChapSecrets(); err != nil {
		log.Printf("vpn-bridge: initial chap-secrets sync warning: %v", err)
	}
	b.refreshPPPRoutes()

	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				b.refreshPPPRoutes()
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
		if !b.store.CanCommunicate(srcIP, dstIP) {
			continue
		}
		vc, ok := b.store.GetVPNClientByIP(srcIP)
		if !ok || !vc.Enabled || vc.PrivKeyB64 == "" {
			continue
		}
		dstDev, ok := b.store.GetDeviceByVirtualIP(dstIP)
		if !ok || dstDev.Blocked || dstDev.PubKey == "" || dstDev.UDPEndpoint == "" || dstDev.IsVPNBridge {
			continue
		}
		blob, err := BridgeEncrypt(vc.PrivKeyB64, dstDev.PubKey, pkt)
		if err != nil {
			continue
		}
		if b.udpPlane != nil {
			b.udpPlane.SendBridgePacket(vc.DeviceID, dstDev.DeviceID, srcIP, dstIP, blob, dstDev.UDPEndpoint)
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
		}
	}
	b.mu.Lock()
	b.activePPPIP = found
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
