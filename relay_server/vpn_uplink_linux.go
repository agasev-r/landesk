//go:build linux
// +build linux

package main

import (
	"context"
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
	uplinkFwdChain = "LANDESK_UPLINK_FWD"
	uplinkNatChain = "LANDESK_UPLINK_NAT"
	uplinkMssChain = "LANDESK_UPLINK_MSS"
	maxUplinkSlots = 120
)

type uplinkRuntime struct {
	uplink    VPNUplink
	slot      int
	tunName   string
	extIface  string
	tblOut    int
	tblIn     int
	tunFile   *os.File
	cancel    context.CancelFunc
	online    bool
	extIP     string
	lastError string
}

type uplinkManager struct {
	bridge *VPNBridge
	mu     sync.Mutex
	active map[string]*uplinkRuntime
	slots  map[int]bool
}

func newUplinkManager(b *VPNBridge) *uplinkManager {
	return &uplinkManager{
		bridge: b,
		active: make(map[string]*uplinkRuntime),
		slots:  make(map[int]bool),
	}
}

func ensureIPTablesChain(table, chain, hook string) {
	_ = exec.Command("iptables", "-t", table, "-N", chain).Run()
	if err := exec.Command("iptables", "-t", table, "-C", hook, "-j", chain).Run(); err != nil {
		_ = exec.Command("iptables", "-t", table, "-I", hook, "1", "-j", chain).Run()
	}
}

func openNamedTUN(name string, mtu int) (*os.File, error) {
	fd, err := syscall.Open(tunDevicePath, syscall.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", tunDevicePath, err)
	}
	var ifr [40]byte
	copy(ifr[:], name)
	flags := uint16(iffTUN | iffNoPI)
	ifr[16] = byte(flags)
	ifr[17] = byte(flags >> 8)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), sysTunsetIFF, uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s: %w", name, errno)
	}
	f := os.NewFile(uintptr(fd), tunDevicePath)
	for _, args := range [][]string{
		{"ip", "link", "set", "dev", name, "mtu", strconv.Itoa(mtu), "up"},
		{"sysctl", "-w", "net.ipv4.conf." + name + ".rp_filter=0"},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("%s failed: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return f, nil
}

func (b *VPNBridge) initUplinkManager() {
	b.uplinks = newUplinkManager(b)
	ensureIPTablesChain("filter", uplinkFwdChain, "FORWARD")
	ensureIPTablesChain("nat", uplinkNatChain, "POSTROUTING")
	ensureIPTablesChain("mangle", uplinkMssChain, "FORWARD")
}

func (b *VPNBridge) SyncUplinks() error {
	if b.uplinks == nil {
		return nil
	}
	return b.uplinks.sync()
}

func (b *VPNBridge) IsUplinkOnline(uid string) bool {
	if b.uplinks == nil {
		return false
	}
	on, _, _ := b.uplinks.status(uid)
	return on
}

func (b *VPNBridge) GetUplinkStatus(uid string) (bool, string, string) {
	if b.uplinks == nil {
		return false, "", ""
	}
	return b.uplinks.status(uid)
}

func (b *VPNBridge) WriteToVPNUplink(uid string, ipPacket []byte) error {
	if b.uplinks == nil {
		return fmt.Errorf("uplink manager unavailable")
	}
	return b.uplinks.writePacket(uid, ipPacket)
}

func (b *VPNBridge) RunUplinkHealthLoop(ctx context.Context) {
	if b.uplinks == nil {
		return
	}
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.uplinks.refreshHealth()
		}
	}
}

func (b *VPNBridge) closeUplinks() {
	if b.uplinks != nil {
		b.uplinks.closeAll()
	}
}

func (m *uplinkManager) allocSlotLocked() int {
	for s := 1; s <= maxUplinkSlots; s++ {
		if !m.slots[s] {
			m.slots[s] = true
			return s
		}
	}
	return 0
}

func (m *uplinkManager) status(uid string) (bool, string, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rt, ok := m.active[uid]
	if !ok {
		return false, "", ""
	}
	return rt.online, rt.extIP, rt.lastError
}

func (m *uplinkManager) writePacket(uid string, ipPacket []byte) error {
	m.mu.Lock()
	rt, ok := m.active[uid]
	var f *os.File
	if ok {
		f = rt.tunFile
	}
	m.mu.Unlock()
	if !ok || f == nil {
		return fmt.Errorf("uplink %s inactive", uid)
	}
	_, err := f.Write(ipPacket)
	return err
}

func uplinkChanged(a, b VPNUplink) bool {
	return a.Protocol != b.Protocol ||
		a.WGPrivKey != b.WGPrivKey ||
		a.WGServerPub != b.WGServerPub ||
		a.WGPreShared != b.WGPreShared ||
		a.WGEndpoint != b.WGEndpoint ||
		a.WGAddress != b.WGAddress ||
		a.WGMtu != b.WGMtu ||
		a.ServerHost != b.ServerHost ||
		a.Username != b.Username ||
		a.Password != b.Password ||
		a.IPsecPSK != b.IPsecPSK ||
		a.RequireMPPE != b.RequireMPPE
}

func (m *uplinkManager) sync() error {
	desired := m.bridge.store.GetAllEnabledVPNUplinks()
	desiredMap := make(map[string]VPNUplink, len(desired))
	for _, ul := range desired {
		desiredMap[ul.ID] = ul
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	changed := false
	for id, rt := range m.active {
		want, stillOn := desiredMap[id]
		if !stillOn || uplinkChanged(rt.uplink, want) {
			m.stopLocked(id, rt)
			changed = true
		}
	}
	for id, ul := range desiredMap {
		if _, running := m.active[id]; !running {
			if err := m.startLocked(ul); err != nil {
				log.Printf("vpn-uplink: start %s (%s) failed: %v", id, ul.Name, err)
			} else {
				changed = true
			}
		}
	}
	if changed || len(m.active) > 0 {
		m.rebuildChainsLocked()
	}
	return nil
}

func (m *uplinkManager) closeAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, rt := range m.active {
		m.stopLocked(id, rt)
	}
	_ = exec.Command("iptables", "-t", "filter", "-F", uplinkFwdChain).Run()
	_ = exec.Command("iptables", "-t", "nat", "-F", uplinkNatChain).Run()
	_ = exec.Command("iptables", "-t", "mangle", "-F", uplinkMssChain).Run()
}

func (m *uplinkManager) rebuildChainsLocked() {
	ensureIPTablesChain("filter", uplinkFwdChain, "FORWARD")
	ensureIPTablesChain("nat", uplinkNatChain, "POSTROUTING")
	ensureIPTablesChain("mangle", uplinkMssChain, "FORWARD")

	_ = exec.Command("iptables", "-t", "filter", "-F", uplinkFwdChain).Run()
	_ = exec.Command("iptables", "-t", "nat", "-F", uplinkNatChain).Run()
	_ = exec.Command("iptables", "-t", "mangle", "-F", uplinkMssChain).Run()

	for _, rt := range m.active {
		// Allow ONLY ul_X <-> extIface (strict VRF, NEVER ens3!)
		_ = exec.Command("iptables", "-t", "filter", "-A", uplinkFwdChain, "-i", rt.tunName, "-o", rt.extIface, "-j", "ACCEPT").Run()
		_ = exec.Command("iptables", "-t", "filter", "-A", uplinkFwdChain, "-i", rt.extIface, "-o", rt.tunName, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT").Run()
		// Hard drop anything else coming from ul_X so no VPS WAN leak is possible
		_ = exec.Command("iptables", "-t", "filter", "-A", uplinkFwdChain, "-i", rt.tunName, "-j", "DROP").Run()

		// NAT only out the remote VPN interface
		_ = exec.Command("iptables", "-t", "nat", "-A", uplinkNatChain, "-o", rt.extIface, "-j", "MASQUERADE").Run()

		// TCP MSS clamping on both interfaces
		_ = exec.Command("iptables", "-t", "mangle", "-A", uplinkMssChain, "-i", rt.tunName, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu").Run()
		_ = exec.Command("iptables", "-t", "mangle", "-A", uplinkMssChain, "-o", rt.tunName, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu").Run()
		_ = exec.Command("iptables", "-t", "mangle", "-A", uplinkMssChain, "-i", rt.extIface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu").Run()
		_ = exec.Command("iptables", "-t", "mangle", "-A", uplinkMssChain, "-o", rt.extIface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu").Run()
	}
}

func resolveIPv4(host string) (string, error) {
	if ip := net.ParseIP(host).To4(); ip != nil {
		return ip.String(), nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return "", err
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			if isForbiddenExternalIP(v4) {
				return "", fmt.Errorf("resolved IP %s forbidden", v4.String())
			}
			return v4.String(), nil
		}
	}
	return "", fmt.Errorf("no IPv4 address for %s", host)
}

func (m *uplinkManager) startLocked(ul VPNUplink) error {
	slot := m.allocSlotLocked()
	if slot == 0 {
		return fmt.Errorf("no free uplink slots")
	}
	id6 := ul.ID
	if len(id6) > 6 {
		id6 = id6[:6]
	}
	tunName := "ul_" + id6
	extIface := "wgc_" + id6
	if ul.Protocol != "wireguard" {
		extIface = "ppp" + strconv.Itoa(100+slot)
	}
	tblOut := 300 + slot*2
	tblIn := 301 + slot*2

	tunFile, err := openNamedTUN(tunName, tunIfaceMTU)
	if err != nil {
		delete(m.slots, slot)
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	rt := &uplinkRuntime{
		uplink:   ul,
		slot:     slot,
		tunName:  tunName,
		extIface: extIface,
		tblOut:   tblOut,
		tblIn:    tblIn,
		tunFile:  tunFile,
		cancel:   cancel,
	}

	// Strict VRF routing tables: blackhole default prevents ANY fallback to main/ens3
	_ = exec.Command("ip", "route", "flush", "table", strconv.Itoa(tblOut)).Run()
	_ = exec.Command("ip", "route", "flush", "table", strconv.Itoa(tblIn)).Run()
	_ = exec.Command("ip", "route", "replace", "blackhole", "default", "metric", "1000", "table", strconv.Itoa(tblOut)).Run()
	_ = exec.Command("ip", "route", "replace", "100.64.0.0/10", "dev", tunName, "table", strconv.Itoa(tblIn)).Run()

	_ = exec.Command("ip", "rule", "del", "iif", tunName, "table", strconv.Itoa(tblOut)).Run()
	_ = exec.Command("ip", "rule", "del", "iif", extIface, "to", "100.64.0.0/10", "table", strconv.Itoa(tblIn)).Run()
	_ = exec.Command("ip", "rule", "add", "iif", tunName, "table", strconv.Itoa(tblOut), "priority", "50").Run()
	_ = exec.Command("ip", "rule", "add", "iif", extIface, "to", "100.64.0.0/10", "table", strconv.Itoa(tblIn), "priority", "50").Run()

	var connErr error
	switch ul.Protocol {
	case "wireguard":
		connErr = startWireGuardUplink(rt)
	case "pptp":
		connErr = startPPTPUplink(ctx, rt)
	case "l2tp":
		connErr = startL2TPUplink(ctx, rt)
	default:
		connErr = fmt.Errorf("unsupported protocol %s", ul.Protocol)
	}
	if connErr != nil {
		rt.lastError = connErr.Error()
		log.Printf("vpn-uplink: connector %s (%s) error: %v", ul.ID, ul.Protocol, connErr)
	}

	m.active[ul.ID] = rt
	go m.serveUplinkTUN(ctx, rt)
	log.Printf("vpn-uplink: started %s (%s proto=%s tun=%s ext=%s tables=%d/%d)", ul.ID, ul.Name, ul.Protocol, tunName, extIface, tblOut, tblIn)
	return nil
}

func startWireGuardUplink(rt *uplinkRuntime) error {
	ul := rt.uplink
	if _, err := net.InterfaceByName(rt.extIface); err != nil {
		if out, aerr := exec.Command("ip", "link", "add", "dev", rt.extIface, "type", "wireguard").CombinedOutput(); aerr != nil {
			return fmt.Errorf("ip link add %s: %v (%s)", rt.extIface, aerr, strings.TrimSpace(string(out)))
		}
	}
	mtu := ul.WGMtu
	if mtu < 1200 || mtu > 1500 {
		mtu = 1380
	}
	for _, args := range [][]string{
		{"ip", "addr", "replace", ul.WGAddress, "dev", rt.extIface},
		{"ip", "link", "set", "dev", rt.extIface, "mtu", strconv.Itoa(mtu), "up"},
		{"sysctl", "-w", "net.ipv4.conf." + rt.extIface + ".rp_filter=0"},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}

	var sb strings.Builder
	sb.WriteString("[Interface]\nPrivateKey = ")
	sb.WriteString(ul.WGPrivKey)
	sb.WriteString("\n\n[Peer]\nPublicKey = ")
	sb.WriteString(ul.WGServerPub)
	sb.WriteByte('\n')
	if ul.WGPreShared != "" {
		sb.WriteString("PresharedKey = ")
		sb.WriteString(ul.WGPreShared)
		sb.WriteByte('\n')
	}
	sb.WriteString("Endpoint = ")
	sb.WriteString(ul.WGEndpoint)
	sb.WriteString("\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n")

	tmp, err := os.CreateTemp("", "landesk-wgc-*.conf")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	_ = os.Chmod(tmpPath, 0600)
	if _, err := tmp.WriteString(sb.String()); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = tmp.Close()

	if out, err := exec.Command("wg", "setconf", rt.extIface, tmpPath).CombinedOutput(); err != nil {
		return fmt.Errorf("wg setconf %s: %v (%s)", rt.extIface, err, strings.TrimSpace(string(out)))
	}
	_ = exec.Command("ip", "route", "replace", "default", "dev", rt.extIface, "metric", "100", "table", strconv.Itoa(rt.tblOut)).Run()
	return nil
}

func startPPTPUplink(ctx context.Context, rt *uplinkRuntime) error {
	ul := rt.uplink
	serverIP, err := resolveIPv4(ul.ServerHost)
	if err != nil {
		return err
	}
	peerName := "landesk-upl-" + ul.ID
	peerPath := filepath.Join("/etc/ppp/peers", peerName)
	var sb strings.Builder
	fmt.Fprintf(&sb, "pty \"pptp %s --nolaunchpppd\"\n", serverIP)
	fmt.Fprintf(&sb, "unit %d\n", 100+rt.slot)
	fmt.Fprintf(&sb, "user \"%s\"\n", ul.Username)
	fmt.Fprintf(&sb, "password \"%s\"\n", ul.Password)
	sb.WriteString("noauth\n")
	sb.WriteString("nodefaultroute\n")
	sb.WriteString("noipdefault\n")
	sb.WriteString("mtu 1280\nmru 1280\n")
	sb.WriteString("nodetach\npersist\nmaxfail 0\nholdoff 10\n")
	sb.WriteString("lcp-echo-interval 15\nlcp-echo-failure 4\n")
	if ul.RequireMPPE {
		sb.WriteString("require-mppe-128\n")
	}
	if err := os.WriteFile(peerPath, []byte(sb.String()), 0600); err != nil {
		return err
	}
	go func() {
		cmd := exec.CommandContext(ctx, "pppd", "call", peerName)
		if err := cmd.Run(); err != nil && ctx.Err() == nil {
			log.Printf("vpn-uplink: pptp %s exited: %v", peerName, err)
		}
	}()
	return nil
}

func startL2TPUplink(ctx context.Context, rt *uplinkRuntime) error {
	ul := rt.uplink
	serverIP, err := resolveIPv4(ul.ServerHost)
	if err != nil {
		return err
	}
	connName := "upl_" + ul.ID
	optPath := "/etc/ppp/options.landesk-upl-" + ul.ID
	var opt strings.Builder
	fmt.Fprintf(&opt, "unit %d\n", 100+rt.slot)
	fmt.Fprintf(&opt, "user \"%s\"\n", ul.Username)
	fmt.Fprintf(&opt, "password \"%s\"\n", ul.Password)
	opt.WriteString("noauth\n")
	opt.WriteString("nodefaultroute\n")
	opt.WriteString("noipdefault\n")
	opt.WriteString("ipcp-accept-local\nipcp-accept-remote\n")
	opt.WriteString("noccp\nmtu 1280\nmru 1280\n")
	opt.WriteString("lcp-echo-interval 15\nlcp-echo-failure 4\n")
	if err := os.WriteFile(optPath, []byte(opt.String()), 0600); err != nil {
		return err
	}

	if ul.IPsecPSK != "" {
		ipsecConf := fmt.Sprintf(
			"conn %s\n    auto=add\n    keyexchange=ikev1\n    authby=secret\n    type=transport\n    left=%%defaultroute\n    leftprotoport=17/1701\n    right=%s\n    rightprotoport=17/1701\n    dpddelay=15\n    dpdtimeout=60\n    dpdaction=restart\n    ike=aes256-sha256-modp2048,aes256-sha1-modp2048,aes256-sha1-modp1024,aes128-sha1-modp1024,3des-sha1-modp1024\n    esp=aes256-sha256-modp2048,aes256-sha1-modp1024,aes256-sha1,aes128-sha1-modp1024,aes128-sha1,3des-sha1\n",
			connName, serverIP,
		)
		ipsecSec := fmt.Sprintf("%%any %s : PSK \"%s\"\n", serverIP, ul.IPsecPSK)
		_ = os.WriteFile("/etc/ipsec.d/landesk-upl-"+ul.ID+".conf", []byte(ipsecConf), 0600)
		_ = os.WriteFile("/etc/ipsec.d/landesk-upl-"+ul.ID+".secrets", []byte(ipsecSec), 0600)
		_ = exec.Command("ipsec", "rereadsecrets").Run()
		_ = exec.Command("ipsec", "update").Run()
		go func() {
			upCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			_ = exec.CommandContext(upCtx, "ipsec", "up", connName).Run()
		}()
	}

	go func() {
		if ul.IPsecPSK != "" {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
		_ = exec.Command("xl2tpd-control", "add-lac", connName,
			"lns="+serverIP,
			"pppoptfile="+optPath,
			"autodial=yes",
			"redial=yes",
			"redial timeout=15",
			"length bit=yes",
		).Run()
		_ = exec.Command("xl2tpd-control", "connect-lac", connName).Run()
	}()
	return nil
}

func (m *uplinkManager) stopLocked(id string, rt *uplinkRuntime) {
	if rt.cancel != nil {
		rt.cancel()
	}
	ul := rt.uplink
	switch ul.Protocol {
	case "wireguard":
		_ = exec.Command("ip", "link", "del", "dev", rt.extIface).Run()
	case "pptp":
		peerName := "landesk-upl-" + ul.ID
		_ = os.Remove(filepath.Join("/etc/ppp/peers", peerName))
		_ = exec.Command("ip", "link", "set", "dev", rt.extIface, "down").Run()
	case "l2tp":
		connName := "upl_" + ul.ID
		_ = exec.Command("xl2tpd-control", "disconnect-lac", connName).Run()
		_ = exec.Command("xl2tpd-control", "remove-lac", connName).Run()
		_ = exec.Command("ipsec", "down", connName).Run()
		_ = os.Remove("/etc/ipsec.d/landesk-upl-" + ul.ID + ".conf")
		_ = os.Remove("/etc/ipsec.d/landesk-upl-" + ul.ID + ".secrets")
		_ = os.Remove("/etc/ppp/options.landesk-upl-" + ul.ID)
		_ = exec.Command("ipsec", "update").Run()
		_ = exec.Command("ipsec", "rereadsecrets").Run()
		_ = exec.Command("ip", "link", "set", "dev", rt.extIface, "down").Run()
	}

	_ = exec.Command("ip", "rule", "del", "iif", rt.tunName, "table", strconv.Itoa(rt.tblOut)).Run()
	_ = exec.Command("ip", "rule", "del", "iif", rt.extIface, "to", "100.64.0.0/10", "table", strconv.Itoa(rt.tblIn)).Run()
	_ = exec.Command("ip", "route", "flush", "table", strconv.Itoa(rt.tblOut)).Run()
	_ = exec.Command("ip", "route", "flush", "table", strconv.Itoa(rt.tblIn)).Run()

	if rt.tunFile != nil {
		_ = rt.tunFile.Close()
		rt.tunFile = nil
	}
	delete(m.slots, rt.slot)
	delete(m.active, id)
	log.Printf("vpn-uplink: stopped %s (%s)", ul.ID, ul.Name)
}

func (m *uplinkManager) refreshHealth() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().Unix()
	for _, rt := range m.active {
		if rt.uplink.Protocol == "wireguard" {
			out, err := exec.Command("wg", "show", rt.extIface, "latest-handshakes").Output()
			if err != nil {
				rt.online = false
				rt.lastError = "wg interface down"
				continue
			}
			online := false
			for _, line := range strings.Split(string(out), "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if ts, perr := strconv.ParseInt(fields[1], 10, 64); perr == nil && ts > 0 && (now-ts) <= 180 {
						online = true
						break
					}
				}
			}
			rt.online = online
			rt.extIP = strings.Split(rt.uplink.WGAddress, "/")[0]
			if online {
				rt.lastError = ""
			}
			continue
		}

		// PPTP / L2TP: check if ppp<100+slot> exists and has an IPv4 address
		iface, err := net.InterfaceByName(rt.extIface)
		if err != nil || (iface.Flags&net.FlagUp) == 0 {
			rt.online = false
			rt.extIP = ""
			continue
		}
		addrs, _ := iface.Addrs()
		ipStr := ""
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil {
				ipStr = ipNet.IP.To4().String()
				break
			}
		}
		if ipStr != "" {
			if !rt.online || rt.extIP != ipStr {
				_ = exec.Command("sysctl", "-w", "net.ipv4.conf."+rt.extIface+".rp_filter=0").Run()
				_ = exec.Command("ip", "route", "replace", "default", "dev", rt.extIface, "metric", "100", "table", strconv.Itoa(rt.tblOut)).Run()
			}
			rt.online = true
			rt.extIP = ipStr
			rt.lastError = ""
		} else {
			rt.online = false
			rt.extIP = ""
		}
	}
}

func (m *uplinkManager) serveUplinkTUN(ctx context.Context, rt *uplinkRuntime) {
	buf := make([]byte, 2048)
	for {
		if ctx.Err() != nil || rt.tunFile == nil {
			return
		}
		n, err := rt.tunFile.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if n < 20 {
			continue
		}
		pkt := buf[:n]
		if (pkt[0] >> 4) != 4 {
			continue
		}
		dstIP := ipv4BytesToString(pkt[16:20])
		dstDev, ok := m.bridge.store.GetDeviceByVirtualIP(dstIP)
		if !ok || dstDev.Blocked {
			continue
		}
		if !m.bridge.store.CanCommunicate(rt.uplink.VirtualIP, dstIP) {
			continue
		}
		if dstDev.IsVPNUplink {
			continue
		}
		if dstDev.IsVPNBridge {
			dstVC, dok := m.bridge.store.GetVPNClientByDeviceID(dstDev.DeviceID)
			if !dok || !dstVC.Enabled || dstVC.VirtualIP == "" {
				continue
			}
			if dstVC.Protocol == "wireguard" {
				_ = m.bridge.sendDirectToIface(wgIfaceName, pkt)
			} else {
				_ = m.bridge.sendDirectToPPP(dstVC.VirtualIP, pkt)
			}
			continue
		}
		if dstDev.PubKey == "" || dstDev.UDPEndpoint == "" {
			continue
		}
		blob, err := BridgeEncrypt(rt.uplink.PrivKeyB64, dstDev.PubKey, pkt)
		if err != nil {
			continue
		}
		if m.bridge.udpPlane != nil {
			m.bridge.udpPlane.SendBridgePacket(rt.uplink.DeviceID, dstDev.DeviceID, rt.uplink.VirtualIP, dstIP, blob, dstDev.UDPEndpoint)
		}
	}
}
