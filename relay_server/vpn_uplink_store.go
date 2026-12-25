package main

import (
	"encoding/base64"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxUplinksPerGroup = 5
	maxUplinksTotal    = 50
)

var reSafeHost = regexp.MustCompile(`^[A-Za-z0-9.-]{1,128}$`)

// VPNUplink represents an outbound VPN tunnel where relay.hostnet.space connects as a client
// to an external WireGuard, PPTP, or L2TP/IPsec server and exposes it as an isolated gateway in one group.
type VPNUplink struct {
	ID           string `json:"id"`
	GroupID      string `json:"group_id"`
	DeviceID     string `json:"device_id"`
	Name         string `json:"name"`
	Protocol     string `json:"protocol"` // "wireguard" | "pptp" | "l2tp"
	VirtualIP    string `json:"virtual_ip"`
	PrivKeyB64   string `json:"priv_key_b64,omitempty"`
	PubKeyB64    string `json:"pub_key_b64,omitempty"`
	WGPrivKey    string `json:"wg_priv_key,omitempty"`
	WGServerPub  string `json:"wg_server_pub,omitempty"`
	WGPreShared  string `json:"wg_preshared,omitempty"`
	WGEndpoint   string `json:"wg_endpoint,omitempty"`
	WGAddress    string `json:"wg_address,omitempty"`
	WGAllowedIPs string `json:"wg_allowed_ips,omitempty"`
	WGMtu        int    `json:"wg_mtu,omitempty"`
	ServerHost   string `json:"server_host,omitempty"`
	Username     string `json:"username,omitempty"`
	Password     string `json:"password,omitempty"`
	IPsecPSK     string `json:"ipsec_psk,omitempty"`
	RequireMPPE  bool   `json:"require_mppe,omitempty"`
	Enabled      bool   `json:"enabled"`
	CreatedAt    int64  `json:"created_at"`
}

// VPNUplinkView is the API-safe view without raw private keys, passwords, or PSKs.
type VPNUplinkView struct {
	ID          string `json:"id"`
	GroupID     string `json:"group_id"`
	DeviceID    string `json:"device_id"`
	Name        string `json:"name"`
	Protocol    string `json:"protocol"`
	VirtualIP   string `json:"virtual_ip"`
	Target      string `json:"target"`
	WGAddress   string `json:"wg_address,omitempty"`
	WGServerPub string `json:"wg_server_pub,omitempty"`
	Username    string `json:"username,omitempty"`
	HasPSK      bool   `json:"has_psk,omitempty"`
	RequireMPPE bool   `json:"require_mppe,omitempty"`
	Enabled     bool   `json:"enabled"`
	Online      bool   `json:"online"`
	ExtIP       string `json:"ext_ip,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	CreatedAt   int64  `json:"created_at"`
}

type CreateVPNUplinkReq struct {
	Name        string `json:"name"`
	Protocol    string `json:"protocol"`
	WGConfig    string `json:"wg_config"`
	WGPrivKey   string `json:"wg_priv_key"`
	WGServerPub string `json:"wg_server_pub"`
	WGPreShared string `json:"wg_preshared"`
	WGEndpoint  string `json:"wg_endpoint"`
	WGAddress   string `json:"wg_address"`
	WGMtu       int    `json:"wg_mtu"`
	ServerHost  string `json:"server_host"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	IPsecPSK    string `json:"ipsec_psk"`
	RequireMPPE bool   `json:"require_mppe"`
}

type ParsedWGConfig struct {
	PrivKey     string
	Address     string
	MTU         int
	ServerPub   string
	PreShared   string
	Endpoint    string
	AllowedIPs  string
}

// ParseWireGuardConf parses standard WireGuard INI configuration text.
func ParseWireGuardConf(raw string) (ParsedWGConfig, error) {
	var out ParsedWGConfig
	section := ""
	for _, line := range strings.Split(raw, "\n") {
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(parts[0]))
		v := strings.TrimSpace(parts[1])
		switch section {
		case "interface":
			switch k {
			case "privatekey":
				out.PrivKey = v
			case "address":
				// Pick first IPv4 entry if comma-separated
				for _, addr := range strings.Split(v, ",") {
					a := strings.TrimSpace(addr)
					if a != "" && !strings.Contains(a, ":") {
						out.Address = a
						break
					}
				}
			case "mtu":
				if m, err := strconv.Atoi(v); err == nil && m >= 1200 && m <= 1500 {
					out.MTU = m
				}
			}
		case "peer":
			switch k {
			case "publickey":
				out.ServerPub = v
			case "presharedkey":
				out.PreShared = v
			case "endpoint":
				out.Endpoint = v
			case "allowedips":
				out.AllowedIPs = v
			}
		}
	}
	return out, nil
}

func validateSafeText(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == '"' || c == '\\' || c == '`' || c == ';' || c == '|' || c == '$' {
			return false
		}
	}
	return true
}

func validateBase64Key32(k string) bool {
	k = strings.TrimSpace(k)
	if len(k) < 40 || len(k) > 48 {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(k)
	return err == nil && len(raw) == 32
}

func isForbiddenExternalIP(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return true
	}
	if v4.IsLoopback() || v4.IsUnspecified() || v4.IsMulticast() || v4.IsLinkLocalUnicast() || v4.IsLinkLocalMulticast() {
		return true
	}
	// Block LanRelay internal CGNAT range 100.64.0.0/10
	if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return true
	}
	// Block local server interface IPs
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.Equal(v4) {
				return true
			}
		}
	}
	return false
}

// validateExternalHost validates a remote VPN hostname/IPv4 against injection & SSRF.
func validateExternalHost(host string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", fmt.Errorf("server host is required")
	}
	if strings.EqualFold(host, "localhost") || !reSafeHost.MatchString(host) {
		return "", fmt.Errorf("invalid server host")
	}
	if ip := net.ParseIP(host); ip != nil {
		if isForbiddenExternalIP(ip) {
			return "", fmt.Errorf("server IP is not allowed (reserved/local/internal)")
		}
		return ip.To4().String(), nil
	}
	ips, err := net.LookupIP(host)
	if err == nil && len(ips) > 0 {
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil {
				if isForbiddenExternalIP(v4) {
					return "", fmt.Errorf("resolved server IP %s is not allowed", v4.String())
				}
				return host, nil
			}
		}
	}
	return host, nil
}

func validateEndpointHostPort(ep string) (string, error) {
	ep = strings.TrimSpace(ep)
	h, pStr, err := net.SplitHostPort(ep)
	if err != nil {
		return "", fmt.Errorf("endpoint must be host:port")
	}
	port, err := strconv.Atoi(pStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid endpoint port")
	}
	cleanHost, err := validateExternalHost(h)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(cleanHost, strconv.Itoa(port)), nil
}

func vpnUplinkToView(ul *VPNUplink, online bool, extIP, lastErr string) VPNUplinkView {
	target := ul.ServerHost
	if ul.Protocol == "wireguard" {
		target = ul.WGEndpoint
	}
	return VPNUplinkView{
		ID:          ul.ID,
		GroupID:     ul.GroupID,
		DeviceID:    ul.DeviceID,
		Name:        ul.Name,
		Protocol:    ul.Protocol,
		VirtualIP:   ul.VirtualIP,
		Target:      target,
		WGAddress:   ul.WGAddress,
		WGServerPub: ul.WGServerPub,
		Username:    ul.Username,
		HasPSK:      ul.IPsecPSK != "",
		RequireMPPE: ul.RequireMPPE,
		Enabled:     ul.Enabled,
		Online:      online,
		ExtIP:       extIP,
		LastError:   lastErr,
		CreatedAt:   ul.CreatedAt,
	}
}

func (s *LanRelayStore) CreateVPNUplink(groupID string, req CreateVPNUplinkReq) (VPNUplinkView, error) {
	name := strings.TrimSpace(req.Name)
	if !validateSafeText(name, 48) {
		return VPNUplinkView{}, fmt.Errorf("uplink name is required (max 48 safe chars)")
	}
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto != "wireguard" && proto != "pptp" && proto != "l2tp" {
		return VPNUplinkView{}, fmt.Errorf("invalid protocol (allowed: wireguard, pptp, l2tp)")
	}

	ul := &VPNUplink{
		Name:        name,
		Protocol:    proto,
		Enabled:     true,
		RequireMPPE: req.RequireMPPE,
	}

	switch proto {
	case "wireguard":
		if strings.TrimSpace(req.WGConfig) != "" {
			parsed, err := ParseWireGuardConf(req.WGConfig)
			if err != nil {
				return VPNUplinkView{}, err
			}
			if req.WGPrivKey == "" {
				req.WGPrivKey = parsed.PrivKey
			}
			if req.WGAddress == "" {
				req.WGAddress = parsed.Address
			}
			if req.WGMtu == 0 {
				req.WGMtu = parsed.MTU
			}
			if req.WGServerPub == "" {
				req.WGServerPub = parsed.ServerPub
			}
			if req.WGPreShared == "" {
				req.WGPreShared = parsed.PreShared
			}
			if req.WGEndpoint == "" {
				req.WGEndpoint = parsed.Endpoint
			}
			ul.WGAllowedIPs = parsed.AllowedIPs
		}
		if !validateBase64Key32(req.WGPrivKey) {
			return VPNUplinkView{}, fmt.Errorf("invalid WireGuard PrivateKey")
		}
		if !validateBase64Key32(req.WGServerPub) {
			return VPNUplinkView{}, fmt.Errorf("invalid WireGuard server PublicKey")
		}
		if strings.TrimSpace(req.WGPreShared) != "" && !validateBase64Key32(req.WGPreShared) {
			return VPNUplinkView{}, fmt.Errorf("invalid WireGuard PresharedKey")
		}
		ep, err := validateEndpointHostPort(req.WGEndpoint)
		if err != nil {
			return VPNUplinkView{}, err
		}
		addrRaw := strings.TrimSpace(req.WGAddress)
		if !strings.Contains(addrRaw, "/") && net.ParseIP(addrRaw) != nil {
			addrRaw += "/32"
		}
		ip, _, err := net.ParseCIDR(addrRaw)
		if err != nil || ip.To4() == nil {
			return VPNUplinkView{}, fmt.Errorf("invalid WireGuard IPv4 Address (e.g. 10.66.66.2/32)")
		}
		mtu := req.WGMtu
		if mtu < 1200 || mtu > 1500 {
			mtu = 1380
		}
		ul.WGPrivKey = strings.TrimSpace(req.WGPrivKey)
		ul.WGServerPub = strings.TrimSpace(req.WGServerPub)
		ul.WGPreShared = strings.TrimSpace(req.WGPreShared)
		ul.WGEndpoint = ep
		ul.WGAddress = ip.To4().String() + "/32"
		ul.WGMtu = mtu

	case "pptp", "l2tp":
		host, err := validateExternalHost(req.ServerHost)
		if err != nil {
			return VPNUplinkView{}, err
		}
		user := strings.TrimSpace(req.Username)
		pass := strings.TrimSpace(req.Password)
		psk := strings.TrimSpace(req.IPsecPSK)
		if !validateSafeText(user, 64) {
			return VPNUplinkView{}, fmt.Errorf("invalid username")
		}
		if !validateSafeText(pass, 128) {
			return VPNUplinkView{}, fmt.Errorf("invalid password")
		}
		if psk != "" && !validateSafeText(psk, 128) {
			return VPNUplinkView{}, fmt.Errorf("invalid IPsec PSK")
		}
		ul.ServerHost = host
		ul.Username = user
		ul.Password = pass
		if proto == "l2tp" {
			ul.IPsecPSK = psk
		}
	}

	uid, err := randomHex(6)
	if err != nil {
		return VPNUplinkView{}, err
	}
	privB64, pubB64, err := GenerateX25519Keypair()
	if err != nil {
		return VPNUplinkView{}, fmt.Errorf("keygen failed: %w", err)
	}
	devID := "upl-" + uid

	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.groups[groupID]
	if !ok {
		return VPNUplinkView{}, fmt.Errorf("group not found")
	}
	if len(s.vpnUplinks) >= maxUplinksTotal {
		return VPNUplinkView{}, fmt.Errorf("server uplink limit reached (%d)", maxUplinksTotal)
	}
	inGroup := 0
	for _, existing := range s.vpnUplinks {
		if existing.GroupID == groupID {
			inGroup++
		}
	}
	if inGroup >= maxUplinksPerGroup {
		return VPNUplinkView{}, fmt.Errorf("group uplink limit reached (%d)", maxUplinksPerGroup)
	}
	vip := s.allocateUniqueIPLocked()
	if vip == "" {
		return VPNUplinkView{}, fmt.Errorf("failed to allocate IP from pool")
	}
	now := time.Now().Unix()
	ul.ID = uid
	ul.GroupID = groupID
	ul.DeviceID = devID
	ul.VirtualIP = vip
	ul.PrivKeyB64 = privB64
	ul.PubKeyB64 = pubB64
	ul.CreatedAt = now

	s.vpnUplinks[uid] = ul
	s.devices[devID] = &DeviceRecord{
		DeviceID:    devID,
		VirtualIP:   vip,
		Hostname:    "UPLINK:" + name,
		Version:     "upl-" + proto,
		PubKey:      pubB64,
		IsGateway:   true,
		IsVPNBridge: true,
		IsVPNUplink: true,
		VPNUplinkID: uid,
		Blocked:     false,
		LastSeen:    now,
	}
	s.ipToID[vip] = devID
	g.Members[devID] = GroupMember{
		Role:     "member",
		JoinedAt: now,
		Approved: true,
	}
	if err := s.saveLocked(); err != nil {
		return VPNUplinkView{}, err
	}
	return vpnUplinkToView(ul, false, "", ""), nil
}

func (s *LanRelayStore) ListVPNUplinks(groupID string, statusFn func(string) (bool, string, string)) []VPNUplinkView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]VPNUplinkView, 0)
	for _, ul := range s.vpnUplinks {
		if groupID != "" && ul.GroupID != groupID {
			continue
		}
		online, extIP, lastErr := false, "", ""
		if ul.Enabled && statusFn != nil {
			online, extIP, lastErr = statusFn(ul.ID)
		}
		out = append(out, vpnUplinkToView(ul, online, extIP, lastErr))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt < out[j].CreatedAt
	})
	return out
}

func (s *LanRelayStore) GetVPNUplinkByID(uid string) (VPNUplink, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ul, ok := s.vpnUplinks[uid]
	if !ok {
		return VPNUplink{}, false
	}
	return *ul, true
}

func (s *LanRelayStore) GetVPNUplinkByDeviceID(devID string) (VPNUplink, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.devices[devID]
	if !ok || !d.IsVPNUplink || d.VPNUplinkID == "" {
		return VPNUplink{}, false
	}
	ul, ok := s.vpnUplinks[d.VPNUplinkID]
	if !ok {
		return VPNUplink{}, false
	}
	return *ul, true
}

func (s *LanRelayStore) GetAllEnabledVPNUplinks() []VPNUplink {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]VPNUplink, 0, len(s.vpnUplinks))
	for _, ul := range s.vpnUplinks {
		if ul.Enabled {
			out = append(out, *ul)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt < out[j].CreatedAt
	})
	return out
}

func (s *LanRelayStore) ToggleVPNUplink(uid string, enabled bool) (VPNUplinkView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ul, ok := s.vpnUplinks[uid]
	if !ok {
		return VPNUplinkView{}, fmt.Errorf("vpn uplink not found")
	}
	ul.Enabled = enabled
	if d, dok := s.devices[ul.DeviceID]; dok {
		d.Blocked = !enabled
	}
	if err := s.saveLocked(); err != nil {
		return VPNUplinkView{}, err
	}
	return vpnUplinkToView(ul, false, "", ""), nil
}

func (s *LanRelayStore) DeleteVPNUplink(uid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ul, ok := s.vpnUplinks[uid]
	if !ok {
		return fmt.Errorf("vpn uplink not found")
	}
	if g, gok := s.groups[ul.GroupID]; gok {
		delete(g.Members, ul.DeviceID)
		kept := make([]VrfRoute, 0, len(g.Routes))
		for _, rt := range g.Routes {
			if rt.PrimaryDeviceID == ul.DeviceID {
				continue
			}
			if rt.BackupDeviceID == ul.DeviceID {
				rt.BackupDeviceID = ""
			}
			kept = append(kept, rt)
		}
		g.Routes = kept
	}
	if d, dok := s.devices[ul.DeviceID]; dok {
		if d.VirtualIP != "" {
			delete(s.ipToID, d.VirtualIP)
		}
		delete(s.devices, ul.DeviceID)
	}
	delete(s.vpnUplinks, uid)
	return s.saveLocked()
}
