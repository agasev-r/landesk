package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// RFC 6598 pool 100.64.0.0/10 (100.64.0.0 - 100.127.255.255)
	cgnatBaseUint32 = uint32(100<<24 | 64<<16)
	cgnatPoolSize   = uint32(1 << 22) // 4,194,304 addresses
)

var defaultBypassDomains = []string{"*.hostnet.space"}

type DeviceRecord struct {
	DeviceID    string `json:"device_id"`
	VirtualIP   string `json:"virtual_ip"`
	Hostname    string `json:"hostname"`
	LocalIP     string `json:"local_ip"`
	ClientIP    string `json:"client_ip"`
	Version     string `json:"version"`
	PubKey      string `json:"pub_key,omitempty"`
	IsGateway   bool   `json:"is_gateway,omitempty"`
	IsVPNBridge bool   `json:"is_vpn_bridge,omitempty"`
	IsVPNUplink bool   `json:"is_vpn_uplink,omitempty"`
	VPNClientID string `json:"vpn_client_id,omitempty"`
	VPNUplinkID string `json:"vpn_uplink_id,omitempty"`
	UDPEndpoint string `json:"udp_endpoint,omitempty"`
	UDPSeenAt   int64  `json:"udp_seen_at,omitempty"`
	Blocked     bool   `json:"blocked"`
	LastSeen    int64  `json:"last_seen"`
}

type GroupMember struct {
	Role     string `json:"role"` // "member" | "admin"
	JoinedAt int64  `json:"joined_at"`
	Approved bool   `json:"approved"`
}

type VrfRoute struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"` // "domain" | "subnet" | "exit"
	Target          string `json:"target"`
	PrimaryDeviceID string `json:"primary_device_id"`
	BackupDeviceID  string `json:"backup_device_id,omitempty"`
	Enabled         bool   `json:"enabled"`
}

type Group struct {
	ID       string                 `json:"id"`
	Name     string                 `json:"name"`
	Owner    string                 `json:"owner"`
	Mode     string                 `json:"mode"`     // "mesh" | "admin_only"
	Distance int                    `json:"distance"` // 1..255, default 10 (lower wins)
	JoinCode string                 `json:"join_code"`
	Members  map[string]GroupMember `json:"members"`
	Routes   []VrfRoute             `json:"routes"`
	Created  int64                  `json:"created"`
}

type VPNClient struct {
	ID         string `json:"id"`
	GroupID    string `json:"group_id"`
	DeviceID   string `json:"device_id"`
	Name       string `json:"name"`
	Protocol   string `json:"protocol"` // "wireguard" | "l2tp" | "pptp" | "both"
	Username   string `json:"username"`
	Password   string `json:"password"`
	VirtualIP  string `json:"virtual_ip"`
	PrivKeyB64 string `json:"priv_key_b64,omitempty"`
	PubKeyB64  string `json:"pub_key_b64,omitempty"`
	WGPrivKey  string `json:"wg_private_key,omitempty"`
	WGPubKey   string `json:"wg_public_key,omitempty"`
	Enabled    bool   `json:"enabled"`
	CreatedAt  int64  `json:"created_at"`
}

type VPNClientView struct {
	ID        string `json:"id"`
	GroupID   string `json:"group_id"`
	DeviceID  string `json:"device_id"`
	Name      string `json:"name"`
	Protocol  string `json:"protocol"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	VirtualIP string `json:"virtual_ip"`
	WGPrivKey string `json:"wg_private_key,omitempty"`
	WGPubKey  string `json:"wg_public_key,omitempty"`
	Enabled   bool   `json:"enabled"`
	Online    bool   `json:"online"`
	CreatedAt int64  `json:"created_at"`
}

type WireGuardPeerEntry struct {
	VirtualIP  string
	WGPubKey   string
	AllowedIPs []string
}

type ChapSecretEntry struct {
	Username  string
	Password  string
	VirtualIP string
}

type persistedState struct {
	Devices    map[string]*DeviceRecord `json:"devices"`
	Groups     map[string]*Group        `json:"groups"`
	VPNClients map[string]*VPNClient    `json:"vpn_clients,omitempty"`
	VPNUplinks map[string]*VPNUplink    `json:"vpn_uplinks,omitempty"`
}

type LanRelayStore struct {
	mu         sync.RWMutex
	filePath   string
	devices    map[string]*DeviceRecord
	ipToID     map[string]string
	groups     map[string]*Group
	joinIdx    map[string]string
	vpnClients map[string]*VPNClient
	vpnUplinks map[string]*VPNUplink
	dirty      bool
}

func normalizeDistance(d int) int {
	if d <= 0 {
		return 10
	}
	if d > 255 {
		return 255
	}
	return d
}

func NewLanRelayStore(dataDir string) (*LanRelayStore, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, err
	}
	s := &LanRelayStore{
		filePath:   filepath.Join(dataDir, "lanrelay_state.json"),
		devices:    make(map[string]*DeviceRecord),
		ipToID:     make(map[string]string),
		groups:     make(map[string]*Group),
		joinIdx:    make(map[string]string),
		vpnClients: make(map[string]*VPNClient),
		vpnUplinks: make(map[string]*VPNUplink),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *LanRelayStore) load() error {
	raw, err := os.ReadFile(s.filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	if st.Devices != nil {
		s.devices = st.Devices
	}
	if st.Groups != nil {
		s.groups = st.Groups
	}
	if st.VPNClients != nil {
		s.vpnClients = st.VPNClients
	}
	if st.VPNUplinks != nil {
		s.vpnUplinks = st.VPNUplinks
	}
	for id, d := range s.devices {
		if d.VirtualIP != "" {
			s.ipToID[d.VirtualIP] = id
		}
	}
	for gid, g := range s.groups {
		g.Distance = normalizeDistance(g.Distance)
		if g.Members == nil {
			g.Members = make(map[string]GroupMember)
		}
		if g.JoinCode != "" {
			s.joinIdx[strings.ToUpper(g.JoinCode)] = gid
		}
	}
	for _, vc := range s.vpnClients {
		if d, ok := s.devices[vc.DeviceID]; ok {
			if d.IsGateway {
				s.dirty = true
			}
			d.IsVPNBridge = true
			d.IsGateway = false
			d.VPNClientID = vc.ID
			d.Blocked = !vc.Enabled
		}
	}
	for _, ul := range s.vpnUplinks {
		if d, ok := s.devices[ul.DeviceID]; ok {
			d.IsVPNBridge = true
			d.IsVPNUplink = true
			d.IsGateway = true
			d.VPNUplinkID = ul.ID
			d.Blocked = !ul.Enabled
		}
	}
	return nil
}

func (s *LanRelayStore) saveLocked() error {
	st := persistedState{
		Devices:    s.devices,
		Groups:     s.groups,
		VPNClients: s.vpnClients,
		VPNUplinks: s.vpnUplinks,
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.filePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.filePath)
}

func (s *LanRelayStore) SaveNow() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.saveLocked()
	if err == nil {
		s.dirty = false
	}
	return err
}

func (s *LanRelayStore) markDirtyLocked() {
	s.dirty = true
}

func (s *LanRelayStore) FlushIfDirty() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil
	}
	err := s.saveLocked()
	if err == nil {
		s.dirty = false
	}
	return err
}

func (s *LanRelayStore) RunSaver(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = s.FlushIfDirty()
			return
		case <-ticker.C:
			_ = s.FlushIfDirty()
		}
	}
}

func isReservedPoolOffset(offset uint32) bool {
	b1 := (offset >> 16) & 0xFF
	b2 := (offset >> 8) & 0xFF
	b3 := offset & 0xFF
	// Skip network (.0.0), local FQDN DNS / gateway (.0.1), WireGuard server (.0.2), and host .0/.255 edges
	if offset == 0 || offset == 1 || offset == 2 || b3 == 0 || b3 == 255 {
		return true
	}
	// Reserve PPTP fallback (100.127.250.0/24), L2TP fallback (100.127.251.0/24), and top /24 (100.127.255.0/24)
	if b1 == 63 && (b2 == 250 || b2 == 251 || b2 == 255) {
		return true
	}
	return false
}

func (s *LanRelayStore) allocateUniqueIPLocked() string {
	for i := 0; i < 4096; i++ {
		nBig, err := rand.Int(rand.Reader, big.NewInt(int64(cgnatPoolSize)))
		if err != nil {
			break
		}
		offset := uint32(nBig.Int64())
		if isReservedPoolOffset(offset) {
			continue
		}
		val := cgnatBaseUint32 + offset
		ip := fmt.Sprintf("%d.%d.%d.%d", (val>>24)&0xFF, (val>>16)&0xFF, (val>>8)&0xFF, val&0xFF)
		if _, exists := s.ipToID[ip]; !exists {
			return ip
		}
	}
	// Deterministic fallback scan
	for offset := uint32(3); offset < cgnatPoolSize; offset++ {
		if isReservedPoolOffset(offset) {
			continue
		}
		val := cgnatBaseUint32 + offset
		ip := fmt.Sprintf("%d.%d.%d.%d", (val>>24)&0xFF, (val>>16)&0xFF, (val>>8)&0xFF, val&0xFF)
		if _, exists := s.ipToID[ip]; !exists {
			return ip
		}
	}
	return ""
}

func (s *LanRelayStore) UpsertDevice(deviceID, hostname, localIP, clientIP, ver string) (DeviceRecord, bool) {
	now := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()

	dirty := false
	d, ok := s.devices[deviceID]
	if !ok {
		vip := s.allocateUniqueIPLocked()
		d = &DeviceRecord{
			DeviceID:  deviceID,
			VirtualIP: vip,
			LastSeen:  now,
		}
		s.devices[deviceID] = d
		if vip != "" {
			s.ipToID[vip] = deviceID
		}
		dirty = true
	} else if d.VirtualIP == "" {
		vip := s.allocateUniqueIPLocked()
		d.VirtualIP = vip
		if vip != "" {
			s.ipToID[vip] = deviceID
		}
		dirty = true
	}
	if hostname != "" && d.Hostname != hostname {
		d.Hostname = hostname
		dirty = true
	}
	if localIP != "" && d.LocalIP != localIP {
		d.LocalIP = localIP
		dirty = true
	}
	if clientIP != "" && d.ClientIP != clientIP {
		d.ClientIP = clientIP
		dirty = true
	}
	if ver != "" && d.Version != ver {
		d.Version = ver
		dirty = true
	}
	d.LastSeen = now
	if dirty {
		s.markDirtyLocked()
	}
	return *d, !ok
}

func (s *LanRelayStore) UpdateUDPEndpoint(deviceID, endpoint string) DeviceRecord {
	now := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()

	dirty := false
	d, ok := s.devices[deviceID]
	if !ok {
		vip := s.allocateUniqueIPLocked()
		d = &DeviceRecord{
			DeviceID:  deviceID,
			VirtualIP: vip,
		}
		s.devices[deviceID] = d
		if vip != "" {
			s.ipToID[vip] = deviceID
		}
		dirty = true
	}
	if d.UDPEndpoint != endpoint {
		d.UDPEndpoint = endpoint
		dirty = true
	}
	d.UDPSeenAt = now
	d.LastSeen = now
	if dirty {
		s.markDirtyLocked()
	}
	return *d
}

func isValidPoolIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil {
		return false
	}
	val := uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
	if val < cgnatBaseUint32 || val >= cgnatBaseUint32+cgnatPoolSize {
		return false
	}
	offset := val - cgnatBaseUint32
	if isReservedPoolOffset(offset) {
		return false
	}
	return true
}

func (s *LanRelayStore) SetDeviceVirtualIP(deviceID, newIP string) (DeviceRecord, error) {
	normID := normalizeRoomID(deviceID)
	if !validateRoom(normID) {
		return DeviceRecord{}, fmt.Errorf("invalid device_id")
	}
	newIP = strings.TrimSpace(newIP)

	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[normID]
	if !ok {
		d = &DeviceRecord{
			DeviceID: normID,
			LastSeen: time.Now().Unix(),
		}
		s.devices[normID] = d
	}

	oldIP := d.VirtualIP
	var targetIP string
	if newIP == "" || strings.EqualFold(newIP, "auto") {
		if oldIP != "" {
			delete(s.ipToID, oldIP)
		}
		targetIP = s.allocateUniqueIPLocked()
		if targetIP == "" {
			if oldIP != "" {
				s.ipToID[oldIP] = normID
			}
			return DeviceRecord{}, fmt.Errorf("failed to allocate IP from pool")
		}
	} else {
		if !isValidPoolIP(newIP) {
			return DeviceRecord{}, fmt.Errorf("IP must be a valid host address inside 100.64.0.0/10 (excluding 100.64.0.1)")
		}
		if owner, taken := s.ipToID[newIP]; taken && owner != normID {
			return DeviceRecord{}, fmt.Errorf("IP already assigned to another device")
		}
		if oldIP != "" && oldIP != newIP {
			delete(s.ipToID, oldIP)
		}
		targetIP = newIP
	}

	d.VirtualIP = targetIP
	s.ipToID[targetIP] = normID
	if err := s.saveLocked(); err != nil {
		return DeviceRecord{}, err
	}
	return *d, nil
}

func (s *LanRelayStore) SetDeviceKey(deviceID, pubKey, hostname, localIP string, hasGateway, isGateway bool) (DeviceRecord, bool) {
	normID := normalizeRoomID(deviceID)
	now := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()

	dirty := false
	d, ok := s.devices[normID]
	if !ok {
		vip := s.allocateUniqueIPLocked()
		d = &DeviceRecord{
			DeviceID:  normID,
			VirtualIP: vip,
			LastSeen:  now,
		}
		s.devices[normID] = d
		if vip != "" {
			s.ipToID[vip] = normID
		}
		dirty = true
	}
	pubKey = strings.TrimSpace(pubKey)
	if pubKey != "" && d.PubKey != pubKey {
		d.PubKey = pubKey
		dirty = true
	}
	if hostname != "" && d.Hostname != hostname {
		d.Hostname = hostname
		dirty = true
	}
	if localIP != "" && d.LocalIP != localIP {
		d.LocalIP = localIP
		dirty = true
	}
	if hasGateway && d.IsGateway != isGateway {
		d.IsGateway = isGateway
		dirty = true
	}
	d.LastSeen = now
	if dirty {
		s.markDirtyLocked()
	}
	return *d, !ok
}

func (s *LanRelayStore) GetDevice(deviceID string) (DeviceRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.devices[deviceID]
	if !ok {
		return DeviceRecord{}, false
	}
	return *d, true
}

func (s *LanRelayStore) GetDeviceByVirtualIP(vip string) (DeviceRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.ipToID[vip]
	if !ok {
		return DeviceRecord{}, false
	}
	d, ok := s.devices[id]
	if !ok {
		return DeviceRecord{}, false
	}
	return *d, true
}

func (s *LanRelayStore) IsBlocked(deviceID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.devices[deviceID]
	return ok && d.Blocked
}

func (s *LanRelayStore) DeleteDevice(deviceID string) bool {
	normID := normalizeRoomID(deviceID)
	if normID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[normID]
	changed := false
	if ok {
		if d.VirtualIP != "" {
			delete(s.ipToID, d.VirtualIP)
		}
		delete(s.devices, normID)
		changed = true
	}
	for _, g := range s.groups {
		if _, exists := g.Members[normID]; exists {
			delete(g.Members, normID)
			changed = true
		}
	}
	if changed {
		_ = s.saveLocked()
	}
	return ok
}

func (s *LanRelayStore) SetBlocked(deviceID string, blocked bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[deviceID]
	if !ok {
		vip := s.allocateUniqueIPLocked()
		d = &DeviceRecord{
			DeviceID:  deviceID,
			VirtualIP: vip,
			LastSeen:  time.Now().Unix(),
		}
		s.devices[deviceID] = d
		if vip != "" {
			s.ipToID[vip] = deviceID
		}
	}
	d.Blocked = blocked
	_ = s.saveLocked()
}

func (s *LanRelayStore) Counts() (devices, groups, blocked int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	devices = len(s.devices)
	groups = len(s.groups)
	for _, d := range s.devices {
		if d.Blocked {
			blocked++
		}
	}
	return
}

func (s *LanRelayStore) ListDevices() []DeviceRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DeviceRecord, 0, len(s.devices))
	for _, d := range s.devices {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].DeviceID < out[j].DeviceID
	})
	return out
}

func generateJoinCode() string {
	const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	pick := func(n int) string {
		b := make([]byte, n)
		for i := 0; i < n; i++ {
			idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
			if err != nil {
				b[i] = chars[0]
				continue
			}
			b[i] = chars[idx.Int64()]
		}
		return string(b)
	}
	return "LD-" + pick(4) + "-" + pick(4)
}

func cloneGroup(g *Group) Group {
	cp := Group{
		ID:       g.ID,
		Name:     g.Name,
		Owner:    g.Owner,
		Mode:     g.Mode,
		Distance: normalizeDistance(g.Distance),
		JoinCode: g.JoinCode,
		Members:  make(map[string]GroupMember, len(g.Members)),
		Routes:   make([]VrfRoute, len(g.Routes)),
		Created:  g.Created,
	}
	for k, v := range g.Members {
		cp.Members[k] = v
	}
	copy(cp.Routes, g.Routes)
	return cp
}

func (s *LanRelayStore) CreateGroup(name, owner, mode string) (Group, error) {
	return s.CreateGroupWithDistance(name, owner, mode, 10)
}

func (s *LanRelayStore) CreateGroupWithDistance(name, owner, mode string, distance int) (Group, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Group{}, fmt.Errorf("group name is required")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "admin_only" {
		mode = "mesh"
	}
	gid, err := randomHex(8)
	if err != nil {
		return Group{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	code := generateJoinCode()
	for _, exists := s.joinIdx[code]; exists; _, exists = s.joinIdx[code] {
		code = generateJoinCode()
	}
	g := &Group{
		ID:       gid,
		Name:     name,
		Owner:    strings.TrimSpace(owner),
		Mode:     mode,
		Distance: normalizeDistance(distance),
		JoinCode: code,
		Members:  make(map[string]GroupMember),
		Routes:   []VrfRoute{},
		Created:  time.Now().Unix(),
	}
	s.groups[gid] = g
	s.joinIdx[code] = gid
	if err := s.saveLocked(); err != nil {
		return Group{}, err
	}
	return cloneGroup(g), nil
}

func (s *LanRelayStore) ListGroups(ownerFilter string) []Group {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ownerFilter = strings.TrimSpace(ownerFilter)
	out := make([]Group, 0, len(s.groups))
	for _, g := range s.groups {
		if ownerFilter != "" && g.Owner != ownerFilter {
			continue
		}
		out = append(out, cloneGroup(g))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Created < out[j].Created
	})
	return out
}

type GroupMemberView struct {
	DeviceID  string `json:"device_id"`
	Hostname  string `json:"hostname"`
	VirtualIP string `json:"virtual_ip"`
	Role      string `json:"role"`
	Online    bool   `json:"online"`
	IsGateway bool   `json:"is_gateway,omitempty"`
	JoinedAt  int64  `json:"joined_at"`
	Approved  bool   `json:"approved"`
}

type GroupDetailed struct {
	Group
	MembersInfo     []GroupMemberView `json:"members_info"`
	VPNClientsCount int               `json:"vpn_clients_count"`
}

func (s *LanRelayStore) ListGroupsDetailed(ownerFilter string, isOnline func(string) bool) []GroupDetailed {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ownerFilter = strings.TrimSpace(ownerFilter)
	vpnCounts := make(map[string]int)
	for _, vc := range s.vpnClients {
		vpnCounts[vc.GroupID]++
	}
	out := make([]GroupDetailed, 0, len(s.groups))
	for _, g := range s.groups {
		if ownerFilter != "" && g.Owner != ownerFilter {
			continue
		}
		cp := cloneGroup(g)
		ids := make([]string, 0, len(g.Members))
		for id := range g.Members {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		info := make([]GroupMemberView, 0, len(ids))
		for _, id := range ids {
			gm := g.Members[id]
			mv := GroupMemberView{
				DeviceID: id,
				Role:     gm.Role,
				JoinedAt: gm.JoinedAt,
				Approved: gm.Approved,
			}
			if d, ok := s.devices[id]; ok {
				mv.Hostname = d.Hostname
				mv.VirtualIP = d.VirtualIP
				mv.IsGateway = d.IsGateway
				if isOnline != nil && !d.Blocked {
					mv.Online = isOnline(id)
				}
			}
			info = append(info, mv)
		}
		out = append(out, GroupDetailed{
			Group:           cp,
			MembersInfo:     info,
			VPNClientsCount: vpnCounts[g.ID],
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Distance != out[j].Distance {
			return out[i].Distance < out[j].Distance
		}
		return out[i].Created < out[j].Created
	})
	return out
}

func (s *LanRelayStore) CheckGroupOwner(groupID, owner string) error {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.groups[groupID]
	if !ok {
		return fmt.Errorf("group not found")
	}
	if g.Owner != owner {
		return fmt.Errorf("forbidden")
	}
	return nil
}

func (s *LanRelayStore) UpdateGroup(groupID, name, mode string) (Group, error) {
	return s.UpdateGroupWithDistance(groupID, name, mode, false, 0)
}

func (s *LanRelayStore) UpdateGroupWithDistance(groupID, name, mode string, hasDistance bool, distance int) (Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.groups[groupID]
	if !ok {
		return Group{}, fmt.Errorf("group not found")
	}
	name = strings.TrimSpace(name)
	if name != "" {
		g.Name = name
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "" {
		if mode != "mesh" && mode != "admin_only" {
			return Group{}, fmt.Errorf("invalid mode")
		}
		g.Mode = mode
	}
	if hasDistance {
		g.Distance = normalizeDistance(distance)
	}
	if err := s.saveLocked(); err != nil {
		return Group{}, err
	}
	return cloneGroup(g), nil
}

func (s *LanRelayStore) DeleteGroup(groupID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.groups[groupID]
	if !ok {
		return fmt.Errorf("group not found")
	}
	if g.JoinCode != "" {
		delete(s.joinIdx, strings.ToUpper(g.JoinCode))
	}
	// Clean up any bridged VPN clients and synthetic devices belonging to this group
	for vid, vc := range s.vpnClients {
		if vc.GroupID == groupID {
			if d, dok := s.devices[vc.DeviceID]; dok {
				if d.VirtualIP != "" {
					delete(s.ipToID, d.VirtualIP)
				}
				delete(s.devices, vc.DeviceID)
			}
			delete(s.vpnClients, vid)
		}
	}
	// Clean up any outbound VPN uplinks belonging to this group
	for uid, ul := range s.vpnUplinks {
		if ul.GroupID == groupID {
			if d, dok := s.devices[ul.DeviceID]; dok {
				if d.VirtualIP != "" {
					delete(s.ipToID, d.VirtualIP)
				}
				delete(s.devices, ul.DeviceID)
			}
			delete(s.vpnUplinks, uid)
		}
	}
	delete(s.groups, groupID)
	return s.saveLocked()
}

func isValidVPNUsername(u string) bool {
	if len(u) < 3 || len(u) > 32 {
		return false
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func generateVPNPassword(n int) string {
	const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := make([]byte, n)
	for i := 0; i < n; i++ {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		if err != nil {
			b[i] = chars[i%len(chars)]
			continue
		}
		b[i] = chars[idx.Int64()]
	}
	return string(b)
}

func vpnClientToView(vc *VPNClient, online bool) VPNClientView {
	return VPNClientView{
		ID:        vc.ID,
		GroupID:   vc.GroupID,
		DeviceID:  vc.DeviceID,
		Name:      vc.Name,
		Protocol:  vc.Protocol,
		Username:  vc.Username,
		Password:  vc.Password,
		VirtualIP: vc.VirtualIP,
		WGPrivKey: vc.WGPrivKey,
		WGPubKey:  vc.WGPubKey,
		Enabled:   vc.Enabled,
		Online:    online,
		CreatedAt: vc.CreatedAt,
	}
}

func (s *LanRelayStore) CreateVPNClient(groupID, name, protocol, username, password string) (VPNClientView, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return VPNClientView{}, fmt.Errorf("client name is required")
	}
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if protocol == "" {
		protocol = "both"
	}
	if protocol != "wireguard" && protocol != "l2tp" && protocol != "pptp" && protocol != "both" {
		return VPNClientView{}, fmt.Errorf("invalid protocol (allowed: wireguard, l2tp, pptp, both)")
	}
	vid, err := randomHex(6)
	if err != nil {
		return VPNClientView{}, err
	}
	username = strings.TrimSpace(username)
	password = strings.TrimSpace(password)
	wgPriv, wgPub := "", ""
	if protocol == "wireguard" {
		if username == "" {
			username = "wg_" + vid
		}
		if !isValidVPNUsername(username) {
			return VPNClientView{}, fmt.Errorf("username must be 3-32 chars (A-Z, a-z, 0-9, ., _, -)")
		}
		password = ""
		wgPriv, wgPub, err = GenerateX25519Keypair()
		if err != nil {
			return VPNClientView{}, fmt.Errorf("wireguard keygen failed: %w", err)
		}
	} else {
		if !isValidVPNUsername(username) {
			return VPNClientView{}, fmt.Errorf("username must be 3-32 chars (A-Z, a-z, 0-9, ., _, -)")
		}
		if password == "" {
			password = generateVPNPassword(16)
		}
		if len(password) < 6 || len(password) > 64 {
			return VPNClientView{}, fmt.Errorf("password must be 6-64 chars")
		}
	}
	privB64, pubB64, err := GenerateX25519Keypair()
	if err != nil {
		return VPNClientView{}, fmt.Errorf("keygen failed: %w", err)
	}
	devID := "vpn-" + vid

	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.groups[groupID]
	if !ok {
		return VPNClientView{}, fmt.Errorf("group not found")
	}
	for _, existing := range s.vpnClients {
		if strings.EqualFold(existing.Username, username) {
			return VPNClientView{}, fmt.Errorf("username already exists")
		}
	}
	vip := s.allocateUniqueIPLocked()
	if vip == "" {
		return VPNClientView{}, fmt.Errorf("failed to allocate IP from pool")
	}
	now := time.Now().Unix()
	vc := &VPNClient{
		ID:         vid,
		GroupID:    groupID,
		DeviceID:   devID,
		Name:       name,
		Protocol:   protocol,
		Username:   username,
		Password:   password,
		VirtualIP:  vip,
		PrivKeyB64: privB64,
		PubKeyB64:  pubB64,
		WGPrivKey:  wgPriv,
		WGPubKey:   wgPub,
		Enabled:    true,
		CreatedAt:  now,
	}
	s.vpnClients[vid] = vc
	s.devices[devID] = &DeviceRecord{
		DeviceID:    devID,
		VirtualIP:   vip,
		Hostname:    "VPN:" + name,
		Version:     "vpn-" + protocol,
		PubKey:      pubB64,
		IsGateway:   false,
		IsVPNBridge: true,
		VPNClientID: vid,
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
		return VPNClientView{}, err
	}
	return vpnClientToView(vc, false), nil
}

func (s *LanRelayStore) ListVPNClients(groupID string, isOnline func(string) bool) []VPNClientView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]VPNClientView, 0)
	for _, vc := range s.vpnClients {
		if groupID != "" && vc.GroupID != groupID {
			continue
		}
		online := false
		if vc.Enabled && isOnline != nil {
			online = isOnline(vc.DeviceID)
		}
		out = append(out, vpnClientToView(vc, online))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt < out[j].CreatedAt
	})
	return out
}

func (s *LanRelayStore) GetVPNClientGroupID(vid string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	vc, ok := s.vpnClients[vid]
	if !ok {
		return "", false
	}
	return vc.GroupID, true
}

func (s *LanRelayStore) GetVPNClientByID(vid string) (VPNClient, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	vc, ok := s.vpnClients[vid]
	if !ok {
		return VPNClient{}, false
	}
	return *vc, true
}

func (s *LanRelayStore) ToggleVPNClient(vid string, enabled bool) (VPNClientView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vc, ok := s.vpnClients[vid]
	if !ok {
		return VPNClientView{}, fmt.Errorf("vpn client not found")
	}
	vc.Enabled = enabled
	if d, dok := s.devices[vc.DeviceID]; dok {
		d.Blocked = !enabled
	}
	if err := s.saveLocked(); err != nil {
		return VPNClientView{}, err
	}
	return vpnClientToView(vc, false), nil
}

func (s *LanRelayStore) DeleteVPNClient(vid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	vc, ok := s.vpnClients[vid]
	if !ok {
		return fmt.Errorf("vpn client not found")
	}
	if g, gok := s.groups[vc.GroupID]; gok {
		delete(g.Members, vc.DeviceID)
	}
	if d, dok := s.devices[vc.DeviceID]; dok {
		if d.VirtualIP != "" {
			delete(s.ipToID, d.VirtualIP)
		}
		delete(s.devices, vc.DeviceID)
	}
	delete(s.vpnClients, vid)
	return s.saveLocked()
}

func (s *LanRelayStore) GetVPNClientByIP(vip string) (VPNClient, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	devID, ok := s.ipToID[vip]
	if !ok {
		return VPNClient{}, false
	}
	d, ok := s.devices[devID]
	if !ok || !d.IsVPNBridge || d.VPNClientID == "" {
		return VPNClient{}, false
	}
	vc, ok := s.vpnClients[d.VPNClientID]
	if !ok {
		return VPNClient{}, false
	}
	return *vc, true
}

func (s *LanRelayStore) GetVPNClientByDeviceID(devID string) (VPNClient, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.devices[devID]
	if !ok || !d.IsVPNBridge || d.VPNClientID == "" {
		return VPNClient{}, false
	}
	vc, ok := s.vpnClients[d.VPNClientID]
	if !ok {
		return VPNClient{}, false
	}
	return *vc, true
}

// FindGatewayVPNClientForPeer selects the best enabled VPN bridge gateway for return transit packets
// addressed to peerDevID from remoteSrcIP (matching subnet routes first, then exit routes, then any online gateway VPN client).
func (s *LanRelayStore) FindGatewayVPNClientForPeer(peerDevID, remoteSrcIP string, isOnline func(string) bool) (VPNClient, bool) {
	normID := normalizeRoomID(peerDevID)
	srcIP := net.ParseIP(strings.TrimSpace(remoteSrcIP)).To4()

	s.mu.RLock()
	defer s.mu.RUnlock()

	var groups []*Group
	for _, g := range s.groups {
		m, ok := g.Members[normID]
		if !ok || !m.Approved {
			continue
		}
		groups = append(groups, g)
	}
	if len(groups) == 0 {
		return VPNClient{}, false
	}
	sort.Slice(groups, func(i, j int) bool {
		di := normalizeDistance(groups[i].Distance)
		dj := normalizeDistance(groups[j].Distance)
		if di != dj {
			return di < dj
		}
		return groups[i].ID < groups[j].ID
	})

	pickIfValid := func(devID string) (VPNClient, bool) {
		if devID == "" {
			return VPNClient{}, false
		}
		d, ok := s.devices[devID]
		if !ok || !d.IsVPNBridge || !d.IsGateway || d.Blocked || d.VPNClientID == "" {
			return VPNClient{}, false
		}
		vc, vok := s.vpnClients[d.VPNClientID]
		if !vok || !vc.Enabled || vc.PrivKeyB64 == "" {
			return VPNClient{}, false
		}
		if !s.canPairCommunicateLocked(devID, normID) {
			return VPNClient{}, false
		}
		if isOnline != nil && !isOnline(vc.VirtualIP) {
			return VPNClient{}, false
		}
		return *vc, true
	}

	// 1. Subnet VRF routes matching remoteSrcIP
	if srcIP != nil {
		for _, g := range groups {
			for _, rt := range g.Routes {
				if !rt.Enabled || strings.ToLower(rt.Kind) != "subnet" {
					continue
				}
				_, ipNet, err := net.ParseCIDR(strings.TrimSpace(rt.Target))
				if err != nil || !ipNet.Contains(srcIP) {
					continue
				}
				if vc, ok := pickIfValid(rt.PrimaryDeviceID); ok {
					return vc, true
				}
				if vc, ok := pickIfValid(rt.BackupDeviceID); ok {
					return vc, true
				}
			}
		}
	}

	// 2. Exit Node VRF routes
	for _, g := range groups {
		for _, rt := range g.Routes {
			if !rt.Enabled || strings.ToLower(rt.Kind) != "exit" {
				continue
			}
			if vc, ok := pickIfValid(rt.PrimaryDeviceID); ok {
				return vc, true
			}
			if vc, ok := pickIfValid(rt.BackupDeviceID); ok {
				return vc, true
			}
		}
	}

	// 3. Fallback: any approved, enabled, online gateway VPN client sharing a group
	for _, g := range groups {
		var memberIDs []string
		for mid, mem := range g.Members {
			if mem.Approved {
				memberIDs = append(memberIDs, mid)
			}
		}
		sort.Strings(memberIDs)
		for _, mid := range memberIDs {
			if vc, ok := pickIfValid(mid); ok {
				return vc, true
			}
		}
	}
	return VPNClient{}, false
}

func (s *LanRelayStore) VPNClientCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.vpnClients)
}

func (s *LanRelayStore) RenderChapSecretsEntries() []ChapSecretEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ChapSecretEntry, 0, len(s.vpnClients))
	for _, vc := range s.vpnClients {
		if !vc.Enabled || vc.Protocol == "wireguard" || vc.Username == "" || vc.Password == "" || vc.VirtualIP == "" {
			continue
		}
		out = append(out, ChapSecretEntry{
			Username:  vc.Username,
			Password:  vc.Password,
			VirtualIP: vc.VirtualIP,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Username < out[j].Username
	})
	return out
}

func (s *LanRelayStore) GetVPNClientByWGPubKey(pub string) (VPNClient, bool) {
	pub = strings.TrimSpace(pub)
	if pub == "" {
		return VPNClient{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, vc := range s.vpnClients {
		if vc.Protocol == "wireguard" && vc.WGPubKey == pub {
			return *vc, true
		}
	}
	return VPNClient{}, false
}

// RenderWireGuardPeers returns all enabled WireGuard VPN clients with deduplicated AllowedIPs
// (always <vip>/32, plus enabled subnet VRF route targets where PrimaryDeviceID == vc.DeviceID,
// and at most one 0.0.0.0/0 if an enabled exit route targets a WG client).
func (s *LanRelayStore) RenderWireGuardPeers() []WireGuardPeerEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var list []*VPNClient
	for _, vc := range s.vpnClients {
		if vc.Enabled && vc.Protocol == "wireguard" && vc.WGPubKey != "" && vc.VirtualIP != "" {
			list = append(list, vc)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].CreatedAt != list[j].CreatedAt {
			return list[i].CreatedAt < list[j].CreatedAt
		}
		return list[i].ID < list[j].ID
	})

	claimedCIDR := make(map[string]bool)
	out := make([]WireGuardPeerEntry, 0, len(list))
	for _, vc := range list {
		allowed := []string{vc.VirtualIP + "/32"}
		claimedCIDR[vc.VirtualIP+"/32"] = true
		if g, ok := s.groups[vc.GroupID]; ok {
			for _, rt := range g.Routes {
				if !rt.Enabled || rt.PrimaryDeviceID != vc.DeviceID {
					continue
				}
				kind := strings.ToLower(strings.TrimSpace(rt.Kind))
				target := strings.TrimSpace(rt.Target)
				if kind == "subnet" && target != "" {
					if _, ipNet, err := net.ParseCIDR(target); err == nil {
						cidr := ipNet.String()
						if !claimedCIDR[cidr] {
							claimedCIDR[cidr] = true
							allowed = append(allowed, cidr)
						}
					}
				} else if kind == "exit" {
					if !claimedCIDR["0.0.0.0/0"] {
						claimedCIDR["0.0.0.0/0"] = true
						allowed = append(allowed, "0.0.0.0/0")
					}
				}
			}
		}
		out = append(out, WireGuardPeerEntry{
			VirtualIP:  vc.VirtualIP,
			WGPubKey:   vc.WGPubKey,
			AllowedIPs: allowed,
		})
	}
	return out
}

func (s *LanRelayStore) RegenerateJoinCode(groupID string) (Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.groups[groupID]
	if !ok {
		return Group{}, fmt.Errorf("group not found")
	}
	oldCode := strings.ToUpper(g.JoinCode)
	code := generateJoinCode()
	for {
		_, exists := s.joinIdx[code]
		if !exists && code != oldCode {
			break
		}
		code = generateJoinCode()
	}
	if oldCode != "" {
		delete(s.joinIdx, oldCode)
	}
	g.JoinCode = code
	s.joinIdx[code] = groupID
	if err := s.saveLocked(); err != nil {
		return Group{}, err
	}
	return cloneGroup(g), nil
}

func (s *LanRelayStore) SetMemberRole(groupID, deviceID, role string) (Group, error) {
	normID := normalizeRoomID(deviceID)
	role = strings.ToLower(strings.TrimSpace(role))
	if role != "admin" && role != "member" {
		return Group{}, fmt.Errorf("invalid role")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.groups[groupID]
	if !ok {
		return Group{}, fmt.Errorf("group not found")
	}
	m, exists := g.Members[normID]
	if !exists {
		return Group{}, fmt.Errorf("member not found")
	}
	m.Role = role
	g.Members[normID] = m
	if err := s.saveLocked(); err != nil {
		return Group{}, err
	}
	return cloneGroup(g), nil
}

func (s *LanRelayStore) JoinGroup(deviceID, joinCode, role string) (Group, DeviceRecord, error) {
	normID := normalizeRoomID(deviceID)
	if !validateRoom(normID) {
		return Group{}, DeviceRecord{}, fmt.Errorf("invalid device_id")
	}
	code := strings.ToUpper(strings.TrimSpace(joinCode))
	role = strings.ToLower(strings.TrimSpace(role))
	if role != "admin" {
		role = "member"
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	gid, ok := s.joinIdx[code]
	if !ok {
		return Group{}, DeviceRecord{}, fmt.Errorf("invalid join_code")
	}
	g := s.groups[gid]
	d, dok := s.devices[normID]
	if !dok {
		vip := s.allocateUniqueIPLocked()
		d = &DeviceRecord{
			DeviceID:  normID,
			VirtualIP: vip,
			LastSeen:  time.Now().Unix(),
		}
		s.devices[normID] = d
		if vip != "" {
			s.ipToID[vip] = normID
		}
	}
	if d.Blocked {
		return Group{}, DeviceRecord{}, fmt.Errorf("device is blocked")
	}
	g.Members[normID] = GroupMember{
		Role:     role,
		JoinedAt: time.Now().Unix(),
		Approved: true,
	}
	if err := s.saveLocked(); err != nil {
		return Group{}, DeviceRecord{}, err
	}
	return cloneGroup(g), *d, nil
}

func (s *LanRelayStore) LeaveGroup(deviceID, groupID string) error {
	normID := normalizeRoomID(deviceID)
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.groups[groupID]
	if !ok {
		return fmt.Errorf("group not found")
	}
	delete(g.Members, normID)
	return s.saveLocked()
}

func (s *LanRelayStore) ReplaceRoutes(groupID string, routes []VrfRoute) (Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.groups[groupID]
	if !ok {
		return Group{}, fmt.Errorf("group not found")
	}
	clean := make([]VrfRoute, 0, len(routes))
	for _, rt := range routes {
		kind := strings.ToLower(strings.TrimSpace(rt.Kind))
		if kind != "domain" && kind != "subnet" && kind != "exit" {
			return Group{}, fmt.Errorf("invalid route kind: %s", rt.Kind)
		}
		target := strings.TrimSpace(rt.Target)
		if kind == "exit" && target == "" {
			target = "0.0.0.0/0"
		}
		if target == "" {
			return Group{}, fmt.Errorf("route target is required")
		}
		id := strings.TrimSpace(rt.ID)
		if id == "" {
			rid, err := randomHex(4)
			if err == nil {
				id = rid
			}
		}
		clean = append(clean, VrfRoute{
			ID:              id,
			Kind:            kind,
			Target:          target,
			PrimaryDeviceID: normalizeRoomID(rt.PrimaryDeviceID),
			BackupDeviceID:  normalizeRoomID(rt.BackupDeviceID),
			Enabled:         rt.Enabled,
		})
	}
	g.Routes = clean
	if err := s.saveLocked(); err != nil {
		return Group{}, err
	}
	return cloneGroup(g), nil
}

func (s *LanRelayStore) canPairCommunicateLocked(aID, bID string) bool {
	if aID == "" || bID == "" || aID == bID {
		return false
	}
	da, okA := s.devices[aID]
	db, okB := s.devices[bID]
	if !okA || !okB || da.Blocked || db.Blocked {
		return false
	}
	for _, g := range s.groups {
		ma, inA := g.Members[aID]
		mb, inB := g.Members[bID]
		if !inA || !inB || !ma.Approved || !mb.Approved {
			continue
		}
		if g.Mode == "mesh" {
			return true
		}
		if g.Mode == "admin_only" && (ma.Role == "admin" || mb.Role == "admin") {
			return true
		}
	}
	return false
}

func (s *LanRelayStore) CanCommunicate(srcIP, dstIP string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	srcID, okS := s.ipToID[srcIP]
	dstID, okD := s.ipToID[dstIP]
	if !okS || !okD {
		return false
	}
	return s.canPairCommunicateLocked(srcID, dstID)
}

func (s *LanRelayStore) CanDevicesCommunicate(aID, bID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.canPairCommunicateLocked(aID, bID)
}

type PeerView struct {
	DeviceID    string   `json:"device_id"`
	Hostname    string   `json:"hostname"`
	VirtualIP   string   `json:"virtual_ip"`
	Online      bool     `json:"online"`
	PubKey      string   `json:"pub_key,omitempty"`
	IsGateway   bool     `json:"is_gateway,omitempty"`
	UDPEndpoint string   `json:"udp_endpoint,omitempty"`
	GroupIDs    []string `json:"group_ids"`
}

type GroupView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Mode     string `json:"mode"`
	Distance int    `json:"distance"`
	JoinCode string `json:"join_code"`
	Role     string `json:"role"`
}

type ActiveVrfRouteView struct {
	GroupID         string `json:"group_id"`
	GroupName       string `json:"group_name"`
	GroupDistance   int    `json:"group_distance"`
	ID              string `json:"id"`
	Kind            string `json:"kind"`
	Target          string `json:"target"`
	PrimaryDeviceID string `json:"primary_device_id"`
	PrimaryIP       string `json:"primary_ip,omitempty"`
	BackupDeviceID  string `json:"backup_device_id,omitempty"`
	BackupIP        string `json:"backup_ip,omitempty"`
}

type DeviceConfigView struct {
	DeviceID      string               `json:"device_id"`
	VirtualIP     string               `json:"virtual_ip"`
	Blocked       bool                 `json:"blocked"`
	Groups        []GroupView          `json:"groups"`
	Peers         []PeerView           `json:"peers"`
	VrfRoutes     []ActiveVrfRouteView `json:"vrf_routes"`
	BypassDomains []string             `json:"bypass_domains"`
}

func (s *LanRelayStore) BuildDeviceConfig(deviceID string, isOnline func(string) bool) (DeviceConfigView, bool) {
	normID := normalizeRoomID(deviceID)
	s.mu.RLock()
	defer s.mu.RUnlock()

	me, ok := s.devices[normID]
	if !ok {
		return DeviceConfigView{}, false
	}

	view := DeviceConfigView{
		DeviceID:      me.DeviceID,
		VirtualIP:     me.VirtualIP,
		Blocked:       me.Blocked,
		Groups:        []GroupView{},
		Peers:         []PeerView{},
		VrfRoutes:     []ActiveVrfRouteView{},
		BypassDomains: append([]string(nil), defaultBypassDomains...),
	}
	if me.Blocked {
		return view, true
	}

	peerGroups := make(map[string]map[string]bool)

	for _, g := range s.groups {
		myMember, inGroup := g.Members[normID]
		if !inGroup || !myMember.Approved {
			continue
		}
		gd := normalizeDistance(g.Distance)
		view.Groups = append(view.Groups, GroupView{
			ID:       g.ID,
			Name:     g.Name,
			Mode:     g.Mode,
			Distance: gd,
			JoinCode: g.JoinCode,
			Role:     myMember.Role,
		})

		for pid, pm := range g.Members {
			if pid == normID || !pm.Approved {
				continue
			}
			pd, pok := s.devices[pid]
			if !pok || pd.Blocked {
				continue
			}
			allowed := g.Mode == "mesh" || (g.Mode == "admin_only" && (myMember.Role == "admin" || pm.Role == "admin"))
			if !allowed {
				continue
			}
			if peerGroups[pid] == nil {
				peerGroups[pid] = make(map[string]bool)
			}
			peerGroups[pid][g.ID] = true
		}

		for _, rt := range g.Routes {
			if !rt.Enabled {
				continue
			}
			// Self-loop protection: exit node never applies its own 0.0.0.0/0 route to itself.
			if rt.Kind == "exit" && rt.PrimaryDeviceID == normID {
				continue
			}
			var primaryIP, backupIP string
			if pd, ok := s.devices[rt.PrimaryDeviceID]; ok && !pd.Blocked {
				primaryIP = pd.VirtualIP
			}
			if rt.BackupDeviceID != "" {
				if bd, ok := s.devices[rt.BackupDeviceID]; ok && !bd.Blocked {
					backupIP = bd.VirtualIP
				}
			}
			view.VrfRoutes = append(view.VrfRoutes, ActiveVrfRouteView{
				GroupID:         g.ID,
				GroupName:       g.Name,
				GroupDistance:   gd,
				ID:              rt.ID,
				Kind:            rt.Kind,
				Target:          rt.Target,
				PrimaryDeviceID: rt.PrimaryDeviceID,
				PrimaryIP:       primaryIP,
				BackupDeviceID:  rt.BackupDeviceID,
				BackupIP:        backupIP,
			})
		}
	}

	peerIDs := make([]string, 0, len(peerGroups))
	for pid := range peerGroups {
		peerIDs = append(peerIDs, pid)
	}
	sort.Strings(peerIDs)
	for _, pid := range peerIDs {
		pd := s.devices[pid]
		gids := make([]string, 0, len(peerGroups[pid]))
		for gid := range peerGroups[pid] {
			gids = append(gids, gid)
		}
		sort.Strings(gids)
		online := false
		if isOnline != nil {
			online = isOnline(pid)
		}
		view.Peers = append(view.Peers, PeerView{
			DeviceID:    pd.DeviceID,
			Hostname:    pd.Hostname,
			VirtualIP:   pd.VirtualIP,
			Online:      online,
			PubKey:      pd.PubKey,
			IsGateway:   pd.IsGateway,
			UDPEndpoint: pd.UDPEndpoint,
			GroupIDs:    gids,
		})
	}
	sort.Slice(view.Groups, func(i, j int) bool {
		if view.Groups[i].Distance != view.Groups[j].Distance {
			return view.Groups[i].Distance < view.Groups[j].Distance
		}
		return view.Groups[i].Name < view.Groups[j].Name
	})
	sort.Slice(view.VrfRoutes, func(i, j int) bool {
		if view.VrfRoutes[i].GroupDistance != view.VrfRoutes[j].GroupDistance {
			return view.VrfRoutes[i].GroupDistance < view.VrfRoutes[j].GroupDistance
		}
		if view.VrfRoutes[i].GroupName != view.VrfRoutes[j].GroupName {
			return view.VrfRoutes[i].GroupName < view.VrfRoutes[j].GroupName
		}
		return view.VrfRoutes[i].ID < view.VrfRoutes[j].ID
	})

	return view, true
}

func (h *RelayHub) handleLanRelay(w http.ResponseWriter, r *http.Request) {
	sub := strings.TrimPrefix(r.URL.Path, "/lanrelay/")
	requireAdmin := func() bool {
		if !h.hasAdminAuth(r) {
			writeJSON(w, http.StatusForbidden, map[string]interface{}{"ok": false, "error": "Неверный X-Admin-Token."})
			return false
		}
		return true
	}
	switch {
	case sub == "vpn-info" && r.Method == http.MethodGet:
		if !requireAdmin() {
			return
		}
		host := strings.TrimSpace(h.cfg.VPNHost)
		if host == "" {
			host = "relay.hostnet.space"
		}
		wgPub := ""
		if h.bridge != nil {
			wgPub = h.bridge.WGPublicKey()
		}
		if wgPub == "" && strings.TrimSpace(h.cfg.WGKeyFile) != "" {
			if raw, err := os.ReadFile(strings.TrimSpace(h.cfg.WGKeyFile) + ".pub"); err == nil {
				wgPub = strings.TrimSpace(string(raw))
			}
		}
		wgPort := h.cfg.WGPort
		if wgPort <= 0 {
			wgPort = 51820
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":                true,
			"server_host":       host,
			"l2tp_psk":          h.cfg.L2TPPSK,
			"vpn_bridge_active": h.bridge != nil && h.bridge.IsActive(),
			"wg_enabled":        h.cfg.WGEnabled && wgPub != "",
			"wg_port":           wgPort,
			"wg_public_key":     wgPub,
			"protocols":         []string{"wireguard", "l2tp", "pptp", "both"},
			"subnet":            "100.64.0.0/10",
			"vpn_clients_count": h.store.VPNClientCount(),
		})

	case sub == "groups" && r.Method == http.MethodPost:
		if !requireAdmin() {
			return
		}
		var req struct {
			Name     string `json:"name"`
			Owner    string `json:"owner"`
			Mode     string `json:"mode"`
			Distance int    `json:"distance"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
			return
		}
		g, err := h.store.CreateGroupWithDistance(req.Name, req.Owner, req.Mode, req.Distance)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "group": g})

	case sub == "groups" && r.Method == http.MethodGet:
		if !requireAdmin() {
			return
		}
		owner := r.URL.Query().Get("owner")
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":     true,
			"groups": h.store.ListGroupsDetailed(owner, h.IsRoomOnline),
		})

	case strings.HasPrefix(sub, "groups/") && !strings.Contains(strings.TrimPrefix(sub, "groups/"), "/") && r.Method == http.MethodPut:
		if !requireAdmin() {
			return
		}
		gid := strings.TrimPrefix(sub, "groups/")
		if err := h.store.CheckGroupOwner(gid, r.URL.Query().Get("owner")); err != nil {
			code := http.StatusNotFound
			if err.Error() == "forbidden" {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		var req struct {
			Name     string `json:"name"`
			Mode     string `json:"mode"`
			Distance *int   `json:"distance"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
			return
		}
		hasDist := req.Distance != nil
		distVal := 0
		if hasDist {
			distVal = *req.Distance
		}
		g, err := h.store.UpdateGroupWithDistance(gid, req.Name, req.Mode, hasDist, distVal)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "group": g})

	case strings.HasPrefix(sub, "groups/") && !strings.Contains(strings.TrimPrefix(sub, "groups/"), "/") && r.Method == http.MethodDelete:
		if !requireAdmin() {
			return
		}
		gid := strings.TrimPrefix(sub, "groups/")
		if err := h.store.CheckGroupOwner(gid, r.URL.Query().Get("owner")); err != nil {
			code := http.StatusNotFound
			if err.Error() == "forbidden" {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if err := h.store.DeleteGroup(gid); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		h.notifyVPNChanged()
		h.notifyUplinksChanged()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})

	case strings.HasPrefix(sub, "groups/") && strings.HasSuffix(sub, "/vpn-uplinks") && r.Method == http.MethodGet:
		if !requireAdmin() {
			return
		}
		gid := strings.TrimSuffix(strings.TrimPrefix(sub, "groups/"), "/vpn-uplinks")
		if gid == "" || strings.Contains(gid, "/") {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid group_id"})
			return
		}
		if err := h.store.CheckGroupOwner(gid, r.URL.Query().Get("owner")); err != nil {
			code := http.StatusNotFound
			if err.Error() == "forbidden" {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		var stFn func(string) (bool, string, string)
		if h.bridge != nil {
			stFn = h.bridge.GetUplinkStatus
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":          true,
			"vpn_uplinks": h.store.ListVPNUplinks(gid, stFn),
		})

	case strings.HasPrefix(sub, "groups/") && strings.HasSuffix(sub, "/vpn-uplinks") && r.Method == http.MethodPost:
		if !requireAdmin() {
			return
		}
		gid := strings.TrimSuffix(strings.TrimPrefix(sub, "groups/"), "/vpn-uplinks")
		if gid == "" || strings.Contains(gid, "/") {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid group_id"})
			return
		}
		if err := h.store.CheckGroupOwner(gid, r.URL.Query().Get("owner")); err != nil {
			code := http.StatusNotFound
			if err.Error() == "forbidden" {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		var req CreateVPNUplinkReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
			return
		}
		ul, err := h.store.CreateVPNUplink(gid, req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		h.notifyUplinksChanged()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "vpn_uplink": ul})

	case strings.HasPrefix(sub, "vpn-uplinks/") && strings.HasSuffix(sub, "/toggle") && r.Method == http.MethodPost:
		if !requireAdmin() {
			return
		}
		uid := strings.TrimSuffix(strings.TrimPrefix(sub, "vpn-uplinks/"), "/toggle")
		if uid == "" || strings.Contains(uid, "/") {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid uplink id"})
			return
		}
		ulBefore, exists := h.store.GetVPNUplinkByID(uid)
		if !exists {
			writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": "vpn uplink not found"})
			return
		}
		if err := h.store.CheckGroupOwner(ulBefore.GroupID, r.URL.Query().Get("owner")); err != nil {
			code := http.StatusNotFound
			if err.Error() == "forbidden" {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
			return
		}
		ul, err := h.store.ToggleVPNUplink(uid, req.Enabled)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		h.notifyUplinksChanged()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "vpn_uplink": ul})

	case strings.HasPrefix(sub, "vpn-uplinks/") && !strings.Contains(strings.TrimPrefix(sub, "vpn-uplinks/"), "/") && r.Method == http.MethodDelete:
		if !requireAdmin() {
			return
		}
		uid := strings.TrimPrefix(sub, "vpn-uplinks/")
		ulBefore, exists := h.store.GetVPNUplinkByID(uid)
		if !exists {
			writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": "vpn uplink not found"})
			return
		}
		if err := h.store.CheckGroupOwner(ulBefore.GroupID, r.URL.Query().Get("owner")); err != nil {
			code := http.StatusNotFound
			if err.Error() == "forbidden" {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if err := h.store.DeleteVPNUplink(uid); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		h.notifyUplinksChanged()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})

	case strings.HasPrefix(sub, "groups/") && strings.HasSuffix(sub, "/vpn-clients") && r.Method == http.MethodGet:
		if !requireAdmin() {
			return
		}
		gid := strings.TrimSuffix(strings.TrimPrefix(sub, "groups/"), "/vpn-clients")
		if gid == "" || strings.Contains(gid, "/") {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid group_id"})
			return
		}
		if err := h.store.CheckGroupOwner(gid, r.URL.Query().Get("owner")); err != nil {
			code := http.StatusNotFound
			if err.Error() == "forbidden" {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":          true,
			"vpn_clients": h.store.ListVPNClients(gid, h.IsRoomOnline),
		})

	case strings.HasPrefix(sub, "groups/") && strings.HasSuffix(sub, "/vpn-clients") && r.Method == http.MethodPost:
		if !requireAdmin() {
			return
		}
		gid := strings.TrimSuffix(strings.TrimPrefix(sub, "groups/"), "/vpn-clients")
		if gid == "" || strings.Contains(gid, "/") {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid group_id"})
			return
		}
		if err := h.store.CheckGroupOwner(gid, r.URL.Query().Get("owner")); err != nil {
			code := http.StatusNotFound
			if err.Error() == "forbidden" {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		var req struct {
			Name     string `json:"name"`
			Protocol string `json:"protocol"`
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
			return
		}
		vc, err := h.store.CreateVPNClient(gid, req.Name, req.Protocol, req.Username, req.Password)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		h.notifyVPNChanged()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "vpn_client": vc})

	case strings.HasPrefix(sub, "vpn-clients/") && strings.HasSuffix(sub, "/toggle") && r.Method == http.MethodPost:
		if !requireAdmin() {
			return
		}
		vid := strings.TrimSuffix(strings.TrimPrefix(sub, "vpn-clients/"), "/toggle")
		if vid == "" || strings.Contains(vid, "/") {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid vpn client id"})
			return
		}
		gid, exists := h.store.GetVPNClientGroupID(vid)
		if !exists {
			writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": "vpn client not found"})
			return
		}
		if err := h.store.CheckGroupOwner(gid, r.URL.Query().Get("owner")); err != nil {
			code := http.StatusNotFound
			if err.Error() == "forbidden" {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
			return
		}
		vc, err := h.store.ToggleVPNClient(vid, req.Enabled)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if !req.Enabled && h.bridge != nil && vc.VirtualIP != "" {
			h.bridge.DisconnectVPNClient(vc.VirtualIP)
		}
		h.notifyVPNChanged()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "vpn_client": vc})

	case strings.HasPrefix(sub, "vpn-clients/") && !strings.Contains(strings.TrimPrefix(sub, "vpn-clients/"), "/") && r.Method == http.MethodDelete:
		if !requireAdmin() {
			return
		}
		vid := strings.TrimPrefix(sub, "vpn-clients/")
		vcBefore, exists := h.store.GetVPNClientByID(vid)
		if !exists {
			writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": "vpn client not found"})
			return
		}
		if err := h.store.CheckGroupOwner(vcBefore.GroupID, r.URL.Query().Get("owner")); err != nil {
			code := http.StatusNotFound
			if err.Error() == "forbidden" {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if err := h.store.DeleteVPNClient(vid); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if h.bridge != nil && vcBefore.VirtualIP != "" {
			h.bridge.DisconnectVPNClient(vcBefore.VirtualIP)
		}
		h.notifyVPNChanged()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})

	case strings.HasPrefix(sub, "groups/") && strings.HasSuffix(sub, "/regenerate-code") && r.Method == http.MethodPost:
		if !requireAdmin() {
			return
		}
		gid := strings.TrimSuffix(strings.TrimPrefix(sub, "groups/"), "/regenerate-code")
		if gid == "" || strings.Contains(gid, "/") {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid group_id"})
			return
		}
		if err := h.store.CheckGroupOwner(gid, r.URL.Query().Get("owner")); err != nil {
			code := http.StatusNotFound
			if err.Error() == "forbidden" {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		g, err := h.store.RegenerateJoinCode(gid)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "group": g})

	case strings.HasPrefix(sub, "groups/") && strings.HasSuffix(sub, "/member-role") && r.Method == http.MethodPost:
		if !requireAdmin() {
			return
		}
		gid := strings.TrimSuffix(strings.TrimPrefix(sub, "groups/"), "/member-role")
		if gid == "" || strings.Contains(gid, "/") {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid group_id"})
			return
		}
		if err := h.store.CheckGroupOwner(gid, r.URL.Query().Get("owner")); err != nil {
			code := http.StatusNotFound
			if err.Error() == "forbidden" {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		var req struct {
			DeviceID string `json:"device_id"`
			Role     string `json:"role"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
			return
		}
		g, err := h.store.SetMemberRole(gid, req.DeviceID, req.Role)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "group": g})

	case sub == "join" && r.Method == http.MethodPost:
		var req struct {
			DeviceID string `json:"device_id"`
			JoinCode string `json:"join_code"`
			Role     string `json:"role"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
			return
		}
		role := req.Role
		if !h.hasAdminAuth(r) {
			role = "member"
		}
		g, d, err := h.store.JoinGroup(req.DeviceID, req.JoinCode, role)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "group": g, "device": d})

	case sub == "leave" && r.Method == http.MethodPost:
		var req struct {
			DeviceID string `json:"device_id"`
			GroupID  string `json:"group_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
			return
		}
		if err := h.store.CheckGroupOwner(req.GroupID, r.URL.Query().Get("owner")); err != nil {
			code := http.StatusNotFound
			if err.Error() == "forbidden" {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if err := h.store.LeaveGroup(req.DeviceID, req.GroupID); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})

	case strings.HasPrefix(sub, "groups/") && strings.HasSuffix(sub, "/routes") && r.Method == http.MethodPut:
		if !requireAdmin() {
			return
		}
		gid := strings.TrimSuffix(strings.TrimPrefix(sub, "groups/"), "/routes")
		if gid == "" || strings.Contains(gid, "/") {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid group_id"})
			return
		}
		if err := h.store.CheckGroupOwner(gid, r.URL.Query().Get("owner")); err != nil {
			code := http.StatusNotFound
			if err.Error() == "forbidden" {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		var req struct {
			Routes []VrfRoute `json:"routes"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
			return
		}
		g, err := h.store.ReplaceRoutes(gid, req.Routes)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		h.notifyVPNChanged()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "group": g})

	case strings.HasPrefix(sub, "device/") && strings.HasSuffix(sub, "/ip") && r.Method == http.MethodPost:
		if !requireAdmin() {
			return
		}
		devID := strings.TrimSuffix(strings.TrimPrefix(sub, "device/"), "/ip")
		var req struct {
			VirtualIP string `json:"virtual_ip"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
			return
		}
		rec, err := h.store.SetDeviceVirtualIP(devID, req.VirtualIP)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "device": rec})

	case strings.HasPrefix(sub, "device/") && strings.HasSuffix(sub, "/key") && r.Method == http.MethodPost:
		devID := strings.TrimSuffix(strings.TrimPrefix(sub, "device/"), "/key")
		normID := normalizeRoomID(devID)
		if !validateRoom(normID) {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid device_id"})
			return
		}
		var req struct {
			PubKey    string `json:"pub_key"`
			Hostname  string `json:"hostname"`
			LocalIP   string `json:"local_ip"`
			IsGateway *bool  `json:"is_gateway"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
			return
		}
		hasGw := req.IsGateway != nil
		gwVal := false
		if hasGw {
			gwVal = *req.IsGateway
		}
		rec, _ := h.store.SetDeviceKey(normID, req.PubKey, req.Hostname, req.LocalIP, hasGw, gwVal)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "device": rec})

	case strings.HasPrefix(sub, "device/") && strings.HasSuffix(sub, "/config") && r.Method == http.MethodGet:
		devID := strings.TrimSuffix(strings.TrimPrefix(sub, "device/"), "/config")
		cfgView, ok := h.store.BuildDeviceConfig(devID, h.IsRoomOnline)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": "Device not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "config": cfgView})

	case sub == "acl/check" && r.Method == http.MethodGet:
		if !requireAdmin() {
			return
		}
		srcIP := strings.TrimSpace(r.URL.Query().Get("src_ip"))
		dstIP := strings.TrimSpace(r.URL.Query().Get("dst_ip"))
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":      true,
			"allowed": h.store.CanCommunicate(srcIP, dstIP),
		})

	default:
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": "Unknown lanrelay endpoint"})
	}
}
