package main

import (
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
	Mode     string                 `json:"mode"` // "mesh" | "admin_only"
	JoinCode string                 `json:"join_code"`
	Members  map[string]GroupMember `json:"members"`
	Routes   []VrfRoute             `json:"routes"`
	Created  int64                  `json:"created"`
}

type persistedState struct {
	Devices map[string]*DeviceRecord `json:"devices"`
	Groups  map[string]*Group        `json:"groups"`
}

type LanRelayStore struct {
	mu       sync.RWMutex
	filePath string
	devices  map[string]*DeviceRecord
	ipToID   map[string]string
	groups   map[string]*Group
	joinIdx  map[string]string
}

func NewLanRelayStore(dataDir string) (*LanRelayStore, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, err
	}
	s := &LanRelayStore{
		filePath: filepath.Join(dataDir, "lanrelay_state.json"),
		devices:  make(map[string]*DeviceRecord),
		ipToID:   make(map[string]string),
		groups:   make(map[string]*Group),
		joinIdx:  make(map[string]string),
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
	for id, d := range s.devices {
		if d.VirtualIP != "" {
			s.ipToID[d.VirtualIP] = id
		}
	}
	for gid, g := range s.groups {
		if g.Members == nil {
			g.Members = make(map[string]GroupMember)
		}
		if g.JoinCode != "" {
			s.joinIdx[strings.ToUpper(g.JoinCode)] = gid
		}
	}
	return nil
}

func (s *LanRelayStore) saveLocked() error {
	st := persistedState{
		Devices: s.devices,
		Groups:  s.groups,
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
	return s.saveLocked()
}

func (s *LanRelayStore) allocateUniqueIPLocked() string {
	for i := 0; i < 4096; i++ {
		nBig, err := rand.Int(rand.Reader, big.NewInt(int64(cgnatPoolSize)))
		if err != nil {
			break
		}
		offset := uint32(nBig.Int64())
		b2 := (offset >> 8) & 0xFF
		b3 := offset & 0xFF
		// Skip network (.0.0), local FQDN DNS (.0.1), and host .0/.255 edges on /16 boundary
		if offset == 0 || offset == 1 || (b2 == 255 && b3 == 255) || b3 == 0 || b3 == 255 {
			continue
		}
		val := cgnatBaseUint32 + offset
		ip := fmt.Sprintf("%d.%d.%d.%d", (val>>24)&0xFF, (val>>16)&0xFF, (val>>8)&0xFF, val&0xFF)
		if _, exists := s.ipToID[ip]; !exists {
			return ip
		}
	}
	// Deterministic fallback scan
	for offset := uint32(2); offset < cgnatPoolSize; offset++ {
		if offset&0xFF == 0 || offset&0xFF == 255 {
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
		_ = s.saveLocked()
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
		_ = s.saveLocked()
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
	b3 := offset & 0xFF
	// Disallow network (.0.0), local FQDN DNS (.0.1), and host .0/.255 edges
	if offset == 0 || offset == 1 || b3 == 0 || b3 == 255 {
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
		_ = s.saveLocked()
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
	MembersInfo []GroupMemberView `json:"members_info"`
}

func (s *LanRelayStore) ListGroupsDetailed(ownerFilter string, isOnline func(string) bool) []GroupDetailed {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ownerFilter = strings.TrimSpace(ownerFilter)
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
			Group:       cp,
			MembersInfo: info,
		})
	}
	sort.Slice(out, func(i, j int) bool {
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
	delete(s.groups, groupID)
	return s.saveLocked()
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
	JoinCode string `json:"join_code"`
	Role     string `json:"role"`
}

type ActiveVrfRouteView struct {
	GroupID         string `json:"group_id"`
	GroupName       string `json:"group_name"`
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
		view.Groups = append(view.Groups, GroupView{
			ID:       g.ID,
			Name:     g.Name,
			Mode:     g.Mode,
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
		return view.Groups[i].Name < view.Groups[j].Name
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
	case sub == "groups" && r.Method == http.MethodPost:
		if !requireAdmin() {
			return
		}
		var req struct {
			Name  string `json:"name"`
			Owner string `json:"owner"`
			Mode  string `json:"mode"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
			return
		}
		g, err := h.store.CreateGroup(req.Name, req.Owner, req.Mode)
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
			Name string `json:"name"`
			Mode string `json:"mode"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
			return
		}
		g, err := h.store.UpdateGroup(gid, req.Name, req.Mode)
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
