package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newTestServer(t *testing.T) (*httptest.Server, *RelayHub, *LanRelayStore, string) {
	t.Helper()
	token := "test-secret-token-12345"
	store, err := NewLanRelayStore(t.TempDir())
	if err != nil {
		t.Fatalf("store init failed: %v", err)
	}
	cfg := Config{
		RelayToken:    token,
		RoomTTLSec:    45,
		SessionTTLSec: 120,
	}
	hub := NewRelayHub(cfg, store)
	mux := http.NewServeMux()
	hub.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, hub, store, token
}

func doReq(t *testing.T, method, url, token string, body []byte) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("X-Relay-Token", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func TestRelayHTTPFullFlowAndInstantBlock(t *testing.T) {
	srv, hub, _, token := newTestServer(t)

	// Token enforcement
	st, _ := doReq(t, http.MethodGet, srv.URL+"/relay.php?action=ping", "wrong", nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong token, got %d", st)
	}

	// Ping
	st, body := doReq(t, http.MethodGet, srv.URL+"/relay.php?action=ping", token, nil)
	if st != http.StatusOK || !strings.Contains(string(body), relayVersionStr) {
		t.Fatalf("unexpected ping: %d %s", st, body)
	}

	// Host poll registers device and allocates permanent 100.64.x.y IP
	st, body = doReq(t, http.MethodGet, srv.URL+"/relay.php?action=host_poll&room=111222333&wait=0&hostname=PC1", token, nil)
	if st != http.StatusOK {
		t.Fatalf("host_poll failed: %d %s", st, body)
	}
	var pollResp struct {
		OK        bool   `json:"ok"`
		VirtualIP string `json:"virtual_ip"`
	}
	_ = json.Unmarshal(body, &pollResp)
	if !strings.HasPrefix(pollResp.VirtualIP, "100.") {
		t.Fatalf("expected CGNAT virtual_ip, got %q", pollResp.VirtualIP)
	}
	firstVIP := pollResp.VirtualIP

	// Repeated poll keeps the exact same permanent IP
	st, body = doReq(t, http.MethodGet, srv.URL+"/relay.php?action=host_poll&room=111222333&wait=0", token, nil)
	_ = json.Unmarshal(body, &pollResp)
	if pollResp.VirtualIP != firstVIP {
		t.Fatalf("virtual_ip changed: %s -> %s", firstVIP, pollResp.VirtualIP)
	}

	// Check online
	st, body = doReq(t, http.MethodGet, srv.URL+"/relay.php?action=check_online&rooms=111222333,999888777", token, nil)
	if st != http.StatusOK {
		t.Fatalf("check_online failed: %d", st)
	}
	var onlineResp struct {
		Online map[string]bool `json:"online"`
	}
	_ = json.Unmarshal(body, &onlineResp)
	if !onlineResp.Online["111222333"] || onlineResp.Online["999888777"] {
		t.Fatalf("unexpected online map: %+v", onlineResp.Online)
	}

	// Client connect & push/pull streaming (including web:<username> caller label)
	st, body = doReq(t, http.MethodPost, srv.URL+"/relay.php?action=client_connect&room=111222333&caller=web:roman", token, nil)
	if st != http.StatusOK {
		t.Fatalf("client_connect failed: %d %s", st, body)
	}
	var connResp struct {
		SID string `json:"sid"`
	}
	_ = json.Unmarshal(body, &connResp)
	if connResp.SID == "" {
		t.Fatalf("empty sid")
	}

	// Host receives pending session immediately with preserved caller label
	st, body = doReq(t, http.MethodGet, srv.URL+"/relay.php?action=host_poll&room=111222333&wait=0", token, nil)
	if st != http.StatusOK || !strings.Contains(string(body), connResp.SID) || !strings.Contains(string(body), `"caller":"web:roman"`) {
		t.Fatalf("host did not receive sid/caller: %d %s", st, body)
	}

	// Push c2s and pull coalesced payload
	st, _ = doReq(t, http.MethodPost, srv.URL+"/relay.php?action=push&sid="+connResp.SID+"&dir=c2s", token, []byte("HELLO-"))
	if st != http.StatusOK {
		t.Fatalf("push 1 failed: %d", st)
	}
	st, _ = doReq(t, http.MethodPost, srv.URL+"/relay.php?action=push&sid="+connResp.SID+"&dir=c2s", token, []byte("WORLD"))
	if st != http.StatusOK {
		t.Fatalf("push 2 failed: %d", st)
	}
	st, body = doReq(t, http.MethodGet, srv.URL+"/relay.php?action=pull&sid="+connResp.SID+"&dir=c2s&wait=0", token, nil)
	if st != http.StatusOK || string(body) != "HELLO-WORLD" {
		t.Fatalf("unexpected pull: %d %q", st, body)
	}

	// Block device immediately kills session (410) and blocks future polls (403)
	hub.SetBlocked("111222333", true)
	st, _ = doReq(t, http.MethodPost, srv.URL+"/relay.php?action=push&sid="+connResp.SID+"&dir=c2s", token, []byte("X"))
	if st != http.StatusGone {
		t.Fatalf("expected 410 after block push, got %d", st)
	}
	st, _ = doReq(t, http.MethodGet, srv.URL+"/relay.php?action=pull&sid="+connResp.SID+"&dir=c2s&wait=0", token, nil)
	if st != http.StatusGone {
		t.Fatalf("expected 410 after block pull, got %d", st)
	}
	st, _ = doReq(t, http.MethodGet, srv.URL+"/relay.php?action=host_poll&room=111222333&wait=0", token, nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 after block host_poll, got %d", st)
	}
}

func TestLanRelayGroupsACLVRFAndSelfLoopProtection(t *testing.T) {
	srv, _, store, token := newTestServer(t)

	// Register 4 devices
	d1, _ := store.UpsertDevice("100000001", "AdminPC", "192.168.1.10", "1.1.1.1", "3.0")
	d2, _ := store.UpsertDevice("100000002", "ClientA", "192.168.1.20", "1.1.1.2", "3.0")
	d3, _ := store.UpsertDevice("100000003", "ClientB", "192.168.1.30", "1.1.1.3", "3.0")
	d4, _ := store.UpsertDevice("100000004", "Outsider", "192.168.1.40", "1.1.1.4", "3.0")

	// Default deny before joining any group
	if store.CanCommunicate(d1.VirtualIP, d2.VirtualIP) {
		t.Fatal("default-deny violated")
	}

	// Create admin_only group
	createBody, _ := json.Marshal(map[string]string{"name": "Support", "owner": "roman", "mode": "admin_only"})
	st, body := doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups", token, createBody)
	if st != http.StatusOK {
		t.Fatalf("create group failed: %d %s", st, body)
	}
	var grpResp struct {
		Group Group `json:"group"`
	}
	_ = json.Unmarshal(body, &grpResp)
	g := grpResp.Group

	join := func(id, role string) {
		b, _ := json.Marshal(map[string]string{"device_id": id, "join_code": g.JoinCode, "role": role})
		st, resp := doReq(t, http.MethodPost, srv.URL+"/lanrelay/join", token, b)
		if st != http.StatusOK {
			t.Fatalf("join %s failed: %d %s", id, st, resp)
		}
	}
	join("100000001", "admin")
	join("100000002", "member")
	join("100000003", "member")

	// admin_only: admin <-> clients allowed, client <-> client denied, outsider denied
	if !store.CanCommunicate(d1.VirtualIP, d2.VirtualIP) {
		t.Fatal("admin should reach client")
	}
	if store.CanCommunicate(d2.VirtualIP, d3.VirtualIP) {
		t.Fatal("clients must not reach each other in admin_only mode")
	}
	if store.CanCommunicate(d1.VirtualIP, d4.VirtualIP) {
		t.Fatal("outsider must not be reachable")
	}

	// Configure VRF routes: FQDN + subnet + exit node (primary = 100000001)
	routesBody, _ := json.Marshal(map[string]interface{}{
		"routes": []VrfRoute{
			{Kind: "domain", Target: "erp.company.ua", PrimaryDeviceID: "100000001", Enabled: true},
			{Kind: "subnet", Target: "192.168.50.0/24", PrimaryDeviceID: "100000002", Enabled: true},
			{Kind: "exit", Target: "0.0.0.0/0", PrimaryDeviceID: "100000001", BackupDeviceID: "100000002", Enabled: true},
		},
	})
	st, body = doReq(t, http.MethodPut, srv.URL+"/lanrelay/groups/"+g.ID+"/routes", token, routesBody)
	if st != http.StatusOK {
		t.Fatalf("put routes failed: %d %s", st, body)
	}

	// Primary exit node (100000001) must NOT receive its own exit route (self-loop protection)
	cfg1, _ := store.BuildDeviceConfig("100000001", nil)
	for _, rt := range cfg1.VrfRoutes {
		if rt.Kind == "exit" {
			t.Fatal("primary exit node must not receive self exit route")
		}
	}
	// Peer list for admin contains ClientA & ClientB, never Outsider
	if len(cfg1.Peers) != 2 {
		t.Fatalf("expected 2 peers for admin, got %d", len(cfg1.Peers))
	}

	// ClientA (100000002) receives exit route + bypass_domains
	cfg2, _ := store.BuildDeviceConfig("100000002", nil)
	hasExit := false
	for _, rt := range cfg2.VrfRoutes {
		if rt.Kind == "exit" && rt.PrimaryIP == d1.VirtualIP {
			hasExit = true
		}
	}
	if !hasExit {
		t.Fatal("client should receive exit route pointing to primary admin IP")
	}
	if len(cfg2.BypassDomains) == 0 || cfg2.BypassDomains[0] != "*.hostnet.space" {
		t.Fatalf("unexpected bypass domains: %+v", cfg2.BypassDomains)
	}
	// In admin_only mode, ClientA only sees AdminPC
	if len(cfg2.Peers) != 1 || cfg2.Peers[0].DeviceID != "100000001" {
		t.Fatalf("expected only admin peer for client, got %+v", cfg2.Peers)
	}

	// Mesh group allows peer-to-peer
	meshBody, _ := json.Marshal(map[string]string{"name": "Office", "owner": "roman", "mode": "mesh"})
	_, body = doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups", token, meshBody)
	var meshResp struct {
		Group Group `json:"group"`
	}
	_ = json.Unmarshal(body, &meshResp)
	for _, id := range []string{"100000002", "100000003"} {
		b, _ := json.Marshal(map[string]string{"device_id": id, "join_code": meshResp.Group.JoinCode, "role": "member"})
		doReq(t, http.MethodPost, srv.URL+"/lanrelay/join", token, b)
	}
	if !store.CanCommunicate(d2.VirtualIP, d3.VirtualIP) {
		t.Fatal("mesh members should communicate")
	}
}

func TestUDPPlaneSTUNAndACLEnforcement(t *testing.T) {
	_, hub, store, _ := newTestServer(t)
	udp, err := NewUDPPlane("127.0.0.1:0", store, hub)
	if err != nil {
		t.Fatalf("udp start: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer udp.Close()
	go udp.Serve(ctx)

	serverAddr, _ := net.ResolveUDPAddr("udp", udp.Addr())
	c1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	register := func(c *net.UDPConn, id string) string {
		pkt := append([]byte(udpMagic), udpTypeRegister)
		pkt = append(pkt, []byte(id)...)
		if _, err := c.WriteToUDP(pkt, serverAddr); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := c.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("register resp error: %v", err)
		}
		var resp struct {
			OK        bool   `json:"ok"`
			VirtualIP string `json:"virtual_ip"`
		}
		if err := json.Unmarshal(buf[5:n], &resp); err != nil || !resp.OK {
			t.Fatalf("bad stun resp: %q", buf[:n])
		}
		return resp.VirtualIP
	}

	ip1 := register(c1, "200000001")
	ip2 := register(c2, "200000002")

	makeRelayPkt := func(src, dst string, payload []byte) []byte {
		out := make([]byte, 0, 13+len(payload))
		out = append(out, []byte(udpMagic)...)
		out = append(out, udpTypeRelay)
		out = append(out, net.ParseIP(src).To4()...)
		out = append(out, net.ParseIP(dst).To4()...)
		out = append(out, payload...)
		return out
	}

	// Before joining a group: packet must be dropped silently
	_, _ = c1.WriteToUDP(makeRelayPkt(ip1, ip2, []byte("secret")), serverAddr)
	buf := make([]byte, 2048)
	_ = c2.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, _, err := c2.ReadFromUDP(buf); err == nil {
		t.Fatal("expected packet to be dropped by default-deny ACL")
	}

	// Add both to a mesh group -> packet is forwarded
	g, err := store.CreateGroup("TestMesh", "roman", "mesh")
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = store.JoinGroup("200000001", g.JoinCode, "member")
	_, _, _ = store.JoinGroup("200000002", g.JoinCode, "member")

	_, _ = c1.WriteToUDP(makeRelayPkt(ip1, ip2, []byte("E2E-OK")), serverAddr)
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := c2.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("expected forwarded packet, got err: %v", err)
	}
	if string(buf[13:n]) != "E2E-OK" {
		t.Fatalf("unexpected payload: %q", buf[13:n])
	}
}

func TestLanRelayStage2ManagementAndDeviceKeys(t *testing.T) {
	srv, hub, _, token := newTestServer(t)

	// Register device key + gateway flag
	keyBody, _ := json.Marshal(map[string]interface{}{
		"pub_key":    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"hostname":   "GW-PC",
		"local_ip":   "192.168.1.5",
		"is_gateway": true,
	})
	st, body := doReq(t, http.MethodPost, srv.URL+"/lanrelay/device/300000001/key", token, keyBody)
	if st != http.StatusOK || !strings.Contains(string(body), `"is_gateway":true`) {
		t.Fatalf("device key failed: %d %s", st, body)
	}
	var devResp struct {
		Device DeviceRecord `json:"device"`
	}
	_ = json.Unmarshal(body, &devResp)
	if !strings.HasPrefix(devResp.Device.VirtualIP, "100.") {
		t.Fatalf("expected virtual_ip on device key register, got %q", devResp.Device.VirtualIP)
	}

	// Mark online via hub poll
	doReq(t, http.MethodGet, srv.URL+"/relay.php?action=host_poll&room=300000001&wait=0&hostname=GW-PC", token, nil)
	if !hub.IsRoomOnline("300000001") {
		t.Fatal("expected 300000001 online")
	}

	// Create group
	createBody, _ := json.Marshal(map[string]string{"name": "Branch", "owner": "roman", "mode": "mesh"})
	st, body = doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups", token, createBody)
	if st != http.StatusOK {
		t.Fatalf("create group failed: %d %s", st, body)
	}
	var grpResp struct {
		Group Group `json:"group"`
	}
	_ = json.Unmarshal(body, &grpResp)
	gid := grpResp.Group.ID
	oldCode := grpResp.Group.JoinCode

	// Join 2 devices
	for _, id := range []string{"300000001", "300000002"} {
		jb, _ := json.Marshal(map[string]string{"device_id": id, "join_code": oldCode, "role": "member"})
		st, body = doReq(t, http.MethodPost, srv.URL+"/lanrelay/join", token, jb)
		if st != http.StatusOK {
			t.Fatalf("join %s failed: %d %s", id, st, body)
		}
	}

	// Owner check blocks wrong owner
	updBody, _ := json.Marshal(map[string]string{"name": "Branch-2", "mode": "admin_only"})
	st, _ = doReq(t, http.MethodPut, srv.URL+"/lanrelay/groups/"+gid+"?owner=other", token, updBody)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong owner update, got %d", st)
	}

	// Update group name & mode
	st, body = doReq(t, http.MethodPut, srv.URL+"/lanrelay/groups/"+gid+"?owner=roman", token, updBody)
	if st != http.StatusOK || !strings.Contains(string(body), `"Branch-2"`) || !strings.Contains(string(body), `"admin_only"`) {
		t.Fatalf("update group failed: %d %s", st, body)
	}

	// Set member role
	roleBody, _ := json.Marshal(map[string]string{"device_id": "300000001", "role": "admin"})
	st, body = doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups/"+gid+"/member-role?owner=roman", token, roleBody)
	if st != http.StatusOK || !strings.Contains(string(body), `"admin"`) {
		t.Fatalf("member-role failed: %d %s", st, body)
	}

	// List groups includes detailed members_info with online + pub_key/gateway
	st, body = doReq(t, http.MethodGet, srv.URL+"/lanrelay/groups?owner=roman", token, nil)
	if st != http.StatusOK {
		t.Fatalf("list groups failed: %d %s", st, body)
	}
	var listResp struct {
		Groups []GroupDetailed `json:"groups"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil || len(listResp.Groups) != 1 {
		t.Fatalf("unexpected list groups: err=%v body=%s", err, body)
	}
	if len(listResp.Groups[0].MembersInfo) != 2 {
		t.Fatalf("expected 2 members_info, got %+v", listResp.Groups[0].MembersInfo)
	}
	foundGW := false
	for _, mv := range listResp.Groups[0].MembersInfo {
		if mv.DeviceID == "300000001" && mv.Online && mv.IsGateway && mv.Role == "admin" {
			foundGW = true
		}
	}
	if !foundGW {
		t.Fatalf("missing expected GW member info: %+v", listResp.Groups[0].MembersInfo)
	}

	// Peer config exposes pub_key & is_gateway
	st, body = doReq(t, http.MethodGet, srv.URL+"/lanrelay/device/300000002/config", token, nil)
	if st != http.StatusOK || !strings.Contains(string(body), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") || !strings.Contains(string(body), `"is_gateway":true`) {
		t.Fatalf("device config missing pub_key/is_gateway: %d %s", st, body)
	}

	// Regenerate join code invalidates old code
	st, body = doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups/"+gid+"/regenerate-code?owner=roman", token, nil)
	if st != http.StatusOK {
		t.Fatalf("regen code failed: %d %s", st, body)
	}
	var regenResp struct {
		Group Group `json:"group"`
	}
	_ = json.Unmarshal(body, &regenResp)
	if regenResp.Group.JoinCode == oldCode {
		t.Fatal("join code did not change")
	}
	oldJoin, _ := json.Marshal(map[string]string{"device_id": "300000003", "join_code": oldCode})
	st, _ = doReq(t, http.MethodPost, srv.URL+"/lanrelay/join", token, oldJoin)
	if st != http.StatusBadRequest {
		t.Fatalf("old join code should be rejected, got %d", st)
	}

	// Delete group removes it
	st, _ = doReq(t, http.MethodDelete, srv.URL+"/lanrelay/groups/"+gid+"?owner=roman", token, nil)
	if st != http.StatusOK {
		t.Fatalf("delete group failed: %d", st)
	}
	st, body = doReq(t, http.MethodGet, srv.URL+"/lanrelay/groups?owner=roman", token, nil)
	if st != http.StatusOK || !strings.Contains(string(body), `"groups":[]`) {
		t.Fatalf("expected empty groups after delete: %d %s", st, body)
	}
}

func TestLanRelaySetDeviceVirtualIP(t *testing.T) {
	srv, _, store, token := newTestServer(t)

	d1, _ := store.UpsertDevice("400000001", "PC-A", "192.168.1.10", "1.1.1.1", "3.0")
	d2, _ := store.UpsertDevice("400000002", "PC-B", "192.168.1.11", "1.1.1.2", "3.0")

	setIP := func(devID, vip string) (int, []byte) {
		b, _ := json.Marshal(map[string]string{"virtual_ip": vip})
		return doReq(t, http.MethodPost, srv.URL+"/lanrelay/device/"+devID+"/ip", token, b)
	}

	// Out-of-pool and reserved IPs rejected
	for _, bad := range []string{"192.168.1.1", "100.64.0.0", "100.64.0.1", "100.64.10.0", "100.64.10.255", "100.128.1.1"} {
		st, _ := setIP("400000001", bad)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid IP %s, got %d", bad, st)
		}
	}

	// Manual assignment updates ipToID cleanly
	st, body := setIP("400000001", "100.64.88.99")
	if st != http.StatusOK || !strings.Contains(string(body), `"100.64.88.99"`) {
		t.Fatalf("manual IP assign failed: %d %s", st, body)
	}
	if _, exists := store.GetDeviceByVirtualIP(d1.VirtualIP); d1.VirtualIP != "100.64.88.99" && exists {
		t.Fatal("old IP mapping was not removed")
	}
	if rec, ok := store.GetDeviceByVirtualIP("100.64.88.99"); !ok || rec.DeviceID != "400000001" {
		t.Fatalf("new IP lookup failed: ok=%v rec=%+v", ok, rec)
	}

	// Duplicate IP assigned to another device rejected
	st, _ = setIP("400000002", "100.64.88.99")
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate IP, got %d", st)
	}
	if rec, ok := store.GetDeviceByVirtualIP(d2.VirtualIP); !ok || rec.DeviceID != "400000002" {
		t.Fatal("d2 original IP should remain intact")
	}

	// Auto regeneration assigns a new valid pool IP and clears old one
	st, body = setIP("400000001", "auto")
	if st != http.StatusOK {
		t.Fatalf("auto IP failed: %d %s", st, body)
	}
	var resp struct {
		Device DeviceRecord `json:"device"`
	}
	_ = json.Unmarshal(body, &resp)
	if !isValidPoolIP(resp.Device.VirtualIP) || resp.Device.VirtualIP == "" {
		t.Fatalf("invalid auto IP: %q", resp.Device.VirtualIP)
	}
	if rec, ok := store.GetDeviceByVirtualIP(resp.Device.VirtualIP); !ok || rec.DeviceID != "400000001" {
		t.Fatalf("auto IP lookup failed: ok=%v rec=%+v", ok, rec)
	}
}

func TestAdminDeleteDevices(t *testing.T) {
	srv, _, store, token := newTestServer(t)

	d1, _ := store.UpsertDevice("500000001", "DEL-1", "10.0.0.1", "1.1.1.1", "3.0")
	d2, _ := store.UpsertDevice("500000002", "DEL-2", "10.0.0.2", "1.1.1.2", "3.0")
	store.UpsertDevice("500000003", "KEEP-3", "10.0.0.3", "1.1.1.3", "3.0")

	g, _ := store.CreateGroup("Cleanup", "admin", "mesh")
	_, _, _ = store.JoinGroup("500000001", g.JoinCode, "member")
	_, _, _ = store.JoinGroup("500000002", g.JoinCode, "member")
	_, _, _ = store.JoinGroup("500000003", g.JoinCode, "member")

	body, _ := json.Marshal(map[string]interface{}{"device_ids": []string{"500000001", "500000002"}})
	st, respBody := doReq(t, http.MethodPost, srv.URL+"/admin/delete", token, body)
	if st != http.StatusOK || !strings.Contains(string(respBody), `"deleted":2`) {
		t.Fatalf("admin delete failed: %d %s", st, respBody)
	}

	if _, ok := store.GetDevice("500000001"); ok {
		t.Fatal("500000001 should be deleted")
	}
	if _, ok := store.GetDeviceByVirtualIP(d1.VirtualIP); ok {
		t.Fatal("d1 virtual IP should be freed")
	}
	if _, ok := store.GetDeviceByVirtualIP(d2.VirtualIP); ok {
		t.Fatal("d2 virtual IP should be freed")
	}
	groups := store.ListGroups("")
	if len(groups) != 1 || len(groups[0].Members) != 1 {
		t.Fatalf("expected only KEEP-3 remaining in group, got %+v", groups)
	}
	if _, ok := store.GetDevice("500000003"); !ok {
		t.Fatal("500000003 should still exist")
	}
}

func TestAdminStatsTelemetryAndTraffic(t *testing.T) {
	srv, hub, store, token := newTestServer(t)
	tel := NewTelemetry()
	hub.SetTelemetry(tel)

	// HTTP traffic
	doReq(t, http.MethodGet, srv.URL+"/relay.php?action=host_poll&room=600000001&wait=0&hostname=T-HOST", token, nil)
	_, cbody := doReq(t, http.MethodPost, srv.URL+"/relay.php?action=client_connect&room=600000001", token, nil)
	var cr struct {
		SID string `json:"sid"`
	}
	_ = json.Unmarshal(cbody, &cr)
	doReq(t, http.MethodPost, srv.URL+"/relay.php?action=push&sid="+cr.SID+"&dir=c2s", token, []byte("0123456789"))
	doReq(t, http.MethodGet, srv.URL+"/relay.php?action=pull&sid="+cr.SID+"&dir=c2s&wait=0", token, nil)

	// UDP traffic + ACL drop
	udp, err := NewUDPPlane("127.0.0.1:0", store, hub)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetTelemetry(tel)
	d1, _ := store.UpsertDevice("600000002", "UDP-A", "10.0.0.1", "1.1.1.1", "3.0")
	d2, _ := store.UpsertDevice("600000003", "UDP-B", "10.0.0.2", "1.1.1.2", "3.0")
	pkt := make([]byte, 0, 20)
	pkt = append(pkt, []byte(udpMagic)...)
	pkt = append(pkt, udpTypeRelay)
	pkt = append(pkt, net.ParseIP(d1.VirtualIP).To4()...)
	pkt = append(pkt, net.ParseIP(d2.VirtualIP).To4()...)
	pkt = append(pkt, []byte("abcdefg")...)
	udp.HandlePacket(pkt, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345})

	st, body := doReq(t, http.MethodGet, srv.URL+"/admin/stats", token, nil)
	if st != http.StatusOK {
		t.Fatalf("admin stats failed: %d %s", st, body)
	}
	var resp struct {
		OK         bool                    `json:"ok"`
		System     SystemSnapshot          `json:"system"`
		Traffic    TrafficSnapshot         `json:"traffic"`
		TopDevices []DeviceTrafficSnapshot `json:"top_devices"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || !resp.OK {
		t.Fatalf("bad stats JSON: err=%v body=%s", err, body)
	}
	if resp.System.CPUCores < 1 || resp.System.Goroutines < 1 {
		t.Fatalf("unexpected system stats: %+v", resp.System)
	}
	if resp.Traffic.HTTPBytesIn != 10 || resp.Traffic.HTTPBytesOut != 10 {
		t.Fatalf("unexpected HTTP traffic: %+v", resp.Traffic)
	}
	if resp.Traffic.UDPPacketsIn != 1 || resp.Traffic.UDPDroppedACL != 1 {
		t.Fatalf("unexpected UDP traffic/drop: %+v", resp.Traffic)
	}
	if len(resp.TopDevices) == 0 || resp.TopDevices[0].DeviceID != "600000001" {
		t.Fatalf("unexpected top_devices: %+v", resp.TopDevices)
	}
}

func TestAdminTokenSeparation(t *testing.T) {
	store, err := NewLanRelayStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	clientTok := "client-tok-123"
	adminTok := "admin-tok-999"
	hub := NewRelayHub(Config{
		RelayToken:    clientTok,
		AdminToken:    adminTok,
		RoomTTLSec:    45,
		SessionTTLSec: 120,
	}, store)
	mux := http.NewServeMux()
	hub.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Helper sending X-Admin-Token explicitly
	doAdminReq := func(method, url, hdrName, hdrVal string, body []byte) (int, []byte) {
		t.Helper()
		var rd *bytes.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		} else {
			rd = bytes.NewReader(nil)
		}
		req, err := http.NewRequest(method, url, rd)
		if err != nil {
			t.Fatal(err)
		}
		if hdrName != "" {
			req.Header.Set(hdrName, hdrVal)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, b
	}

	// Client token works on client endpoints
	if st, body := doReq(t, http.MethodGet, srv.URL+"/relay.php?action=ping", clientTok, nil); st != http.StatusOK {
		t.Fatalf("client ping failed: %d %s", st, body)
	}
	if st, body := doReq(t, http.MethodGet, srv.URL+"/relay.php?action=host_poll&room=700000001&wait=0", clientTok, nil); st != http.StatusOK {
		t.Fatalf("client host_poll failed: %d %s", st, body)
	}
	if st, body := doReq(t, http.MethodPost, srv.URL+"/lanrelay/device/700000001/key", clientTok, []byte(`{"pub_key":"abc","hostname":"PC1"}`)); st != http.StatusOK {
		t.Fatalf("client device key failed: %d %s", st, body)
	}
	if st, body := doReq(t, http.MethodGet, srv.URL+"/lanrelay/device/700000001/config", clientTok, nil); st != http.StatusOK {
		t.Fatalf("client device config failed: %d %s", st, body)
	}

	// Admin creates a group (both via X-Admin-Token and X-Relay-Token)
	st, gBody := doAdminReq(http.MethodPost, srv.URL+"/lanrelay/groups", "X-Admin-Token", adminTok, []byte(`{"name":"SecTest","owner":"alice","mode":"admin_only"}`))
	if st != http.StatusOK {
		t.Fatalf("admin create group (X-Admin-Token) failed: %d %s", st, gBody)
	}
	var gResp struct {
		Group Group `json:"group"`
	}
	_ = json.Unmarshal(gBody, &gResp)
	gid := gResp.Group.ID
	joinCode := gResp.Group.JoinCode

	// Client token must be FORBIDDEN on all admin & group-management endpoints
	forbidden := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/admin/stats", ""},
		{http.MethodGet, "/admin/devices", ""},
		{http.MethodPost, "/admin/block", `{"device_id":"700000001","blocked":true}`},
		{http.MethodPost, "/admin/delete", `{"device_id":"700000001"}`},
		{http.MethodGet, "/lanrelay/groups", ""},
		{http.MethodPost, "/lanrelay/groups", `{"name":"Hack","owner":"bob","mode":"mesh"}`},
		{http.MethodPut, "/lanrelay/groups/" + gid, `{"name":"Hack"}`},
		{http.MethodDelete, "/lanrelay/groups/" + gid, ""},
		{http.MethodPost, "/lanrelay/groups/" + gid + "/regenerate-code", ""},
		{http.MethodPost, "/lanrelay/groups/" + gid + "/member-role", `{"device_id":"700000001","role":"admin"}`},
		{http.MethodPut, "/lanrelay/groups/" + gid + "/routes", `{"routes":[]}`},
		{http.MethodPost, "/lanrelay/device/700000001/ip", `{"virtual_ip":"auto"}`},
		{http.MethodGet, "/lanrelay/acl/check?src_ip=100.64.0.2&dst_ip=100.64.0.3", ""},
	}
	for _, tc := range forbidden {
		var payload []byte
		if tc.body != "" {
			payload = []byte(tc.body)
		}
		if code, resp := doReq(t, tc.method, srv.URL+tc.path, clientTok, payload); code != http.StatusForbidden {
			t.Fatalf("expected 403 for client token on %s %s, got %d: %s", tc.method, tc.path, code, resp)
		}
		// Sending client token in X-Admin-Token must also be 403
		if code, resp := doAdminReq(tc.method, srv.URL+tc.path, "X-Admin-Token", clientTok, payload); code != http.StatusForbidden {
			t.Fatalf("expected 403 for client token in X-Admin-Token on %s %s, got %d: %s", tc.method, tc.path, code, resp)
		}
	}

	// Client join trying to escalate to role=admin MUST be forced to member
	jPayload := []byte(`{"device_id":"700000001","join_code":"` + joinCode + `","role":"admin"}`)
	if code, resp := doReq(t, http.MethodPost, srv.URL+"/lanrelay/join", clientTok, jPayload); code != http.StatusOK {
		t.Fatalf("client join failed: %d %s", code, resp)
	} else {
		var jr struct {
			Group Group `json:"group"`
		}
		_ = json.Unmarshal(resp, &jr)
		if jr.Group.Members["700000001"].Role != "member" {
			t.Fatalf("privilege escalation! expected member role, got %q", jr.Group.Members["700000001"].Role)
		}
	}

	// Client leave works
	if code, resp := doReq(t, http.MethodPost, srv.URL+"/lanrelay/leave", clientTok, []byte(`{"device_id":"700000001","group_id":"`+gid+`"}`)); code != http.StatusOK {
		t.Fatalf("client leave failed: %d %s", code, resp)
	}

	// Admin token via X-Relay-Token ALSO works and can grant admin role on join
	jAdminPayload := []byte(`{"device_id":"700000001","join_code":"` + joinCode + `","role":"admin"}`)
	if code, resp := doAdminReq(http.MethodPost, srv.URL+"/lanrelay/join", "X-Relay-Token", adminTok, jAdminPayload); code != http.StatusOK {
		t.Fatalf("admin join failed: %d %s", code, resp)
	} else {
		var jr struct {
			Group Group `json:"group"`
		}
		_ = json.Unmarshal(resp, &jr)
		if jr.Group.Members["700000001"].Role != "admin" {
			t.Fatalf("expected admin role for admin token, got %q", jr.Group.Members["700000001"].Role)
		}
	}
	if code, resp := doAdminReq(http.MethodGet, srv.URL+"/admin/stats", "X-Relay-Token", adminTok, nil); code != http.StatusOK {
		t.Fatalf("admin stats via X-Relay-Token failed: %d %s", code, resp)
	}
	if code, resp := doAdminReq(http.MethodGet, srv.URL+"/admin/devices", "X-Admin-Token", adminTok, nil); code != http.StatusOK {
		t.Fatalf("admin devices via X-Admin-Token failed: %d %s", code, resp)
	}
}

func TestStandaloneLanRelayOnlineStatus(t *testing.T) {
	store, err := NewLanRelayStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	clientTok := "client-tok"
	adminTok := "admin-tok"
	hub := NewRelayHub(Config{
		RelayToken:    clientTok,
		AdminToken:    adminTok,
		RoomTTLSec:    45,
		SessionTTLSec: 120,
	}, store)
	mux := http.NewServeMux()
	hub.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Device registers only via /lanrelay/device/{id}/key (no HTTP host_poll)
	st, body := doReq(t, http.MethodPost, srv.URL+"/lanrelay/device/800000001/key", clientTok, []byte(`{"pub_key":"pk1","hostname":"Phone"}`))
	if st != http.StatusOK {
		t.Fatalf("key register failed: %d %s", st, body)
	}
	if !hub.IsRoomOnline("800000001") {
		t.Fatalf("expected standalone LanRelay device to report online")
	}

	st, sBody := doReq(t, http.MethodGet, srv.URL+"/admin/stats", adminTok, nil)
	if st != http.StatusOK {
		t.Fatalf("admin stats failed: %d %s", st, sBody)
	}
	var sr struct {
		OnlineDevices int `json:"online_devices"`
	}
	_ = json.Unmarshal(sBody, &sr)
	if sr.OnlineDevices != 1 {
		t.Fatalf("expected online_devices=1, got %d (%s)", sr.OnlineDevices, sBody)
	}

	// Blocking must immediately make it offline
	hub.SetBlocked("800000001", true)
	if hub.IsRoomOnline("800000001") {
		t.Fatalf("blocked device must not be online")
	}
}

func TestAdminLiveTelemetryAndSessionClose(t *testing.T) {
	store, err := NewLanRelayStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	clientTok := "client-live-tok"
	adminTok := "admin-live-tok"
	hub := NewRelayHub(Config{
		ListenHTTP:    "127.0.0.1:8080",
		ListenUDP:     ":5981",
		RelayToken:    clientTok,
		AdminToken:    adminTok,
		RoomTTLSec:    45,
		SessionTTLSec: 120,
	}, store)
	tel := NewTelemetry()
	hub.SetTelemetry(tel)
	mux := http.NewServeMux()
	hub.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Register 3 devices: 1 online host, 1 online caller/backup, 1 offline primary
	doReq(t, http.MethodGet, srv.URL+"/relay.php?action=host_poll&room=900000001&wait=0&hostname=TargetPC", clientTok, nil)
	doReq(t, http.MethodGet, srv.URL+"/relay.php?action=host_poll&room=900000002&wait=0&hostname=CallerGW", clientTok, nil)
	store.UpsertDevice("900000003", "OfflineGW", "192.168.1.10", "1.2.3.4", "2.1.0")
	// Force offline timestamp
	store.mu.Lock()
	store.devices["900000003"].LastSeen = time.Now().Unix() - 3600
	store.mu.Unlock()

	g, err := store.CreateGroup("TestNet", "roman", "mesh")
	if err != nil {
		t.Fatal(err)
	}
	store.JoinGroup("900000001", g.JoinCode, "member")
	store.JoinGroup("900000002", g.JoinCode, "member")
	store.ReplaceRoutes(g.ID, []VrfRoute{
		{ID: "r1", Kind: "subnet", Target: "10.10.0.0/16", PrimaryDeviceID: "900000001", Enabled: true},
		{ID: "r2", Kind: "exit", Target: "0.0.0.0/0", PrimaryDeviceID: "900000003", BackupDeviceID: "900000002", Enabled: true},
		{ID: "r3", Kind: "domain", Target: "erp.local", PrimaryDeviceID: "900000003", Enabled: true},
	})

	// Create an active relay session & push bytes
	st, cBody := doReq(t, http.MethodGet, srv.URL+"/relay.php?action=client_connect&room=900000001&caller=900000002", clientTok, nil)
	if st != http.StatusOK {
		t.Fatalf("client_connect failed: %d %s", st, cBody)
	}
	var cResp struct {
		SID string `json:"sid"`
	}
	_ = json.Unmarshal(cBody, &cResp)
	doReq(t, http.MethodPost, srv.URL+"/relay.php?action=push&sid="+cResp.SID+"&dir=c2s", clientTok, []byte("hello-world-1234"))

	// Record a live UDP flow
	d1, _ := store.GetDevice("900000001")
	d2, _ := store.GetDevice("900000002")
	tel.RecordUDPIn(1200)
	tel.RecordUDPOut(1200)
	tel.RecordUDPFlow("900000001", "900000002", d1.VirtualIP, d2.VirtualIP, 1200)

	// /admin/live must reject client token
	st, _ = doReq(t, http.MethodGet, srv.URL+"/admin/live", clientTok, nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for client token on /admin/live, got %d", st)
	}

	st, lBody := doReq(t, http.MethodGet, srv.URL+"/admin/live", adminTok, nil)
	if st != http.StatusOK {
		t.Fatalf("/admin/live failed: %d %s", st, lBody)
	}
	var live struct {
		OK       bool                     `json:"ok"`
		Ports    []map[string]interface{} `json:"ports"`
		Sessions []liveSessionView        `json:"sessions"`
		UDPFlows []UDPFlowSnapshot        `json:"udp_flows"`
		Routes   []liveRouteView          `json:"routes"`
	}
	if err := json.Unmarshal(lBody, &live); err != nil {
		t.Fatalf("unmarshal live: %v", err)
	}
	if !live.OK || len(live.Ports) != 2 || len(live.Sessions) != 1 || len(live.UDPFlows) != 1 || len(live.Routes) != 3 {
		t.Fatalf("unexpected live snapshot: %s", string(lBody))
	}
	if live.Sessions[0].BytesC2S != 16 {
		t.Fatalf("expected bytes_c2s=16, got %d", live.Sessions[0].BytesC2S)
	}
	statusByID := map[string]string{}
	for _, rt := range live.Routes {
		statusByID[rt.RouteID] = rt.Status
	}
	if statusByID["r1"] != "primary" || statusByID["r2"] != "failover" || statusByID["r3"] != "offline" {
		t.Fatalf("unexpected route statuses: %+v", statusByID)
	}

	// Force-close session via /admin/session/close
	st, clBody := doReq(t, http.MethodPost, srv.URL+"/admin/session/close", adminTok, []byte(`{"sid":"`+cResp.SID+`"}`))
	if st != http.StatusOK {
		t.Fatalf("close session failed: %d %s", st, clBody)
	}
	st, lBody2 := doReq(t, http.MethodGet, srv.URL+"/admin/live", adminTok, nil)
	if st != http.StatusOK {
		t.Fatalf("/admin/live after close failed: %d", st)
	}
	var live2 struct {
		Sessions []liveSessionView `json:"sessions"`
	}
	_ = json.Unmarshal(lBody2, &live2)
	if len(live2.Sessions) != 0 {
		t.Fatalf("expected 0 sessions after close, got %d", len(live2.Sessions))
	}
}

func TestBridgeCryptoRFC7748AndRoundTrip(t *testing.T) {
	// RFC 7748 section 6.1 test vectors
	mustHex32 := func(s string) [32]byte {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			t.Fatalf("bad hex32 %q: %v", s, err)
		}
		var out [32]byte
		copy(out[:], b)
		return out
	}
	alicePriv := mustHex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	alicePubWant := mustHex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	bobPriv := mustHex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
	bobPubWant := mustHex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
	sharedWant := mustHex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

	alicePub, err := X25519ScalarMult(alicePriv, x25519Basepoint)
	if err != nil || alicePub != alicePubWant {
		t.Fatalf("alice pub mismatch: err=%v got=%x", err, alicePub)
	}
	bobPub, err := X25519ScalarMult(bobPriv, x25519Basepoint)
	if err != nil || bobPub != bobPubWant {
		t.Fatalf("bob pub mismatch: err=%v got=%x", err, bobPub)
	}
	sh1, err := X25519ScalarMult(alicePriv, bobPub)
	if err != nil || sh1 != sharedWant {
		t.Fatalf("alice shared mismatch: err=%v got=%x", err, sh1)
	}
	sh2, err := X25519ScalarMult(bobPriv, alicePub)
	if err != nil || sh2 != sharedWant {
		t.Fatalf("bob shared mismatch: err=%v got=%x", err, sh2)
	}

	// Encrypt/decrypt roundtrip using generated keypairs
	pA, pubA, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	pB, pubB, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := base64.StdEncoding.DecodeString(pubA); err != nil || len(raw) != 32 {
		t.Fatalf("invalid pubA len: %d %v", len(raw), err)
	}
	msg := []byte("IPv4-packet-payload-0123456789")
	ct, err := BridgeEncrypt(pA, pubB, msg)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	pt, err := BridgeDecrypt(pB, pubA, ct)
	if err != nil || !bytes.Equal(pt, msg) {
		t.Fatalf("decrypt mismatch: err=%v pt=%q", err, pt)
	}
	// Tampered ciphertext must fail authentication
	ct[len(ct)-1] ^= 0xFF
	if _, err := BridgeDecrypt(pB, pubA, ct); err == nil {
		t.Fatal("expected GCM auth failure for tampered blob")
	}
}

func TestGroupDistanceAndVPNClientCRUDAndChapSecrets(t *testing.T) {
	store, err := NewLanRelayStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	clientTok := "cli-tok-vpn"
	adminTok := "adm-tok-vpn"
	vpnNotify := 0
	hub := NewRelayHub(Config{
		RelayToken:    clientTok,
		AdminToken:    adminTok,
		RoomTTLSec:    45,
		SessionTTLSec: 120,
		VPNHost:       "relay.hostnet.space",
		L2TPPSK:       "test-psk-value-1234",
	}, store)
	hub.SetOnVPNChanged(func() { vpnNotify++ })
	mux := http.NewServeMux()
	hub.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Create two groups with explicit distances (backup=50, primary=5)
	st, b1 := doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups", adminTok, []byte(`{"name":"BackupNet","owner":"roman","mode":"mesh","distance":50}`))
	if st != http.StatusOK {
		t.Fatalf("create g1 failed: %d %s", st, b1)
	}
	var r1 struct {
		Group Group `json:"group"`
	}
	_ = json.Unmarshal(b1, &r1)
	if r1.Group.Distance != 50 {
		t.Fatalf("expected distance=50, got %d", r1.Group.Distance)
	}

	st, b2 := doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups", adminTok, []byte(`{"name":"PrimaryNet","owner":"roman","mode":"mesh","distance":5}`))
	if st != http.StatusOK {
		t.Fatalf("create g2 failed: %d %s", st, b2)
	}
	var r2 struct {
		Group Group `json:"group"`
	}
	_ = json.Unmarshal(b2, &r2)
	if r2.Group.Distance != 5 {
		t.Fatalf("expected distance=5, got %d", r2.Group.Distance)
	}

	// Default distance when omitted = 10; >255 clamps to 255
	st, bDef := doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups", adminTok, []byte(`{"name":"DefNet","owner":"roman","mode":"mesh"}`))
	if st != http.StatusOK {
		t.Fatalf("create def failed: %d %s", st, bDef)
	}
	var rDef struct {
		Group Group `json:"group"`
	}
	_ = json.Unmarshal(bDef, &rDef)
	if rDef.Group.Distance != 10 {
		t.Fatalf("expected default distance=10, got %d", rDef.Group.Distance)
	}
	st, bClamp := doReq(t, http.MethodPut, srv.URL+"/lanrelay/groups/"+rDef.Group.ID+"?owner=roman", adminTok, []byte(`{"distance":999}`))
	if st != http.StatusOK {
		t.Fatalf("clamp update failed: %d %s", st, bClamp)
	}
	var rClamp struct {
		Group Group `json:"group"`
	}
	_ = json.Unmarshal(bClamp, &rClamp)
	if rClamp.Group.Distance != 255 {
		t.Fatalf("expected clamped distance=255, got %d", rClamp.Group.Distance)
	}

	// Join device to both groups and verify sorted Groups & VrfRoutes by distance
	store.UpsertDevice("910000001", "Client1", "10.0.0.1", "1.1.1.1", "3.1")
	store.UpsertDevice("910000002", "GW-Slow", "10.0.0.2", "1.1.1.2", "3.1")
	store.UpsertDevice("910000003", "GW-Fast", "10.0.0.3", "1.1.1.3", "3.1")
	store.JoinGroup("910000001", r1.Group.JoinCode, "member")
	store.JoinGroup("910000002", r1.Group.JoinCode, "member")
	store.JoinGroup("910000001", r2.Group.JoinCode, "member")
	store.JoinGroup("910000003", r2.Group.JoinCode, "member")
	store.ReplaceRoutes(r1.Group.ID, []VrfRoute{{ID: "slow", Kind: "subnet", Target: "10.99.0.0/16", PrimaryDeviceID: "910000002", Enabled: true}})
	store.ReplaceRoutes(r2.Group.ID, []VrfRoute{{ID: "fast", Kind: "subnet", Target: "10.99.0.0/16", PrimaryDeviceID: "910000003", Enabled: true}})

	cfg, ok := store.BuildDeviceConfig("910000001", nil)
	if !ok || len(cfg.Groups) != 2 || cfg.Groups[0].ID != r2.Group.ID || cfg.Groups[0].Distance != 5 {
		t.Fatalf("groups not sorted by distance: %+v", cfg.Groups)
	}
	if len(cfg.VrfRoutes) != 2 || cfg.VrfRoutes[0].ID != "fast" || cfg.VrfRoutes[0].GroupDistance != 5 || cfg.VrfRoutes[1].ID != "slow" || cfg.VrfRoutes[1].GroupDistance != 50 {
		t.Fatalf("vrf routes not sorted by group_distance: %+v", cfg.VrfRoutes)
	}

	// Client token must be forbidden on vpn endpoints
	if code, _ := doReq(t, http.MethodGet, srv.URL+"/lanrelay/vpn-info", clientTok, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 on vpn-info for client token, got %d", code)
	}
	if code, _ := doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups/"+r2.Group.ID+"/vpn-clients", clientTok, []byte(`{"name":"x","protocol":"l2tp","username":"usr1","password":"secret123"}`)); code != http.StatusForbidden {
		t.Fatalf("expected 403 on create vpn client for client token, got %d", code)
	}

	// Admin vpn-info
	st, infoBody := doReq(t, http.MethodGet, srv.URL+"/lanrelay/vpn-info", adminTok, nil)
	if st != http.StatusOK || !strings.Contains(string(infoBody), "relay.hostnet.space") || !strings.Contains(string(infoBody), "test-psk-value-1234") {
		t.Fatalf("unexpected vpn-info: %d %s", st, infoBody)
	}

	// Create VPN client in PrimaryNet
	st, vcBody := doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups/"+r2.Group.ID+"/vpn-clients?owner=roman", adminTok, []byte(`{"name":"MikroTik-Office","protocol":"both","username":"office_gw","password":"StrongPass99"}`))
	if st != http.StatusOK {
		t.Fatalf("create vpn client failed: %d %s", st, vcBody)
	}
	if strings.Contains(string(vcBody), "priv_key") {
		t.Fatalf("private key leaked in API response: %s", vcBody)
	}
	var vcResp struct {
		VPNClient VPNClientView `json:"vpn_client"`
	}
	_ = json.Unmarshal(vcBody, &vcResp)
	vc := vcResp.VPNClient
	if !strings.HasPrefix(vc.VirtualIP, "100.") || vc.Username != "office_gw" || !vc.Enabled {
		t.Fatalf("unexpected vpn client: %+v", vc)
	}
	if vpnNotify < 1 {
		t.Fatal("expected onVPNChanged callback on create")
	}

	// Duplicate username rejected
	if code, _ := doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups/"+r2.Group.ID+"/vpn-clients?owner=roman", adminTok, []byte(`{"name":"Dup","protocol":"pptp","username":"OFFICE_GW","password":"StrongPass99"}`)); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on duplicate username, got %d", code)
	}

	// Owner check blocks other user
	if code, _ := doReq(t, http.MethodGet, srv.URL+"/lanrelay/groups/"+r2.Group.ID+"/vpn-clients?owner=hacker", adminTok, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong owner, got %d", code)
	}

	// VPN client can communicate with peer in same group, not outsider in BackupNet
	d1, _ := store.GetDevice("910000001")
	d2, _ := store.GetDevice("910000002")
	if !store.CanCommunicate(vc.VirtualIP, d1.VirtualIP) {
		t.Fatal("vpn client should reach peer in same group")
	}
	if store.CanCommunicate(vc.VirtualIP, d2.VirtualIP) {
		t.Fatal("vpn client must not reach peer in different group")
	}
	if entries := store.RenderChapSecretsEntries(); len(entries) != 1 || entries[0].VirtualIP != vc.VirtualIP {
		t.Fatalf("unexpected chap-secrets entries: %+v", entries)
	}

	// Disable VPN client -> excluded from chap-secrets and blocked in ACL
	st, _ = doReq(t, http.MethodPost, srv.URL+"/lanrelay/vpn-clients/"+vc.ID+"/toggle?owner=roman", adminTok, []byte(`{"enabled":false}`))
	if st != http.StatusOK {
		t.Fatalf("toggle disable failed: %d", st)
	}
	if entries := store.RenderChapSecretsEntries(); len(entries) != 0 {
		t.Fatalf("disabled client must be excluded from chap-secrets: %+v", entries)
	}
	if store.CanCommunicate(vc.VirtualIP, d1.VirtualIP) {
		t.Fatal("disabled vpn client must be blocked by ACL")
	}

	// Delete group cleans up VPN client & releases virtual IP
	st, _ = doReq(t, http.MethodDelete, srv.URL+"/lanrelay/groups/"+r2.Group.ID+"?owner=roman", adminTok, nil)
	if st != http.StatusOK {
		t.Fatalf("delete group failed: %d", st)
	}
	if store.VPNClientCount() != 0 {
		t.Fatalf("expected 0 vpn clients after group delete, got %d", store.VPNClientCount())
	}
	if _, exists := store.GetDeviceByVirtualIP(vc.VirtualIP); exists {
		t.Fatal("vpn client virtual IP should be freed on group delete")
	}
}

func TestVPNClientDefaultGatewayAndTransitLookup(t *testing.T) {
	dir := t.TempDir()
	store, err := NewLanRelayStore(dir)
	if err != nil {
		t.Fatalf("NewLanRelayStore failed: %v", err)
	}

	// Register peer device
	peer, _ := store.UpsertDevice("920000001", "PC-1", "10.0.0.5", "1.2.3.4", "2.2.1")

	// Create two groups with different distances
	gHigh, err := store.CreateGroupWithDistance("HighDist", "roman", "mesh", 50)
	if err != nil {
		t.Fatalf("CreateGroupWithDistance gHigh failed: %v", err)
	}
	gLow, err := store.CreateGroupWithDistance("LowDist", "roman", "mesh", 5)
	if err != nil {
		t.Fatalf("CreateGroupWithDistance gLow failed: %v", err)
	}
	if _, _, err := store.JoinGroup(peer.DeviceID, gHigh.JoinCode, "member"); err != nil {
		t.Fatalf("join gHigh failed: %v", err)
	}
	if _, _, err := store.JoinGroup(peer.DeviceID, gLow.JoinCode, "member"); err != nil {
		t.Fatalf("join gLow failed: %v", err)
	}

	// Create VPN clients in both groups -> must default to IsGateway=false
	vcHigh, err := store.CreateVPNClient(gHigh.ID, "MikroTik-Office", "l2tp", "mt_office", "StrongPass1!")
	if err != nil {
		t.Fatalf("CreateVPNClient vcHigh failed: %v", err)
	}
	vcLow, err := store.CreateVPNClient(gLow.ID, "MikroTik-Branch", "l2tp", "mt_branch", "StrongPass2!")
	if err != nil {
		t.Fatalf("CreateVPNClient vcLow failed: %v", err)
	}

	devHigh, ok := store.GetDevice(vcHigh.DeviceID)
	if !ok || devHigh.IsGateway || !devHigh.IsVPNBridge {
		t.Fatalf("expected vcHigh device to be bridge and NOT gateway by default, got %+v (ok=%v)", devHigh, ok)
	}

	// Force is_gateway=true in persisted JSON and verify load() resets inbound VPN clients to IsGateway=false
	store.mu.Lock()
	store.devices[vcHigh.DeviceID].IsGateway = true
	if err := store.saveLocked(); err != nil {
		store.mu.Unlock()
		t.Fatalf("saveLocked failed: %v", err)
	}
	store.mu.Unlock()

	reloaded, err := NewLanRelayStore(dir)
	if err != nil {
		t.Fatalf("reload store failed: %v", err)
	}
	reDevHigh, ok := reloaded.GetDevice(vcHigh.DeviceID)
	if !ok || reDevHigh.IsGateway {
		t.Fatalf("expected reloaded inbound VPN client device to have IsGateway=false, got %+v", reDevHigh)
	}

	// BuildDeviceConfig exposes IsGateway=false for inbound VPN clients in Peers
	cfg, ok := reloaded.BuildDeviceConfig(peer.DeviceID, func(id string) bool { return true })
	if !ok {
		t.Fatal("BuildDeviceConfig failed")
	}
	for _, p := range cfg.Peers {
		if p.DeviceID == vcHigh.DeviceID && p.IsGateway {
			t.Fatalf("expected vcHigh inbound VPN client NOT to expose IsGateway=true: %+v", p)
		}
	}

	// Outbound server VPNUplink MUST remain IsGateway=true (including after reload)
	ul, err := reloaded.CreateVPNUplink(gHigh.ID, CreateVPNUplinkReq{
		Name:       "Office-Server-VPN",
		Protocol:   "pptp",
		ServerHost: "203.0.113.40",
		Username:   "upl_user",
		Password:   "upl_pass",
	})
	if err != nil {
		t.Fatalf("CreateVPNUplink failed: %v", err)
	}
	reloaded2, err := NewLanRelayStore(dir)
	if err != nil {
		t.Fatalf("second reload failed: %v", err)
	}
	ulDev, ok := reloaded2.GetDevice(ul.DeviceID)
	if !ok || !ulDev.IsGateway || !ulDev.IsVPNUplink {
		t.Fatalf("expected outbound uplink device to stay IsGateway=true, got %+v", ulDev)
	}
	cfg2, ok := reloaded2.BuildDeviceConfig(peer.DeviceID, func(id string) bool { return true })
	if !ok {
		t.Fatal("BuildDeviceConfig 2 failed")
	}
	foundUlGW := false
	for _, p := range cfg2.Peers {
		if p.DeviceID == ul.DeviceID {
			foundUlGW = p.IsGateway
		}
	}
	if !foundUlGW {
		t.Fatalf("expected outbound uplink to expose IsGateway=true in BuildDeviceConfig: %+v", cfg2.Peers)
	}

	// Add subnet route on gHigh pointing to vcHigh for 192.168.88.0/24
	if _, err := reloaded2.ReplaceRoutes(gHigh.ID, []VrfRoute{
		{ID: "rt1", Kind: "subnet", Target: "192.168.88.0/24", PrimaryDeviceID: vcHigh.DeviceID, Enabled: true},
	}); err != nil {
		t.Fatalf("ReplaceRoutes failed: %v", err)
	}
	onlineAll := func(vip string) bool { return true }

	// Non-gateway inbound VPN clients are NOT picked by FindGatewayVPNClientForPeer
	if chosen, ok := reloaded2.FindGatewayVPNClientForPeer(peer.DeviceID, "192.168.88.10", onlineAll); ok {
		t.Fatalf("expected non-gateway inbound VPN client NOT to be selected, got %+v", chosen)
	}

	// Explicitly marking IsGateway=true in memory still routes cleanly by subnet and distance
	reloaded2.mu.Lock()
	reloaded2.devices[vcHigh.DeviceID].IsGateway = true
	reloaded2.devices[vcLow.DeviceID].IsGateway = true
	reloaded2.mu.Unlock()

	chosen, ok := reloaded2.FindGatewayVPNClientForPeer(peer.DeviceID, "192.168.88.10", onlineAll)
	if !ok || chosen.ID != vcHigh.ID {
		t.Fatalf("expected subnet match vcHigh (%s), got %+v (ok=%v)", vcHigh.ID, chosen, ok)
	}
	chosen, ok = reloaded2.FindGatewayVPNClientForPeer(peer.DeviceID, "8.8.8.8", onlineAll)
	if !ok || chosen.ID != vcLow.ID {
		t.Fatalf("expected distance-ordered fallback vcLow (%s), got %+v (ok=%v)", vcLow.ID, chosen, ok)
	}
	chosen, ok = reloaded2.FindGatewayVPNClientForPeer(peer.DeviceID, "8.8.8.8", func(vip string) bool {
		return vip == vcHigh.VirtualIP
	})
	if !ok || chosen.ID != vcHigh.ID {
		t.Fatalf("expected online fallback vcHigh (%s), got %+v (ok=%v)", vcHigh.ID, chosen, ok)
	}
}

func TestReservedPoolIPsExcluded(t *testing.T) {
	for _, bad := range []string{
		"100.64.0.0",
		"100.64.0.1",
		"100.64.0.2",
		"100.127.250.1",
		"100.127.250.5",
		"100.127.251.1",
		"100.127.251.10",
		"100.127.255.42",
		"100.70.1.0",
		"100.70.1.255",
	} {
		if isValidPoolIP(bad) {
			t.Fatalf("expected reserved IP %s to be rejected", bad)
		}
	}
	for _, good := range []string{
		"100.64.0.3",
		"100.70.1.5",
		"100.127.249.5",
	} {
		if !isValidPoolIP(good) {
			t.Fatalf("expected valid pool IP %s to be accepted", good)
		}
	}
}

func TestWireGuardVPNClientCreateAndSyncConfig(t *testing.T) {
	dir := t.TempDir()
	store, err := NewLanRelayStore(dir)
	if err != nil {
		t.Fatalf("NewLanRelayStore failed: %v", err)
	}
	g, err := store.CreateGroup("WGNet", "roman", "mesh")
	if err != nil {
		t.Fatalf("CreateGroup failed: %v", err)
	}

	vc, err := store.CreateVPNClient(g.ID, "MikroTik-WG", "wireguard", "", "")
	if err != nil {
		t.Fatalf("CreateVPNClient wireguard failed: %v", err)
	}
	if vc.Protocol != "wireguard" {
		t.Fatalf("expected protocol wireguard, got %q", vc.Protocol)
	}
	if len(vc.WGPrivKey) != 44 || len(vc.WGPubKey) != 44 {
		t.Fatalf("expected 44-char base64 WG keys, got priv=%d pub=%d", len(vc.WGPrivKey), len(vc.WGPubKey))
	}
	if vc.Password != "" {
		t.Fatalf("expected empty password for wireguard, got %q", vc.Password)
	}
	dev, ok := store.GetDevice(vc.DeviceID)
	if !ok || dev.IsGateway || !dev.IsVPNBridge {
		t.Fatalf("expected inbound WG client device to be bridge and NOT gateway by default, got %+v", dev)
	}

	// Must NOT appear in PPP chap-secrets
	if chap := store.RenderChapSecretsEntries(); len(chap) != 0 {
		t.Fatalf("wireguard client must not appear in chap-secrets: %+v", chap)
	}

	// Add subnet route pointing to WG client -> must appear in AllowedIPs
	if _, err := store.ReplaceRoutes(g.ID, []VrfRoute{
		{ID: "r1", Kind: "subnet", Target: "192.168.55.0/24", PrimaryDeviceID: vc.DeviceID, Enabled: true},
	}); err != nil {
		t.Fatalf("ReplaceRoutes failed: %v", err)
	}

	peers := store.RenderWireGuardPeers()
	if len(peers) != 1 {
		t.Fatalf("expected 1 WG peer, got %d", len(peers))
	}
	if peers[0].WGPubKey != vc.WGPubKey {
		t.Fatalf("WG pubkey mismatch")
	}
	if len(peers[0].AllowedIPs) != 2 || peers[0].AllowedIPs[0] != vc.VirtualIP+"/32" || peers[0].AllowedIPs[1] != "192.168.55.0/24" {
		t.Fatalf("unexpected WG AllowedIPs: %+v", peers[0].AllowedIPs)
	}

	// Reverse lookup by WG pubkey
	found, ok := store.GetVPNClientByWGPubKey(vc.WGPubKey)
	if !ok || found.ID != vc.ID {
		t.Fatalf("GetVPNClientByWGPubKey failed")
	}

	// Disabling removes from RenderWireGuardPeers
	if _, err := store.ToggleVPNClient(vc.ID, false); err != nil {
		t.Fatalf("ToggleVPNClient failed: %v", err)
	}
	if peers := store.RenderWireGuardPeers(); len(peers) != 0 {
		t.Fatalf("disabled WG client must be excluded from RenderWireGuardPeers: %+v", peers)
	}
}

func TestVPNUplinkCRUDValidationAndWGConfParser(t *testing.T) {
	_, wgPriv, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	_, wgSrvPub, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	sampleConf := "[Interface]\nPrivateKey = " + wgPriv + "\nAddress = 10.77.88.2/32, fd00::2/128\nMTU = 1360\n\n[Peer]\nPublicKey = " + wgSrvPub + "\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n"
	parsed, err := ParseWireGuardConf(sampleConf)
	if err != nil {
		t.Fatalf("ParseWireGuardConf failed: %v", err)
	}
	if parsed.PrivKey != wgPriv || parsed.ServerPub != wgSrvPub || parsed.Address != "10.77.88.2/32" || parsed.MTU != 1360 || parsed.Endpoint != "203.0.113.10:51820" {
		t.Fatalf("unexpected parsed WG conf: %+v", parsed)
	}

	dir := t.TempDir()
	store, err := NewLanRelayStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	adminTok := "adm-secret-uplink-test"
	hub := NewRelayHub(Config{RelayToken: "cli", AdminToken: adminTok, RoomTTLSec: 45, SessionTTLSec: 120}, store)
	uplinkChanged := 0
	hub.SetOnUplinksChanged(func() { uplinkChanged++ })
	mux := http.NewServeMux()
	hub.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	g, err := store.CreateGroup("UplinkNet", "roman", "mesh")
	if err != nil {
		t.Fatal(err)
	}

	// SSRF / internal IP rejection
	if code, _ := doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups/"+g.ID+"/vpn-uplinks?owner=roman", adminTok, []byte(`{"name":"BadLoop","protocol":"pptp","server_host":"127.0.0.1","username":"u","password":"p"}`)); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for loopback host, got %d", code)
	}
	if code, _ := doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups/"+g.ID+"/vpn-uplinks?owner=roman", adminTok, []byte(`{"name":"BadCGNAT","protocol":"l2tp","server_host":"100.64.0.5","username":"u","password":"p"}`)); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 100.64.0.5, got %d", code)
	}
	if code, _ := doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups/"+g.ID+"/vpn-uplinks?owner=roman", adminTok, []byte(`{"name":"BadInj","protocol":"pptp","server_host":"203.0.113.5","username":"u\"bad","password":"p"}`)); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for quote injection, got %d", code)
	}

	// Create valid WireGuard uplink from .conf
	bodyWG, _ := json.Marshal(map[string]interface{}{"name": "ExtWG", "protocol": "wireguard", "wg_config": sampleConf})
	code, raw := doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups/"+g.ID+"/vpn-uplinks?owner=roman", adminTok, bodyWG)
	if code != http.StatusOK {
		t.Fatalf("create WG uplink failed: %d %s", code, string(raw))
	}
	var createResp struct {
		OK        bool          `json:"ok"`
		VPNUplink VPNUplinkView `json:"vpn_uplink"`
	}
	if err := json.Unmarshal(raw, &createResp); err != nil || !createResp.OK {
		t.Fatalf("bad create response: %s", string(raw))
	}
	if strings.Contains(string(raw), wgPriv) {
		t.Fatal("API response must NOT leak raw WireGuard private key!")
	}
	ul := createResp.VPNUplink
	dev, ok := store.GetDevice(ul.DeviceID)
	if !ok || !dev.IsGateway || !dev.IsVPNUplink || !dev.IsVPNBridge {
		t.Fatalf("expected uplink device to be gateway+bridge+uplink, got %+v", dev)
	}

	// Create PPTP + L2TP uplinks
	if c, b := doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups/"+g.ID+"/vpn-uplinks?owner=roman", adminTok, []byte(`{"name":"ExtPPTP","protocol":"pptp","server_host":"203.0.113.20","username":"user1","password":"pass1","require_mppe":true}`)); c != http.StatusOK {
		t.Fatalf("create PPTP uplink failed: %d %s", c, string(b))
	}
	if c, b := doReq(t, http.MethodPost, srv.URL+"/lanrelay/groups/"+g.ID+"/vpn-uplinks?owner=roman", adminTok, []byte(`{"name":"ExtL2TP","protocol":"l2tp","server_host":"203.0.113.30","username":"user2","password":"pass2","ipsec_psk":"MyPsk123"}`)); c != http.StatusOK {
		t.Fatalf("create L2TP uplink failed: %d %s", c, string(b))
	}

	// Wrong owner forbidden
	if c, _ := doReq(t, http.MethodGet, srv.URL+"/lanrelay/groups/"+g.ID+"/vpn-uplinks?owner=other", adminTok, nil); c != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong owner, got %d", c)
	}

	// Toggle off & delete
	if c, _ := doReq(t, http.MethodPost, srv.URL+"/lanrelay/vpn-uplinks/"+ul.ID+"/toggle?owner=roman", adminTok, []byte(`{"enabled":false}`)); c != http.StatusOK {
		t.Fatalf("toggle off failed: %d", c)
	}
	if c, _ := doReq(t, http.MethodDelete, srv.URL+"/lanrelay/vpn-uplinks/"+ul.ID+"?owner=roman", adminTok, nil); c != http.StatusOK {
		t.Fatalf("delete failed: %d", c)
	}
	if uplinkChanged < 5 {
		t.Fatalf("expected onUplinksChanged >= 5, got %d", uplinkChanged)
	}
	if _, exists := store.GetDeviceByVirtualIP(ul.VirtualIP); exists {
		t.Fatal("deleted uplink virtual IP should be freed")
	}
}
