package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxPushBytes    = 8 * 1024 * 1024
	maxOnlineRooms  = 5000
	relayVersionStr = "3.2"
	relayServiceStr = "HostNet LanDesk Go Relay"
)

var (
	reNineDigits = regexp.MustCompile(`^\d{9}$`)
	reRoomSlug   = regexp.MustCompile(`^[A-Za-z0-9._-]{2,48}$`)
	reCallerSlug = regexp.MustCompile(`^[A-Za-z0-9._:@-]{2,48}$`)
	reSid        = regexp.MustCompile(`^[a-f0-9]{16,64}$`)
	reSpacesDash = regexp.MustCompile(`[\s-]+`)
)

type PendingSession struct {
	SID      string `json:"sid"`
	ClientIP string `json:"client_ip"`
	Caller   string `json:"caller"`
	TS       int64  `json:"ts"`
}

type RoomState struct {
	ID            string
	Hostname      string
	LocalIP       string
	ClientIP      string
	Version       string
	LastHeartbeat time.Time
	Pending       []PendingSession
	Notify        chan struct{}
}

func (r *RoomState) signalLocked() {
	select {
	case r.Notify <- struct{}{}:
	default:
	}
}

type StreamPipe struct {
	Chunks [][]byte
	Notify chan struct{}
}

func newStreamPipe() *StreamPipe {
	return &StreamPipe{Notify: make(chan struct{}, 1)}
}

func (p *StreamPipe) signalLocked() {
	select {
	case p.Notify <- struct{}{}:
	default:
	}
}

type RelaySession struct {
	SID          string
	RoomID       string
	CallerID     string
	ClientIP     string
	CreatedAt    time.Time
	LastActivity time.Time
	BytesC2S     uint64
	BytesS2C     uint64
	Closed       bool
	C2S          *StreamPipe
	S2C          *StreamPipe
	mu           sync.Mutex
}

func (s *RelaySession) closeLocked() {
	if s.Closed {
		return
	}
	s.Closed = true
	s.C2S.Chunks = nil
	s.S2C.Chunks = nil
	s.C2S.signalLocked()
	s.S2C.signalLocked()
}

type RelayHub struct {
	cfg          Config
	store        *LanRelayStore
	telemetry    *Telemetry
	bridge           *VPNBridge
	onVPNChanged     func()
	onUplinksChanged func()

	mu       sync.RWMutex
	rooms    map[string]*RoomState
	sessions map[string]*RelaySession
}

func (h *RelayHub) SetTelemetry(t *Telemetry) {
	h.telemetry = t
}

func (h *RelayHub) SetVPNBridge(b *VPNBridge) {
	h.bridge = b
}

func (h *RelayHub) SetOnVPNChanged(fn func()) {
	h.onVPNChanged = fn
}

func (h *RelayHub) SetOnUplinksChanged(fn func()) {
	h.onUplinksChanged = fn
}

func (h *RelayHub) notifyVPNChanged() {
	if h.onVPNChanged != nil {
		h.onVPNChanged()
	}
}

func (h *RelayHub) notifyUplinksChanged() {
	if h.onUplinksChanged != nil {
		h.onUplinksChanged()
	}
}

func NewRelayHub(cfg Config, store *LanRelayStore) *RelayHub {
	if cfg.RoomTTLSec <= 0 {
		cfg.RoomTTLSec = 45
	}
	if cfg.SessionTTLSec <= 0 {
		cfg.SessionTTLSec = 120
	}
	return &RelayHub{
		cfg:      cfg,
		store:    store,
		rooms:    make(map[string]*RoomState),
		sessions: make(map[string]*RelaySession),
	}
}

func (h *RelayHub) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/health", h.handleHealth)
	mux.HandleFunc("/relay.php", h.withToken(h.handleRelay))
	mux.HandleFunc("/api/relay", h.withToken(h.handleRelay))
	mux.HandleFunc("/admin/block", h.withAdminToken(h.handleAdminBlock))
	mux.HandleFunc("/admin/delete", h.withAdminToken(h.handleAdminDelete))
	mux.HandleFunc("/admin/stats", h.withAdminToken(h.handleAdminStats))
	mux.HandleFunc("/admin/live", h.withAdminToken(h.handleAdminLive))
	mux.HandleFunc("/admin/session/close", h.withAdminToken(h.handleAdminCloseSession))
	mux.HandleFunc("/admin/devices", h.withAdminToken(h.handleAdminDevices))
	mux.HandleFunc("/lanrelay/", h.withToken(h.handleLanRelay))
}

func (h *RelayHub) effectiveAdminToken() string {
	if adm := strings.TrimSpace(h.cfg.AdminToken); adm != "" {
		return adm
	}
	return h.cfg.RelayToken
}

func (h *RelayHub) hasAdminAuth(r *http.Request) bool {
	expected := h.effectiveAdminToken()
	if expected == "" {
		return false
	}
	tok := strings.TrimSpace(r.Header.Get("X-Admin-Token"))
	if tok == "" {
		tok = strings.TrimSpace(r.Header.Get("X-Relay-Token"))
	}
	return tok != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(tok)) == 1
}

func (h *RelayHub) hasClientAuth(r *http.Request) bool {
	if h.hasAdminAuth(r) {
		return true
	}
	tok := strings.TrimSpace(r.Header.Get("X-Relay-Token"))
	return h.cfg.RelayToken != "" && tok != "" && subtle.ConstantTimeCompare([]byte(h.cfg.RelayToken), []byte(tok)) == 1
}

func (h *RelayHub) withToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("X-Accel-Buffering", "no")
		if !h.hasClientAuth(r) {
			writeJSON(w, http.StatusForbidden, map[string]interface{}{
				"ok":    false,
				"error": "Неверный X-Relay-Token.",
			})
			return
		}
		next(w, r)
	}
}

func (h *RelayHub) withAdminToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("X-Accel-Buffering", "no")
		if !h.hasAdminAuth(r) {
			writeJSON(w, http.StatusForbidden, map[string]interface{}{
				"ok":    false,
				"error": "Неверный X-Admin-Token.",
			})
			return
		}
		next(w, r)
	}
}

func (h *RelayHub) handleHealth(w http.ResponseWriter, r *http.Request) {
	h.mu.RLock()
	roomCount := len(h.rooms)
	sessCount := len(h.sessions)
	h.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":       true,
		"service":  relayServiceStr,
		"version":  relayVersionStr,
		"rooms":    roomCount,
		"sessions": sessCount,
	})
}

func (h *RelayHub) IsRoomOnline(roomID string) bool {
	if h.store.IsBlocked(roomID) {
		return false
	}
	ttl := time.Duration(h.cfg.RoomTTLSec) * time.Second
	h.mu.RLock()
	rs, ok := h.rooms[roomID]
	var hb time.Time
	if ok {
		hb = rs.LastHeartbeat
	}
	h.mu.RUnlock()
	if ok && time.Since(hb) <= ttl {
		return true
	}
	// Standalone LanRelay.exe, Android LanRelay.apk, and PPP VPN clients stay online via keys/UDP/PPP route table.
	if dev, dok := h.store.GetDevice(roomID); dok {
		if dev.IsVPNUplink {
			return h.bridge != nil && h.bridge.IsUplinkOnline(dev.VPNUplinkID)
		}
		if dev.IsVPNBridge && h.bridge != nil && h.bridge.IsIPOnlineOnPPP(dev.VirtualIP) {
			return true
		}
		cutoff := time.Now().Unix() - int64(h.cfg.RoomTTLSec)
		if dev.LastSeen >= cutoff || dev.UDPSeenAt >= cutoff {
			return true
		}
	}
	return false
}

func (h *RelayHub) SetBlocked(deviceID string, blocked bool) {
	norm := normalizeRoomID(deviceID)
	if norm == "" {
		return
	}
	h.store.SetBlocked(norm, blocked)
	if !blocked {
		return
	}
	// Immediately drop pending host_poll and close active sessions.
	h.mu.Lock()
	if rs, ok := h.rooms[norm]; ok {
		rs.Pending = nil
		rs.signalLocked()
		delete(h.rooms, norm)
	}
	var toClose []*RelaySession
	for sid, sess := range h.sessions {
		if sess.RoomID == norm || sess.CallerID == norm {
			toClose = append(toClose, sess)
			delete(h.sessions, sid)
		}
	}
	h.mu.Unlock()
	for _, sess := range toClose {
		sess.mu.Lock()
		sess.closeLocked()
		sess.mu.Unlock()
	}
}

func (h *RelayHub) RunGC(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.gcOnce()
		}
	}
}

func (h *RelayHub) gcOnce() {
	now := time.Now()
	roomMaxAge := time.Duration(h.cfg.RoomTTLSec*4) * time.Second
	if roomMaxAge < 5*time.Minute {
		roomMaxAge = 5 * time.Minute
	}
	sessMaxAge := time.Duration(h.cfg.SessionTTLSec) * time.Second

	h.mu.Lock()
	for id, rs := range h.rooms {
		if now.Sub(rs.LastHeartbeat) > roomMaxAge {
			rs.signalLocked()
			delete(h.rooms, id)
		}
	}
	var expired []*RelaySession
	for sid, sess := range h.sessions {
		sess.mu.Lock()
		idle := now.Sub(sess.LastActivity) > sessMaxAge
		sess.mu.Unlock()
		if idle {
			expired = append(expired, sess)
			delete(h.sessions, sid)
		}
	}
	h.mu.Unlock()

	for _, sess := range expired {
		sess.mu.Lock()
		sess.closeLocked()
		sess.mu.Unlock()
	}
}

func (h *RelayHub) handleRelay(w http.ResponseWriter, r *http.Request) {
	action := r.URL.Query().Get("action")
	switch action {
	case "ping":
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":      true,
			"service": relayServiceStr,
			"version": relayVersionStr,
		})
	case "check_online":
		h.handleCheckOnline(w, r)
	case "host_poll":
		h.handleHostPoll(w, r)
	case "host_offline":
		h.handleHostOffline(w, r)
	case "client_connect":
		h.handleClientConnect(w, r)
	case "push":
		h.handlePush(w, r)
	case "pull":
		h.handlePull(w, r)
	case "close":
		h.handleClose(w, r)
	default:
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"ok":    false,
			"error": "Неизвестное действие.",
		})
	}
}

func (h *RelayHub) handleCheckOnline(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("rooms")
	out := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		id := normalizeRoomID(part)
		if id == "" || !validateRoom(id) {
			continue
		}
		out[id] = h.IsRoomOnline(id)
		if len(out) >= maxOnlineRooms {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":     true,
		"online": out,
	})
}

func (h *RelayHub) handleHostPoll(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	room := normalizeRoomID(q.Get("room"))
	if !validateRoom(room) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"ok":    false,
			"error": "Некоректний ID пристрою (потрібно 9 цифр).",
		})
		return
	}
	if h.store.IsBlocked(room) {
		writeJSON(w, http.StatusForbidden, map[string]interface{}{
			"ok":    false,
			"error": "Заблоковано адміністратором",
		})
		return
	}

	waitSec := clampFloat(parseFloatOr(q.Get("wait"), 20.0), 0.0, 30.0)
	hostname := strings.TrimSpace(q.Get("hostname"))
	localIP := strings.TrimSpace(q.Get("local_ip"))
	ver := strings.TrimSpace(q.Get("ver"))
	clientIP := clientIPFromRequest(r)

	dev, _ := h.store.UpsertDevice(room, hostname, localIP, clientIP, ver)

	h.mu.Lock()
	rs, ok := h.rooms[room]
	if !ok {
		rs = &RoomState{
			ID:     room,
			Notify: make(chan struct{}, 1),
		}
		h.rooms[room] = rs
	}
	if hostname != "" {
		rs.Hostname = hostname
	}
	if localIP != "" {
		rs.LocalIP = localIP
	}
	if clientIP != "" {
		rs.ClientIP = clientIP
	}
	if ver != "" {
		rs.Version = ver
	}
	rs.LastHeartbeat = time.Now()
	if len(rs.Pending) > 0 {
		sessions := rs.Pending
		rs.Pending = nil
		h.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":         true,
			"sessions":   sessions,
			"virtual_ip": dev.VirtualIP,
		})
		return
	}
	notifyCh := rs.Notify
	h.mu.Unlock()

	if waitSec > 0 {
		timer := time.NewTimer(time.Duration(waitSec * float64(time.Second)))
		defer timer.Stop()
		select {
		case <-notifyCh:
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
	}

	if h.store.IsBlocked(room) {
		writeJSON(w, http.StatusForbidden, map[string]interface{}{
			"ok":    false,
			"error": "Заблоковано адміністратором",
		})
		return
	}

	var sessions []PendingSession
	h.mu.Lock()
	if cur, ok := h.rooms[room]; ok {
		cur.LastHeartbeat = time.Now()
		if len(cur.Pending) > 0 {
			sessions = cur.Pending
			cur.Pending = nil
		}
	}
	h.mu.Unlock()

	if sessions == nil {
		sessions = []PendingSession{}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":         true,
		"sessions":   sessions,
		"virtual_ip": dev.VirtualIP,
	})
}

func (h *RelayHub) handleHostOffline(w http.ResponseWriter, r *http.Request) {
	room := normalizeRoomID(r.URL.Query().Get("room"))
	if !validateRoom(room) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"ok":    false,
			"error": "Некоректний ID.",
		})
		return
	}
	h.mu.Lock()
	if rs, ok := h.rooms[room]; ok {
		rs.signalLocked()
		delete(h.rooms, room)
	}
	h.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func (h *RelayHub) handleClientConnect(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	room := normalizeRoomID(q.Get("room"))
	caller := normalizeRoomID(q.Get("caller"))
	if !validateRoom(room) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"ok":    false,
			"error": "Некоректний ID пристрою.",
		})
		return
	}
	if caller != "" && !reCallerSlug.MatchString(caller) {
		caller = ""
	}
	if h.store.IsBlocked(room) {
		writeJSON(w, http.StatusForbidden, map[string]interface{}{
			"ok":    false,
			"error": "Цільовий ПК заблоковано адміністратором.",
		})
		return
	}
	if caller != "" && h.store.IsBlocked(caller) {
		writeJSON(w, http.StatusForbidden, map[string]interface{}{
			"ok":    false,
			"error": "Ваш ПК заблоковано адміністратором.",
		})
		return
	}
	if !h.IsRoomOnline(room) {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{
			"ok":    false,
			"error": "ПК з ID " + formatDeviceID(room) + " зараз не в мережі.",
		})
		return
	}

	sid, err := randomHex(16)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
			"ok":    false,
			"error": "Не вдалося створити сесію.",
		})
		return
	}
	clientIP := clientIPFromRequest(r)
	if clientIP == "" {
		clientIP = "relay"
	}
	now := time.Now()
	sess := &RelaySession{
		SID:          sid,
		RoomID:       room,
		CallerID:     caller,
		ClientIP:     clientIP,
		CreatedAt:    now,
		LastActivity: now,
		C2S:          newStreamPipe(),
		S2C:          newStreamPipe(),
	}

	h.mu.Lock()
	rs, ok := h.rooms[room]
	if !ok || time.Since(rs.LastHeartbeat) > time.Duration(h.cfg.RoomTTLSec)*time.Second {
		h.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]interface{}{
			"ok":    false,
			"error": "ПК з ID " + formatDeviceID(room) + " зараз не в мережі.",
		})
		return
	}
	h.sessions[sid] = sess
	rs.Pending = append(rs.Pending, PendingSession{
		SID:      sid,
		ClientIP: clientIP,
		Caller:   caller,
		TS:       now.Unix(),
	})
	rs.signalLocked()
	h.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":  true,
		"sid": sid,
	})
}

func (h *RelayHub) isSessionBlocked(sess *RelaySession) bool {
	if h.store.IsBlocked(sess.RoomID) {
		return true
	}
	if sess.CallerID != "" && h.store.IsBlocked(sess.CallerID) {
		return true
	}
	return false
}

func (h *RelayHub) handlePush(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sid := q.Get("sid")
	dir := q.Get("dir")
	if !reSid.MatchString(sid) || (dir != "c2s" && dir != "s2c") {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"ok":    false,
			"error": "Некорректные параметры push.",
		})
		return
	}

	h.mu.RLock()
	sess, ok := h.sessions[sid]
	h.mu.RUnlock()
	if !ok {
		w.WriteHeader(http.StatusGone)
		return
	}

	if h.isSessionBlocked(sess) {
		sess.mu.Lock()
		sess.closeLocked()
		sess.mu.Unlock()
		w.WriteHeader(http.StatusGone)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxPushBytes+1))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
			"ok":    false,
			"error": "Ошибка чтения данных.",
		})
		return
	}
	if len(body) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if len(body) > maxPushBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]interface{}{
			"ok":    false,
			"error": "Превышен лимит пакета.",
		})
		return
	}

	sess.mu.Lock()
	if sess.Closed {
		sess.mu.Unlock()
		w.WriteHeader(http.StatusGone)
		return
	}
	pipe := sess.C2S
	if dir == "s2c" {
		pipe = sess.S2C
		sess.BytesS2C += uint64(len(body))
	} else {
		sess.BytesC2S += uint64(len(body))
	}
	pipe.Chunks = append(pipe.Chunks, body)
	pipe.signalLocked()
	sess.LastActivity = time.Now()
	roomID := sess.RoomID
	sess.mu.Unlock()

	if h.telemetry != nil {
		h.telemetry.RecordHTTPIn(len(body), roomID)
	}
	w.WriteHeader(http.StatusOK)
}

func (h *RelayHub) handlePull(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sid := q.Get("sid")
	dir := q.Get("dir")
	if !reSid.MatchString(sid) || (dir != "c2s" && dir != "s2c") {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"ok":    false,
			"error": "Некорректные параметры pull.",
		})
		return
	}

	h.mu.RLock()
	sess, ok := h.sessions[sid]
	h.mu.RUnlock()
	if !ok {
		w.WriteHeader(http.StatusGone)
		return
	}

	waitSec := clampFloat(parseFloatOr(q.Get("wait"), 2.0), 0.0, 4.0)
	deadline := time.Now().Add(time.Duration(waitSec * float64(time.Second)))

	for {
		if h.isSessionBlocked(sess) {
			sess.mu.Lock()
			sess.closeLocked()
			sess.mu.Unlock()
			w.WriteHeader(http.StatusGone)
			return
		}

		sess.mu.Lock()
		if sess.Closed {
			sess.mu.Unlock()
			w.WriteHeader(http.StatusGone)
			return
		}
		pipe := sess.C2S
		if dir == "s2c" {
			pipe = sess.S2C
		}
		if len(pipe.Chunks) > 0 {
			chunks := pipe.Chunks
			pipe.Chunks = nil
			sess.LastActivity = time.Now()
			roomID := sess.RoomID
			sess.mu.Unlock()

			total := 0
			for _, c := range chunks {
				total += len(c)
			}
			payload := make([]byte, 0, total)
			for _, c := range chunks {
				payload = append(payload, c...)
			}
			if h.telemetry != nil {
				h.telemetry.RecordHTTPOut(len(payload), roomID)
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
			return
		}
		notifyCh := pipe.Notify
		sess.mu.Unlock()

		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		timer := time.NewTimer(rem)
		select {
		case <-notifyCh:
			timer.Stop()
		case <-timer.C:
		case <-r.Context().Done():
			timer.Stop()
			return
		}
	}

	sess.mu.Lock()
	sess.LastActivity = time.Now()
	sess.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (h *RelayHub) handleClose(w http.ResponseWriter, r *http.Request) {
	sid := r.URL.Query().Get("sid")
	if !reSid.MatchString(sid) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"ok":    false,
			"error": "Некорректный sid.",
		})
		return
	}
	h.mu.Lock()
	sess, ok := h.sessions[sid]
	h.mu.Unlock()
	if ok {
		sess.mu.Lock()
		sess.closeLocked()
		sess.LastActivity = time.Now()
		sess.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func (h *RelayHub) handleAdminBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "Method not allowed"})
		return
	}
	var req struct {
		DeviceID string `json:"device_id"`
		Blocked  bool   `json:"blocked"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
		return
	}
	id := normalizeRoomID(req.DeviceID)
	if !validateRoom(id) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid device_id"})
		return
	}
	h.SetBlocked(id, req.Blocked)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":        true,
		"device_id": id,
		"blocked":   req.Blocked,
	})
}

func (h *RelayHub) DeleteDevice(deviceID string) bool {
	norm := normalizeRoomID(deviceID)
	if norm == "" {
		return false
	}
	h.mu.Lock()
	if rs, ok := h.rooms[norm]; ok {
		rs.Pending = nil
		rs.signalLocked()
		delete(h.rooms, norm)
	}
	var toClose []*RelaySession
	for sid, sess := range h.sessions {
		if sess.RoomID == norm || sess.CallerID == norm {
			toClose = append(toClose, sess)
			delete(h.sessions, sid)
		}
	}
	h.mu.Unlock()
	for _, sess := range toClose {
		sess.mu.Lock()
		sess.closeLocked()
		sess.mu.Unlock()
	}
	return h.store.DeleteDevice(norm)
}

func (h *RelayHub) handleAdminDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "Method not allowed"})
		return
	}
	var req struct {
		DeviceID  string   `json:"device_id"`
		DeviceIDs []string `json:"device_ids"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
		return
	}
	ids := append([]string(nil), req.DeviceIDs...)
	if strings.TrimSpace(req.DeviceID) != "" {
		ids = append(ids, req.DeviceID)
	}
	deleted := 0
	for _, raw := range ids {
		id := normalizeRoomID(raw)
		if !validateRoom(id) {
			continue
		}
		if h.DeleteDevice(id) {
			deleted++
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":      true,
		"deleted": deleted,
	})
}

func (h *RelayHub) handleAdminStats(w http.ResponseWriter, r *http.Request) {
	seenOnline := make(map[string]bool)
	h.mu.RLock()
	rooms := len(h.rooms)
	roomIDs := make([]string, 0, len(h.rooms))
	for id := range h.rooms {
		roomIDs = append(roomIDs, id)
	}
	sessions := len(h.sessions)
	h.mu.RUnlock()

	for _, id := range roomIDs {
		if h.IsRoomOnline(id) {
			seenOnline[id] = true
		}
	}
	for _, d := range h.store.ListDevices() {
		if h.IsRoomOnline(d.DeviceID) {
			seenOnline[d.DeviceID] = true
		}
	}
	online := len(seenOnline)

	devCount, grpCount, blkCount := h.store.Counts()
	resp := map[string]interface{}{
		"ok":                true,
		"service":           relayServiceStr,
		"version":           relayVersionStr,
		"rooms_cached":      rooms,
		"online_devices":    online,
		"active_sessions":   sessions,
		"total_devices":     devCount,
		"groups":            grpCount,
		"blocked":           blkCount,
		"vpn_clients_count": h.store.VPNClientCount(),
		"vpn_bridge_active": h.bridge != nil && h.bridge.IsActive(),
	}
	if h.telemetry != nil {
		sysSnap, trafSnap, topDevs := h.telemetry.SnapshotWithOnline(h.store, h.IsRoomOnline)
		resp["system"] = sysSnap
		resp["traffic"] = trafSnap
		resp["top_devices"] = topDevs
	}
	writeJSON(w, http.StatusOK, resp)
}

type liveSessionView struct {
	SID        string `json:"sid"`
	RoomID     string `json:"room_id"`
	RoomHost   string `json:"room_host,omitempty"`
	CallerID   string `json:"caller_id,omitempty"`
	CallerHost string `json:"caller_host,omitempty"`
	ClientIP   string `json:"client_ip,omitempty"`
	AgeSec     int64  `json:"age_sec"`
	IdleSec    int64  `json:"idle_sec"`
	BytesC2S   uint64 `json:"bytes_c2s"`
	BytesS2C   uint64 `json:"bytes_s2c"`
	QueueC2S   int    `json:"queue_c2s"`
	QueueS2C   int    `json:"queue_s2c"`
}

type liveRouteView struct {
	GroupID       string `json:"group_id"`
	GroupName     string `json:"group_name"`
	GroupDistance int    `json:"group_distance"`
	RouteID       string `json:"route_id"`
	Kind          string `json:"kind"`
	Target        string `json:"target"`
	PrimaryID     string `json:"primary_id"`
	PrimaryHost   string `json:"primary_host,omitempty"`
	PrimaryIP     string `json:"primary_ip,omitempty"`
	PrimaryOnline bool   `json:"primary_online"`
	BackupID      string `json:"backup_id,omitempty"`
	BackupHost    string `json:"backup_host,omitempty"`
	BackupIP      string `json:"backup_ip,omitempty"`
	BackupOnline  bool   `json:"backup_online"`
	ActiveHop     string `json:"active_hop,omitempty"`
	Status        string `json:"status"` // "primary" | "failover" | "offline" | "disabled"
	Enabled       bool   `json:"enabled"`
}

func (h *RelayHub) handleAdminLive(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	nowUnix := now.Unix()
	devs := h.store.ListDevices()
	seenOnline := make(map[string]bool)
	activeUDPPeers := 0
	udpCutoff := nowUnix - int64(h.cfg.RoomTTLSec)
	for _, d := range devs {
		if h.IsRoomOnline(d.DeviceID) {
			seenOnline[d.DeviceID] = true
		}
		if !d.Blocked && d.UDPSeenAt >= udpCutoff && d.UDPEndpoint != "" {
			activeUDPPeers++
		}
	}

	h.mu.RLock()
	roomsCached := len(h.rooms)
	sessList := make([]*RelaySession, 0, len(h.sessions))
	for id := range h.rooms {
		if h.IsRoomOnline(id) {
			seenOnline[id] = true
		}
	}
	for _, s := range h.sessions {
		sessList = append(sessList, s)
	}
	h.mu.RUnlock()

	sessions := make([]liveSessionView, 0, len(sessList))
	for _, s := range sessList {
		s.mu.Lock()
		closed := s.Closed
		age := int64(now.Sub(s.CreatedAt).Seconds())
		idle := int64(now.Sub(s.LastActivity).Seconds())
		if age < 0 {
			age = 0
		}
		if idle < 0 {
			idle = 0
		}
		lv := liveSessionView{
			SID:      s.SID,
			RoomID:   s.RoomID,
			CallerID: s.CallerID,
			ClientIP: s.ClientIP,
			AgeSec:   age,
			IdleSec:  idle,
			BytesC2S: s.BytesC2S,
			BytesS2C: s.BytesS2C,
			QueueC2S: len(s.C2S.Chunks),
			QueueS2C: len(s.S2C.Chunks),
		}
		s.mu.Unlock()
		if closed {
			continue
		}
		if d, ok := h.store.GetDevice(lv.RoomID); ok {
			lv.RoomHost = d.Hostname
		}
		if lv.CallerID != "" {
			if d, ok := h.store.GetDevice(lv.CallerID); ok {
				lv.CallerHost = d.Hostname
			}
		}
		sessions = append(sessions, lv)
	}
	sort.Slice(sessions, func(i, j int) bool {
		return sessions[i].IdleSec < sessions[j].IdleSec
	})

	// Flatten VRF routes with effective live health status
	groups := h.store.ListGroups("")
	routes := make([]liveRouteView, 0)
	for _, g := range groups {
		gd := normalizeDistance(g.Distance)
		for _, rt := range g.Routes {
			rv := liveRouteView{
				GroupID:       g.ID,
				GroupName:     g.Name,
				GroupDistance: gd,
				RouteID:       rt.ID,
				Kind:          rt.Kind,
				Target:        rt.Target,
				PrimaryID:     rt.PrimaryDeviceID,
				BackupID:      rt.BackupDeviceID,
				Enabled:       rt.Enabled,
			}
			if rt.PrimaryDeviceID != "" {
				if pd, ok := h.store.GetDevice(rt.PrimaryDeviceID); ok {
					rv.PrimaryHost = pd.Hostname
					rv.PrimaryIP = pd.VirtualIP
					rv.PrimaryOnline = !pd.Blocked && h.IsRoomOnline(pd.DeviceID)
				}
			}
			if rt.BackupDeviceID != "" {
				if bd, ok := h.store.GetDevice(rt.BackupDeviceID); ok {
					rv.BackupHost = bd.Hostname
					rv.BackupIP = bd.VirtualIP
					rv.BackupOnline = !bd.Blocked && h.IsRoomOnline(bd.DeviceID)
				}
			}
			if !rt.Enabled {
				rv.Status = "disabled"
			} else if rv.PrimaryOnline && rv.PrimaryIP != "" {
				rv.Status = "primary"
				rv.ActiveHop = rv.PrimaryIP
			} else if rv.BackupOnline && rv.BackupIP != "" {
				rv.Status = "failover"
				rv.ActiveHop = rv.BackupIP
			} else {
				rv.Status = "offline"
			}
			routes = append(routes, rv)
		}
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].GroupDistance != routes[j].GroupDistance {
			return routes[i].GroupDistance < routes[j].GroupDistance
		}
		if routes[i].GroupName != routes[j].GroupName {
			return routes[i].GroupName < routes[j].GroupName
		}
		return routes[i].RouteID < routes[j].RouteID
	})

	devCount, grpCount, blkCount := h.store.Counts()
	var sysSnap SystemSnapshot
	var trafSnap TrafficSnapshot
	topDevs := []DeviceTrafficSnapshot{}
	udpFlows := []UDPFlowSnapshot{}
	if h.telemetry != nil {
		sysSnap, trafSnap, topDevs = h.telemetry.SnapshotWithOnline(h.store, h.IsRoomOnline)
		udpFlows = h.telemetry.SnapshotUDPFlows(h.store)
	}

	listenHTTP := h.cfg.ListenHTTP
	if listenHTTP == "" {
		listenHTTP = "127.0.0.1:8080"
	}
	listenUDP := h.cfg.ListenUDP
	if listenUDP == "" {
		listenUDP = ":5981"
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok": true,
		"server": map[string]interface{}{
			"service":           relayServiceStr,
			"version":           relayVersionStr,
			"listen_http":       listenHTTP,
			"listen_udp":        listenUDP,
			"timestamp":         nowUnix,
			"uptime_sec":        sysSnap.UptimeSec,
			"vpn_bridge_active": h.bridge != nil && h.bridge.IsActive(),
		},
		"counts": map[string]interface{}{
			"online_devices":    len(seenOnline),
			"rooms_cached":      roomsCached,
			"active_sessions":   len(sessions),
			"total_devices":     devCount,
			"groups":            grpCount,
			"blocked":           blkCount,
			"active_udp_peers":  activeUDPPeers,
			"active_routes":     len(routes),
			"vpn_clients_count": h.store.VPNClientCount(),
		},
		"system":  sysSnap,
		"traffic": trafSnap,
		"ports": []map[string]interface{}{
			{
				"proto":        "UDP",
				"port":         listenUDP,
				"role":         "LanRelay VPN (LDR1 E2E)",
				"rx_bps":       trafSnap.UDPRxBps,
				"tx_bps":       trafSnap.UDPTxBps,
				"bytes_in":     trafSnap.UDPBytesIn,
				"bytes_out":    trafSnap.UDPBytesOut,
				"packets_in":   trafSnap.UDPPacketsIn,
				"packets_out":  trafSnap.UDPPacketsOut,
				"pps_in":       trafSnap.UDPPpsIn,
				"pps_out":      trafSnap.UDPPpsOut,
				"dropped_acl":  trafSnap.UDPDroppedACL,
				"active_peers": activeUDPPeers,
				"active_flows": len(udpFlows),
			},
			{
				"proto":           "HTTPS/HTTP",
				"port":            listenHTTP,
				"role":            "Remote Desktop Relay & API",
				"rx_bps":          trafSnap.HTTPRxBps,
				"tx_bps":          trafSnap.HTTPTxBps,
				"bytes_in":        trafSnap.HTTPBytesIn,
				"bytes_out":       trafSnap.HTTPBytesOut,
				"active_sessions": len(sessions),
				"online_devices":  len(seenOnline),
			},
		},
		"sessions":    sessions,
		"udp_flows":   udpFlows,
		"routes":      routes,
		"top_devices": topDevs,
	})
}

func (h *RelayHub) handleAdminCloseSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "Method not allowed"})
		return
	}
	var req struct {
		SID string `json:"sid"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON"})
		return
	}
	sid := strings.TrimSpace(req.SID)
	if !reSid.MatchString(sid) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid sid"})
		return
	}
	h.mu.Lock()
	sess, ok := h.sessions[sid]
	if ok {
		delete(h.sessions, sid)
	}
	h.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": "Session not found"})
		return
	}
	sess.mu.Lock()
	sess.closeLocked()
	sess.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "sid": sid})
}

func (h *RelayHub) handleAdminDevices(w http.ResponseWriter, r *http.Request) {
	devs := h.store.ListDevices()
	type DeviceView struct {
		DeviceRecord
		Online bool `json:"online"`
	}
	out := make([]DeviceView, 0, len(devs))
	for _, d := range devs {
		out = append(out, DeviceView{
			DeviceRecord: d,
			Online:       h.IsRoomOnline(d.DeviceID),
		})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":      true,
		"devices": out,
	})
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func normalizeRoomID(raw string) string {
	clean := strings.TrimSpace(raw)
	compact := reSpacesDash.ReplaceAllString(clean, "")
	if reNineDigits.MatchString(compact) {
		return compact
	}
	return clean
}

func validateRoom(room string) bool {
	return reNineDigits.MatchString(room) || reRoomSlug.MatchString(room)
}

func formatDeviceID(id string) string {
	if len(id) == 9 && reNineDigits.MatchString(id) {
		return id[0:3] + " " + id[3:6] + " " + id[6:9]
	}
	return id
}

func clientIPFromRequest(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		if p := strings.TrimSpace(parts[0]); p != "" {
			return p
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func parseFloatOr(s string, def float64) float64 {
	if s == "" {
		return def
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return def
	}
	return v
}

func clampFloat(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
