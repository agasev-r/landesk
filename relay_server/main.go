package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

type Config struct {
	ListenHTTP       string
	ListenUDP        string
	RelayToken       string
	AdminToken       string
	DataDir          string
	RoomTTLSec       int
	SessionTTLSec    int
	VPNBridgeEnabled bool
	ChapSecretsPath  string
	L2TPPSK          string
	VPNHost          string
	WGEnabled        bool
	WGPort           int
	WGKeyFile        string
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envIntOr(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func loadConfig() Config {
	vpnFlag := os.Getenv("LANDESK_VPN_BRIDGE")
	wgFlag := os.Getenv("LANDESK_WG_ENABLED")
	return Config{
		ListenHTTP:       envOr("LANDESK_LISTEN_HTTP", "127.0.0.1:8080"),
		ListenUDP:        envOr("LANDESK_LISTEN_UDP", ":5981"),
		RelayToken:       os.Getenv("LANDESK_RELAY_TOKEN"),
		AdminToken:       os.Getenv("LANDESK_ADMIN_TOKEN"),
		DataDir:          envOr("LANDESK_DATA_DIR", "/var/lib/landesk-relay"),
		RoomTTLSec:       envIntOr("LANDESK_ROOM_TTL_SEC", 45),
		SessionTTLSec:    envIntOr("LANDESK_SESSION_TTL_SEC", 120),
		VPNBridgeEnabled: vpnFlag == "1" || vpnFlag == "true" || vpnFlag == "yes",
		ChapSecretsPath:  envOr("LANDESK_CHAP_SECRETS", "/etc/ppp/chap-secrets"),
		L2TPPSK:          os.Getenv("LANDESK_L2TP_PSK"),
		VPNHost:          envOr("LANDESK_VPN_HOST", "relay.hostnet.space"),
		WGEnabled:        wgFlag == "1" || wgFlag == "true" || wgFlag == "yes",
		WGPort:           envIntOr("LANDESK_WG_PORT", 51820),
		WGKeyFile:        envOr("LANDESK_WG_KEY_FILE", "/etc/landesk-relay/wg_server.key"),
	}
}

func main() {
	cfg := loadConfig()
	if cfg.RelayToken == "" {
		log.Fatal("LANDESK_RELAY_TOKEN must be set")
	}
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		log.Fatalf("failed to create data dir %s: %v", cfg.DataDir, err)
	}

	store, err := NewLanRelayStore(cfg.DataDir)
	if err != nil {
		log.Fatalf("failed to init lanrelay store: %v", err)
	}
	hub := NewRelayHub(cfg, store)
	telemetry := NewTelemetry()
	hub.SetTelemetry(telemetry)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go telemetry.RunSampler(ctx)
	go hub.RunGC(ctx)
	go store.RunSaver(ctx, 5*time.Second)

	udpPlane, err := NewUDPPlane(cfg.ListenUDP, store, hub)
	if err != nil {
		log.Fatalf("failed to start UDP plane on %s: %v", cfg.ListenUDP, err)
	}
	udpPlane.SetTelemetry(telemetry)
	go udpPlane.Serve(ctx)
	defer udpPlane.Close()

	if cfg.VPNBridgeEnabled {
		bridge, err := NewVPNBridge(store, udpPlane, cfg.ChapSecretsPath, cfg.WGEnabled, cfg.WGPort, cfg.WGKeyFile)
		if err != nil {
			log.Printf("vpn-bridge disabled due to init error: %v", err)
		} else {
			hub.SetVPNBridge(bridge)
			udpPlane.SetVPNBridge(bridge)
			hub.SetOnVPNChanged(func() {
				if err := bridge.SyncChapSecrets(); err != nil {
					log.Printf("vpn-bridge chap-secrets sync error: %v", err)
				}
				if err := bridge.SyncWireGuard(); err != nil {
					log.Printf("vpn-bridge wireguard sync error: %v", err)
				}
			})
			hub.SetOnUplinksChanged(func() {
				if err := bridge.SyncUplinks(); err != nil {
					log.Printf("vpn-bridge uplink sync error: %v", err)
				}
			})
			go bridge.Serve(ctx)
			defer bridge.Close()
		}
	}

	mux := http.NewServeMux()
	hub.RegisterRoutes(mux)

	srv := &http.Server{
		Addr:              cfg.ListenHTTP,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Printf("landesk-relay v3.2 listening HTTP=%s UDP=%s data=%s vpn_bridge=%v", cfg.ListenHTTP, cfg.ListenUDP, cfg.DataDir, cfg.VPNBridgeEnabled)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	<-sigCh
	log.Println("shutting down landesk-relay...")
	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = srv.Shutdown(shutdownCtx)
	_ = store.SaveNow()
}
