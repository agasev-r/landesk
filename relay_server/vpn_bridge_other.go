//go:build !linux
// +build !linux

package main

import (
	"context"
	"errors"
)

type VPNBridge struct{}

func NewVPNBridge(store *LanRelayStore, udpPlane *UDPPlane, chapSecretsPath string, wgEnabled bool, wgPort int, wgKeyFile string) (*VPNBridge, error) {
	return nil, errors.New("vpn bridge is only supported on Linux")
}

func (b *VPNBridge) IsActive() bool {
	return false
}

func (b *VPNBridge) WGPublicKey() string {
	return ""
}

func (b *VPNBridge) SyncWireGuard() error {
	return nil
}

func (b *VPNBridge) Close() error {
	return nil
}

func (b *VPNBridge) IsIPOnlineOnPPP(virtualIP string) bool {
	return false
}

func (b *VPNBridge) WriteToTUN(ipPacket []byte) error {
	return errors.New("vpn bridge unsupported")
}

func (b *VPNBridge) WriteToVPNClient(vc *VPNClient, ipPacket []byte) error {
	return errors.New("vpn bridge unsupported")
}

func (b *VPNBridge) DisconnectVPNClient(virtualIP string) {}

func (b *VPNBridge) Serve(ctx context.Context) {}

func (b *VPNBridge) SyncChapSecrets() error {
	return nil
}
