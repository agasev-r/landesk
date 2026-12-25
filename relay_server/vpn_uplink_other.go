//go:build !linux
// +build !linux

package main

import (
	"context"
	"errors"
)

func (b *VPNBridge) SyncUplinks() error {
	return nil
}

func (b *VPNBridge) IsUplinkOnline(uid string) bool {
	return false
}

func (b *VPNBridge) GetUplinkStatus(uid string) (bool, string, string) {
	return false, "", ""
}

func (b *VPNBridge) WriteToVPNUplink(uid string, ipPacket []byte) error {
	return errors.New("vpn uplinks unsupported")
}

func (b *VPNBridge) RunUplinkHealthLoop(ctx context.Context) {}

func (b *VPNBridge) closeUplinks() {}
