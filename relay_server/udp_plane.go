package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"time"
)

const (
	udpMagic        = "LDR1"
	udpTypeRegister = 0x01
	udpTypeRegResp  = 0x02
	udpTypeRelay    = 0x03
	udpTypePunchReq = 0x04
	udpTypePunchRes = 0x05
)

type UDPPlane struct {
	conn      *net.UDPConn
	store     *LanRelayStore
	hub       *RelayHub
	telemetry *Telemetry
	bridge    *VPNBridge
}

func (u *UDPPlane) SetTelemetry(t *Telemetry) {
	u.telemetry = t
}

func (u *UDPPlane) SetVPNBridge(b *VPNBridge) {
	u.bridge = b
}

func NewUDPPlane(listenAddr string, store *LanRelayStore, hub *RelayHub) (*UDPPlane, error) {
	addr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)
	return &UDPPlane{
		conn:  conn,
		store: store,
		hub:   hub,
	}, nil
}

func (u *UDPPlane) Addr() string {
	return u.conn.LocalAddr().String()
}

func (u *UDPPlane) Close() error {
	return u.conn.Close()
}

func (u *UDPPlane) Serve(ctx context.Context) {
	buf := make([]byte, 65535)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_ = u.conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, remote, err := u.conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			select {
			case <-ctx.Done():
				return
			default:
				log.Printf("udp read error: %v", err)
				continue
			}
		}
		u.HandlePacket(buf[:n], remote)
	}
}

func ipv4BytesToString(b []byte) string {
	return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
}

func (u *UDPPlane) SendBridgePacket(srcID, dstID, srcIP, dstIP string, blob []byte, dstEndpoint string) {
	if u.conn == nil || dstEndpoint == "" {
		return
	}
	sIP := net.ParseIP(srcIP).To4()
	dIP := net.ParseIP(dstIP).To4()
	if sIP == nil || dIP == nil {
		return
	}
	dstAddr, err := net.ResolveUDPAddr("udp", dstEndpoint)
	if err != nil {
		return
	}
	pkt := make([]byte, 13+len(blob))
	copy(pkt[:4], udpMagic)
	pkt[4] = udpTypeRelay
	copy(pkt[5:9], sIP)
	copy(pkt[9:13], dIP)
	copy(pkt[13:], blob)
	if n, err := u.conn.WriteToUDP(pkt, dstAddr); err == nil && u.telemetry != nil {
		u.telemetry.RecordUDPOut(n)
		if srcID != "" {
			u.telemetry.RecordDeviceTraffic(srcID, 0, uint64(n), 1)
		}
		if dstID != "" {
			u.telemetry.RecordDeviceTraffic(dstID, uint64(n), 0, 1)
		}
		u.telemetry.RecordUDPFlow(srcID, dstID, srcIP, dstIP, uint64(n))
	}
}

func (u *UDPPlane) HandlePacket(pkt []byte, remote *net.UDPAddr) {
	if len(pkt) < 5 || string(pkt[:4]) != udpMagic {
		return
	}
	pktType := pkt[4]
	switch pktType {
	case udpTypeRegister:
		// LDR1 + 0x01 + 9-byte ASCII device_id
		if len(pkt) != 14 {
			return
		}
		devID := string(pkt[5:14])
		if !reNineDigits.MatchString(devID) || u.store.IsBlocked(devID) {
			return
		}
		ep := remote.String()
		rec := u.store.UpdateUDPEndpoint(devID, ep)
		resp, err := json.Marshal(map[string]interface{}{
			"ok":         true,
			"endpoint":   ep,
			"virtual_ip": rec.VirtualIP,
		})
		if err != nil {
			return
		}
		out := make([]byte, 5+len(resp))
		copy(out[:4], udpMagic)
		out[4] = udpTypeRegResp
		copy(out[5:], resp)
		_, _ = u.conn.WriteToUDP(out, remote)

	case udpTypeRelay:
		// LDR1 + 0x03 + 4B src_ip + 4B dst_ip + opaque payload
		if len(pkt) < 14 {
			return
		}
		if u.telemetry != nil {
			u.telemetry.RecordUDPIn(len(pkt))
		}
		srcIP := ipv4BytesToString(pkt[5:9])
		dstIP := ipv4BytesToString(pkt[9:13])
		if !u.store.CanCommunicate(srcIP, dstIP) {
			if u.telemetry != nil {
				u.telemetry.RecordUDPDropACL()
			}
			return
		}
		srcDev, hasSrc := u.store.GetDeviceByVirtualIP(srcIP)
		dstDev, ok := u.store.GetDeviceByVirtualIP(dstIP)
		if !ok || dstDev.Blocked {
			return
		}
		if dstDev.IsVPNUplink {
			if u.bridge == nil || !hasSrc || srcDev.PubKey == "" {
				return
			}
			ul, uok := u.store.GetVPNUplinkByDeviceID(dstDev.DeviceID)
			if !uok || !ul.Enabled || ul.PrivKeyB64 == "" {
				return
			}
			plain, err := BridgeDecrypt(ul.PrivKeyB64, srcDev.PubKey, pkt[13:])
			if err != nil {
				return
			}
			if err := u.bridge.WriteToVPNUplink(ul.ID, plain); err == nil && u.telemetry != nil {
				u.telemetry.RecordUDPOut(len(pkt))
				u.telemetry.RecordDeviceTraffic(srcDev.DeviceID, 0, uint64(len(pkt)), 1)
				u.telemetry.RecordDeviceTraffic(dstDev.DeviceID, uint64(len(plain)), 0, 1)
				u.telemetry.RecordUDPFlow(srcDev.DeviceID, dstDev.DeviceID, srcIP, dstIP, uint64(len(pkt)))
			}
			return
		}
		if dstDev.IsVPNBridge {
			if u.bridge == nil || !hasSrc || srcDev.PubKey == "" {
				return
			}
			vc, vok := u.store.GetVPNClientByDeviceID(dstDev.DeviceID)
			if !vok || !vc.Enabled || vc.PrivKeyB64 == "" {
				return
			}
			plain, err := BridgeDecrypt(vc.PrivKeyB64, srcDev.PubKey, pkt[13:])
			if err != nil {
				return
			}
			if err := u.bridge.WriteToVPNClient(&vc, plain); err == nil && u.telemetry != nil {
				u.telemetry.RecordUDPOut(len(pkt))
				u.telemetry.RecordDeviceTraffic(srcDev.DeviceID, 0, uint64(len(pkt)), 1)
				u.telemetry.RecordDeviceTraffic(dstDev.DeviceID, uint64(len(plain)), 0, 1)
				u.telemetry.RecordUDPFlow(srcDev.DeviceID, dstDev.DeviceID, srcIP, dstIP, uint64(len(pkt)))
			}
			return
		}
		if dstDev.UDPEndpoint == "" {
			return
		}
		dstAddr, err := net.ResolveUDPAddr("udp", dstDev.UDPEndpoint)
		if err != nil {
			return
		}
		if n, err := u.conn.WriteToUDP(pkt, dstAddr); err == nil && u.telemetry != nil {
			u.telemetry.RecordUDPOut(n)
			srcID := ""
			if hasSrc {
				srcID = srcDev.DeviceID
				u.telemetry.RecordDeviceTraffic(srcDev.DeviceID, 0, uint64(n), 1)
			}
			u.telemetry.RecordDeviceTraffic(dstDev.DeviceID, uint64(n), 0, 1)
			u.telemetry.RecordUDPFlow(srcID, dstDev.DeviceID, srcIP, dstIP, uint64(n))
		}

	case udpTypePunchReq:
		// LDR1 + 0x04 + 9B src_id + 9B dst_id
		if len(pkt) != 23 {
			return
		}
		srcID := string(pkt[5:14])
		dstID := string(pkt[14:23])
		if !reNineDigits.MatchString(srcID) || !reNineDigits.MatchString(dstID) {
			return
		}
		if !u.store.CanDevicesCommunicate(srcID, dstID) {
			return
		}
		srcDev, okS := u.store.GetDevice(srcID)
		dstDev, okD := u.store.GetDevice(dstID)
		if !okS || !okD || srcDev.UDPEndpoint == "" || dstDev.UDPEndpoint == "" {
			return
		}
		srcAddr, errS := net.ResolveUDPAddr("udp", srcDev.UDPEndpoint)
		dstAddr, errD := net.ResolveUDPAddr("udp", dstDev.UDPEndpoint)
		if errS != nil || errD != nil {
			return
		}
		sendPunch := func(to *net.UDPAddr, peerID, peerIP, peerEP string) {
			body, err := json.Marshal(map[string]interface{}{
				"ok":         true,
				"peer_id":    peerID,
				"virtual_ip": peerIP,
				"endpoint":   peerEP,
			})
			if err != nil {
				return
			}
			out := make([]byte, 5+len(body))
			copy(out[:4], udpMagic)
			out[4] = udpTypePunchRes
			copy(out[5:], body)
			_, _ = u.conn.WriteToUDP(out, to)
		}
		sendPunch(srcAddr, dstDev.DeviceID, dstDev.VirtualIP, dstDev.UDPEndpoint)
		sendPunch(dstAddr, srcDev.DeviceID, srcDev.VirtualIP, srcDev.UDPEndpoint)
	}
}
