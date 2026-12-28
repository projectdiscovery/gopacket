// Copyright 2026 The GoPacket Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.

package layers

import (
	"encoding/hex"
	"fmt"
	"net"
	"testing"

	"github.com/projectdiscovery/gopacket"
)

// naabuPacket describes one packet shaped like the SYN/ACK and UDP probes
// projectdiscovery/naabu builds in pkg/scan/scan_raw.go.
type naabuPacket struct {
	name   string
	layers func() (net4 *IPv4, ls []gopacket.SerializableLayer)
}

func naabuTCPLayer(syn bool) *TCP {
	return &TCP{
		SrcPort: 40000,
		DstPort: 443,
		Window:  1024,
		Seq:     0xdeadbeef,
		SYN:     syn,
		ACK:     !syn,
		Options: []TCPOption{{
			OptionType:   TCPOptionKindMSS,
			OptionLength: 4,
			OptionData:   []byte{0x05, 0xB4},
		}},
	}
}

// naabuIPv4 uses net.ParseIP like naabu does, so the addresses are the
// 16-byte IPv4-in-IPv6 form.
func naabuIPv4(proto IPProtocol) *IPv4 {
	return &IPv4{
		SrcIP:    net.ParseIP("192.168.1.10"),
		DstIP:    net.ParseIP("10.0.0.7"),
		Version:  4,
		TTL:      255,
		Protocol: proto,
	}
}

func naabuIPv6(proto IPProtocol) *IPv6 {
	return &IPv6{
		SrcIP:      net.ParseIP("2001:db8::1"),
		DstIP:      net.ParseIP("2001:db8::2"),
		Version:    6,
		HopLimit:   255,
		NextHeader: proto,
	}
}

func naabuPackets() []naabuPacket {
	var pkts []naabuPacket
	for _, syn := range []bool{true, false} {
		flag := "ack"
		if syn {
			flag = "syn"
		}
		pkts = append(pkts,
			naabuPacket{"tcp4-raw-" + flag, func() (*IPv4, []gopacket.SerializableLayer) {
				ip4 := naabuIPv4(IPProtocolTCP)
				tcp := naabuTCPLayer(syn)
				_ = tcp.SetNetworkLayerForChecksum(ip4)
				return ip4, []gopacket.SerializableLayer{tcp}
			}},
			naabuPacket{"tcp4-eth-" + flag, func() (*IPv4, []gopacket.SerializableLayer) {
				eth := &Ethernet{
					SrcMAC:       net.HardwareAddr{1, 2, 3, 4, 5, 6},
					DstMAC:       net.HardwareAddr{6, 5, 4, 3, 2, 1},
					EthernetType: EthernetTypeIPv4,
				}
				ip4 := naabuIPv4(IPProtocolTCP)
				tcp := naabuTCPLayer(syn)
				_ = tcp.SetNetworkLayerForChecksum(ip4)
				return nil, []gopacket.SerializableLayer{eth, ip4, tcp}
			}},
			naabuPacket{"tcp6-raw-" + flag, func() (*IPv4, []gopacket.SerializableLayer) {
				tcp := naabuTCPLayer(syn)
				_ = tcp.SetNetworkLayerForChecksum(naabuIPv6(IPProtocolTCP))
				return nil, []gopacket.SerializableLayer{tcp}
			}},
		)
	}
	for _, payload := range []string{"", "x", "probe-odd", "probe-even"} {
		payload := []byte(payload)
		pkts = append(pkts,
			naabuPacket{fmt.Sprintf("udp4-%d", len(payload)), func() (*IPv4, []gopacket.SerializableLayer) {
				ip4 := naabuIPv4(IPProtocolUDP)
				udp := &UDP{SrcPort: 40000, DstPort: 53}
				_ = udp.SetNetworkLayerForChecksum(ip4)
				return ip4, []gopacket.SerializableLayer{udp, gopacket.Payload(payload)}
			}},
			naabuPacket{fmt.Sprintf("udp6-%d", len(payload)), func() (*IPv4, []gopacket.SerializableLayer) {
				udp := &UDP{SrcPort: 40000, DstPort: 53}
				_ = udp.SetNetworkLayerForChecksum(naabuIPv6(IPProtocolUDP))
				return nil, []gopacket.SerializableLayer{udp, gopacket.Payload(payload)}
			}},
		)
	}
	return pkts
}

// naabuPacketHex holds the bytes these packets serialized to on fa69bfa,
// before checksums stopped joining header and payload.
var naabuPacketHex = map[string]string{
	"tcp4-raw-syn": "9c4001bbdeadbeef00000000600204008cd40000020405b4",
	"tcp4-eth-syn": "06050403020101020304050608004500002c00000000ff06f012c0a8010a0a0000079c4001bbdeadbeef00000000600204008cd40000020405b40000",
	"tcp6-raw-syn": "9c4001bbdeadbeef0000000060020400fd180000020405b4",
	"tcp4-raw-ack": "9c4001bbdeadbeef00000000601004008cc60000020405b4",
	"tcp4-eth-ack": "06050403020101020304050608004500002c00000000ff06f012c0a8010a0a0000079c4001bbdeadbeef00000000601004008cc60000020405b40000",
	"tcp6-raw-ack": "9c4001bbdeadbeef0000000060100400fd0a0000020405b4",
	"udp4-0":       "9c400035000897af",
	"udp6-0":       "9c400035000807f4",
	"udp4-1":       "9c40003500091fad78",
	"udp6-1":       "9c40003500098ff178",
	"udp4-9":       "9c40003500117f3670726f62652d6f6464",
	"udp6-9":       "9c4000350011ef7a70726f62652d6f6464",
	"udp4-10":      "9c400035001287b470726f62652d6576656e",
	"udp6-10":      "9c4000350012f7f870726f62652d6576656e",
}

func TestNaabuPacketBytes(t *testing.T) {
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	pkts := naabuPackets()
	if len(pkts) != len(naabuPacketHex) {
		t.Fatalf("got %d packets, want %d", len(pkts), len(naabuPacketHex))
	}
	for _, p := range pkts {
		t.Run(p.name, func(t *testing.T) {
			want, ok := naabuPacketHex[p.name]
			if !ok {
				t.Fatalf("no pinned bytes for %s", p.name)
			}
			ip4, ls := p.layers()
			// Serialize twice: the result must not depend on state left
			// behind by the first checksum computation.
			for i := 0; i < 2; i++ {
				buf := gopacket.NewSerializeBuffer()
				if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
					t.Fatal(err)
				}
				if got := hex.EncodeToString(buf.Bytes()); got != want {
					t.Fatalf("pass %d: bytes changed\n got %s\nwant %s", i, got, want)
				}
			}
			// When only the transport layer is serialized (naabu's raw socket
			// path), computing its checksum must leave the IPv4 layer alone.
			if ip4 != nil {
				if len(ip4.SrcIP) != net.IPv6len || len(ip4.DstIP) != net.IPv6len {
					t.Errorf("checksum rewrote IPv4 addresses: src len %d, dst len %d, want %d",
						len(ip4.SrcIP), len(ip4.DstIP), net.IPv6len)
				}
			}
		})
	}
}

// TestNaabuPacketInvalidIPv4 checks that a bad IPv4 address still fails the
// checksum instead of producing a packet.
func TestNaabuPacketInvalidIPv4(t *testing.T) {
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	for _, addr := range []net.IP{nil, net.ParseIP("2001:db8::1"), {1, 2, 3}} {
		ip4 := naabuIPv4(IPProtocolTCP)
		ip4.DstIP = addr
		tcp := naabuTCPLayer(true)
		_ = tcp.SetNetworkLayerForChecksum(ip4)
		if err := gopacket.SerializeLayers(gopacket.NewSerializeBuffer(), opts, tcp); err == nil {
			t.Errorf("dst %v: want error, got nil", addr)
		}
	}
}
