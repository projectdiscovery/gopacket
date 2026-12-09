// Copyright 2024 Google, Inc. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.

//go:build darwin
// +build darwin

package pcap

import (
	"errors"

	"github.com/ebitengine/purego"
)

const (
	DLT_PKTAP = 149
)

// SetWantPktap calls pcap_set_want_pktap on the pcap handle.
// This is a Darwin-specific function that tells the kernel to wrap packets
// with pktap metadata when capturing. This must be called before Activate.
// see: https://github.com/apple-oss-distributions/tcpdump/blob/tcpdump-156/tcpdump/tcpdump.c#L1541
// see: https://github.com/apple-oss-distributions/libpcap/blob/libpcap-144/libpcap/pcap/pcap.h#L1240-L1244
func (p *InactiveHandle) SetWantPktap(wantPktap bool) error {
	if pcapSetWantPktapPtr == 0 {
		return errors.New("pcap_set_want_pktap not supported")
	}
	var v uintptr
	if wantPktap {
		v = 1
	}

	if status, _, _ := purego.SyscallN(pcapSetWantPktapPtr, uintptr(p.cptr), v); pcapCint(status) < 0 {
		return statusError(pcapCint(status))
	}
	return nil
}
