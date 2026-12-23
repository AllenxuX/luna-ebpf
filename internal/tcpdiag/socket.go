// Package tcpdiag reads kernel TCP statistics for one network namespace.
package tcpdiag

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
)

// Socket holds a point-in-time inet_diag_msg. Times are in seconds and
// rates in bytes per second. Retrans is tcpi_total_retrans.
type Socket struct {
	SendWindow, NotSent                                                       uint32
	RwndLimitedUS, BusyUS                                                     uint64
	HasWindow, HasBusy                                                        bool
	Inode, Cookie, CgroupID                                                   uint64
	Local, Remote                                                             netip.AddrPort
	State, Algorithm                                                          string
	RTT, RTTVar, RTO                                                          float64
	Cwnd, SegsOut, Retrans, BytesSent, BytesRetrans, DeliveryRate, PacingRate uint64
	HasSegments, HasBytes                                                     bool
}

const (
	diagInfo     = 2
	diagCong     = 4
	diagCgroupID = 21
)

var states = [...]string{"UNKNOWN", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1",
	"FIN_WAIT2", "TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING", "NEW_SYN_RECV", "BOUND_INACTIVE"}

var native = binary.NativeEndian

func decode(b []byte) (Socket, error) {
	// Linux uapi/linux/inet_diag.h. Only ports and addresses use network order.
	if len(b) < 72 || (b[0] != 2 && b[0] != 10) {
		return Socket{}, errors.New("invalid inet_diag_msg")
	}
	width := 4
	if b[0] == 10 {
		width = 16
	}
	endpoint := func(addr, port int) netip.AddrPort {
		ip, _ := netip.AddrFromSlice(b[addr : addr+width])
		return netip.AddrPortFrom(ip.Unmap(), binary.BigEndian.Uint16(b[port:]))
	}
	s := Socket{
		Local: endpoint(8, 4), Remote: endpoint(24, 6),
		Cookie: uint64(native.Uint32(b[44:])) | uint64(native.Uint32(b[48:]))<<32,
		Inode:  uint64(native.Uint32(b[68:])), State: states[0],
	}
	if int(b[1]) < len(states) {
		s.State = states[b[1]]
	}
	for attrs := b[72:]; len(attrs) > 0; {
		if len(attrs) < 4 {
			return Socket{}, errors.New("short inet_diag attribute")
		}
		n := int(native.Uint16(attrs))
		next := (n + 3) &^ 3
		if n < 4 || next > len(attrs) {
			return Socket{}, errors.New("invalid inet_diag attribute length")
		}
		value := attrs[4:n]
		switch native.Uint16(attrs[2:]) & 0x3fff {
		case diagInfo:
			s.readInfo(value)
		case diagCong:
			name, _, _ := bytes.Cut(value, []byte{0})
			s.Algorithm = string(name)
		case diagCgroupID:
			if len(value) == 8 {
				s.CgroupID = native.Uint64(value)
			}
		}
		attrs = attrs[next:]
	}
	return s, nil
}

func (s *Socket) readInfo(b []byte) {
	// struct tcp_info (linux/tcp.h) grows by appending fields. Read only
	// complete fields, including on older kernels with shorter structures.
	if len(b) >= 84 {
		s.RTO = float64(native.Uint32(b[8:])) / 1e6
		s.RTT = float64(native.Uint32(b[68:])) / 1e6
		s.RTTVar = float64(native.Uint32(b[72:])) / 1e6
		s.Cwnd = uint64(native.Uint32(b[80:]))
	}
	if len(b) >= 104 {
		s.Retrans = uint64(native.Uint32(b[100:]))
	}
	if len(b) >= 112 {
		if rate := native.Uint64(b[104:]); rate != ^uint64(0) {
			s.PacingRate = rate
		}
	}
	if len(b) >= 140 {
		s.SegsOut = uint64(native.Uint32(b[136:]))
		s.HasSegments = true
	}
	if len(b) >= 168 {
		s.DeliveryRate = native.Uint64(b[160:])
	}
	// tcp_info is append-only. Missing fields must never imply a zero window.
	if len(b) >= 184 {
		s.HasBusy = true
		s.BusyUS = native.Uint64(b[168:])
		s.RwndLimitedUS = native.Uint64(b[176:])
	}
	if len(b) >= 232 {
		s.HasWindow = true
		s.SendWindow = native.Uint32(b[228:])
		s.NotSent = native.Uint32(b[144:])
	}
	if len(b) >= 216 {
		s.BytesSent = native.Uint64(b[200:])
		s.BytesRetrans = native.Uint64(b[208:])
		s.HasBytes = true
	}
}
