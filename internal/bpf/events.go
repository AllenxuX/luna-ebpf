package bpf

import (
	"github.com/cilium/ebpf/btf"
	"net/netip"
	"strconv"
)

type Event struct {
	Timeout         bool
	Inode, CgroupID uint64
	Local, Remote   netip.AddrPort
	Kind, Reason    string
	Count           uint64
}

// Kernels differ in whether SKB_CONSUMED precedes the first actual drop.
func firstDropReason(reason *btf.Enum) uint32 {
	for _, v := range reason.Values {
		if v.Name == "SKB_DROP_REASON_NOT_SPECIFIED" {
			return uint32(v.Value)
		}
	}
	return 0
}

var eventKinds = [...]string{"", "retrans", "synack", "reset_rx", "reset_tx", "state", "drop"}
var tcpStates = [...]string{"UNKNOWN", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2", "TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING", "NEW_SYN_RECV", "BOUND_INACTIVE"}

func eventReason(kind string, code uint32, drops map[uint32]string) string {
	switch kind {
	case "state":
		if code < uint32(len(tcpStates)) {
			return tcpStates[code]
		}
		return "UNKNOWN"
	case "drop":
		if name := drops[code]; name != "" {
			return name
		}
		return strconv.FormatUint(uint64(code), 10)
	}
	return ""
}

func eventEndpoint(family uint16, raw [16]byte, port uint16) netip.AddrPort {
	if family == 2 {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(raw[:4])), port)
	}
	return netip.AddrPortFrom(netip.AddrFrom16(raw).Unmap(), port)
}

// Tracepoint callback signatures include a private first argument omitted
// from the raw BPF context. Only validate the arguments that we consume.
func eventSignature(kind string, proto *btf.FuncProto) bool {
	if kind == "drop" {
		if !probeParamIs(proto, 1, "sk_buff") || len(proto.Params) < 4 {
			return false
		}
		reason, ok := btf.UnderlyingType(proto.Params[3].Type).(*btf.Enum)
		return ok && reason.Name == "skb_drop_reason" && reason.Size == 4
	}
	if !probeParamIs(proto, 1, "sock") {
		return false
	}
	switch kind {
	case "synack":
		return probeParamIs(proto, 2, "request_sock")
	case "state":
		if len(proto.Params) < 4 {
			return false
		}
		for _, p := range proto.Params[2:4] {
			n, ok := btf.UnderlyingType(p.Type).(*btf.Int)
			if !ok || n.Size != 4 {
				return false
			}
		}
	}
	return true
}
