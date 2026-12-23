package bpf

import (
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"testing"
)

func TestEventObject(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec("sockevents_bpfel.o")
	if err != nil {
		t.Fatal(err)
	}
	q := spec.Maps["samples"]
	if q == nil || q.Type != ebpf.Queue || q.ValueSize != 64 || q.KeySize != 0 {
		t.Fatal("bad event queue ABI")
	}
	for _, kind := range eventKinds[1:] {
		p := spec.Programs["on_"+kind]
		if p == nil || p.Type != ebpf.RawTracepoint || p.AttachTo == "" {
			t.Fatalf("%s: expected raw tracepoint with target", kind)
		}
		allowed, emit := false, false
		for _, ins := range p.Instructions {
			if ins.Reference() == "event_cgroups" {
				allowed = true
			}
			if !ins.IsBuiltinCall() {
				continue
			}
			switch asm.BuiltinFunc(ins.Constant) {
			case asm.FnMapPushElem:
				emit = true
			case asm.FnProbeReadKernel, asm.FnMapLookupElem, asm.FnKtimeGetNs:
			default:
				t.Fatalf("%s uses unexpected helper %v", kind, ins)
			}
		}
		if !allowed || !emit {
			t.Fatalf("%s missing allowlist or queue", kind)
		}
	}
}

func TestEventSignatures(t *testing.T) {
	pointer := func(name string) btf.FuncParam {
		return btf.FuncParam{Type: &btf.Pointer{Target: &btf.Struct{Name: name}}}
	}
	p := &btf.FuncProto{Params: []btf.FuncParam{{}, pointer("sock"), pointer("request_sock")}}
	if !eventSignature("synack", p) || eventSignature("drop", p) || eventSignature("state", p) {
		t.Fatal("unexpected signature match")
	}
	p.Params[1] = pointer("sk_buff")
	if eventSignature("retrans", p) || eventSignature("drop", p) {
		t.Fatal("wrong argument or missing reason accepted")
	}
	p.Params = append(p.Params, btf.FuncParam{Type: &btf.Enum{Name: "skb_drop_reason", Size: 4}})
	if !eventSignature("drop", p) {
		t.Fatal("drop reason unavailable")
	}
}

func TestEventDecode(t *testing.T) {
	if eventEndpoint(2, [16]byte{127, 0, 0, 1}, 443).String() != "127.0.0.1:443" || eventEndpoint(10, [16]byte{15: 1}, 80).String() != "[::1]:80" {
		t.Fatal("bad socket tuple")
	}
	if eventReason("state", 1, nil) != "ESTABLISHED" || eventReason("state", 99, nil) != "UNKNOWN" || eventReason("reset_rx", 1, nil) != "" || eventReason("drop", 42, nil) != "42" || eventReason("drop", 42, map[uint32]string{42: "SKB_DROP_REASON_TEST"}) != "SKB_DROP_REASON_TEST" {
		t.Fatal("bad event reason")
	}
}

func TestEventDropThreshold(t *testing.T) {
	for _, n := range []uint64{1, 2} {
		reason := &btf.Enum{Values: []btf.EnumValue{{Name: "SKB_NOT_DROPPED_YET", Value: 0}, {Name: "SKB_DROP_REASON_NOT_SPECIFIED", Value: n}}}
		if got := firstDropReason(reason); uint64(got) != n {
			t.Fatalf("first drop reason = %d, want %d", got, n)
		}
	}
	if firstDropReason(&btf.Enum{}) != 0 {
		t.Fatal("unknown layout accepted")
	}
}
