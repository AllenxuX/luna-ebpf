package quality

import (
	"github.com/AllenxuX/luna-ebpf/internal/config"
	"github.com/AllenxuX/luna-ebpf/internal/tcpdiag"
	"net/netip"
	"testing"
)

func TestSampling(t *testing.T) {
	q := config.Default().Quality
	q.Ports = []uint16{9092}
	a := newAggregate(q)
	s := tcpdiag.Socket{State: "ESTABLISHED", Cookie: 1, Remote: netip.MustParseAddrPort("10.1.2.3:9092"), SegsOut: 500, Retrans: 3, HasSegments: true}
	k, ok := a.key("kafka", s.Local, s.Remote)
	if !ok || k.Port != "9092" {
		t.Fatal(k)
	}
	for _, v := range []tcpdiag.Socket{s, s} {
		a.begin()
		a.observe(k, v)
		a.finish()
	}
	s.SegsOut += 50
	s.Retrans += 2
	a.begin()
	a.observe(k, s)
	a.finish()
	a.begin()
	a.finish()
	s.Cookie++
	s.SegsOut = 999
	a.begin()
	a.observe(k, s)
	a.finish()
	if a.totals[k].Out != 50 || a.totals[k].Retrans != 2 {
		t.Fatal(a.totals)
	}
	if _, ok := a.key("kafka", s.Local, netip.MustParseAddrPort("10.1.2.3:80")); ok {
		t.Fatal("filter")
	}
	if delta32(3, 4294967294) != 5 {
		t.Fatal("wrap")
	}
}
