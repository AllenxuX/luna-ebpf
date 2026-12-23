package quality

import (
	"github.com/AllenxuX/luna-ebpf/internal/config"
	"github.com/AllenxuX/luna-ebpf/internal/tcpdiag"
	"github.com/prometheus/client_golang/prometheus"
	"net/netip"
	"testing"
	"time"
)

func TestPeerBudgetAndWindows(t *testing.T) {
	q := config.Default().Quality
	if newAggregate(q).peers != nil {
		t.Fatal("IP default")
	}
	q.PeerIP = true
	q.MaxPeers = 1
	q.Ports = []uint16{9092}
	a := newAggregate(q)
	s := tcpdiag.Socket{State: "ESTABLISHED", Cookie: 55, Local: netip.MustParseAddrPort("10.1.1.1:9092"), Remote: netip.MustParseAddrPort("[::ffff:10.2.2.2]:40000"), HasWindow: true, SendWindow: 42, HasBusy: true, BusyUS: 500}
	k, _ := a.key("container", s.Local, s.Remote)
	add := func(s tcpdiag.Socket) { a.each(k, s.Remote, func(p *aggregate, k key) { p.observe(k, s) }) }
	a.begin()
	add(s)
	a.finish()
	s.SendWindow = 0
	s.NotSent = 100
	s.BusyUS += 500
	s.RwndLimitedUS = 350
	a.begin()
	add(s)
	s.Remote = netip.MustParseAddrPort("[2001:db8::1]:39012")
	s.Cookie++
	s.NotSent = 0
	add(s)
	a.finish()
	pk := k
	pk.IP = "10.2.2.2"
	p := a.peers
	if p.limited != 1 || a.current[k].n != 2 || p.current[pk].blocked != 1 || p.totals[pk].ZeroTransitions != 1 || p.totals[pk].Limited != 350 || p.totals[pk].Busy != 500 {
		t.Fatal("isolation")
	}
	var b batch
	a.render(&b, map[string]string{"container": "test"}, nil)
	m := &Monitor{}
	m.published.Store(&b)
	reg := prometheus.NewRegistry()
	reg.MustRegister(m)
	fs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fs {
		if f.GetName() == "luna_container_tcp_peer_zero_window_blocked_connections" {
			found = f.Metric[0].GetGauge().GetValue() == 1
		}
	}
	if !found {
		t.Fatal("missing series")
	}
	p.totals[pk].Last = time.Now().Add(-q.PeerTTL)
	a.begin()
	add(s)
	a.finish()
	if p.totals[pk] != nil || len(p.totals) != 1 {
		t.Fatal("expiry")
	}
	a.prune(nil)
	if len(p.totals)+len(a.totals) != 0 {
		t.Fatal("container removal")
	}
}
