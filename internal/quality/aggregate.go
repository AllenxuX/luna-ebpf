package quality

import (
	"github.com/AllenxuX/luna-ebpf/internal/config"
	"github.com/AllenxuX/luna-ebpf/internal/tcpdiag"
	"net/netip"
	"strconv"
	"time"
)

type key struct{ ID, Peer, Port, IP string }
type counters struct {
	Last                           time.Time
	Busy, Limited, ZeroTransitions uint64
	HasBusy, HasWindow             bool
	Out, Retrans, Sent, Repeated   uint64
	HasSegments, HasBytes          bool
	Events                         map[eventLabel]uint64
}
type eventLabel struct{ kind, reason string }
type gauges struct {
	zero, blocked, windows int
	notSent, window        uint64
	states, algorithms     map[string]int
	n                      int
	sums                   [6]float64
}
type socketKey struct {
	key
	Cookie uint64
}
type aggregate struct {
	now        time.Time
	peers      *aggregate
	cfg        config.Quality
	totals     map[key]*counters
	current    map[key]*gauges
	prev, next map[socketKey]tcpdiag.Socket
	limited    uint64
}

func newAggregate(q config.Quality) *aggregate {
	a := &aggregate{cfg: q, totals: make(map[key]*counters)}
	if q.PeerIP {
		q.PeerIP = false
		q.MaxGroups = q.MaxPeers
		a.peers = newAggregate(q)
	}
	return a
}
func (a *aggregate) begin() {
	a.now = time.Now()
	if p := a.peers; p != nil {
		p.begin()
		for k, t := range p.totals {
			if a.now.Sub(t.Last) >= a.cfg.PeerTTL {
				delete(p.totals, k)
			}
		}
	}
	a.current = make(map[key]*gauges)
	a.next = make(map[socketKey]tcpdiag.Socket)
}
func (a *aggregate) finish() {
	a.prev = a.next
	if a.peers != nil {
		a.peers.finish()
	}
}
func (a *aggregate) key(id string, local, remote netip.AddrPort) (key, bool) {
	if id == "" {
		return key{}, false
	}
	port := "all"
	if len(a.cfg.Ports) > 0 {
		port = ""
		for _, p := range a.cfg.Ports {
			if p == local.Port() || p == remote.Port() {
				port = strconv.Itoa(int(p))
				break
			}
		}
		if port == "" {
			return key{}, false
		}
	}
	return key{ID: id, Peer: a.cfg.Group(remote.Addr()), Port: port}, true
}
func (a *aggregate) get(k key) *counters {
	if v := a.totals[k]; v != nil {
		v.Last = a.now
		return v
	}
	if len(a.totals) >= a.cfg.MaxGroups {
		a.limited++
		return nil
	}
	v := &counters{Last: a.now, Events: map[eventLabel]uint64{}}
	a.totals[k] = v
	return v
}

// Keep the legacy series complete even when the separate peer budget fills.
func (a *aggregate) each(k key, remote netip.AddrPort, fn func(*aggregate, key)) {
	fn(a, k)
	ip := remote.Addr().Unmap()
	if a.peers != nil && ip.IsValid() && !ip.IsUnspecified() && remote.Port() != 0 {
		k.IP = ip.String()
		fn(a.peers, k)
	}
}
func (a *aggregate) prune(names map[string]string) {
	for k := range a.totals {
		if _, ok := names[k.ID]; !ok {
			delete(a.totals, k)
		}
	}
	if a.peers != nil {
		a.peers.prune(names)
	}
}

// tcp_info segment counters wrap at 32 bits within one socket lifetime.
func delta32(now, old uint64) uint64 { return uint64(uint32(now) - uint32(old)) }
func (a *aggregate) observe(k key, s tcpdiag.Socket) {
	t := a.get(k)
	if t == nil {
		return
	}
	g := a.current[k]
	if g == nil {
		g = &gauges{states: map[string]int{}, algorithms: map[string]int{}}
		a.current[k] = g
	}
	g.states[s.State]++
	if s.State == "ESTABLISHED" {
		g.n++
		if s.HasWindow {
			t.HasWindow = true
			g.windows++
			g.window += uint64(s.SendWindow)
			g.notSent += uint64(s.NotSent)
			if s.SendWindow == 0 {
				g.zero++
				if s.NotSent > 0 {
					g.blocked++
				}
			}
		}
		if s.Algorithm != "" {
			g.algorithms[s.Algorithm]++
		}
		for i, v := range []float64{s.RTT, s.RTTVar, s.RTO, float64(s.Cwnd), float64(s.DeliveryRate), float64(s.PacingRate)} {
			g.sums[i] += v
		}
	}
	if s.Cookie == 0 || s.Cookie == ^uint64(0) || s.State == "LISTEN" {
		return
	}
	sk := socketKey{k, s.Cookie}
	a.next[sk] = s
	t.HasSegments = t.HasSegments || s.HasSegments
	t.HasBusy = t.HasBusy || s.HasBusy
	t.HasBytes = t.HasBytes || s.HasBytes
	old, ok := a.prev[sk]
	if !ok {
		return
	}
	if old.HasWindow && s.HasWindow && old.State == "ESTABLISHED" && s.State == "ESTABLISHED" && old.SendWindow > 0 && s.SendWindow == 0 {
		t.ZeroTransitions++
	}
	if old.HasBusy && s.HasBusy && s.BusyUS >= old.BusyUS && s.RwndLimitedUS >= old.RwndLimitedUS {
		t.Busy += s.BusyUS - old.BusyUS
		t.Limited += s.RwndLimitedUS - old.RwndLimitedUS
	}
	if old.HasSegments && s.HasSegments {
		t.Out += delta32(s.SegsOut, old.SegsOut)
		t.Retrans += delta32(s.Retrans, old.Retrans)
	}
	if old.HasBytes && s.HasBytes && s.BytesSent >= old.BytesSent && s.BytesRetrans >= old.BytesRetrans {
		t.Sent += s.BytesSent - old.BytesSent
		t.Repeated += s.BytesRetrans - old.BytesRetrans
	}
}
