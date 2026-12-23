package quality

import (
	"github.com/AllenxuX/luna-ebpf/internal/netstats"
	"github.com/prometheus/client_golang/prometheus"
	"strings"
)

type batch []prometheus.Metric

func (b *batch) add(name, help string, value float64, names, values []string) {
	typ := prometheus.GaugeValue
	if strings.HasSuffix(name, "_total") {
		typ = prometheus.CounterValue
	}
	*b = append(*b, prometheus.MustNewConstMetric(prometheus.NewDesc(name, help, names, nil), typ, value, values...))
}
func (b *batch) namespace(ns string, stats map[string]float64) {
	for name, value := range stats {
		b.add(name, netstats.Help[name], value, []string{"netns"}, []string{ns})
	}
}

var means = []string{"rtt_seconds", "rttvar_seconds", "rto_seconds", "cwnd_segments", "delivery_rate_bytes_per_second", "pacing_rate_bytes_per_second"}
var eventNames = map[string]string{"timeout": "timeout_retrans_events_total", "retrans": "retrans_events_total", "synack": "synack_retrans_events_total", "reset_rx": "received_resets_total", "reset_tx": "sent_resets_total", "state": "state_transitions_total", "drop": "drops_total"}

func (a *aggregate) render(b *batch, names map[string]string, available map[string]bool) {
	if p := a.peers; p != nil {
		p.render(b, names, available)
		b.add("luna_exporter_tcp_peer_groups", "Retained TCP peer series groups.", float64(len(p.totals)), nil, nil)
		b.add("luna_exporter_tcp_peer_limited_total", "Peer observations skipped at capacity.", float64(p.limited), nil, nil)
	}
	for k, t := range a.totals {
		labels := []string{"container_id", "container_name", "peer_group", "service_port"}
		values := []string{k.ID, names[k.ID], k.Peer, k.Port}
		prefix := "luna_container_tcp_"
		if k.IP != "" {
			prefix += "peer_"
			labels = append(labels, "peer_ip")
			values = append(values, k.IP)
		}
		emit := func(name, help string, v float64, extra ...string) {
			ns, vs := labels, values
			if len(extra) > 0 {
				ns = append(ns, extra[0])
				vs = append(vs, extra[1])
			}
			b.add(prefix+name, help, v, ns, vs)
		}
		if a.cfg.Info {
			g := a.current[k]
			if g == nil {
				g = &gauges{}
			}
			emit("connections", "Currently observed established TCP sockets.", float64(g.n))
			if t.HasWindow {
				emit("zero_window_connections", "Established sockets with zero advertised peer receive window.", float64(g.zero))
				emit("zero_window_blocked_connections", "Zero window sockets with unsent data.", float64(g.blocked))
				emit("zero_window_transitions_total", "Sampled nonzero to zero window transitions.", float64(t.ZeroTransitions))
				emit("notsent_bytes", "Unsent bytes on observed established sockets.", float64(g.notSent))
				if g.windows > 0 {
					emit("send_window_bytes", "Mean peer advertised receive window.", float64(g.window)/float64(g.windows))
				}
			}
			if t.HasBusy {
				emit("busy_seconds_total", "Sampled cumulative TCP busy time.", float64(t.Busy)/1e6)
				emit("rwnd_limited_seconds_total", "Sampled time limited by peer receive window.", float64(t.Limited)/1e6)
			}
			if g.n > 0 {
				for i, name := range means {
					emit(name, "Mean TCP "+strings.ReplaceAll(name, "_", " ")+" over established sockets.", g.sums[i]/float64(g.n))
				}
			}
			for alg, n := range g.algorithms {
				emit("congestion_connections", "Established TCP sockets by active congestion control.", float64(n), "algorithm", alg)
			}
			if a.cfg.State {
				for state, n := range g.states {
					emit("state_connections", "Observed TCP sockets by current state.", float64(n), "state", state)
				}
			}
			if t.HasSegments {
				emit("out_segs_total", "TCP segments out observed between successive socket samples.", float64(t.Out))
				emit("retrans_segs_total", "TCP retransmitted segments observed between successive socket samples.", float64(t.Retrans))
			}
			if t.HasBytes {
				emit("bytes_sent_total", "TCP bytes sent between successive socket samples.", float64(t.Sent))
				emit("bytes_retrans_total", "TCP bytes retransmitted between successive socket samples.", float64(t.Repeated))
			}
		}
		for kind, name := range eventNames {
			if !available[kind] || kind == "state" || kind == "drop" {
				continue
			}
			emit(name, "Observed TCP "+kind+" tracepoint events.", float64(t.Events[eventLabel{kind, ""}]))
		}
		for e, n := range t.Events {
			if e.kind == "state" {
				emit(eventNames[e.kind], "Observed TCP transitions by new state.", float64(n), "state", e.reason)
			}
			if e.kind == "drop" {
				emit(eventNames[e.kind], "Observed socket-associated TCP skb drops by kernel reason.", float64(n), "reason", e.reason)
			}
		}
	}
}
func (b *batch) status(component string, up bool) {
	v := 0.
	if up {
		v = 1
	}
	b.add("luna_exporter_tcp_collector_up", "Last TCP sample or event attachment succeeded.", v, []string{"collector"}, []string{component})
}
