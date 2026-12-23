package quality

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/AllenxuX/luna-ebpf/internal/bpf"
	"github.com/AllenxuX/luna-ebpf/internal/collector"
	"github.com/AllenxuX/luna-ebpf/internal/config"
	"github.com/AllenxuX/luna-ebpf/internal/netstats"
	"github.com/AllenxuX/luna-ebpf/internal/tcpdiag"
	"github.com/prometheus/client_golang/prometheus"
)

type Monitor struct {
	*aggregate
	proc, controller string
	source           *bpf.Events
	available        map[string]bool
	published        atomic.Pointer[batch]
	updates          chan inventory
	done             chan struct{}
	cancel           context.CancelFunc
	failures, lost   uint64
}
type inventory struct {
	containers []collector.ContainerInfo
	owners     map[uint64]string
}

func (m *Monitor) Describe(chan<- *prometheus.Desc) {}
func (m *Monitor) Collect(out chan<- prometheus.Metric) {
	if data := m.published.Load(); data != nil {
		for _, v := range *data {
			out <- v
		}
	}
}
func (m *Monitor) Close() {
	m.cancel()
	<-m.done
	if m.source != nil {
		m.source.Close()
	}
}

// Update coalesces Docker bursts without blocking the traffic collector.
func (m *Monitor) Update(in []collector.ContainerInfo, owners map[uint64]string) {
	select {
	case <-m.updates:
	default:
	}
	m.updates <- inventory{in, owners}
}
func Start(ctx context.Context, c config.Config, controller string, in []collector.ContainerInfo, owners map[uint64]string) (*Monitor, error) {
	ctx, cancel := context.WithCancel(ctx)
	q := c.Quality
	m := &Monitor{aggregate: newAggregate(q), proc: c.ProcRoot, controller: controller, updates: make(chan inventory, 1), done: make(chan struct{}), cancel: cancel, available: map[string]bool{}}
	if q.Events || q.State || q.Drops {
		source, err := bpf.NewSelectedEvents(uint32(q.MaxSockets), controller == "", q.Events, q.State, q.Drops)
		if err != nil {
			slog.Warn("TCP probes unavailable", "error", err)
			m.failures++
		} else {
			m.source = source
			for kind, reason := range source.Unavailable() {
				slog.Warn("TCP probe unavailable", "kind", kind, "reason", reason)
			}
		}
		for kind := range eventNames {
			if !m.requested(kind) {
				continue
			}
			m.available[kind] = source != nil && source.Available()[kind]
		}
	}
	initial := inventory{in, owners}
	m.sample(initial)
	if c.Check {
		for k, ok := range m.available {
			if !ok {
				m.failures++
				slog.Error("requested probe unavailable", "kind", k)
			}
		}
		if m.failures > 0 || m.limited > 0 {
			cancel()
			if m.source != nil {
				m.source.Close()
			}
			return nil, fmt.Errorf("TCP quality check failed: errors=%d limited=%d", m.failures, m.limited)
		}
	}
	go func() {
		defer close(m.done)
		ticker := time.NewTicker(q.Interval)
		defer ticker.Stop()
		current := initial
		for {
			select {
			case <-ctx.Done():
				return
			case current = <-m.updates:
			case <-ticker.C:
			}
			if ctx.Err() != nil {
				return
			}
			m.sample(current)
		}
	}()
	return m, nil
}
func (m *Monitor) requested(k string) bool {
	switch k {
	case "drop":
		return m.cfg.Drops
	case "state":
		return m.cfg.State
	default:
		return m.cfg.Events
	}
}
func (m *Monitor) namespace(pid int) (string, error) {
	target, err := os.Readlink(filepath.Join(m.proc, strconv.Itoa(pid), "ns/net"))
	if err != nil {
		return "", err
	}
	ns := strings.TrimSuffix(strings.TrimPrefix(target, "net:["), "]")
	_, err = strconv.ParseUint(ns, 10, 64)
	return ns, err
}
func (m *Monitor) sample(in inventory) {
	start := time.Now()
	var b batch
	m.begin()
	names := map[string]string{}
	var selected []collector.ContainerInfo
	spaces := map[string]int{}
	ids := []uint64{}
	owners := map[uint64]string{}
	netOK, infoOK := true, true
	fail := func(err error) { m.failures++; slog.Warn("TCP sample incomplete", "error", err) }
	for _, v := range in.containers {
		if len(m.cfg.Containers) > 0 && !slices.Contains(m.cfg.Containers, v.Name) && !slices.Contains(m.cfg.Containers, v.ID) {
			continue
		}
		names[v.ID] = v.Name
		selected = append(selected, v)
		ns, err := m.namespace(v.PID)
		if err != nil {
			fail(err)
			netOK = false
			infoOK = false
			continue
		}
		spaces[ns] = v.PID
	}
	for id, name := range in.owners {
		if _, ok := names[name]; ok {
			owners[id] = name
			ids = append(ids, id)
		}
	}
	m.prune(names)
	var inodes map[uint64]uint64
	scanned, inodeOK := false, true
	scan := func() {
		if scanned {
			return
		}
		scanned = true
		var err error
		inodes, err = bpf.SocketOwners(m.proc, m.controller, selected, m.cfg.MaxSockets)
		if err != nil {
			fail(err)
			inodeOK = false
		}
	}
	eventsOK := true
	if m.source != nil && m.source.NeedsInodes() {
		scan()
		eventsOK = inodeOK
	}
	if m.source != nil {
		if err := m.source.SetOwners(inodes, ids); err != nil {
			fail(err)
			eventsOK = false
		}
		ev, err := m.source.Drain()
		if err != nil {
			fail(err)
			eventsOK = false
		}
		for _, v := range ev {
			if !m.available[v.Kind] {
				continue
			}
			k, ok := m.key(owners[v.CgroupID], v.Local, v.Remote)
			if !ok {
				continue
			}
			m.each(k, v.Remote, func(a *aggregate, k key) {
				if t := a.get(k); t != nil {
					t.Events[eventLabel{v.Kind, v.Reason}] += v.Count
					if v.Timeout {
						t.Events[eventLabel{"timeout", ""}] += v.Count
					}
				}
			})
		}
		if n, err := m.source.Lost(); err == nil {
			m.lost = n
		} else {
			fail(err)
			eventsOK = false
		}
	}
	remaining := m.cfg.MaxSockets
	for ns, pid := range spaces {
		if m.cfg.Netns {
			stats, err := netstats.Read(m.proc, pid)
			if err != nil {
				fail(err)
				netOK = false
			}
			if after, e := m.namespace(pid); e != nil || after != ns {
				netOK = false
				continue
			}
			b.namespace(ns, stats)
		}
		if !m.cfg.Info {
			continue
		}
		if remaining <= 0 {
			infoOK = false
			m.limited++
			continue
		}
		sockets, err := tcpdiag.Dump(m.proc, pid, remaining+1)
		if err != nil {
			fail(err)
			infoOK = false
			continue
		}
		if after, e := m.namespace(pid); e != nil || after != ns {
			infoOK = false
			continue
		}
		if len(sockets) > remaining {
			m.limited++
			infoOK = false
			sockets = sockets[:remaining]
		}
		remaining -= len(sockets)
		for _, s := range sockets {
			cg := s.CgroupID
			if m.controller != "" || cg == 0 {
				if s.Inode == 0 {
					continue
				}
				scan()
				infoOK = infoOK && inodeOK
				cg = inodes[s.Inode]
			}
			if k, ok := m.key(owners[cg], s.Local, s.Remote); ok {
				m.each(k, s.Remote, func(a *aggregate, k key) { a.observe(k, s) })
			}
		}
	}
	m.finish()
	if m.cfg.Netns {
		b.status("netns", netOK)
	}
	if m.cfg.Info {
		b.status("info", infoOK)
	}
	for kind, up := range m.available {
		b.status(kind, up && eventsOK)
	}
	m.render(&b, names, m.available)
	b.add("luna_exporter_tcp_errors_total", "Failed TCP collection operations.", float64(m.failures), nil, nil)
	b.add("luna_exporter_tcp_limited_total", "TCP observations or scans exceeding configured limits.", float64(m.limited), nil, nil)
	b.add("luna_exporter_tcp_lost_events_total", "TCP events lost to queue overflow.", float64(m.lost), nil, nil)
	b.add("luna_exporter_tcp_sample_duration_seconds", "Duration of last TCP sample.", time.Since(start).Seconds(), nil, nil)
	b.add("luna_exporter_tcp_sample_timestamp_seconds", "Last completed TCP scan Unix time.", float64(time.Now().Unix()), nil, nil)
	m.published.Store(&b)
}
