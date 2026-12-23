package bpf

import (
	"errors"
	"fmt"
	"maps"
	"runtime"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

type Events struct {
	objects        sockeventsObjects
	links          []link.Link
	failures       map[string]string
	enabled        map[string]bool
	drops          map[uint32]string
	groups, inodes map[uint64]uint64
	direct         bool
	capacity       uint32
}

func eventField(spec *btf.Spec, typ, field string) (uint32, error) {
	var t *btf.Struct
	if err := spec.TypeByName(typ, &t); err != nil {
		return 0, err
	}
	return memberOffset(t, field)
}

func eventLayout(spec *btf.Spec, unified bool, failures map[string]string) (sockeventsLayout, error) {
	var o sockeventsLayout
	common, err := eventField(spec, "sock", "__sk_common")
	if err != nil || common != 0 {
		return o, errors.New("unsupported sock_common layout")
	}
	for _, f := range []struct {
		dest      *uint32
		typ, name string
	}{
		{&o.Socket, "sock", "sk_socket"}, {&o.File, "socket", "file"}, {&o.Inode, "file", "f_inode"}, {&o.Number, "inode", "i_ino"},
		{&o.Family, "sock_common", "skc_family"}, {&o.State, "sock_common", "skc_state"},
		{&o.Local4, "sock_common", "skc_rcv_saddr"}, {&o.Remote4, "sock_common", "skc_daddr"},
		{&o.Local6, "sock_common", "skc_v6_rcv_saddr"}, {&o.Remote6, "sock_common", "skc_v6_daddr"},
		{&o.Sport, "sock_common", "skc_num"}, {&o.Dport, "sock_common", "skc_dport"},
	} {
		*f.dest, err = eventField(spec, f.typ, f.name)
		if err != nil {
			return o, err
		}
	}
	if base, err := eventField(spec, "request_sock", "__req_common"); err != nil || base != 0 {
		failures["synack"] = "unsupported request_sock layout"
	}
	if o.SkbSk, err = eventField(spec, "sk_buff", "sk"); err != nil {
		failures["drop"] = err.Error()
	}
	if o.Protocol, err = eventField(spec, "sock", "sk_protocol"); err != nil {
		failures["state"] = err.Error()
		failures["drop"] = err.Error()
	}
	var reason *btf.Enum
	if spec.TypeByName("skb_drop_reason", &reason) == nil {
		o.FirstDrop = firstDropReason(reason)
	}
	if o.FirstDrop == 0 {
		failures["drop"] = "unsupported skb_drop_reason enum"
	}
	if unified {
		data, a := eventField(spec, "sock", "sk_cgrp_data")
		cg, b := eventField(spec, "sock_cgroup_data", "cgroup")
		kn, c := eventField(spec, "cgroup", "kn")
		id, d := eventField(spec, "kernfs_node", "id")
		if a == nil && b == nil && c == nil && d == nil {
			o.UseCgroup, o.Cgroup, o.Kn, o.Id = 1, data+cg, kn, id
		}
	}
	return o, nil
}

func (e *Events) attach(kernel *btf.Spec, kind string, p *ebpf.Program, name string) error {
	var td *btf.Typedef
	if err := kernel.TypeByName("btf_trace_"+name, &td); err != nil {
		return err
	}
	ptr, ok := btf.UnderlyingType(td.Type).(*btf.Pointer)
	if !ok {
		return fmt.Errorf("unsupported %s callback", name)
	}
	proto, ok := btf.UnderlyingType(ptr.Target).(*btf.FuncProto)
	if !ok || !eventSignature(kind, proto) {
		return fmt.Errorf("unsupported %s signature", name)
	}
	if kind == "drop" {
		for _, v := range btf.UnderlyingType(proto.Params[3].Type).(*btf.Enum).Values {
			e.drops[uint32(v.Value)] = v.Name
		}
	}
	l, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: name, Program: p})
	if err != nil {
		return err
	}
	e.links = append(e.links, l)
	return nil
}

// Use direct socket cgroup ownership only when the caller selects unified v2
// and kernel BTF describes the cgroup pointer. Otherwise require inode inventory.
func NewEvents(capacity uint32, unified ...bool) (*Events, error) {
	return NewSelectedEvents(capacity, len(unified) > 0 && unified[0], true, false, false)
}

func NewSelectedEvents(capacity uint32, unified, tcpEvents, state, drops bool) (*Events, error) {
	if capacity == 0 {
		return nil, errors.New("zero event capacity")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, err
	}
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		return nil, err
	}
	e := &Events{capacity: capacity, failures: map[string]string{}, groups: map[uint64]uint64{}, inodes: map[uint64]uint64{}, drops: map[uint32]string{}}
	e.enabled = map[string]bool{"retrans": tcpEvents, "synack": tcpEvents, "reset_tx": tcpEvents, "reset_rx": tcpEvents, "state": state, "drop": drops}
	layout, err := eventLayout(kernel, unified, e.failures)
	if err != nil {
		return nil, err
	}
	if tcpEvents {
		var fn *btf.Func
		reg := map[string]string{"amd64": "di", "arm64": "regs"}[runtime.GOARCH]
		arg, regErr := eventField(kernel, "pt_regs", reg)
		if reg == "" || regErr != nil || kernel.TypeByName("tcp_retransmit_timer", &fn) != nil || !probeParamIs(fn.Type, 0, "sock") {
			e.failures["timeout"] = "unsupported TCP retransmit timer or register layout"
		} else {
			layout.Arg1 = arg
		}
	}
	e.direct = layout.UseCgroup != 0
	spec, err := loadSockevents()
	if err != nil {
		return nil, err
	}
	if err = spec.Variables["fields"].Set(layout); err != nil {
		return nil, err
	}
	spec.Maps["samples"].MaxEntries = capacity
	spec.Maps["event_inodes"].MaxEntries = capacity
	if e.direct {
		spec.Maps["event_inodes"].MaxEntries = 1
	}
	if err = spec.LoadAndAssign(&e.objects, nil); err != nil {
		return nil, fmt.Errorf("load kernel events: %w", err)
	}
	o := &e.objects
	for i, p := range []*ebpf.Program{o.OnRetrans, o.OnSynack, o.OnResetRx, o.OnResetTx, o.OnState, o.OnDrop} {
		kind := eventKinds[i+1]
		if !e.enabled[kind] {
			delete(e.failures, kind)
			continue
		}
		if e.failures[kind] != "" {
			continue
		}
		name := spec.Programs["on_"+kind].AttachTo
		if err = e.attach(kernel, kind, p, name); err != nil {
			e.failures[kind] = err.Error()
		}
	}
	if tcpEvents && e.failures["timeout"] == "" {
		if e.failures["retrans"] != "" {
			e.failures["timeout"] = "retransmit tracepoint unavailable"
		} else if err := e.attachTimer(); err != nil {
			e.failures["timeout"] = err.Error()
		}
	}
	if len(e.links) == 0 {
		e.Close()
		return nil, fmt.Errorf("no supported kernel event hooks: %v", e.failures)
	}
	return e, nil
}

func (e *Events) attachTimer() error {
	const name = "tcp_retransmit_timer"
	leave, err := link.Kretprobe(name, e.objects.TimerLeave, nil)
	if err != nil {
		return err
	}
	enter, err := link.Kprobe(name, e.objects.TimerEnter, nil)
	if err != nil {
		leave.Close()
		return err
	}
	e.links = append(e.links, enter, leave)
	return nil
}
func (e *Events) Available() map[string]bool {
	result := make(map[string]bool)
	for _, k := range eventKinds[1:] {
		result[k] = e.enabled[k] && e.failures[k] == ""
	}
	result["timeout"] = e.enabled["retrans"] && e.failures["timeout"] == ""
	return result
}
func (e *Events) Unavailable() map[string]string { return maps.Clone(e.failures) }
func (e *Events) Close() error {
	var err error
	for _, l := range e.links {
		err = errors.Join(err, l.Close())
	}
	return errors.Join(err, e.objects.Close())
}

func syncEventMap(m *ebpf.Map, existing, desired map[uint64]uint64) error {
	return syncInodeOwners(existing, desired, func(k uint64) error {
		if err := m.Delete(k); err != nil {
			return err
		}
		delete(existing, k)
		return nil
	}, func(k, v uint64) error {
		if k == 0 || v == 0 {
			return nil
		}
		if err := m.Put(k, v); err != nil {
			return err
		}
		existing[k] = v
		return nil
	})
}

func (e *Events) NeedsInodes() bool { return !e.direct }
func (e *Events) SetOwners(inodes map[uint64]uint64, cgroups []uint64) error {
	groups := make(map[uint64]uint64, len(cgroups))
	for _, id := range cgroups {
		if id != 0 {
			groups[id] = id
		}
	}
	if err := syncEventMap(e.objects.EventCgroups, e.groups, groups); err != nil {
		return err
	}
	if e.direct {
		return nil
	}
	return syncEventMap(e.objects.EventInodes, e.inodes, inodes)
}

func (e *Events) Lost() (uint64, error) {
	var n uint64
	err := e.objects.LostEvents.Lookup(uint32(0), &n)
	return n, err
}

func (e *Events) Drain() ([]Event, error) {
	var result []Event
	// Bound the work even if the queue is being continuously refilled.
	for i := uint32(0); i < e.capacity; i++ {
		var s sockeventsSample
		err := e.objects.Samples.LookupAndDelete(nil, &s)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			break
		}
		if err != nil {
			return result, err
		}
		if s.Kind == 0 || int(s.Kind) >= len(eventKinds) {
			continue
		}
		kind := eventKinds[s.Kind]
		result = append(result, Event{Inode: s.Inode, CgroupID: s.Cgroup, Local: eventEndpoint(s.Family, s.Local, s.Sport), Remote: eventEndpoint(s.Family, s.Remote, s.Dport), Kind: kind, Reason: eventReason(kind, s.Reason, e.drops), Count: 1, Timeout: kind == "retrans" && s.Reason == 1})
	}
	return result, nil
}
