//go:build ignore

#include "include/compat.h"
#include "include/bpf_helpers.h"

struct layout {
    __u32 socket, file, inode, number, family, protocol, state;
    __u32 local4, remote4, local6, remote6, sport, dport;
    __u32 arg1;
    __u32 skb_sk, use_cgroup, cgroup, kn, id, first_drop;
};
const volatile struct layout fields = {};

struct sample {
    __u64 inode, cgroup;
    __u8 local[16], remote[16];
    __u16 sport, dport, family, kind;
    __u32 reason, reserved;
};

#define BPF_MAP_TYPE_QUEUE 22
#define BPF_MAP_TYPE_ARRAY 2
struct {
    __uint(type, BPF_MAP_TYPE_QUEUE);
    __uint(max_entries, 8192);
    __type(value, struct sample);
} samples SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, __u64);
} event_inodes SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, __u64);
} event_cgroups SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} lost_events SEC(".maps");

#define READ(dst, base, field) bpf_probe_read_kernel(&(dst), sizeof(dst), (void *)((base) + fields.field))
static __always_inline __u64 ptr(__u64 addr, __u32 offset) {
    __u64 value = 0;
    if (addr)
        bpf_probe_read_kernel(&value, sizeof(value), (void *)(addr + offset));
    return value;
}

// The listener owns SYN-ACKs, but the request socket supplies the peer tuple.
static __always_inline int emit(__u64 sk, __u64 tuple, __u16 kind, __u32 reason) {
    struct sample s = {.kind = kind, .reason = reason};
    __u8 state = 0;
    if (!sk || !tuple || READ(s.family, tuple, family) || (s.family != 2 && s.family != 10))
        return 0;
    // Timewait and request sockets have only the common prefix of a full sock.
    if (READ(state, sk, state) || state == 6 || state == 12)
        return 0;
    if (kind == 5 || kind == 6) {
        __u16 proto = 0;
        if (READ(proto, sk, protocol) || proto != 6)
            return 0;
    }

    if (fields.use_cgroup) {
        __u64 cg = ptr(sk, fields.cgroup);
        s.cgroup = ptr(ptr(cg, fields.kn), fields.id);
    } else {
        __u64 file = ptr(ptr(sk, fields.socket), fields.file);
        s.inode = ptr(ptr(file, fields.inode), fields.number);
        if (!s.inode)
            return 0;
        __u64 *owner = bpf_map_lookup_elem(&event_inodes, &s.inode);
        if (!owner)
            return 0;
        s.cgroup = *owner;
    }
    if (!s.cgroup || !bpf_map_lookup_elem(&event_cgroups, &s.cgroup))
        return 0;
    if (READ(s.sport, tuple, sport) || READ(s.dport, tuple, dport))
        return 0;
    s.dport = __builtin_bswap16(s.dport);
    if (s.family == 2) {
        if (bpf_probe_read_kernel(s.local, 4, (void *)(tuple + fields.local4)) ||
            bpf_probe_read_kernel(s.remote, 4, (void *)(tuple + fields.remote4)))
            return 0;
    } else if (READ(s.local, tuple, local6) || READ(s.remote, tuple, remote6))
        return 0;
    if (bpf_map_push_elem(&samples, &s, 0)) {
        __u32 zero = 0;
        __u64 *lost = bpf_map_lookup_elem(&lost_events, &zero);
        if (lost)
            __sync_fetch_and_add(lost, 1);
    }
    return 0;
}

// The timer runs synchronously in BH-disabled context. Match the same
// socket and CPU, and bound stale state if a return probe is missed.
struct timer_context { __u64 sk, start; };
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct timer_context);
} active_timer SEC(".maps");

static __always_inline struct timer_context *timer_slot(void) {
    __u32 zero = 0;
    return bpf_map_lookup_elem(&active_timer, &zero);
}
SEC("kprobe/tcp_retransmit_timer")
int timer_enter(void *ctx) {
    struct timer_context *t = timer_slot();
    if (t) {
        t->sk = ptr((__u64)ctx, fields.arg1);
        t->start = bpf_ktime_get_ns();
    }
    return 0;
}
SEC("kretprobe/tcp_retransmit_timer")
int timer_leave(void *ctx) {
    struct timer_context *t = timer_slot();
    if (t)
        t->sk = 0;
    return 0;
}

SEC("raw_tp/tcp_retransmit_skb")
int on_retrans(__u64 *a) {
    struct timer_context *t = timer_slot();
    __u32 timeout = t && t->sk == a[0] && bpf_ktime_get_ns() - t->start < 100000000ULL;
    return emit(a[0], a[0], 1, timeout);
}
SEC("raw_tp/tcp_retransmit_synack")
int on_synack(__u64 *a) { return emit(a[0], a[1], 2, 0); }
SEC("raw_tp/tcp_receive_reset")
int on_reset_rx(__u64 *a) { return emit(a[0], a[0], 3, 0); }
SEC("raw_tp/tcp_send_reset")
int on_reset_tx(__u64 *a) { return emit(a[0], a[0], 4, 0); }
SEC("raw_tp/inet_sock_set_state")
int on_state(__u64 *a) { return emit(a[0], a[0], 5, a[2]); }
SEC("raw_tp/kfree_skb")
int on_drop(__u64 *a) {
    if ((__u32)a[2] < fields.first_drop)
        return 0;
    __u64 sk = ptr(a[0], fields.skb_sk);
    return emit(sk, sk, 6, a[2]);
}

char LICENSE[] SEC("license") = "GPL";
