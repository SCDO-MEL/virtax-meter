// SPDX-License-Identifier: GPL-2.0
// virtax-meter v0.5.0 eBPF dataplane — coexists with Virtax TCX programs,
// enforces LPM Trie CIDR + port deny rules, per-VM token-bucket egress rate
// limiting (TCX_DROP), per-VM KVM VM-exit reason telemetry, and compact
// RingBuffer real-time flow & policy-drop telemetry (flow_events).

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define PAYLOAD_SAMPLE_LEN 384

#define POLICY_MODE_AUDIT   0
#define POLICY_MODE_ENFORCE 1

#define REASON_NONE         0
#define REASON_DENIED_CIDR  (1 << 0)
#define REASON_DENIED_PORT  (1 << 1)
#define REASON_RATE_LIMITED (1 << 2)

#define FLOW_DIR_EGRESS      0
#define FLOW_DIR_INGRESS     1

#define ACTION_ALLOW_TCP_SYN 1
#define ACTION_DROP_CIDR     2
#define ACTION_DROP_RATE     3
#define ACTION_DROP_PORT     4

#define RL_ALERT_COOLDOWN_NS 200000000ULL /* 200 ms between throttle ringbuf alerts */
#define RL_MAX_ELAPSED_NS    10000000000ULL /* clamp 10s to prevent u64 overflow */

struct tap_counters {
    __u64 tx_packets;
    __u64 tx_bytes;
    __u64 rx_packets;
    __u64 rx_bytes;
    __u64 tx_dropped_packets;
    __u64 tx_dropped_bytes;
    __u64 tx_throttled_packets;
    __u64 tx_throttled_bytes;
    __u64 last_seen_ns;
};

struct kvm_counters {
    __u64 vcpu_run_ns;
    __u64 vm_exits;
    __u64 last_entry_ns;
};

struct kvm_exit_key {
    __u32 tgid;
    __u32 reason;
};

struct lpm_ipv4_key {
    __u32 prefixlen;
    __u32 ipv4_be;
};

struct meter_ratelimit_cfg {
    struct bpf_spin_lock lock;
    __u32 _pad;
    __u64 rate_bytes_per_sec;
    __u64 burst_bytes;
    __u64 tokens_bytes;
    __u64 last_ns;
    __u64 last_alert_ns;
};

struct egress_event {
    __u64 ts_ns;
    __u32 ifindex;
    __u32 src_ip_v4;
    __u32 dst_ip_v4;
    __u16 src_port;
    __u16 dst_port;
    __u8  proto;
    __u8  tcp_flags;
    __u16 sample_len;
    __u32 pkt_len;
    __u8  enforced;
    __u8  policy_reason;
    __u16 _pad;
    __u8  payload_sample[PAYLOAD_SAMPLE_LEN];
};

/* Compact real-time kernel flow & policy-drop event (32 bytes, naturally aligned) */
struct flow_event {
    __u64 ts_ns;
    __u32 ifindex;
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u32 bytes;
    __u8  proto;
    __u8  direction;
    __u8  action;
    __u8  pad;
};

/* Matches /sys/kernel/tracing/events/kvm/kvm_exit/format on Linux 6.18+ / 7.0 x86_64 */
struct trace_event_raw_kvm_exit {
    __u64 _common;      /* offset 0..7 */
    __u32 exit_reason;  /* offset 8 */
    __u32 _pad;         /* offset 12 */
    __u64 guest_rip;    /* offset 16 */
    __u32 isa;          /* offset 24 */
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct tap_counters);
} meter_tap_counters SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct kvm_counters);
} meter_kvm_counters SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, __u64);
} meter_vcpu_entry SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct kvm_exit_key);
    __type(value, __u64);
} kvm_exit_reason_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} meter_egress_rb SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18); /* 256 KiB compact real-time flow & drop telemetry */
} flow_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u32);
} policy_mode_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_ipv4_key);
    __type(value, __u8);
} policy_deny_cidrs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u16);
    __type(value, __u8);
} policy_deny_ports SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct meter_ratelimit_cfg);
} policy_ratelimit_map SEC(".maps");

static __always_inline void update_tap(
    __u32 ifindex,
    __u64 len,
    int is_tx,
    int policy_dropped,
    int rate_throttled
) {
    struct tap_counters *c = bpf_map_lookup_elem(&meter_tap_counters, &ifindex);
    __u64 now = bpf_ktime_get_ns();
    if (!c) {
        struct tap_counters init = {};
        if (is_tx) {
            init.tx_packets = 1;
            init.tx_bytes = len;
            if (policy_dropped) {
                init.tx_dropped_packets = 1;
                init.tx_dropped_bytes = len;
            }
            if (rate_throttled) {
                init.tx_throttled_packets = 1;
                init.tx_throttled_bytes = len;
            }
        } else {
            init.rx_packets = 1;
            init.rx_bytes = len;
        }
        init.last_seen_ns = now;
        bpf_map_update_elem(&meter_tap_counters, &ifindex, &init, BPF_ANY);
        return;
    }
    if (is_tx) {
        c->tx_packets += 1;
        c->tx_bytes += len;
        if (policy_dropped) {
            c->tx_dropped_packets += 1;
            c->tx_dropped_bytes += len;
        }
        if (rate_throttled) {
            c->tx_throttled_packets += 1;
            c->tx_throttled_bytes += len;
        }
    } else {
        c->rx_packets += 1;
        c->rx_bytes += len;
    }
    c->last_seen_ns = now;
}

static __always_inline void emit_flow_event(
    __u64 ts_ns,
    __u32 ifindex,
    __u32 src_ip,
    __u32 dst_ip,
    __u16 src_port,
    __u16 dst_port,
    __u32 bytes,
    __u8 proto,
    __u8 direction,
    __u8 action
) {
    struct flow_event *fe = bpf_ringbuf_reserve(&flow_events, sizeof(*fe), 0);
    if (!fe)
        return;
    fe->ts_ns = ts_ns;
    fe->ifindex = ifindex;
    fe->src_ip = src_ip;
    fe->dst_ip = dst_ip;
    fe->src_port = src_port;
    fe->dst_port = dst_port;
    fe->bytes = bytes;
    fe->proto = proto;
    fe->direction = direction;
    fe->action = action;
    fe->pad = 0;
    bpf_ringbuf_submit(fe, 0);
}

SEC("tcx/ingress")
int virtax_meter_tx(struct __sk_buff *skb) {
    __u32 ifindex = skb->ifindex;
    __u64 pkt_len = skb->len;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        update_tap(ifindex, pkt_len, 1, 0, 0);
        return TCX_NEXT;
    }
    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        update_tap(ifindex, pkt_len, 1, 0, 0);
        return TCX_NEXT;
    }

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) {
        update_tap(ifindex, pkt_len, 1, 0, 0);
        return TCX_NEXT;
    }

    __u32 ip_hdr_len = ip->ihl * 4;
    if (ip_hdr_len < sizeof(*ip)) {
        update_tap(ifindex, pkt_len, 1, 0, 0);
        return TCX_NEXT;
    }

    __u16 src_port = 0, dst_port = 0;
    __u8 tcp_flags = 0;
    __u32 l4_offset = sizeof(*eth) + ip_hdr_len;
    __u32 payload_offset = 0;
    int emit = 0;
    int is_tcp_syn = 0;

    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ip + ip_hdr_len;
        if ((void *)(tcp + 1) > data_end) {
            update_tap(ifindex, pkt_len, 1, 0, 0);
            return TCX_NEXT;
        }
        src_port = bpf_ntohs(tcp->source);
        dst_port = bpf_ntohs(tcp->dest);
        tcp_flags = ((__u8 *)tcp)[13];
        __u32 tcp_hdr_len = tcp->doff * 4;
        payload_offset = l4_offset + tcp_hdr_len;
        if ((tcp_flags & 0x02) && !(tcp_flags & 0x10)) {
            is_tcp_syn = 1;
            emit = 1;
        } else if ((tcp_flags & 0x02) || dst_port == 443) {
            emit = 1;
        }
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)ip + ip_hdr_len;
        if ((void *)(udp + 1) > data_end) {
            update_tap(ifindex, pkt_len, 1, 0, 0);
            return TCX_NEXT;
        }
        src_port = bpf_ntohs(udp->source);
        dst_port = bpf_ntohs(udp->dest);
        payload_offset = l4_offset + sizeof(*udp);
        if (dst_port == 53 || dst_port == 443 || dst_port > 1024)
            emit = 1;
    }

    // 1. In-kernel security policy: LPM Trie CIDR + port hash
    __u8 policy_reason = REASON_NONE;
    struct lpm_ipv4_key lpm_key = {
        .prefixlen = 32,
        .ipv4_be = ip->daddr,
    };
    /* Materialize lookups as scalar 0/1 before combining: otherwise clang may
     * evaluate "policy_reason != REASON_NONE" by OR-ing the two map-value
     * pointers, which the verifier rejects ("bitwise operator on pointer"). */
    __u8 hit_cidr = bpf_map_lookup_elem(&policy_deny_cidrs, &lpm_key) ? 1 : 0;
    __u8 hit_port = 0;
    if (dst_port != 0) {
        __u16 port_key = dst_port;
        hit_port = bpf_map_lookup_elem(&policy_deny_ports, &port_key) ? 1 : 0;
    }
    barrier_var(hit_cidr);
    barrier_var(hit_port);
    if (hit_cidr)
        policy_reason |= REASON_DENIED_CIDR;
    if (hit_port)
        policy_reason |= REASON_DENIED_PORT;

    __u8 policy_enforced = 0;
    if (policy_reason != REASON_NONE) {
        emit = 1;
        __u32 *mode = bpf_map_lookup_elem(&policy_mode_map, &ifindex);
        if (mode && *mode == POLICY_MODE_ENFORCE) {
            policy_enforced = 1;
        }
    }

    // 2. Per-microVM in-kernel token-bucket egress rate limiter
    __u8 rate_throttled = 0;
    int emit_rl = 0;
    if (!policy_enforced) {
        struct meter_ratelimit_cfg *rl = bpf_map_lookup_elem(&policy_ratelimit_map, &ifindex);
        if (rl) {
            __u64 now = bpf_ktime_get_ns();
            bpf_spin_lock(&rl->lock);
            if (rl->rate_bytes_per_sec > 0) {
                if (rl->last_ns == 0) {
                    rl->last_ns = now;
                    rl->tokens_bytes = rl->burst_bytes;
                } else if (now > rl->last_ns) {
                    __u64 elapsed = now - rl->last_ns;
                    if (elapsed > RL_MAX_ELAPSED_NS)
                        elapsed = RL_MAX_ELAPSED_NS;
                    __u64 add = (elapsed * rl->rate_bytes_per_sec) / 1000000000ULL;
                    if (add > 0) {
                        rl->tokens_bytes += add;
                        if (rl->tokens_bytes > rl->burst_bytes)
                            rl->tokens_bytes = rl->burst_bytes;
                        rl->last_ns = now;
                    }
                }
                if (rl->tokens_bytes >= pkt_len) {
                    rl->tokens_bytes -= pkt_len;
                } else {
                    rate_throttled = 1;
                    if (now >= rl->last_alert_ns + RL_ALERT_COOLDOWN_NS) {
                        rl->last_alert_ns = now;
                        emit_rl = 1;
                    }
                }
            }
            bpf_spin_unlock(&rl->lock);
            if (rate_throttled) {
                policy_reason |= REASON_RATE_LIMITED;
                if (emit_rl)
                    emit = 1;
            }
        }
    }

    __u8 enforced = (policy_enforced || rate_throttled) ? 1 : 0;
    update_tap(ifindex, pkt_len, 1, policy_enforced, rate_throttled);

    // 3. Emit compact real-time flow_events RingBuffer telemetry
    __u8 flow_action = 0;
    if (policy_enforced) {
        flow_action = hit_cidr ? ACTION_DROP_CIDR : ACTION_DROP_PORT;
    } else if (rate_throttled && emit_rl) {
        flow_action = ACTION_DROP_RATE;
    } else if (!enforced && is_tcp_syn) {
        flow_action = ACTION_ALLOW_TCP_SYN;
    }
    if (flow_action != 0) {
        emit_flow_event(
            bpf_ktime_get_ns(),
            ifindex,
            ip->saddr,
            ip->daddr,
            src_port,
            dst_port,
            skb->len,
            ip->protocol,
            FLOW_DIR_EGRESS,
            flow_action
        );
    }

    if (emit) {
        struct egress_event *ev = bpf_ringbuf_reserve(&meter_egress_rb, sizeof(*ev), 0);
        if (ev) {
            ev->ts_ns = bpf_ktime_get_ns();
            ev->ifindex = ifindex;
            ev->src_ip_v4 = ip->saddr;
            ev->dst_ip_v4 = ip->daddr;
            ev->src_port = src_port;
            ev->dst_port = dst_port;
            ev->proto = ip->protocol;
            ev->tcp_flags = tcp_flags;
            ev->pkt_len = skb->len;
            ev->sample_len = 0;
            ev->enforced = enforced;
            ev->policy_reason = policy_reason;
            ev->_pad = 0;

            if (payload_offset > 0 && payload_offset < skb->len) {
                __u64 avail = (__u64)(skb->len - payload_offset);
                if (avail > PAYLOAD_SAMPLE_LEN)
                    avail = PAYLOAD_SAMPLE_LEN;
                asm volatile("" : "+r"(avail));
                if (avail > 0) {
                    if (bpf_skb_load_bytes(skb, payload_offset, ev->payload_sample, avail) == 0) {
                        ev->sample_len = (__u16)avail;
                    }
                }
            }
            bpf_ringbuf_submit(ev, 0);
        }
    }

    if (enforced) {
        return TCX_DROP;
    }

    return TCX_NEXT;
}

SEC("tcx/egress")
int virtax_meter_rx(struct __sk_buff *skb) {
    update_tap(skb->ifindex, skb->len, 0, 0, 0);
    return TCX_NEXT;
}

SEC("tracepoint/kvm/kvm_entry")
int virtax_meter_kvm_entry(void *ctx __attribute__((unused))) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tid = (__u32)pid_tgid;
    __u64 now = bpf_ktime_get_ns();
    bpf_map_update_elem(&meter_vcpu_entry, &tid, &now, BPF_ANY);
    return 0;
}

SEC("tracepoint/kvm/kvm_exit")
int virtax_meter_kvm_exit(struct trace_event_raw_kvm_exit *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tid = (__u32)pid_tgid;
    __u32 tgid = (__u32)(pid_tgid >> 32);

    // Record per-TGID KVM VM-exit reason breakdown
    __u32 reason = ctx->exit_reason & 0xffff;
    struct kvm_exit_key rk = { .tgid = tgid, .reason = reason };
    __u64 *rcnt = bpf_map_lookup_elem(&kvm_exit_reason_map, &rk);
    if (rcnt) {
        *rcnt += 1;
    } else {
        __u64 one = 1;
        bpf_map_update_elem(&kvm_exit_reason_map, &rk, &one, BPF_ANY);
    }

    __u64 *start = bpf_map_lookup_elem(&meter_vcpu_entry, &tid);
    if (!start)
        return 0;
    __u64 now = bpf_ktime_get_ns();
    __u64 delta = (now > *start) ? (now - *start) : 0;

    struct kvm_counters *c = bpf_map_lookup_elem(&meter_kvm_counters, &tgid);
    if (!c) {
        struct kvm_counters init = {
            .vcpu_run_ns = delta,
            .vm_exits = 1,
            .last_entry_ns = *start,
        };
        bpf_map_update_elem(&meter_kvm_counters, &tgid, &init, BPF_ANY);
    } else {
        __sync_fetch_and_add(&c->vcpu_run_ns, delta);
        __sync_fetch_and_add(&c->vm_exits, 1);
        c->last_entry_ns = *start;
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
