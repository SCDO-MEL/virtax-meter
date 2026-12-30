#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#define MAX_TAPS 256
#define PAYLOAD_SAMPLE_LEN 384

struct tap_counters {
    uint64_t tx_packets;
    uint64_t tx_bytes;
    uint64_t rx_packets;
    uint64_t rx_bytes;
    uint64_t tx_dropped_packets;
    uint64_t tx_dropped_bytes;
    uint64_t tx_throttled_packets;
    uint64_t tx_throttled_bytes;
    uint64_t last_seen_ns;
};

struct kvm_counters {
    uint64_t vcpu_run_ns;
    uint64_t vm_exits;
    uint64_t last_entry_ns;
};

struct kvm_exit_key {
    uint32_t tgid;
    uint32_t reason;
};

struct kvm_exit_stat {
    uint32_t reason;
    uint32_t _pad;
    uint64_t count;
};

struct lpm_ipv4_key {
    uint32_t prefixlen;
    uint32_t ipv4_be;
};

struct meter_ratelimit_cfg {
    struct bpf_spin_lock lock;
    uint32_t _pad;
    uint64_t rate_bytes_per_sec;
    uint64_t burst_bytes;
    uint64_t tokens_bytes;
    uint64_t last_ns;
    uint64_t last_alert_ns;
};

struct egress_event {
    uint64_t ts_ns;
    uint32_t ifindex;
    uint32_t src_ip_v4;
    uint32_t dst_ip_v4;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  proto;
    uint8_t  tcp_flags;
    uint16_t sample_len;
    uint32_t pkt_len;
    uint8_t  enforced;
    uint8_t  policy_reason;
    uint16_t _pad;
    uint8_t  payload_sample[PAYLOAD_SAMPLE_LEN];
};

struct flow_event {
    uint64_t ts_ns;
    uint32_t ifindex;
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t bytes;
    uint8_t  proto;
    uint8_t  direction;
    uint8_t  action;
    uint8_t  pad;
};

typedef void (*egress_cb_t)(const struct egress_event *ev, void *user_data);
typedef void (*flow_cb_t)(const struct flow_event *ev, void *user_data);

struct tap_link_entry {
    uint32_t ifindex;
    int tx_link_fd;
    int rx_link_fd;
    int reused;
};

#define PIN_PATH_MAX 512

struct meter_bpf_ctx {
    struct bpf_object *obj;
    struct bpf_program *prog_tx;
    struct bpf_program *prog_rx;
    struct bpf_link *kvm_entry_link;
    struct bpf_link *kvm_exit_link;
    int map_tap_fd;
    int map_kvm_fd;
    int map_kvm_reasons_fd;
    int map_rb_fd;
    int map_flow_rb_fd;
    int map_policy_mode_fd;
    int map_policy_cidrs_fd;
    int map_policy_ports_fd;
    int map_policy_rl_fd;
    int num_cpus;
    struct ring_buffer *rb;
    egress_cb_t cb;
    void *user_data;
    flow_cb_t flow_cb;
    void *flow_user_data;
    struct tap_link_entry taps[MAX_TAPS];
    int tap_count;
    /* bpffs pinning (graceful daemon restart). pin_dir is empty when inactive. */
    char pin_dir[PIN_PATH_MAX];
    int pinned;
    int reused_maps;
    int reused_links;
};

static int rb_trampoline(void *ctx, void *data, size_t size) {
    struct meter_bpf_ctx *m = (struct meter_bpf_ctx *)ctx;
    if (m->cb && size >= sizeof(struct egress_event)) {
        m->cb((const struct egress_event *)data, m->user_data);
    }
    return 0;
}

static int flow_rb_trampoline(void *ctx, void *data, size_t size) {
    struct meter_bpf_ctx *m = (struct meter_bpf_ctx *)ctx;
    if (m->flow_cb && size >= sizeof(struct flow_event)) {
        m->flow_cb((const struct flow_event *)data, m->flow_user_data);
    }
    return 0;
}


/* ------------------------------------------------------------------ */
/* bpffs pinning: keep maps and TCX links alive across daemon restarts */
/* ------------------------------------------------------------------ */

static int pin_join(char *out, size_t out_len, const char *dir, const char *name) {
    size_t dl = strlen(dir);
    size_t nl = strlen(name);
    if (dl + 1 + nl + 1 > out_len) return -ENAMETOOLONG;
    memcpy(out, dir, dl);
    out[dl] = '/';
    memcpy(out + dl + 1, name, nl + 1);
    return 0;
}

static int is_bpffs(const char *path) {
    struct statfs sfs;
    if (statfs(path, &sfs) != 0) return 0;
    return (unsigned long)sfs.f_type == (unsigned long)BPF_FS_MAGIC;
}

/* Internal libbpf maps (.rodata, .bss, .data, .kconfig) are never pinned. */
static int is_internal_map(const char *name) {
    return !name || name[0] == '.' || strchr(name, '.') != NULL;
}

/* Remove every pin file directly inside pin_dir (maps and TCX links). */
static void unpin_all_in_dir(const char *pin_dir) {
    DIR *d = opendir(pin_dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char path[PIN_PATH_MAX];
        if (pin_join(path, sizeof(path), pin_dir, de->d_name) == 0) {
            (void)unlink(path);
        }
    }
    closedir(d);
}

/* Try to activate pin_dir. Returns 1 when pinning is active, 0 otherwise. */
static int setup_pin_dir(const char *pin_dir) {
    if (!pin_dir || pin_dir[0] == '\0') return 0;
    if (strlen(pin_dir) >= PIN_PATH_MAX - 64) {
        fprintf(stderr, "meter_bpf: pin path too long, running unpinned\n");
        return 0;
    }
    if (mkdir(pin_dir, 0700) != 0 && errno != EEXIST) {
        fprintf(stderr, "meter_bpf: cannot create pin dir %s: %s; running unpinned\n",
                pin_dir, strerror(errno));
        return 0;
    }
    if (!is_bpffs(pin_dir)) {
        fprintf(stderr, "meter_bpf: %s is not on a bpffs mount; running unpinned\n", pin_dir);
        return 0;
    }
    if (access(pin_dir, W_OK | X_OK) != 0) {
        fprintf(stderr, "meter_bpf: pin dir %s not writable: %s; running unpinned\n",
                pin_dir, strerror(errno));
        return 0;
    }
    return 1;
}

/* Before load: reuse every pinned map left behind by a previous daemon run. */
static int reuse_pinned_maps(struct bpf_object *obj, const char *pin_dir) {
    int reused = 0;
    struct bpf_map *map;
    bpf_object__for_each_map(map, obj) {
        const char *name = bpf_map__name(map);
        if (is_internal_map(name)) continue;
        char path[PIN_PATH_MAX];
        if (pin_join(path, sizeof(path), pin_dir, name) != 0) continue;
        int fd = bpf_obj_get(path);
        if (fd < 0) continue;
        int rc = bpf_map__reuse_fd(map, fd);
        close(fd); /* bpf_map__reuse_fd() dups the fd */
        if (rc == 0) {
            reused++;
        } else {
            fprintf(stderr, "meter_bpf: cannot reuse pinned map %s: %s\n", path, strerror(-rc));
        }
    }
    return reused;
}

/* After load: pin every map that is not pinned yet. Returns pinned map count. */
static int pin_loaded_maps(struct bpf_object *obj, const char *pin_dir) {
    int pinned = 0;
    struct bpf_map *map;
    bpf_object__for_each_map(map, obj) {
        const char *name = bpf_map__name(map);
        if (is_internal_map(name)) continue;
        char path[PIN_PATH_MAX];
        if (pin_join(path, sizeof(path), pin_dir, name) != 0) continue;
        if (access(path, F_OK) == 0) {
            pinned++;
            continue;
        }
        int rc = bpf_map__pin(map, path);
        if (rc == 0 || rc == -EEXIST) {
            pinned++;
        } else {
            fprintf(stderr, "meter_bpf: failed to pin map %s: %s\n", path, strerror(-rc));
        }
    }
    return pinned;
}

static void link_pin_path(char *out, size_t out_len, const char *pin_dir,
                          const char *dir_tag, uint32_t ifindex) {
    char name[64];
    snprintf(name, sizeof(name), "%s_if%u", dir_tag, ifindex);
    (void)pin_join(out, out_len, pin_dir, name);
}

/*
 * Open a pinned TCX link if it exists and is still attached to ifindex with the
 * expected attach type. Returns a dup'd fd owned by the caller, or -1.
 * A stale pin (interface gone, link detached) is unlinked.
 */
static int open_pinned_tcx_link(const char *path, uint32_t ifindex, enum bpf_attach_type attach_type) {
    if (access(path, F_OK) != 0) return -1;
    struct bpf_link *link = bpf_link__open(path);
    if (!link) {
        (void)unlink(path);
        return -1;
    }
    struct bpf_link_info info;
    memset(&info, 0, sizeof(info));
    __u32 len = sizeof(info);
    int fd = bpf_link__fd(link);
    int ok = fd >= 0 &&
             bpf_link_get_info_by_fd(fd, &info, &len) == 0 &&
             info.type == BPF_LINK_TYPE_TCX &&
             info.tcx.ifindex == ifindex &&
             info.tcx.attach_type == (__u32)attach_type &&
             info.prog_id != 0;
    int out = -1;
    if (ok) {
        out = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    }
    /* Closing the libbpf wrapper does not detach a pinned link. */
    bpf_link__destroy(link);
    if (!ok) {
        (void)unlink(path);
    }
    return out;
}

struct meter_bpf_ctx *meter_bpf_open_and_load_ex(
    const char *obj_path,
    const char *pin_dir,
    int reset_pins,
    egress_cb_t cb,
    void *user_data
) {
    struct meter_bpf_ctx *m = calloc(1, sizeof(*m));
    if (!m) return NULL;
    m->cb = cb;
    m->user_data = user_data;
    m->num_cpus = libbpf_num_possible_cpus();
    if (m->num_cpus <= 0) m->num_cpus = 1;

    int want_pin = setup_pin_dir(pin_dir);
    if (want_pin) {
        snprintf(m->pin_dir, sizeof(m->pin_dir), "%s", pin_dir);
        if (reset_pins) unpin_all_in_dir(m->pin_dir);
    }

    m->obj = bpf_object__open_file(obj_path, NULL);
    if (!m->obj) {
        fprintf(stderr, "meter_bpf: failed to open %s: %s\n", obj_path, strerror(errno));
        free(m);
        return NULL;
    }
    if (want_pin && !reset_pins) {
        m->reused_maps = reuse_pinned_maps(m->obj, m->pin_dir);
    }
    /* Gracefully disable KVM tracepoint autoload on minimal kernels lacking tracefs. */
    if (access("/sys/kernel/tracing/events/kvm/kvm_entry/id", R_OK) != 0 &&
        access("/sys/kernel/debug/tracing/events/kvm/kvm_entry/id", R_OK) != 0) {
        struct bpf_program *tp_ke = bpf_object__find_program_by_name(m->obj, "virtax_meter_kvm_entry");
        struct bpf_program *tp_kx = bpf_object__find_program_by_name(m->obj, "virtax_meter_kvm_exit");
        if (tp_ke) bpf_program__set_autoload(tp_ke, false);
        if (tp_kx) bpf_program__set_autoload(tp_kx, false);
    }
    if (bpf_object__load(m->obj) != 0) {
        if (m->reused_maps == 0) {
            fprintf(stderr, "meter_bpf: failed to load %s: %s\n", obj_path, strerror(errno));
            bpf_object__close(m->obj);
            free(m);
            return NULL;
        }
        /* Pinned maps from an incompatible previous build: drop pins, load fresh maps. */
        fprintf(stderr, "meter_bpf: load with %d reused pinned maps failed (%s); retrying with fresh maps\n",
                m->reused_maps, strerror(errno));
        bpf_object__close(m->obj);
        unpin_all_in_dir(m->pin_dir);
        m->reused_maps = 0;
        m->obj = bpf_object__open_file(obj_path, NULL);
        if (!m->obj) {
            fprintf(stderr, "meter_bpf: failed to open %s: %s\n", obj_path, strerror(errno));
            free(m);
            return NULL;
        }
        if (access("/sys/kernel/tracing/events/kvm/kvm_entry/id", R_OK) != 0 &&
            access("/sys/kernel/debug/tracing/events/kvm/kvm_entry/id", R_OK) != 0) {
            struct bpf_program *tp_ke = bpf_object__find_program_by_name(m->obj, "virtax_meter_kvm_entry");
            struct bpf_program *tp_kx = bpf_object__find_program_by_name(m->obj, "virtax_meter_kvm_exit");
            if (tp_ke) bpf_program__set_autoload(tp_ke, false);
            if (tp_kx) bpf_program__set_autoload(tp_kx, false);
        }
        if (bpf_object__load(m->obj) != 0) {
            fprintf(stderr, "meter_bpf: failed to load %s: %s\n", obj_path, strerror(errno));
            bpf_object__close(m->obj);
            free(m);
            return NULL;
        }
    }
    if (want_pin) {
        int pinned_maps = pin_loaded_maps(m->obj, m->pin_dir);
        m->pinned = pinned_maps > 0;
        if (!m->pinned) {
            fprintf(stderr, "meter_bpf: no maps could be pinned in %s; running unpinned\n", m->pin_dir);
            m->pin_dir[0] = '\0';
        }
    }

    m->prog_tx = bpf_object__find_program_by_name(m->obj, "virtax_meter_tx");
    m->prog_rx = bpf_object__find_program_by_name(m->obj, "virtax_meter_rx");
    struct bpf_program *p_ke = bpf_object__find_program_by_name(m->obj, "virtax_meter_kvm_entry");
    struct bpf_program *p_kx = bpf_object__find_program_by_name(m->obj, "virtax_meter_kvm_exit");

    m->map_tap_fd          = bpf_object__find_map_fd_by_name(m->obj, "meter_tap_counters");
    m->map_kvm_fd          = bpf_object__find_map_fd_by_name(m->obj, "meter_kvm_counters");
    m->map_kvm_reasons_fd  = bpf_object__find_map_fd_by_name(m->obj, "kvm_exit_reason_map");
    m->map_rb_fd           = bpf_object__find_map_fd_by_name(m->obj, "meter_egress_rb");
    m->map_flow_rb_fd      = bpf_object__find_map_fd_by_name(m->obj, "flow_events");
    m->map_policy_mode_fd  = bpf_object__find_map_fd_by_name(m->obj, "policy_mode_map");
    m->map_policy_cidrs_fd = bpf_object__find_map_fd_by_name(m->obj, "policy_deny_cidrs");
    m->map_policy_ports_fd = bpf_object__find_map_fd_by_name(m->obj, "policy_deny_ports");
    m->map_policy_rl_fd    = bpf_object__find_map_fd_by_name(m->obj, "policy_ratelimit_map");

    if (!m->prog_tx || !m->prog_rx ||
        m->map_tap_fd < 0 || m->map_kvm_fd < 0 || m->map_kvm_reasons_fd < 0 ||
        m->map_rb_fd < 0 || m->map_flow_rb_fd < 0 || m->map_policy_mode_fd < 0 ||
        m->map_policy_cidrs_fd < 0 || m->map_policy_ports_fd < 0 ||
        m->map_policy_rl_fd < 0) {
        fprintf(stderr, "meter_bpf: missing expected programs or maps\n");
        bpf_object__close(m->obj);
        free(m);
        return NULL;
    }

    if (p_ke && bpf_program__autoload(p_ke)) m->kvm_entry_link = bpf_program__attach(p_ke);
    if (p_kx && bpf_program__autoload(p_kx)) m->kvm_exit_link  = bpf_program__attach(p_kx);

    m->rb = ring_buffer__new(m->map_rb_fd, rb_trampoline, m, NULL);
    if (!m->rb) {
        fprintf(stderr, "meter_bpf: failed to create ringbuf\n");
    } else if (ring_buffer__add(m->rb, m->map_flow_rb_fd, flow_rb_trampoline, m) != 0) {
        fprintf(stderr, "meter_bpf: failed to add flow_events ringbuf\n");
    }
    return m;
}

struct meter_bpf_ctx *meter_bpf_open_and_load(
    const char *obj_path,
    egress_cb_t cb,
    void *user_data
) {
    return meter_bpf_open_and_load_ex(obj_path, NULL, 0, cb, user_data);
}

int meter_bpf_is_pinned(const struct meter_bpf_ctx *m) {
    return m ? m->pinned : 0;
}

int meter_bpf_reused_maps(const struct meter_bpf_ctx *m) {
    return m ? m->reused_maps : 0;
}

int meter_bpf_reused_links(const struct meter_bpf_ctx *m) {
    return m ? m->reused_links : 0;
}

void meter_bpf_set_flow_cb(struct meter_bpf_ctx *m, flow_cb_t cb, void *user_data) {
    if (!m) return;
    m->flow_cb = cb;
    m->flow_user_data = user_data;
}

int meter_bpf_attach_tap(struct meter_bpf_ctx *m, uint32_t ifindex) {
    if (!m) return -EINVAL;
    for (int i = 0; i < m->tap_count; i++) {
        if (m->taps[i].ifindex == ifindex) return 0;
    }
    if (m->tap_count >= MAX_TAPS) return -ENOMEM;

    if (m->pinned) {
        char tx_path[PIN_PATH_MAX], rx_path[PIN_PATH_MAX];
        link_pin_path(tx_path, sizeof(tx_path), m->pin_dir, "tx", ifindex);
        link_pin_path(rx_path, sizeof(rx_path), m->pin_dir, "rx", ifindex);
        int ptx = open_pinned_tcx_link(tx_path, ifindex, BPF_TCX_INGRESS);
        int prx = open_pinned_tcx_link(rx_path, ifindex, BPF_TCX_EGRESS);
        if (ptx >= 0 && prx >= 0) {
            /* Previous daemon run left both links attached: reuse without re-attaching. */
            m->taps[m->tap_count].ifindex = ifindex;
            m->taps[m->tap_count].tx_link_fd = ptx;
            m->taps[m->tap_count].rx_link_fd = prx;
            m->taps[m->tap_count].reused = 1;
            m->tap_count++;
            m->reused_links += 2;
            return 0;
        }
        /* Partial or stale pins: drop them and attach fresh links below. */
        if (ptx >= 0) close(ptx);
        if (prx >= 0) close(prx);
        (void)unlink(tx_path);
        (void)unlink(rx_path);
    }

    int tx_fd = bpf_program__fd(m->prog_tx);
    int rx_fd = bpf_program__fd(m->prog_rx);

    LIBBPF_OPTS(bpf_link_create_opts, tx_opts);
    tx_opts.flags = BPF_F_BEFORE;
    int tx_link = bpf_link_create(tx_fd, ifindex, BPF_TCX_INGRESS, &tx_opts);
    if (tx_link < 0) {
        fprintf(stderr, "meter_bpf: attach tcx/ingress ifindex=%u failed: %s\n", ifindex, strerror(-tx_link));
        return tx_link;
    }

    LIBBPF_OPTS(bpf_link_create_opts, rx_opts);
    int rx_link = bpf_link_create(rx_fd, ifindex, BPF_TCX_EGRESS, &rx_opts);
    if (rx_link < 0) {
        fprintf(stderr, "meter_bpf: attach tcx/egress ifindex=%u failed: %s\n", ifindex, strerror(-rx_link));
        close(tx_link);
        return rx_link;
    }

    m->taps[m->tap_count].ifindex = ifindex;
    m->taps[m->tap_count].tx_link_fd = tx_link;
    m->taps[m->tap_count].rx_link_fd = rx_link;
    m->taps[m->tap_count].reused = 0;
    m->tap_count++;

    if (m->pinned) {
        char tx_path[PIN_PATH_MAX], rx_path[PIN_PATH_MAX];
        link_pin_path(tx_path, sizeof(tx_path), m->pin_dir, "tx", ifindex);
        link_pin_path(rx_path, sizeof(rx_path), m->pin_dir, "rx", ifindex);
        if (bpf_obj_pin(tx_link, tx_path) != 0) {
            fprintf(stderr, "meter_bpf: failed to pin TCX link %s: %s\n", tx_path, strerror(errno));
        }
        if (bpf_obj_pin(rx_link, rx_path) != 0) {
            fprintf(stderr, "meter_bpf: failed to pin TCX link %s: %s\n", rx_path, strerror(errno));
        }
    }
    return 0;
}

int meter_bpf_detach_tap(struct meter_bpf_ctx *m, uint32_t ifindex) {
    if (!m) return -EINVAL;
    for (int i = 0; i < m->tap_count; i++) {
        if (m->taps[i].ifindex == ifindex) {
            if (m->pinned) {
                /* Explicit detach (VM stopped/destroyed): unpin and detach. */
                char tx_path[PIN_PATH_MAX], rx_path[PIN_PATH_MAX];
                link_pin_path(tx_path, sizeof(tx_path), m->pin_dir, "tx", ifindex);
                link_pin_path(rx_path, sizeof(rx_path), m->pin_dir, "rx", ifindex);
                (void)unlink(tx_path);
                (void)unlink(rx_path);
                if (m->taps[i].tx_link_fd >= 0) (void)bpf_link_detach(m->taps[i].tx_link_fd);
                if (m->taps[i].rx_link_fd >= 0) (void)bpf_link_detach(m->taps[i].rx_link_fd);
            }
            if (m->taps[i].tx_link_fd >= 0) close(m->taps[i].tx_link_fd);
            if (m->taps[i].rx_link_fd >= 0) close(m->taps[i].rx_link_fd);
            m->taps[i] = m->taps[m->tap_count - 1];
            m->tap_count--;
            return 0;
        }
    }
    return 0;
}

int meter_bpf_read_tap(struct meter_bpf_ctx *m, uint32_t ifindex, struct tap_counters *out) {
    if (!m || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    struct tap_counters *percpu = calloc((size_t)m->num_cpus, sizeof(struct tap_counters));
    if (!percpu) return -ENOMEM;

    int rc = bpf_map_lookup_elem(m->map_tap_fd, &ifindex, percpu);
    if (rc == 0) {
        for (int i = 0; i < m->num_cpus; i++) {
            out->tx_packets           += percpu[i].tx_packets;
            out->tx_bytes             += percpu[i].tx_bytes;
            out->rx_packets           += percpu[i].rx_packets;
            out->rx_bytes             += percpu[i].rx_bytes;
            out->tx_dropped_packets   += percpu[i].tx_dropped_packets;
            out->tx_dropped_bytes     += percpu[i].tx_dropped_bytes;
            out->tx_throttled_packets += percpu[i].tx_throttled_packets;
            out->tx_throttled_bytes   += percpu[i].tx_throttled_bytes;
            if (percpu[i].last_seen_ns > out->last_seen_ns)
                out->last_seen_ns = percpu[i].last_seen_ns;
        }
    }
    free(percpu);
    return rc;
}

int meter_bpf_read_kvm(struct meter_bpf_ctx *m, uint32_t tgid, struct kvm_counters *out) {
    if (!m || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    return bpf_map_lookup_elem(m->map_kvm_fd, &tgid, out);
}

int meter_bpf_read_kvm_exits(
    struct meter_bpf_ctx *m,
    uint32_t tgid,
    struct kvm_exit_stat *out,
    int max_out
) {
    if (!m || !out || max_out <= 0 || m->map_kvm_reasons_fd < 0) return 0;
    uint64_t *percpu = calloc((size_t)m->num_cpus, sizeof(uint64_t));
    if (!percpu) return 0;

    struct kvm_exit_key key = {0}, next_key = {0};
    struct kvm_exit_key *cur = NULL;
    int count = 0;

    while (bpf_map_get_next_key(m->map_kvm_reasons_fd, cur, &next_key) == 0) {
        if (next_key.tgid == tgid && count < max_out) {
            memset(percpu, 0, (size_t)m->num_cpus * sizeof(uint64_t));
            if (bpf_map_lookup_elem(m->map_kvm_reasons_fd, &next_key, percpu) == 0) {
                uint64_t sum = 0;
                for (int i = 0; i < m->num_cpus; i++) {
                    sum += percpu[i];
                }
                if (sum > 0) {
                    out[count].reason = next_key.reason;
                    out[count]._pad = 0;
                    out[count].count = sum;
                    count++;
                }
            }
        }
        key = next_key;
        cur = &key;
    }

    free(percpu);
    return count;
}

int meter_bpf_set_policy_mode(struct meter_bpf_ctx *m, uint32_t ifindex, uint32_t mode) {
    if (!m || m->map_policy_mode_fd < 0) return -EINVAL;
    return bpf_map_update_elem(m->map_policy_mode_fd, &ifindex, &mode, BPF_ANY);
}

int meter_bpf_clear_policy_mode(struct meter_bpf_ctx *m, uint32_t ifindex) {
    if (!m || m->map_policy_mode_fd < 0) return -EINVAL;
    return bpf_map_delete_elem(m->map_policy_mode_fd, &ifindex);
}

int meter_bpf_set_ratelimit(
    struct meter_bpf_ctx *m,
    uint32_t ifindex,
    uint64_t rate_bytes_per_sec,
    uint64_t burst_bytes
) {
    if (!m || m->map_policy_rl_fd < 0) return -EINVAL;
    if (rate_bytes_per_sec == 0) {
        return bpf_map_delete_elem(m->map_policy_rl_fd, &ifindex);
    }
    struct meter_ratelimit_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.rate_bytes_per_sec = rate_bytes_per_sec;
    cfg.burst_bytes = (burst_bytes > 0) ? burst_bytes : rate_bytes_per_sec;
    cfg.tokens_bytes = cfg.burst_bytes;
    cfg.last_ns = 0;
    cfg.last_alert_ns = 0;
    return bpf_map_update_elem(m->map_policy_rl_fd, &ifindex, &cfg, BPF_ANY);
}

int meter_bpf_clear_ratelimit(struct meter_bpf_ctx *m, uint32_t ifindex) {
    if (!m || m->map_policy_rl_fd < 0) return -EINVAL;
    return bpf_map_delete_elem(m->map_policy_rl_fd, &ifindex);
}

int meter_bpf_add_deny_cidr(struct meter_bpf_ctx *m, uint32_t ipv4_be, uint32_t prefixlen) {
    if (!m || m->map_policy_cidrs_fd < 0 || prefixlen > 32) return -EINVAL;
    struct lpm_ipv4_key key = { .prefixlen = prefixlen, .ipv4_be = ipv4_be };
    uint8_t val = 1;
    return bpf_map_update_elem(m->map_policy_cidrs_fd, &key, &val, BPF_ANY);
}

int meter_bpf_del_deny_cidr(struct meter_bpf_ctx *m, uint32_t ipv4_be, uint32_t prefixlen) {
    if (!m || m->map_policy_cidrs_fd < 0 || prefixlen > 32) return -EINVAL;
    struct lpm_ipv4_key key = { .prefixlen = prefixlen, .ipv4_be = ipv4_be };
    return bpf_map_delete_elem(m->map_policy_cidrs_fd, &key);
}

int meter_bpf_add_deny_port(struct meter_bpf_ctx *m, uint16_t dst_port) {
    if (!m || m->map_policy_ports_fd < 0) return -EINVAL;
    uint8_t val = 1;
    return bpf_map_update_elem(m->map_policy_ports_fd, &dst_port, &val, BPF_ANY);
}

int meter_bpf_del_deny_port(struct meter_bpf_ctx *m, uint16_t dst_port) {
    if (!m || m->map_policy_ports_fd < 0) return -EINVAL;
    return bpf_map_delete_elem(m->map_policy_ports_fd, &dst_port);
}

int meter_bpf_poll_ringbuf(struct meter_bpf_ctx *m, int timeout_ms) {
    if (!m || !m->rb) return 0;
    return ring_buffer__poll(m->rb, timeout_ms);
}


int meter_bpf_tap_was_reused(const struct meter_bpf_ctx *m, uint32_t ifindex) {
    if (!m) return 0;
    for (int i = 0; i < m->tap_count; i++) {
        if (m->taps[i].ifindex == ifindex) return m->taps[i].reused ? 1 : 0;
    }
    return 0;
}

/* Read pinned policy_mode_map. Returns 0 and writes *mode when present, -ENOENT when absent. */
int meter_bpf_get_policy_mode(struct meter_bpf_ctx *m, uint32_t ifindex, uint32_t *mode) {
    if (!m || !mode || m->map_policy_mode_fd < 0) return -EINVAL;
    uint32_t value = 0;
    int rc = bpf_map_lookup_elem(m->map_policy_mode_fd, &ifindex, &value);
    if (rc != 0) return -ENOENT;
    *mode = value;
    return 0;
}

/* Read pinned policy_ratelimit_map. Returns 0 when present, -ENOENT when absent (unlimited). */
int meter_bpf_get_ratelimit(
    struct meter_bpf_ctx *m,
    uint32_t ifindex,
    uint64_t *rate_bytes_per_sec,
    uint64_t *burst_bytes
) {
    if (!m || !rate_bytes_per_sec || !burst_bytes || m->map_policy_rl_fd < 0) return -EINVAL;
    struct meter_ratelimit_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    int rc = bpf_map_lookup_elem(m->map_policy_rl_fd, &ifindex, &cfg);
    if (rc != 0) return -ENOENT;
    *rate_bytes_per_sec = cfg.rate_bytes_per_sec;
    *burst_bytes = cfg.burst_bytes;
    return 0;
}

int meter_bpf_list_deny_cidrs(struct meter_bpf_ctx *m, struct lpm_ipv4_key *out, int max_out) {
    if (!m || m->map_policy_cidrs_fd < 0 || max_out < 0) return -EINVAL;
    if (max_out == 0 || !out) return 0;
    struct lpm_ipv4_key key = {0}, next_key = {0};
    struct lpm_ipv4_key *cur = NULL;
    int count = 0;
    while (count < max_out && bpf_map_get_next_key(m->map_policy_cidrs_fd, cur, &next_key) == 0) {
        out[count++] = next_key;
        key = next_key;
        cur = &key;
    }
    return count;
}

int meter_bpf_list_deny_ports(struct meter_bpf_ctx *m, uint16_t *out, int max_out) {
    if (!m || m->map_policy_ports_fd < 0 || max_out < 0) return -EINVAL;
    if (max_out == 0 || !out) return 0;
    uint16_t key = 0, next_key = 0;
    uint16_t *cur = NULL;
    int count = 0;
    while (count < max_out && bpf_map_get_next_key(m->map_policy_ports_fd, cur, &next_key) == 0) {
        out[count++] = next_key;
        key = next_key;
        cur = &key;
    }
    return count;
}

void meter_bpf_close(struct meter_bpf_ctx *m) {
    if (!m) return;
    for (int i = 0; i < m->tap_count; i++) {
        if (m->taps[i].tx_link_fd >= 0) close(m->taps[i].tx_link_fd);
        if (m->taps[i].rx_link_fd >= 0) close(m->taps[i].rx_link_fd);
    }
    if (m->rb) ring_buffer__free(m->rb);
    if (m->kvm_entry_link) bpf_link__destroy(m->kvm_entry_link);
    if (m->kvm_exit_link) bpf_link__destroy(m->kvm_exit_link);
    if (m->obj) bpf_object__close(m->obj);
    free(m);
}
