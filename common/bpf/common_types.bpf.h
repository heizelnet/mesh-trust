/**
 * common_types.bpf.h - Shared BPF type definitions for KCC_PoC
 *
 * Follows eStitch_PoC conventions: pure types, no maps.
 */

#pragma once

#ifndef __TARGET_ARCH_x86
#define __TARGET_ARCH_x86
#endif

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

/* ============================================================================
 * Constants
 * ============================================================================ */

#define TLS_RANDOM_SIZE      32
#define MAX_COMM_LEN         16

/* Session role: who initiated the TLS handshake */
#define ROLE_CLIENT  1
#define ROLE_SERVER  2

/* Hop role: where in the multi-hop path this observation sits.
 * "endpoint" for current short paper; gateway roles for future extension. */
#define HOP_ENDPOINT         0
#define HOP_GATEWAY_INGRESS  1
#define HOP_GATEWAY_EGRESS   2

/* FNV-1a hash constants (for cross-node hop_token compatibility with eStitch) */
#define FNV_OFFSET_BASIS 0xcbf29ce484222325ULL
#define FNV_PRIME        0x100000001b3ULL

/* ============================================================================
 * Event Header (same structure as eStitch for tooling compatibility)
 * ============================================================================ */

typedef struct ev_hdr {
    __u64 ts;
    __u32 netns;
    __u32 pid;
    __u32 tid;
    __u32 ifindex;
    __u64 cgroup_id;
    __u16 event_id;
    __u16 pad;
} ev_hdr_t;

/* ============================================================================
 * Helpers
 * ============================================================================ */

static __always_inline void init_hdr(ev_hdr_t *h, __u16 eid) {
    __u64 tgid = bpf_get_current_pid_tgid();
    h->ts = bpf_ktime_get_ns();
    h->netns = 0;
    h->pid = tgid >> 32;
    h->tid = tgid & 0xFFFFFFFF;
    h->ifindex = 0;
    h->cgroup_id = bpf_get_current_cgroup_id();
    h->event_id = eid;
    h->pad = 0;
}

/* FNV-1a helpers */
static __always_inline __u64 fnv_u32(__u64 h, __u32 v) {
    __u8 *b = (__u8 *)&v;
    #pragma unroll
    for (int i = 0; i < 4; i++) {
        h ^= b[i];
        h *= FNV_PRIME;
    }
    return h;
}

static __always_inline __u64 fnv_u8(__u64 h, __u8 v) {
    h ^= v;
    h *= FNV_PRIME;
    return h;
}

/* ============================================================================
 * BTF Type Exports
 * ============================================================================ */

const struct ev_hdr *unused_ev_hdr __attribute__((unused));
