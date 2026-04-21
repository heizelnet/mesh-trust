/**
 * tls_audit.bpf.h - TLS handshake audit: types, maps, and SSL struct offsets
 *
 * Captures TLS handshake parameters (client_random, server_random) and
 * certificate pointers via uretprobe on SSL_do_handshake. The agent
 * extracts SPIFFE identities from certificates in userspace.
 */
#pragma once

#include "../../common/bpf/common_types.bpf.h"

/* ============================================================================
 * SSL Struct Offsets
 *
 * These offsets are for OpenSSL 3.0.13 (Ubuntu 24.04 libssl3t64).
 * Determined via disassembly of SSL_get_client_random, SSL_get_server_random,
 * SSL_get_certificate, and SSL_get0_peer_certificate.
 *
 * For BoringSSL (Envoy), different offsets apply — see BORING_* constants.
 * ============================================================================ */

/* --- OpenSSL 3.0.13 offsets (default) --- */

/* client_random and server_random are stored directly in the SSL struct
 * (not behind an s3 pointer as in earlier OpenSSL versions).
 * SSL_get_server_random: lea 0x140(%rdi),%rsi
 * SSL_get_client_random: lea 0x160(%rdi),%rsi */
#define OSSL3_SERVER_RANDOM_OFF    0x140
#define OSSL3_CLIENT_RANDOM_OFF    0x160

/* SSL_get_certificate: mov 0x898(%rdi),%rax; mov (%rax),%rax; mov (%rax),%rax
 * ssl->cert (CERT*) -> cert->key (CERT_PKEY*) -> key->x509 (X509*) */
#define OSSL3_CERT_OFF             0x898

/* SSL_get0_peer_certificate: mov 0x918(%rdi),%rax; mov 0x2b8(%rax),%rax
 * ssl->session (SSL_SESSION*) -> session->peer (X509*) at +0x2b8 */
#define OSSL3_SESSION_OFF          0x918
#define OSSL3_SESSION_PEER_OFF     0x2b8

/* SSL_is_server: mov 0x38(%rdi),%eax
 * ssl->server (int): 0 = client, 1 = server */
#define OSSL3_SERVER_FLAG_OFF      0x38

/* --- BoringSSL offsets (Envoy/Istio) --- */
/* s3 struct layout (from disassembly of Envoy's BoringSSL):
 *   s3+0x10: server_random[32]
 *   s3+0x30: client_random[32]
 * Note: server_random is BEFORE client_random, not after. */
#define BORING_SSL_S3_OFF              0x30
#define BORING_S3_CLIENT_RANDOM_OFF    0x30
#define BORING_S3_SERVER_RANDOM_OFF    0x10

/* BoringSSL SSL_is_server: movzbl 0xa4(%rdi),%eax; and $0x1,%eax
 * ssl + 0xa4, bit 0 = server flag */
#define BORING_SERVER_FLAG_OFF         0xa4

/* ============================================================================
 * Configurable Offsets (populated by userspace agent at load time)
 * ============================================================================ */

struct ssl_offsets {
    __u32 client_random_off;     /* offset from SSL* to client_random[32] */
    __u32 server_random_off;     /* offset from SSL* to server_random[32] */
    __u8  is_boringssl;          /* 1 = BoringSSL (read via s3 pointer), 0 = OpenSSL (direct) */
    __u8  pad[3];
};

/* ============================================================================
 * Event Types
 * ============================================================================ */

enum tls_audit_event_type {
    EVENT_TLS_HANDSHAKE = 100,   /* successful handshake captured */
};

/* Main event: emitted on successful SSL_do_handshake return.
 * Contains cryptographic correlation keys and process context.
 * Certificate DER bytes are NOT included (parsed in userspace). */
struct tls_handshake_event {
    ev_hdr_t hdr;

    /* TLS handshake randomness — primary correlation keys */
    __u8  client_random[TLS_RANDOM_SIZE];
    __u8  server_random[TLS_RANDOM_SIZE];

    /* Session role: ROLE_CLIENT or ROLE_SERVER */
    __u32 role;

    /* Process context */
    __u8  comm[MAX_COMM_LEN];

    /* X509 pointers (userspace uses /proc/PID/mem to read cert DER) */
    __u64 local_cert_ptr;
    __u64 peer_cert_ptr;

    /* Cross-node hop_token: FNV-1a(client_random) for eStitch compatibility */
    __u64 cross_node_hop_token;
};

/* ============================================================================
 * BTF Type Exports
 * ============================================================================ */

const struct tls_handshake_event *unused_tls_hs_event __attribute__((unused));
const struct ssl_offsets *unused_ssl_offsets __attribute__((unused));

/* ============================================================================
 * Maps
 * ============================================================================ */

/* Ring buffer for handshake events → userspace */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);  /* 4 MB */
} tls_events SEC(".maps");

/* SSL_do_handshake entry → save SSL* pointer per thread */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);     /* pid_tgid */
    __type(value, __u64);   /* SSL* userspace pointer */
} ssl_entry_map SEC(".maps");

/* Configurable SSL struct offsets (index 0 = active config) */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ssl_offsets);
} ssl_offsets_map SEC(".maps");

/* ============================================================================
 * Helpers
 * ============================================================================ */

/* Hash 32 bytes of TLS client_random into a 64-bit cross-node hop token.
 * Compatible with eStitch_PoC R2-L7-mesh gen_cross_node_token(). */
static __always_inline __u64 gen_cross_node_token(__u8 *random) {
    __u64 h = FNV_OFFSET_BASIS;
    __u32 *w = (__u32 *)random;
    #pragma unroll
    for (int i = 0; i < 8; i++)
        h = fnv_u32(h, w[i]);
    return h;
}

#define RESERVE_TLS_EV() ({ \
    struct tls_handshake_event *_ev = bpf_ringbuf_reserve(&tls_events, sizeof(struct tls_handshake_event), 0); \
    if (_ev) __builtin_memset(_ev, 0, sizeof(*_ev)); \
    _ev; })
