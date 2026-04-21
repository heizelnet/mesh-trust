/**
 * tls_audit.bpf.c - TLS handshake auditing via uretprobe on SSL_do_handshake
 *
 * Captures (client_random, server_random, role, process context, cert pointers)
 * for each successful TLS handshake. Userspace agent enriches with SPIFFE
 * identity by parsing certificates.
 *
 * Hooks:
 *   uprobe/SSL_do_handshake   — save SSL* pointer at entry
 *   uretprobe/SSL_do_handshake — extract handshake params on success (ret==1)
 */
#include "tls_audit.bpf.h"

char LICENSE[] SEC("license") = "GPL";

/* ============================================================================
 * uprobe: SSL_do_handshake entry — save SSL* pointer per thread
 * ============================================================================ */

SEC("uprobe")
int uprobe_ssl_do_handshake(struct pt_regs *ctx)
{
    __u64 ssl_ptr = PT_REGS_PARM1(ctx);
    if (!ssl_ptr) return 0;

    __u64 pt = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&ssl_entry_map, &pt, &ssl_ptr, BPF_ANY);
    return 0;
}

/* ============================================================================
 * uretprobe: SSL_do_handshake return — extract handshake parameters
 *
 * Only processes successful handshakes (ret == 1).
 * Reads client_random and server_random from the SSL struct using
 * configurable offsets (OpenSSL 3.x direct or BoringSSL via s3 pointer).
 * ============================================================================ */

SEC("uretprobe")
int uretprobe_ssl_do_handshake(struct pt_regs *ctx)
{
    int ret = (int)PT_REGS_RC(ctx);
    if (ret != 1) return 0;  /* only successful handshakes */

    __u64 pt = bpf_get_current_pid_tgid();

    /* Recover SSL* saved at entry */
    __u64 *ssl_ptr_p = bpf_map_lookup_elem(&ssl_entry_map, &pt);
    if (!ssl_ptr_p) return 0;
    __u64 ssl_ptr = *ssl_ptr_p;
    bpf_map_delete_elem(&ssl_entry_map, &pt);

    /* Read configurable offsets */
    __u32 key = 0;
    struct ssl_offsets *offsets = bpf_map_lookup_elem(&ssl_offsets_map, &key);
    __u32 cr_off, sr_off;
    __u8 is_boring = 0;

    if (offsets) {
        cr_off = offsets->client_random_off;
        sr_off = offsets->server_random_off;
        is_boring = offsets->is_boringssl;
    } else {
        /* Default: OpenSSL 3.0.13 */
        cr_off = OSSL3_CLIENT_RANDOM_OFF;
        sr_off = OSSL3_SERVER_RANDOM_OFF;
    }

    /* Reserve ring buffer event */
    struct tls_handshake_event *ev = RESERVE_TLS_EV();
    if (!ev) return 0;

    init_hdr(&ev->hdr, EVENT_TLS_HANDSHAKE);

    /* --- Read client_random and server_random --- */
    if (is_boring) {
        /* BoringSSL: ssl->s3 (ptr at ssl+s3_off) → s3->client_random */
        __u64 s3 = 0;
        if (bpf_probe_read_user(&s3, sizeof(s3),
                                (void *)(ssl_ptr + BORING_SSL_S3_OFF)) < 0 || !s3)
            goto discard;

        if (bpf_probe_read_user(ev->client_random, TLS_RANDOM_SIZE,
                                (void *)(s3 + cr_off)) < 0)
            goto discard;
        if (bpf_probe_read_user(ev->server_random, TLS_RANDOM_SIZE,
                                (void *)(s3 + sr_off)) < 0)
            goto discard;
    } else {
        /* OpenSSL 3.x: direct offsets from SSL* */
        if (bpf_probe_read_user(ev->client_random, TLS_RANDOM_SIZE,
                                (void *)(ssl_ptr + cr_off)) < 0)
            goto discard;
        if (bpf_probe_read_user(ev->server_random, TLS_RANDOM_SIZE,
                                (void *)(ssl_ptr + sr_off)) < 0)
            goto discard;
    }

    /* --- Determine role from ssl->server field --- */
    if (is_boring) {
        /* BoringSSL: ssl+0xa4, bit 0 = is_server */
        __u8 flags = 0;
        bpf_probe_read_user(&flags, sizeof(flags),
                            (void *)(ssl_ptr + BORING_SERVER_FLAG_OFF));
        ev->role = (flags & 0x1) ? ROLE_SERVER : ROLE_CLIENT;
    } else {
        /* OpenSSL 3.x: ssl+0x38, int 0=client 1=server */
        __u32 is_server = 0;
        bpf_probe_read_user(&is_server, sizeof(is_server),
                            (void *)(ssl_ptr + OSSL3_SERVER_FLAG_OFF));
        ev->role = is_server ? ROLE_SERVER : ROLE_CLIENT;
    }

    /* --- Process context --- */
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));

    /* --- Certificate pointers (for userspace /proc/PID/mem reading) --- */
    if (!is_boring) {
        /* OpenSSL 3.x: local cert = **(*(ssl+0x898)) */
        __u64 cert_ptr = 0;
        if (bpf_probe_read_user(&cert_ptr, sizeof(cert_ptr),
                                (void *)(ssl_ptr + OSSL3_CERT_OFF)) == 0 && cert_ptr) {
            __u64 key_ptr = 0;
            if (bpf_probe_read_user(&key_ptr, sizeof(key_ptr),
                                    (void *)cert_ptr) == 0 && key_ptr) {
                __u64 x509_ptr = 0;
                bpf_probe_read_user(&x509_ptr, sizeof(x509_ptr), (void *)key_ptr);
                ev->local_cert_ptr = x509_ptr;
            }
        }

        /* Peer cert = *(*(ssl+0x918) + 0x2b8) */
        __u64 session_ptr = 0;
        if (bpf_probe_read_user(&session_ptr, sizeof(session_ptr),
                                (void *)(ssl_ptr + OSSL3_SESSION_OFF)) == 0 && session_ptr) {
            __u64 peer_x509 = 0;
            bpf_probe_read_user(&peer_x509, sizeof(peer_x509),
                                (void *)(session_ptr + OSSL3_SESSION_PEER_OFF));
            ev->peer_cert_ptr = peer_x509;
        }
    }

    /* --- Cross-node hop token (eStitch compatibility) --- */
    ev->cross_node_hop_token = gen_cross_node_token(ev->client_random);

    bpf_ringbuf_submit(ev, 0);
    return 0;

discard:
    bpf_ringbuf_discard(ev, 0);
    return 0;
}
