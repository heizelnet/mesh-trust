package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"KCC_PoC/common/log"
	"KCC_PoC/common/types"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 -type ev_hdr -type tls_handshake_event -type ssl_offsets tlsAudit bpf/tls_audit.bpf.c -- -O3 -g -Wall -target bpf -D__TARGET_ARCH_x86 -Ibpf -I../common/bpf

var (
	flagLibSSL       = flag.String("libssl", "", "Path to libssl.so (auto-detect if empty)")
	flagClusterID    = flag.String("cluster-id", "", "Cluster identifier (or CLUSTER_ID env)")
	flagLogLevel     = flag.String("log-level", "info", "Log level: debug, info, warn, error")
	flagCertDir      = flag.String("cert-dir", "", "Static cert dir for SPIFFE (test mode). In production, auto-detects from /proc/PID/root")
	flagBoringSSL    = flag.Bool("boringssl", false, "Target is BoringSSL (e.g., Envoy)")
	flagCorrelatorURL = flag.String("correlator-url", "", "Correlator endpoint (e.g., http://10.10.0.71:8080). If set, events are POSTed automatically")
)

func main() {
	flag.Parse()
	log.SetLogLevel(*flagLogLevel)

	clusterID := *flagClusterID
	if clusterID == "" {
		clusterID = os.Getenv("CLUSTER_ID")
	}
	if clusterID == "" {
		clusterID = "default"
	}

	nodeName, _ := os.Hostname()

	// Find libssl.so
	libsslPath := *flagLibSSL
	if libsslPath == "" {
		libsslPath = findLibSSL()
	}
	if libsslPath == "" {
		log.Errf("Cannot find libssl.so. Specify with -libssl flag.")
		os.Exit(1)
	}
	log.Printf("Using libssl: %s", libsslPath)

	// Initialize cert resolver for SPIFFE identity extraction
	certResolver := NewCertResolver(*flagCertDir)
	log.Printf("CertResolver initialized (static-cert-dir=%q)", *flagCertDir)

	// Remove rlimit for BPF
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Errf("Failed to remove memlock rlimit: %v", err)
		os.Exit(1)
	}

	// Load BPF objects
	objs := tlsAuditObjects{}
	if err := loadTlsAuditObjects(&objs, nil); err != nil {
		log.Errf("Failed to load BPF objects: %v", err)
		os.Exit(1)
	}
	defer objs.Close()

	// Configure SSL offsets
	configureOffsets(&objs, *flagBoringSSL)

	// Resolve SSL_do_handshake symbol
	ex, err := link.OpenExecutable(libsslPath)
	if err != nil {
		log.Errf("Failed to open executable %s: %v", libsslPath, err)
		os.Exit(1)
	}

	// Attach uprobe (entry)
	upEntry, err := ex.Uprobe("SSL_do_handshake", objs.UprobeSslDoHandshake, nil)
	if err != nil {
		log.Errf("Failed to attach uprobe on SSL_do_handshake: %v", err)
		os.Exit(1)
	}
	defer upEntry.Close()
	log.Printf("Attached uprobe on SSL_do_handshake")

	// Attach uretprobe (return)
	upRet, err := ex.Uretprobe("SSL_do_handshake", objs.UretprobeSslDoHandshake, nil)
	if err != nil {
		log.Errf("Failed to attach uretprobe on SSL_do_handshake: %v", err)
		os.Exit(1)
	}
	defer upRet.Close()
	log.Printf("Attached uretprobe on SSL_do_handshake")

	// Read ring buffer events
	rd, err := ringbuf.NewReader(objs.TlsEvents)
	if err != nil {
		log.Errf("Failed to create ring buffer reader: %v", err)
		os.Exit(1)
	}
	defer rd.Close()

	// Set up correlator forwarder
	var forwarder *correlatorForwarder
	if *flagCorrelatorURL != "" {
		forwarder = newCorrelatorForwarder(*flagCorrelatorURL)
		log.Printf("Correlator forwarding enabled: %s", *flagCorrelatorURL)
	}

	log.Printf("Agent started: cluster=%s node=%s", clusterID, nodeName)

	// Signal handling
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sig
		log.Printf("Shutting down...")
		rd.Close()
	}()

	// Event loop
	encoder := json.NewEncoder(os.Stdout)
	for {
		record, err := rd.Read()
		if err != nil {
			if err == ringbuf.ErrClosed {
				break
			}
			log.Warnf("Ring buffer read error: %v", err)
			continue
		}

		event, err := parseHandshakeEvent(record.RawSample)
		if err != nil {
			log.Debugf("Failed to parse event: %v", err)
			continue
		}

		// Build HalfSessionEvent
		halfSession := types.HalfSessionEvent{
			ClusterID:    clusterID,
			NodeName:     nodeName,
			Timestamp:    event.Hdr.Ts,
			Role:         determineRole(event),
			HopRole:      types.HopEndpoint,
			ClientRandom: hex.EncodeToString(event.ClientRandom[:]),
			ServerRandom: hex.EncodeToString(event.ServerRandom[:]),
			PID:          event.Hdr.Pid,
			Comm:         nullTermStr(event.Comm[:]),
		}

		// Resolve exe path
		halfSession.ExePath = readExePath(event.Hdr.Pid)

		// SPIFFE identity: resolve from process cert files
		localSVID, localSerial := certResolver.ResolveLocal(event.Hdr.Pid)
		halfSession.LocalSVID = localSVID
		halfSession.LocalCertSerial = localSerial

		log.Debugf("Handshake: pid=%d comm=%s role=%s local_svid=%s cr=%s...",
			halfSession.PID, halfSession.Comm, halfSession.Role,
			halfSession.LocalSVID, halfSession.ClientRandom[:16])

		// Emit JSONL to stdout
		if err := encoder.Encode(halfSession); err != nil {
			log.Warnf("JSON encode error: %v", err)
		}

		// Forward to correlator
		if forwarder != nil {
			forwarder.forward(halfSession)
		}
	}
}

// correlatorForwarder sends HalfSessionEvents to the correlator via HTTP POST.
type correlatorForwarder struct {
	endpoint string
	client   *http.Client
}

func newCorrelatorForwarder(baseURL string) *correlatorForwarder {
	return &correlatorForwarder{
		endpoint: strings.TrimRight(baseURL, "/") + "/events",
		client: &http.Client{
			Timeout: 5 * time.Second,
		},
	}
}

func (f *correlatorForwarder) forward(ev types.HalfSessionEvent) {
	body, err := json.Marshal(ev)
	if err != nil {
		log.Warnf("Failed to marshal event for correlator: %v", err)
		return
	}

	go func() {
		resp, err := f.client.Post(f.endpoint, "application/json", bytes.NewReader(body))
		if err != nil {
			log.Warnf("Failed to forward to correlator: %v", err)
			return
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusCreated {
			log.Printf("Correlator: session matched")
		}
	}()
}

// configureOffsets writes SSL struct offsets into the BPF map.
func configureOffsets(objs *tlsAuditObjects, isBoringSSL bool) {
	offsets := tlsAuditSslOffsets{}
	if isBoringSSL {
		offsets.ClientRandomOff = 0x30 // s3->client_random offset
		offsets.ServerRandomOff = 0x10 // s3->server_random offset (before client_random)
		offsets.IsBoringssl = 1
	} else {
		offsets.ClientRandomOff = 0x160 // OSSL3_CLIENT_RANDOM_OFF
		offsets.ServerRandomOff = 0x140 // OSSL3_SERVER_RANDOM_OFF
		offsets.IsBoringssl = 0
	}

	key := uint32(0)
	if err := objs.SslOffsetsMap.Update(key, offsets, ebpf.UpdateAny); err != nil {
		log.Warnf("Failed to configure SSL offsets: %v", err)
	} else {
		if isBoringSSL {
			log.Printf("Configured for BoringSSL")
		} else {
			log.Printf("Configured for OpenSSL 3.x (client_random@0x%x, server_random@0x%x)",
				offsets.ClientRandomOff, offsets.ServerRandomOff)
		}
	}
}

// parseHandshakeEvent decodes the raw BPF ring buffer sample.
func parseHandshakeEvent(raw []byte) (*tlsAuditTlsHandshakeEvent, error) {
	var event tlsAuditTlsHandshakeEvent
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &event); err != nil {
		return nil, fmt.Errorf("binary decode: %w", err)
	}
	return &event, nil
}

// determineRole reads the role set by eBPF from ssl->server field.
func determineRole(ev *tlsAuditTlsHandshakeEvent) types.SessionRole {
	switch ev.Role {
	case 1:
		return types.RoleClient
	case 2:
		return types.RoleServer
	default:
		return types.SessionRole("unknown")
	}
}

// findLibSSL searches for libssl.so in common paths.
func findLibSSL() string {
	candidates := []string{
		"/usr/lib/x86_64-linux-gnu/libssl.so.3",
		"/usr/lib/x86_64-linux-gnu/libssl.so",
		"/usr/lib/libssl.so.3",
		"/usr/lib/libssl.so",
		"/lib/x86_64-linux-gnu/libssl.so.3",
	}
	for _, path := range candidates {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}

	matches, _ := filepath.Glob("/proc/*/maps")
	for _, m := range matches {
		data, err := os.ReadFile(m)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, "libssl") && strings.Contains(line, ".so") {
				parts := strings.Fields(line)
				if len(parts) >= 6 {
					path := parts[len(parts)-1]
					if _, err := os.Stat(path); err == nil {
						return path
					}
				}
			}
		}
	}
	return ""
}

// readExePath reads /proc/PID/exe to get the process executable path.
func readExePath(pid uint32) string {
	path, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return ""
	}
	return path
}

// nullTermStr converts a null-terminated byte slice to a Go string.
func nullTermStr(b []byte) string {
	n := bytes.IndexByte(b, 0)
	if n < 0 {
		return string(b)
	}
	return string(b[:n])
}
