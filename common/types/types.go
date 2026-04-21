package types

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// HopRole identifies where in a multi-hop path this observation sits.
type HopRole string

const (
	HopEndpoint       HopRole = "endpoint"
	HopGatewayIngress HopRole = "gateway_ingress"
	HopGatewayEgress  HopRole = "gateway_egress"
)

// SessionRole identifies which side of the TLS handshake was observed.
type SessionRole string

const (
	RoleClient SessionRole = "client"
	RoleServer SessionRole = "server"
)

// HalfSessionEvent represents one side of a cross-cluster mTLS session,
// observed by a per-node eBPF agent. Two matching HalfSessionEvents from
// different clusters are correlated into a single AuditRecord.
type HalfSessionEvent struct {
	// Metadata
	ClusterID string `json:"cluster_id"`
	NodeName  string `json:"node_name"`
	Timestamp uint64 `json:"timestamp"`
	Role      SessionRole `json:"role"`
	HopRole   HopRole     `json:"hop_role"`

	// TLS handshake evidence (primary correlation keys)
	ClientRandom string `json:"client_random"` // hex-encoded 32 bytes
	ServerRandom string `json:"server_random"` // hex-encoded 32 bytes

	// SPIFFE identity (from X.509 SAN URI)
	LocalSVID string `json:"local_svid"`
	PeerSVID  string `json:"peer_svid"`

	// Certificate metadata
	LocalCertSerial string `json:"local_cert_serial,omitempty"`
	PeerCertSerial  string `json:"peer_cert_serial,omitempty"`

	// Process context
	PID     uint32 `json:"pid"`
	Comm    string `json:"comm"`
	ExePath string `json:"exe_path,omitempty"`
}

// SessionKey returns the composite key used for two-stage correlation:
// (client_random, server_random) provides 512 bits of unique entropy.
func (e *HalfSessionEvent) SessionKey() string {
	return e.ClientRandom + ":" + e.ServerRandom
}

// IdentityPair returns the ordered SPIFFE identity pair for stage-1 grouping.
// For a client half, this is (local=client_svid, peer=server_svid).
// For a server half, this is (local=server_svid, peer=client_svid).
// The canonical form always puts client identity first.
func (e *HalfSessionEvent) IdentityPair() string {
	if e.Role == RoleClient {
		return e.LocalSVID + " -> " + e.PeerSVID
	}
	return e.PeerSVID + " -> " + e.LocalSVID
}

// AuditRecord is the correlated output: one complete cross-cluster session
// reconstructed from two HalfSessionEvents.
type AuditRecord struct {
	SessionID      string           `json:"session_id"`
	Timestamp      time.Time        `json:"timestamp"`
	ClientIdentity string           `json:"client_identity"`
	ServerIdentity string           `json:"server_identity"`
	ClientHalf     HalfSessionEvent `json:"client_half"`
	ServerHalf     HalfSessionEvent `json:"server_half"`
	MatchMethod    string           `json:"match_method"`
	Confidence     float64          `json:"confidence"`
}

// OrphanEvent represents an unmatched half-session that exceeded its TTL.
// This is a security-relevant signal: it may indicate asymmetric observation
// failure or a compromised observation agent on one side.
type OrphanEvent struct {
	Half       HalfSessionEvent `json:"half"`
	DetectedAt time.Time        `json:"detected_at"`
	Reason     string           `json:"reason"`
}

// ExtractSPIFFE extracts the first spiffe:// URI from the certificate's SAN.
func ExtractSPIFFE(cert *x509.Certificate) string {
	for _, uri := range cert.URIs {
		if uri.Scheme == "spiffe" {
			return uri.String()
		}
	}
	return ""
}

// ParseSPIFFE extracts trust domain and workload path from a SPIFFE URI.
func ParseSPIFFE(svid string) (trustDomain, path string, err error) {
	u, err := url.Parse(svid)
	if err != nil || u.Scheme != "spiffe" {
		return "", "", fmt.Errorf("invalid SPIFFE URI: %s", svid)
	}
	return u.Host, u.Path, nil
}

// CertSerial returns the hex-encoded serial number of an X.509 certificate.
func CertSerial(cert *x509.Certificate) string {
	return hex.EncodeToString(cert.SerialNumber.Bytes())
}

// FormatJSON marshals an event to a single JSON line (JSONL format).
func FormatJSON(v interface{}) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// ValidateIdentityPair checks the bidirectional consistency property:
// client's peer_svid == server's local_svid AND client's local_svid == server's peer_svid.
func ValidateIdentityPair(client, server *HalfSessionEvent) bool {
	return client.PeerSVID == server.LocalSVID &&
		client.LocalSVID == server.PeerSVID
}

// HumanReadableRole converts comm + exe_path into a readable process description.
func HumanReadableRole(e *HalfSessionEvent) string {
	if e.ExePath != "" {
		parts := strings.Split(e.ExePath, "/")
		return parts[len(parts)-1]
	}
	return e.Comm
}
