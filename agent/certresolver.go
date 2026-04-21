package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"KCC_PoC/common/log"
	"KCC_PoC/common/types"
)

// CertResolver resolves SPIFFE identities for processes by reading their
// certificate files. It searches well-known mesh cert paths via /proc/PID/root
// (which gives access to a container's filesystem from the host).
type CertResolver struct {
	mu    sync.RWMutex
	cache map[uint32]*certInfo // PID → cached cert info

	// Override: if set, use this cert dir for ALL processes (test mode)
	staticCertDir string
}

type certInfo struct {
	localSVID  string
	peerSVID   string // not obtainable from files, only from handshake
	certSerial string
}

// Well-known certificate file paths inside containers.
// The resolver tries each in order via /proc/PID/root/...
var meshCertPaths = []struct {
	name  string
	paths []string
}{
	{
		name: "Istio",
		paths: []string{
			"/etc/certs/cert-chain.pem",
			"/var/run/secrets/istio/tls/cert-chain.pem",
			"/var/run/secrets/workload-spiffe-credentials/certificates/cert-chain.pem",
		},
	},
	{
		name: "SPIRE",
		paths: []string{
			"/run/spire/agent/public/svid.0.pem",
			"/tmp/spire-agent/public/svid.0.pem",
			"/var/run/secrets/spiffe.io/svids/svid.0.pem",
		},
	},
	{
		name: "Consul",
		paths: []string{
			"/etc/connect/tls/leaf-cert.pem",
			"/consul/connect/leaf-cert.pem",
		},
	},
	{
		name: "Generic TLS",
		paths: []string{
			"/etc/ssl/certs/tls.crt",
			"/tls/tls.crt",
			"/certs/tls.crt",
			"/etc/pki/tls/certs/cert.pem",
		},
	},
}

func NewCertResolver(staticCertDir string) *CertResolver {
	return &CertResolver{
		cache:         make(map[uint32]*certInfo),
		staticCertDir: staticCertDir,
	}
}

// ResolveLocal returns the SPIFFE identity (local_svid) and cert serial for a process.
// Uses cached result if available.
func (r *CertResolver) ResolveLocal(pid uint32) (svid, serial string) {
	// Check cache
	r.mu.RLock()
	if ci, ok := r.cache[pid]; ok {
		r.mu.RUnlock()
		return ci.localSVID, ci.certSerial
	}
	r.mu.RUnlock()

	// Resolve
	ci := r.resolveForPID(pid)

	// Cache
	r.mu.Lock()
	r.cache[pid] = ci
	r.mu.Unlock()

	return ci.localSVID, ci.certSerial
}

// InvalidateCache removes the cached entry for a PID (e.g., on process exit).
func (r *CertResolver) InvalidateCache(pid uint32) {
	r.mu.Lock()
	delete(r.cache, pid)
	r.mu.Unlock()
}

func (r *CertResolver) resolveForPID(pid uint32) *certInfo {
	ci := &certInfo{}

	// Mode 1: Static cert dir (test mode or known-path override)
	if r.staticCertDir != "" {
		cert := loadCertFromDir(r.staticCertDir)
		if cert != nil {
			ci.localSVID = types.ExtractSPIFFE(cert)
			ci.certSerial = types.CertSerial(cert)
			if ci.localSVID != "" {
				log.Debugf("PID %d: resolved SVID from static dir: %s", pid, ci.localSVID)
			}
		}
		return ci
	}

	// Mode 2: Read from process's filesystem via /proc/PID/root
	procRoot := fmt.Sprintf("/proc/%d/root", pid)

	// Check if /proc/PID/root is accessible
	if _, err := os.Stat(procRoot); err != nil {
		log.Debugf("PID %d: /proc/%d/root not accessible: %v", pid, pid, err)
		return ci
	}

	for _, mesh := range meshCertPaths {
		for _, certPath := range mesh.paths {
			fullPath := filepath.Join(procRoot, certPath)
			cert := loadCertFromFile(fullPath)
			if cert == nil {
				continue
			}

			svid := types.ExtractSPIFFE(cert)
			if svid != "" {
				ci.localSVID = svid
				ci.certSerial = types.CertSerial(cert)
				log.Debugf("PID %d: resolved SVID via %s (%s): %s", pid, mesh.name, certPath, svid)
				return ci
			}

			// No SPIFFE URI but cert exists — record serial anyway
			ci.certSerial = types.CertSerial(cert)
			log.Debugf("PID %d: cert found at %s (%s) but no SPIFFE URI", pid, mesh.name, certPath)
		}
	}

	// Mode 3: Envoy admin API (Istio SDS — certs are in memory, not on disk)
	// Envoy exposes /certs on admin port 15000 (localhost only).
	// We use nsenter via /proc/PID/ns/net to reach it.
	svid := resolveFromEnvoyAdmin(pid)
	if svid != "" {
		ci.localSVID = svid
		log.Debugf("PID %d: resolved SVID via Envoy admin API: %s", pid, svid)
		return ci
	}

	// Mode 4: Try to find cert from process cmdline hints
	cmdlineCert := findCertFromCmdline(pid)
	if cmdlineCert != nil {
		ci.localSVID = types.ExtractSPIFFE(cmdlineCert)
		ci.certSerial = types.CertSerial(cmdlineCert)
		if ci.localSVID != "" {
			log.Debugf("PID %d: resolved SVID from cmdline hint: %s", pid, ci.localSVID)
			return ci
		}
	}

	// Mode 4: Try to find cert from process environment variables
	envCert := findCertFromEnv(pid)
	if envCert != nil {
		ci.localSVID = types.ExtractSPIFFE(envCert)
		ci.certSerial = types.CertSerial(envCert)
		if ci.localSVID != "" {
			log.Debugf("PID %d: resolved SVID from environ: %s", pid, ci.localSVID)
		}
	}

	return ci
}

// findCertFromCmdline reads /proc/PID/cmdline to look for cert file arguments
// like --cert, --tls-cert-file, -cert, etc.
func findCertFromCmdline(pid uint32) *x509.Certificate {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return nil
	}

	args := strings.Split(string(data), "\x00")
	procRoot := fmt.Sprintf("/proc/%d/root", pid)

	certArgPrefixes := []string{
		"--cert=", "--tls-cert-file=", "--cert-file=",
		"-cert=", "--ssl-cert=", "--certificate=",
	}
	certArgNames := []string{
		"--cert", "--tls-cert-file", "--cert-file",
		"-cert", "--ssl-cert", "--certificate",
	}

	for i, arg := range args {
		// Check --cert=/path/to/cert form
		for _, prefix := range certArgPrefixes {
			if strings.HasPrefix(arg, prefix) {
				certPath := strings.TrimPrefix(arg, prefix)
				fullPath := filepath.Join(procRoot, certPath)
				cert := loadCertFromFile(fullPath)
				if cert != nil {
					return cert
				}
			}
		}

		// Check --cert /path/to/cert form (next arg is the path)
		for _, name := range certArgNames {
			if arg == name && i+1 < len(args) {
				certPath := args[i+1]
				fullPath := filepath.Join(procRoot, certPath)
				cert := loadCertFromFile(fullPath)
				if cert != nil {
					return cert
				}
			}
		}
	}

	return nil
}

// loadCertFromDir tries common cert filenames in a directory.
func loadCertFromDir(dir string) *x509.Certificate {
	names := []string{"cert-chain.pem", "cert.pem", "tls.crt", "svid.pem", "svid.0.pem"}
	for _, name := range names {
		cert := loadCertFromFile(filepath.Join(dir, name))
		if cert != nil {
			return cert
		}
	}
	return nil
}

// loadCertFromFile reads a PEM file and returns the first leaf certificate.
func loadCertFromFile(path string) *x509.Certificate {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}

	rest := data
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		// Return first non-CA cert (leaf cert), or first cert if none is leaf
		if !cert.IsCA {
			return cert
		}
	}

	// If all certs are CA certs, try again and return the first one
	rest = data
	block, _ := pem.Decode(rest)
	if block != nil && block.Type == "CERTIFICATE" {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err == nil {
			return cert
		}
	}
	return nil
}

// findCertFromEnv reads /proc/PID/environ to look for environment variables
// that contain cert file paths (e.g., CERT, SSL_CERT_FILE, TLS_CERT).
func findCertFromEnv(pid uint32) *x509.Certificate {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		return nil
	}

	procRoot := fmt.Sprintf("/proc/%d/root", pid)
	envVars := strings.Split(string(data), "\x00")

	certEnvNames := []string{"CERT", "SSL_CERT_FILE", "TLS_CERT", "CLIENT_CERT"}

	for _, env := range envVars {
		for _, name := range certEnvNames {
			prefix := name + "="
			if strings.HasPrefix(env, prefix) {
				certPath := strings.TrimPrefix(env, prefix)
				if certPath == "" {
					continue
				}
				// Try the path directly (host path, e.g. /tmp/kcc-test.xxx/server.crt)
				cert := loadCertFromFile(certPath)
				if cert != nil {
					return cert
				}
				// Try via /proc/PID/root (container path)
				cert = loadCertFromFile(filepath.Join(procRoot, certPath))
				if cert != nil {
					return cert
				}
			}
		}
	}
	return nil
}

// resolveFromEnvoyAdmin queries Envoy's admin API at localhost:15000/certs
// to extract the SPIFFE URI. This works for Istio sidecars that use SDS
// (certs are in memory, not on disk).
// We access the admin API through the process's network namespace.
func resolveFromEnvoyAdmin(pid uint32) string {
	// Check if this process looks like Envoy (comm can be "envoy" or "wrk:worker_N")
	comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	commStr := strings.TrimSpace(string(comm))
	if !strings.Contains(commStr, "envoy") && !strings.HasPrefix(commStr, "wrk:worker") {
		return ""
	}

	// Envoy admin binds to localhost:15000 inside the pod's network namespace.
	// Use nsenter to access it from the host.
	out, err := execInNetNS(pid, "curl", "-s", "--connect-timeout", "2", "http://127.0.0.1:15000/certs")
	if err != nil || len(out) == 0 {
		log.Debugf("PID %d: Envoy admin API unreachable via nsenter: %v", pid, err)
		return ""
	}

	return parseSPIFFEFromEnvoyCertsBytes(out)
}

// execInNetNS runs a command inside the network namespace of the given PID.
func execInNetNS(pid uint32, cmd string, args ...string) ([]byte, error) {
	nsenterArgs := []string{"-t", fmt.Sprintf("%d", pid), "-n", "--", cmd}
	nsenterArgs = append(nsenterArgs, args...)
	out, err := exec.Command("nsenter", nsenterArgs...).Output()
	return out, err
}

// parseSPIFFEFromEnvoyCertsBytes extracts the first SPIFFE URI from Envoy's
// /certs JSON response bytes.
func parseSPIFFEFromEnvoyCertsBytes(data []byte) string {
	var resp struct {
		Certificates []struct {
			CertChain []struct {
				SubjectAltNames []struct {
					URI string `json:"uri"`
				} `json:"subject_alt_names"`
			} `json:"cert_chain"`
		} `json:"certificates"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return ""
	}
	for _, cert := range resp.Certificates {
		for _, cc := range cert.CertChain {
			for _, san := range cc.SubjectAltNames {
				if strings.HasPrefix(san.URI, "spiffe://") {
					return san.URI
				}
			}
		}
	}
	return ""
}

// ResolvePeerFromFile is a convenience method for test scenarios where
// the peer cert is also available as a file (not typical in production).
func (r *CertResolver) ResolvePeerFromFile(path string) string {
	cert := loadCertFromFile(path)
	if cert == nil {
		return ""
	}
	return types.ExtractSPIFFE(cert)
}
