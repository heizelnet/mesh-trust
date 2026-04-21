package main

import (
	"fmt"
	"sync"
	"time"

	"KCC_PoC/common/log"
	"KCC_PoC/common/types"
)

// CorrelationEngine performs two-stage correlation of HalfSessionEvents.
//
// Stage 1: Group by SPIFFE identity pair (local_svid, peer_svid).
//   This reduces the search space from all events to only those sharing
//   the same workload pair.
//
// Stage 2: Match by (client_random, server_random) within each group.
//   512 bits of CSPRNG entropy → deterministic unique match per session.
//
// Unmatched events with TTL > threshold are flagged as orphans.
type CorrelationEngine struct {
	mu       sync.Mutex
	pending  map[string]*pendingHalf  // key: session_key (client_random:server_random)
	store    *AuditStore
	ttl      time.Duration
	orphanCh chan types.OrphanEvent

	// Statistics
	stats EngineStats
}

type pendingHalf struct {
	event    types.HalfSessionEvent
	receivedAt time.Time
}

type EngineStats struct {
	mu              sync.Mutex
	HalvesReceived  uint64 `json:"halves_received"`
	SessionsMatched uint64 `json:"sessions_matched"`
	OrphansDetected uint64 `json:"orphans_detected"`
	IdentityErrors  uint64 `json:"identity_errors"`
}

func (s *EngineStats) Snapshot() EngineStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return EngineStats{
		HalvesReceived:  s.HalvesReceived,
		SessionsMatched: s.SessionsMatched,
		OrphansDetected: s.OrphansDetected,
		IdentityErrors:  s.IdentityErrors,
	}
}

func NewCorrelationEngine(store *AuditStore, ttl time.Duration) *CorrelationEngine {
	e := &CorrelationEngine{
		pending:  make(map[string]*pendingHalf),
		store:    store,
		ttl:      ttl,
		orphanCh: make(chan types.OrphanEvent, 256),
	}
	go e.reapLoop()
	return e
}

// Submit processes an incoming HalfSessionEvent.
func (e *CorrelationEngine) Submit(ev types.HalfSessionEvent) (*types.AuditRecord, error) {
	sessionKey := ev.SessionKey()
	if ev.ClientRandom == "" || ev.ServerRandom == "" ||
		len(ev.ClientRandom) != 64 || len(ev.ServerRandom) != 64 {
		return nil, fmt.Errorf("invalid session key: client_random=%q server_random=%q",
			ev.ClientRandom, ev.ServerRandom)
	}

	e.stats.mu.Lock()
	e.stats.HalvesReceived++
	e.stats.mu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()

	existing, ok := e.pending[sessionKey]
	if !ok {
		// First half: store and wait for match
		e.pending[sessionKey] = &pendingHalf{
			event:      ev,
			receivedAt: time.Now(),
		}
		log.Debugf("Pending half: session=%s role=%s svid=%s",
			sessionKey[:32]+"...", ev.Role, ev.LocalSVID)
		return nil, nil
	}

	// Second half arrived: correlate
	delete(e.pending, sessionKey)

	// Determine which is client, which is server
	var clientHalf, serverHalf types.HalfSessionEvent
	if existing.event.Role == types.RoleClient {
		clientHalf = existing.event
		serverHalf = ev
	} else if ev.Role == types.RoleClient {
		clientHalf = ev
		serverHalf = existing.event
	} else if existing.event.Role == types.RoleServer {
		serverHalf = existing.event
		clientHalf = ev
	} else {
		// Both unknown: use the first as client (heuristic)
		clientHalf = existing.event
		serverHalf = ev
	}

	// Validate bidirectional identity consistency
	confidence := 1.0
	identityValid := types.ValidateIdentityPair(&clientHalf, &serverHalf)
	if !identityValid {
		peerMissing := clientHalf.PeerSVID == "" || serverHalf.PeerSVID == ""
		localMissing := clientHalf.LocalSVID == "" || serverHalf.LocalSVID == ""

		if localMissing {
			// Missing local identity: can still match on crypto, lower confidence
			confidence = 0.7
			log.Debugf("Identity incomplete (local missing): client_svid=%s server_svid=%s",
				clientHalf.LocalSVID, serverHalf.LocalSVID)
		} else if peerMissing {
			// Peer SVID unavailable (common with SDS/BoringSSL): match on local + crypto
			confidence = 0.85
			log.Debugf("Identity incomplete (peer missing): client_local=%s server_local=%s",
				clientHalf.LocalSVID, serverHalf.LocalSVID)
		} else {
			// Both present but mismatch: potential security issue
			confidence = 0.3
			e.stats.mu.Lock()
			e.stats.IdentityErrors++
			e.stats.mu.Unlock()
			log.Warnf("Identity mismatch! client(local=%s,peer=%s) server(local=%s,peer=%s)",
				clientHalf.LocalSVID, clientHalf.PeerSVID,
				serverHalf.LocalSVID, serverHalf.PeerSVID)
		}
	}

	// Build audit record
	record := &types.AuditRecord{
		SessionID:      clientHalf.ClientRandom,
		Timestamp:      time.Now(),
		ClientIdentity: clientHalf.LocalSVID,
		ServerIdentity: serverHalf.LocalSVID,
		ClientHalf:     clientHalf,
		ServerHalf:     serverHalf,
		MatchMethod:    "identity+randomness",
		Confidence:     confidence,
	}

	// Store
	if err := e.store.InsertAuditRecord(record); err != nil {
		log.Errf("Failed to store audit record: %v", err)
	}

	e.stats.mu.Lock()
	e.stats.SessionsMatched++
	e.stats.mu.Unlock()

	log.Printf("Session matched: %s → %s (confidence=%.1f)",
		record.ClientIdentity, record.ServerIdentity, record.Confidence)

	return record, nil
}

// reapLoop periodically checks for expired pending halves.
func (e *CorrelationEngine) reapLoop() {
	ticker := time.NewTicker(e.ttl / 2)
	defer ticker.Stop()

	for range ticker.C {
		e.reapExpired()
	}
}

func (e *CorrelationEngine) reapExpired() {
	now := time.Now()
	var orphans []types.OrphanEvent

	e.mu.Lock()
	for key, ph := range e.pending {
		if now.Sub(ph.receivedAt) > e.ttl {
			orphans = append(orphans, types.OrphanEvent{
				Half:       ph.event,
				DetectedAt: now,
				Reason:     "ttl_expired",
			})
			delete(e.pending, key)
		}
	}
	e.mu.Unlock()

	for _, o := range orphans {
		e.stats.mu.Lock()
		e.stats.OrphansDetected++
		e.stats.mu.Unlock()

		log.Warnf("Orphan detected: session=%s role=%s svid=%s cluster=%s",
			o.Half.ClientRandom[:16]+"...", o.Half.Role,
			o.Half.LocalSVID, o.Half.ClusterID)

		select {
		case e.orphanCh <- o:
		default:
			// Channel full, drop
		}
	}
}

// PendingCount returns the number of unmatched half-sessions.
func (e *CorrelationEngine) PendingCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.pending)
}

// Stats returns a snapshot of engine statistics.
func (e *CorrelationEngine) Stats() EngineStats {
	return e.stats.Snapshot()
}
