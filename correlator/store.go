package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"KCC_PoC/common/log"
	"KCC_PoC/common/types"
)

// AuditStore persists correlated audit records and orphan events in SQLite.
type AuditStore struct {
	db *sql.DB
}

func NewAuditStore(dbPath string) (*AuditStore, error) {
	db, err := sql.Open("sqlite3", dbPath+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}

	if err := createTables(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("create tables: %w", err)
	}

	return &AuditStore{db: db}, nil
}

func createTables(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS audit_records (
			session_id      TEXT PRIMARY KEY,
			timestamp       DATETIME NOT NULL,
			client_identity TEXT NOT NULL,
			server_identity TEXT NOT NULL,
			match_method    TEXT NOT NULL,
			confidence      REAL NOT NULL,
			client_half     TEXT NOT NULL,
			server_half     TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS orphan_events (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			detected_at DATETIME NOT NULL,
			reason      TEXT NOT NULL,
			half_event  TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_records(timestamp)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_client_id ON audit_records(client_identity)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_server_id ON audit_records(server_identity)`,
		`CREATE INDEX IF NOT EXISTS idx_orphan_detected ON orphan_events(detected_at)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("exec %q: %w", stmt[:40], err)
		}
	}
	return nil
}

func (s *AuditStore) InsertAuditRecord(r *types.AuditRecord) error {
	clientJSON, err := json.Marshal(r.ClientHalf)
	if err != nil {
		return fmt.Errorf("marshal client half: %w", err)
	}
	serverJSON, err := json.Marshal(r.ServerHalf)
	if err != nil {
		return fmt.Errorf("marshal server half: %w", err)
	}

	_, err = s.db.Exec(
		`INSERT OR REPLACE INTO audit_records
		 (session_id, timestamp, client_identity, server_identity, match_method, confidence, client_half, server_half)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		r.SessionID, r.Timestamp, r.ClientIdentity, r.ServerIdentity,
		r.MatchMethod, r.Confidence, string(clientJSON), string(serverJSON),
	)
	return err
}

func (s *AuditStore) InsertOrphan(o *types.OrphanEvent) error {
	halfJSON, err := json.Marshal(o.Half)
	if err != nil {
		return fmt.Errorf("marshal orphan half: %w", err)
	}
	_, err = s.db.Exec(
		`INSERT INTO orphan_events (detected_at, reason, half_event) VALUES (?, ?, ?)`,
		o.DetectedAt, o.Reason, string(halfJSON),
	)
	return err
}

// QueryAuditRecords returns audit records matching optional filters.
func (s *AuditStore) QueryAuditRecords(clientID, serverID string, since time.Time, limit int) ([]types.AuditRecord, error) {
	query := `SELECT session_id, timestamp, client_identity, server_identity,
	                 match_method, confidence, client_half, server_half
	          FROM audit_records WHERE 1=1`
	var args []interface{}

	if clientID != "" {
		query += " AND client_identity = ?"
		args = append(args, clientID)
	}
	if serverID != "" {
		query += " AND server_identity = ?"
		args = append(args, serverID)
	}
	if !since.IsZero() {
		query += " AND timestamp >= ?"
		args = append(args, since)
	}
	query += " ORDER BY timestamp DESC"
	if limit > 0 {
		query += fmt.Sprintf(" LIMIT %d", limit)
	}

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []types.AuditRecord
	for rows.Next() {
		var r types.AuditRecord
		var clientJSON, serverJSON string
		if err := rows.Scan(&r.SessionID, &r.Timestamp, &r.ClientIdentity, &r.ServerIdentity,
			&r.MatchMethod, &r.Confidence, &clientJSON, &serverJSON); err != nil {
			log.Warnf("Scan error: %v", err)
			continue
		}
		if err := json.Unmarshal([]byte(clientJSON), &r.ClientHalf); err != nil {
			log.Warnf("Unmarshal client half: %v", err)
			continue
		}
		if err := json.Unmarshal([]byte(serverJSON), &r.ServerHalf); err != nil {
			log.Warnf("Unmarshal server half: %v", err)
			continue
		}
		records = append(records, r)
	}
	return records, nil
}

// QueryOrphans returns recent orphan events.
func (s *AuditStore) QueryOrphans(since time.Time, limit int) ([]types.OrphanEvent, error) {
	query := `SELECT detected_at, reason, half_event FROM orphan_events WHERE 1=1`
	var args []interface{}
	if !since.IsZero() {
		query += " AND detected_at >= ?"
		args = append(args, since)
	}
	query += " ORDER BY detected_at DESC"
	if limit > 0 {
		query += fmt.Sprintf(" LIMIT %d", limit)
	}

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var orphans []types.OrphanEvent
	for rows.Next() {
		var o types.OrphanEvent
		var halfJSON string
		if err := rows.Scan(&o.DetectedAt, &o.Reason, &halfJSON); err != nil {
			continue
		}
		if err := json.Unmarshal([]byte(halfJSON), &o.Half); err != nil {
			log.Warnf("Unmarshal orphan half: %v", err)
			continue
		}
		orphans = append(orphans, o)
	}
	return orphans, nil
}

// RecordCount returns total number of audit records.
func (s *AuditStore) RecordCount() int {
	var count int
	s.db.QueryRow("SELECT COUNT(*) FROM audit_records").Scan(&count)
	return count
}

func (s *AuditStore) Close() error {
	return s.db.Close()
}
