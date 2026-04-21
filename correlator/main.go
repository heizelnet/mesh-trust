package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"KCC_PoC/common/log"
	"KCC_PoC/common/types"
)

var (
	flagAddr     = flag.String("addr", ":8080", "HTTP listen address")
	flagDB       = flag.String("db", "audit.db", "SQLite database path")
	flagTTL      = flag.Duration("ttl", 30*time.Second, "Unmatched half-session TTL")
	flagLogLevel = flag.String("log-level", "info", "Log level")
)

func main() {
	flag.Parse()
	log.SetLogLevel(*flagLogLevel)

	store, err := NewAuditStore(*flagDB)
	if err != nil {
		log.Errf("Failed to open store: %v", err)
		os.Exit(1)
	}
	defer store.Close()

	engine := NewCorrelationEngine(store, *flagTTL)

	// Drain orphan events to store
	go func() {
		for orphan := range engine.orphanCh {
			if err := store.InsertOrphan(&orphan); err != nil {
				log.Warnf("Failed to store orphan: %v", err)
			}
		}
	}()

	mux := http.NewServeMux()

	// POST /events — receive HalfSessionEvent JSONL from agents
	mux.HandleFunc("POST /events", func(w http.ResponseWriter, r *http.Request) {
		var ev types.HalfSessionEvent
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
			return
		}

		record, err := engine.Submit(ev)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		if record != nil {
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(record)
		} else {
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprintf(w, `{"status":"pending","pending_count":%d}`, engine.PendingCount())
		}
	})

	// GET /audit — query audit records
	mux.HandleFunc("GET /audit", func(w http.ResponseWriter, r *http.Request) {
		clientID := r.URL.Query().Get("client")
		serverID := r.URL.Query().Get("server")
		limitStr := r.URL.Query().Get("limit")
		limit := 100
		if limitStr != "" {
			if l, err := strconv.Atoi(limitStr); err == nil {
				limit = l
			}
		}

		records, err := store.QueryAuditRecords(clientID, serverID, time.Time{}, limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(records)
	})

	// GET /orphans — list unmatched half-sessions (security signal)
	mux.HandleFunc("GET /orphans", func(w http.ResponseWriter, r *http.Request) {
		limitStr := r.URL.Query().Get("limit")
		limit := 100
		if limitStr != "" {
			if l, err := strconv.Atoi(limitStr); err == nil {
				limit = l
			}
		}

		orphans, err := store.QueryOrphans(time.Time{}, limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(orphans)
	})

	// GET /stats — engine statistics
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, r *http.Request) {
		stats := engine.Stats()

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"halves_received":  stats.HalvesReceived,
			"sessions_matched": stats.SessionsMatched,
			"orphans_detected": stats.OrphansDetected,
			"identity_errors":  stats.IdentityErrors,
			"pending_count":    engine.PendingCount(),
			"total_records":    store.RecordCount(),
		})
	})

	// GET /health
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `{"status":"ok"}`)
	})

	log.Printf("Correlator started: addr=%s db=%s ttl=%s", *flagAddr, *flagDB, *flagTTL)

	server := &http.Server{Addr: *flagAddr, Handler: mux}

	// Graceful shutdown
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		log.Printf("Shutting down...")
		server.Close()
	}()

	if err := server.ListenAndServe(); err != http.ErrServerClosed {
		log.Errf("Server error: %v", err)
		os.Exit(1)
	}
}
