// hsm-retain runs outside the HSM store, using read-only management and witness access.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"example.com/soft-hsm/internal/auditretention"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("choose once, serve, status or export")
	}
	command := args[0]
	fs := flag.NewFlagSet("hsm-retain "+command, flag.ContinueOnError)
	cfgPath := fs.String("config", "", "private collector configuration")
	directory := fs.String("data-dir", "", "private external custody directory")
	unbound := fs.Bool("unbound-source", false, "check only: stage collector credentials before explicit enrollment")
	output := fs.String("output", "", "new private recovery journal export")
	listen := fs.String("listen", "127.0.0.1:8091", "loopback-only metadata health endpoint")
	if e := fs.Parse(args[1:]); e != nil {
		return e
	}
	if fs.NArg() != 0 || *cfgPath == "" || command != "check" && *directory == "" {
		return errors.New("config and absolute data-dir are required")
	}
	cfg, e := auditretention.ReadConfig(*cfgPath)
	if e != nil {
		return e
	}
	if *unbound && command != "check" {
		return errors.New("unbound-source is limited to read-only check")
	}
	switch command {
	case "check":
		result, e := auditretention.Check(context.Background(), cfg, *unbound)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "export":
		return auditretention.Export(*directory, *cfgPath, *output)
	case "status":
		h, e := auditretention.Status(*directory, cfg)
		if e != nil {
			return errors.New("saved retention status unavailable")
		}
		json.NewEncoder(os.Stdout).Encode(h)
		if !h.Ready {
			return errors.New("retention needs attention")
		}
		return nil
	case "once", "serve":
	default:
		return errors.New("unknown retention command")
	}
	collector, e := auditretention.Open(*directory, cfg)
	if e != nil {
		return e
	}
	defer collector.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if command == "once" {
		h, e := collector.Sync(ctx, cfg)
		json.NewEncoder(os.Stdout).Encode(h)
		if e != nil {
			return e
		}
		if !h.Ready {
			return errors.New("retention needs attention")
		}
		return nil
	}
	host, _, e := net.SplitHostPort(*listen)
	if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("health listener must bind a literal loopback address")
	}
	listener, e := net.Listen("tcp", *listen)
	if e != nil {
		return errors.New("retention health listener unavailable")
	}
	var mu sync.RWMutex
	health := auditretention.Health{Version: 1, Alerts: []string{"stale_evidence"}}
	current := func() auditretention.Health { mu.RLock(); defer mu.RUnlock(); return health }
	mux := monitoring(current)
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	failures := make(chan error, 1)
	go func() { failures <- server.Serve(listener) }()
	defer server.Close()
	for {
		next, e := auditretention.ReadConfig(*cfgPath)
		var h auditretention.Health
		if e != nil {
			h = current()
			h.Ready = false
			h.Failure = "configuration_error"
			h.Alerts = []string{"configuration_error"}
		} else {
			cfg = next
			h, _ = collector.Sync(ctx, cfg)
		}
		mu.Lock()
		health = h
		mu.Unlock()
		select {
		case <-ctx.Done():
			return nil
		case <-failures:
			return errors.New("retention health server stopped")
		case <-time.After(time.Duration(cfg.IntervalSeconds) * time.Second):
		}
	}
}

// Recompute age at request time even while a long copy is still in progress.
func monitoring(read func() auditretention.Health) http.Handler {
	observe := func() auditretention.Health { return read().Current(time.Now()) }
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("alive\n")) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		h := observe()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if !h.Ready {
			w.WriteHeader(503)
		}
		json.NewEncoder(w).Encode(h)
	})
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(observe())
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		h := observe()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		ready := 0
		if h.Ready {
			ready = 1
		}
		fmt.Fprintf(w, "# TYPE hsm_retention_ready gauge\nhsm_retention_ready %d\nhsm_retention_sequence %d\nhsm_retention_observed_sequence %d\nhsm_retention_lag_records %d\nhsm_retention_max_lag_records %d\nhsm_retention_stale_seconds %d\nhsm_retention_storage_bytes %d\nhsm_retention_max_bytes %d\nhsm_retention_last_success_seconds %d\n", ready, h.RetainedSequence, h.ObservedSequence, h.LagRecords, h.MaxLagRecords, h.StaleSeconds, h.StorageBytes, h.MaxBytes, h.LastSuccess.Unix())
	})

	return mux
}
