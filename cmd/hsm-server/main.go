package main

import (
	"encoding/json"
	"example.com/soft-hsm/internal/control"
	"example.com/soft-hsm/internal/p11"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func env(key, fallback string) string {
	if s := os.Getenv(key); s != "" {
		return s
	}
	return fallback
}
func main() {
	if len(os.Args) > 1 && os.Args[1] == "worker" {
		var r p11.Request
		if json.NewDecoder(io.LimitReader(os.Stdin, 1<<20)).Decode(&r) != nil {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"error": "invalid worker request"})
			return
		}
		data, err := p11.Run(r)
		result := map[string]any{"data": data}
		if err != nil {
			result = map[string]any{"error": err.Error()}
		}
		_ = json.NewEncoder(os.Stdout).Encode(result)
		return
	}
	dir := env("HSM_DATA", "/data")
	tokens := filepath.Join(dir, "live", "tokens")
	if _, err := os.Stat(tokens + ".previous"); err == nil {
		log.Fatal("unfinished restore activation: preserve tokens.previous and inspect recovery runbook before starting")
	}
	if err := os.MkdirAll(tokens, 0700); err != nil {
		log.Fatal(err)
	}
	config := filepath.Join(dir, "softhsm2.conf")
	text := "directories.tokendir = " + tokens + "\nobjectstore.backend = file\nobjectstore.umask = 0077\nlog.level = ERROR\nlibrary.reset_on_fork = true\n"
	if err := os.WriteFile(config, []byte(text), 0600); err != nil {
		log.Fatal(err)
	}
	_ = os.Setenv("SOFTHSM2_CONF", config)
	_ = os.Setenv("HSM_POLICY_SOCKET", env("HSM_POLICY_SOCKET", "/run/private/policy.sock"))
	_ = os.Setenv("HSM_ENGINE", env("HSM_ENGINE", "/opt/softhsm/lib/softhsm/libsofthsm2.so"))
	_ = os.Setenv("HSM_MODULE", env("HSM_MODULE", "/opt/hsm/libhsm-gateway.so"))
	store, err := control.Open(dir)
	if err != nil {
		log.Fatal(err)
	}
	defer store.DB.Close()
	if err = store.Bootstrap(); err != nil {
		log.Fatal(err)
	}
	listener, err := store.ServePolicy(os.Getenv("HSM_POLICY_SOCKET"))
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	gateway := &control.Gateway{Socket: env("HSM_GATEWAY_SOCKET", "/run/gateway/pkcs11.sock"), Module: os.Getenv("HSM_MODULE")}
	if err = gateway.Start(); err != nil {
		log.Fatal(err)
	}
	defer gateway.Stop()
	server := &control.Server{Store: store, Gateway: gateway, TokenDir: tokens, WebDir: env("HSM_WEB", "/opt/hsm/web"), DocsDir: env("HSM_DOCS", "/opt/hsm/docs")}
	httpServer := &http.Server{Addr: env("HSM_LISTEN", ":8080"), Handler: server.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 60 * time.Second}
	done := make(chan os.Signal, 1)
	signal.Notify(done, syscall.SIGTERM, syscall.SIGINT)
	go func() { <-done; _ = httpServer.Close(); _ = gateway.Stop() }()
	log.Print("HSM Lab ready; bootstrap credential stored privately in /data/bootstrap-admin.key")
	if err = httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
