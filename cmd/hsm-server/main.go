package main

import (
	"encoding/json"
	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/control"
	"example.com/soft-hsm/internal/p11"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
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
	if err := control.CheckCryptoProfile(os.Getenv("HSM_CRYPTO_PROFILE")); err != nil {
		log.Fatal(err)
	}

	if len(os.Args) > 1 && (os.Args[1] == "audit-inspect" || os.Args[1] == "audit-enroll" || os.Args[1] == "audit-export" || os.Args[1] == "platform-restore-resume") {
		if err := auditCommand(os.Args[1], os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "recover-management" {
		fs := flag.NewFlagSet("recover-management", flag.ExitOnError)
		data := fs.String("data-dir", "/data", "existing lab data directory")
		name := fs.String("name", "", "existing administrator identity")
		output := fs.String("output", "", "new private credential output path")
		ttl := fs.Duration("ttl", 24*time.Hour, "recovery credential lifetime")
		witnessPath := fs.String("witness-config", os.Getenv("HSM_AUDIT_WITNESS_CONFIG"), "original private witness configuration for witnessed stores")
		_ = fs.Parse(os.Args[2:])
		if *ttl < time.Second || *ttl%time.Second != 0 {
			log.Fatal("ttl must be positive whole seconds")
		}
		var witnessConfig *auditlog.Config
		var e error
		if *witnessPath != "" {
			witnessConfig, e = auditlog.ReadConfig(*witnessPath)
			if e != nil {
				log.Fatal(e)
			}
		}
		m, e := control.RecoverManagementWithAudit(*data, *name, *output, int64(*ttl/time.Second), witnessConfig)
		if e != nil {
			log.Fatal(e)
		}
		fmt.Printf("Administrator %s recovered; private credential saved to %s; expires at %d. Token keys and PINs were not changed.\n", m.Name, *output, *m.ExpiresAt)
		return
	}

	if len(os.Args) > 1 && (os.Args[1] == "platform-backup" || os.Args[1] == "platform-restore") {
		fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
		data := fs.String("data-dir", "/data", "offline existing source data directory")
		recipient := fs.String("recipient", "", "public age X25519 recipient")
		output := fs.String("output", "", "new encrypted archive output")
		archive := fs.String("archive", "", "encrypted platform archive")
		identity := fs.String("identity-file", "", "private age identity file")
		target := fs.String("target-dir", "", "new nonexistent cold-recovery directory")
		administrator := fs.String("administrator", "", "existing individual administrator to recover")
		credential := fs.String("credential-output", "", "new private credential output outside data directory")
		confirm := fs.String("confirm", "", "RESTORE_PLATFORM confirmation for cold recovery")
		witnessPath := fs.String("witness-config", os.Getenv("HSM_AUDIT_WITNESS_CONFIG"), "original private witness configuration")
		journal := fs.String("audit-journal", "", "complete independent journal for witnessed recovery")
		expectedPartition := fs.String("partition", "", "explicit original P1 partition ID for witnessed recovery")
		expectedPartitionUID := fs.String("partition-uid", "", "explicit original immutable P1 UID for witnessed recovery")
		journalOutput := fs.String("journal-output", "", "new independent private journal output after witnessed backup")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() != 0 {
			log.Fatal("unexpected positional arguments")
		}
		var result any
		var e error
		var witnessConfig *auditlog.Config
		if *witnessPath != "" {
			witnessConfig, e = auditlog.ReadConfig(*witnessPath)
			if e != nil {
				log.Fatal(e)
			}
		}
		if os.Args[1] == "platform-backup" {
			if witnessConfig == nil {
				result, e = control.BackupPlatform(*data, *recipient, *output)
			} else {
				if *journalOutput == "" {
					log.Fatal("witnessed backup requires --journal-output outside source data")
				}
				if err := control.CheckAuditJournalOutput(*data, *journalOutput); err != nil {
					log.Fatal(err)
				}
				result, e = control.BackupPlatformWithAudit(*data, *recipient, *output, witnessConfig)
				if e == nil {
					if err := control.ExportOfflineAudit(*data, *journalOutput, witnessConfig); err != nil {
						log.Fatal("archive published but independent journal export failed; retain source state and use audit-export with a new output: ", err)
					}
				}
			}
		} else {
			if *confirm != "RESTORE_PLATFORM" {
				log.Fatal("confirm must equal RESTORE_PLATFORM")
			}
			result, e = control.RestorePlatform(control.PlatformRestoreOptions{Archive: *archive, IdentityFile: *identity, Target: *target, Administrator: *administrator, CredentialOutput: *credential, WitnessConfig: witnessConfig, AuditJournal: *journal, ExpectedPartition: *expectedPartition, ExpectedPartitionUID: *expectedPartitionUID})
		}
		if e != nil {
			log.Fatal(e)
		}
		if e = json.NewEncoder(os.Stdout).Encode(result); e != nil {
			log.Fatal(e)
		}
		return
	}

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
	stopReaper, reaperErr := control.StartProcessReaper()
	if reaperErr != nil {
		log.Fatal(reaperErr)
	}
	defer stopReaper()
	var scannerConfig *control.ScannerConfig
	if path := os.Getenv("HSM_SCANNER_CONFIG"); path != "" {
		value, e := control.ReadScannerConfig(path)
		if e != nil {
			log.Fatal(e)
		}
		if _, e = value.TLS(); e != nil {
			log.Fatal(e)
		}
		if os.Getenv("HSM_AUDIT_WITNESS_CONFIG") == "" || os.Getenv("HSM_PARTITION") != "" {
			log.Fatal("scanner listener requires an explicit witness configuration and unpartitioned storage")
		}
		scannerConfig = &value
	}
	dir := env("HSM_DATA", "/data")
	lock, err := control.LockData(dir)
	if err != nil {
		log.Fatal(err)
	}
	defer lock.Close()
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
	var auditConfig *auditlog.Config
	if path := os.Getenv("HSM_AUDIT_WITNESS_CONFIG"); path != "" {
		auditConfig, err = auditlog.ReadConfig(path)
		if err != nil {
			log.Fatal(err)
		}
	}
	if auditConfig != nil && os.Getenv("HSM_KEY_POLICY") != "" && os.Getenv("HSM_PARTITION") == "" {
		log.Fatal("witnessed P2 requires its private partition and reviewed original enrollment")
	}
	store, err := control.OpenWithAudit(dir, auditConfig)
	if err != nil {
		log.Fatal(err)
	}
	defer store.DB.Close()
	var boundStateful string
	_ = store.DB.QueryRow("SELECT value FROM settings WHERE name='stateful_profile'").Scan(&boundStateful)
	requestedStateful := os.Getenv("HSM_STATEFUL")
	statefulHistory, historyErr := store.HasStatefulHistory()
	if historyErr != nil {
		log.Fatal(historyErr)
	}
	if statefulHistory && requestedStateful == "" {
		log.Fatal("stateful signing history requires its witnessed profile; fallback forbidden")
	}
	if boundStateful != "" && boundStateful != requestedStateful {
		log.Fatal("stateful store requires its original witnessed profile; fallback forbidden")
	}
	if requestedStateful != "" {
		if requestedStateful != control.StatefulMode || auditConfig == nil || os.Getenv("HSM_PARTITION") != "" || os.Getenv("HSM_KEY_POLICY") != "" {
			log.Fatal("stateful signing requires the unpartitioned witnessed profile")
		}
		if err = store.EnableStateful(); err != nil {
			log.Fatal(err)
		}
		path := filepath.Join(filepath.Dir(os.Getenv("HSM_POLICY_SOCKET")), "stateful.sock")
		_ = os.Setenv("HSM_STATEFUL_SOCKET", path)
		listener, e := store.ServeStateful(path)
		if e != nil {
			log.Fatal(e)
		}
		defer listener.Close()
	}
	var boundPartition string
	if e := store.DB.QueryRow("SELECT value FROM settings WHERE name='partition_id'").Scan(&boundPartition); e == nil && boundPartition != os.Getenv("HSM_PARTITION") {
		log.Fatal("partition-bound store requires its original HSM_PARTITION; legacy fallback is forbidden")
	}
	var boundKeyPolicy string
	_ = store.DB.QueryRow("SELECT value FROM settings WHERE name='key_policy'").Scan(&boundKeyPolicy)
	requestedKeyPolicy := os.Getenv("HSM_KEY_POLICY")
	if boundKeyPolicy != "" && boundKeyPolicy != requestedKeyPolicy {
		log.Fatal("key-policy-bound store requires its original mode; fallback is forbidden")
	}
	if requestedKeyPolicy != "" {
		if requestedKeyPolicy != "sign-only-v1" || os.Getenv("HSM_PARTITION") == "" {
			log.Fatal("P2 sign-only-v1 requires a private P1 partition")
		}

	}
	if err = store.Bootstrap(); err != nil {
		log.Fatal(err)
	}
	listener, err := store.ServePolicy(os.Getenv("HSM_POLICY_SOCKET"))
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	gateway := &control.Gateway{Socket: env("HSM_GATEWAY_SOCKET", "/run/gateway/pkcs11.sock"), Module: os.Getenv("HSM_MODULE")}
	if id := os.Getenv("HSM_PARTITION"); id != "" {
		runtime, e := control.NewPartitionRuntime(store, id, filepath.Dir(gateway.Socket), gateway.Module, strings.Split(os.Getenv("HSM_APPLICATIONS"), ","))
		if e != nil {
			log.Fatal(e)
		}
		runtime.EnableAutomaticRetirement()
		gateway.Partition = runtime
		_ = os.Setenv("HSM_MANAGEMENT_ADMISSION", runtime.ManagementAdmission())
	}
	if requestedKeyPolicy != "" {
		if err = store.EnableKeyPolicy(tokens); err != nil {
			log.Fatal(err)
		}
	}
	if err = gateway.Start(); err != nil {
		log.Fatal(err)
	}
	defer gateway.Stop()
	server := &control.Server{Store: store, Gateway: gateway, TokenDir: tokens, WebDir: env("HSM_WEB", "/opt/hsm/web"), DocsDir: env("HSM_DOCS", "/opt/hsm/docs")}
	var scannerRuntime *control.ScannerRuntime
	if scannerConfig != nil {
		scannerRuntime, err = control.NewScannerRuntime(server, *scannerConfig)
		if err != nil {
			log.Fatal(err)
		}
		scannerListener, e := net.Listen("tcp", scannerConfig.Listen)
		if e != nil {
			log.Fatal("scanner TLS listener unavailable")
		}
		defer scannerRuntime.Close()
		go func() {
			if e := scannerRuntime.Serve(scannerListener); e != nil && e != http.ErrServerClosed {
				log.Print("scanner TLS listener stopped")
				_ = gateway.Stop()
				os.Exit(1)
			}
		}()
	}
	httpServer := &http.Server{Addr: env("HSM_LISTEN", ":8080"), Handler: server.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 60 * time.Second}
	done := make(chan os.Signal, 1)
	signal.Notify(done, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-done
		if scannerRuntime != nil {
			_ = scannerRuntime.Close()
		}
		_ = httpServer.Close()
		_ = gateway.Stop()
	}()
	log.Print("HSM Lab ready; use individual credentials after onboarding (bootstrap is initial provisioning only)")
	if err = httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
