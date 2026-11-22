// hsm-witness runs a separately owned checkpoint service. It never receives HSM secrets or audit event bodies.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/auditwitness"
	"example.com/soft-hsm/internal/privatefile"
)

func main() {
	if e := run(); e != nil {
		log.Fatal(e)
	}
}
func run() error {
	if len(os.Args) < 2 {
		return fmt.Errorf("use init, serve or recover")
	}
	if os.Args[1] == "recover" {
		return recoverCommand(os.Args[2:])
	}
	if os.Args[1] == "recover-config" {
		return recoverConfigurationCommand(os.Args[2:])
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ContinueOnError)
	directory := fs.String("directory", "", "private witness directory")
	listen := fs.String("listen", "127.0.0.1:8443", "listen address")
	cert := fs.String("tls-cert", "", "TLS certificate")
	keyPath := fs.String("tls-key", "", "TLS private key")
	local := fs.Bool("allow-loopback-http", false, "local rehearsal only")
	observerOnly := fs.Bool("observer-only", false, "recovery inspection: reject every commit, including authenticated writer requests")
	if e := fs.Parse(os.Args[2:]); e != nil {
		return e
	}
	if *directory == "" {
		return fmt.Errorf("witness directory required")
	}
	if os.Args[1] == "init" {
		if e := os.Mkdir(*directory, 0700); e != nil {
			return fmt.Errorf("choose a new private witness directory")
		}
		paths := []string{"signing.seed", "writer.key", "reader.key", "stream.id"}
		for _, name := range paths {
			b := make([]byte, 32)
			if _, e := rand.Read(b); e != nil {
				return e
			}

			if e := privatefile.Write(filepath.Join(*directory, name), []byte(hex.EncodeToString(b)+"\n")); e != nil {
				return e
			}
		}
		raw, e := privatefile.Read(filepath.Join(*directory, "signing.seed"))
		if e != nil {
			return e
		}
		seed, _ := hex.DecodeString(strings.TrimSpace(string(raw)))
		key := ed25519.NewKeyFromSeed(seed)
		if e = privatefile.Write(filepath.Join(*directory, "public.key"), []byte(hex.EncodeToString(key.Public().(ed25519.PublicKey))+"\n")); e != nil {
			return e
		}
		fmt.Println("Witness identity initialized. Deliver public pin and separate writer/observer credentials through private channels.")
		return nil
	}
	if os.Args[1] != "serve" {
		return fmt.Errorf("unknown witness command")
	}
	read := func(name string) (string, error) {
		b, e := privatefile.Read(filepath.Join(*directory, name))
		return strings.TrimSpace(string(b)), e
	}
	seed, e := read("signing.seed")
	if e != nil || !auditlog.ValidDigest(seed) {
		return fmt.Errorf("private signing seed unavailable")
	}
	b, _ := hex.DecodeString(seed)
	stream, e := read("stream.id")
	if e != nil {
		return e
	}
	writer, e := read("writer.key")
	if e != nil {
		return e
	}
	reader, e := read("reader.key")
	if e != nil {
		return e
	}
	witness, e := auditwitness.Open(*directory, stream, ed25519.NewKeyFromSeed(b), writer, reader)
	if e != nil {
		return e
	}
	defer witness.DB.Close()
	handler := witness.Handler()
	if *observerOnly {
		handler = witness.ObserverOnlyHandler()
	}
	server := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if *cert != "" && *keyPath != "" {
		return server.ListenAndServeTLS(*cert, *keyPath)
	}
	host, _, e := net.SplitHostPort(*listen)
	ip := net.ParseIP(host)
	if e != nil || !*local || ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("TLS required except explicit literal-loopback rehearsal")
	}
	return server.ListenAndServe()
}
