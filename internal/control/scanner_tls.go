package control

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/privatefile"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

type ScannerConfig struct {
	Listen               string `json:"listen"`
	AllowRemote          bool   `json:"allow_remote"`
	CertificateFile      string `json:"certificate_file"`
	PrivateKeyFile       string `json:"private_key_file"`
	ClientCAFile         string `json:"client_ca_file"`
	RequestsPerMinute    int    `json:"requests_per_minute"`
	ConnectionsPerMinute int    `json:"connections_per_minute"`
	MaxConcurrent        int    `json:"max_concurrent"`
}

func ReadScannerConfig(path string) (ScannerConfig, error) {
	var c ScannerConfig
	b, e := privatefile.Read(path)
	if e != nil {
		return c, errors.New("private scanner configuration unavailable")
	}
	if e = auditlog.Decode(bytes.NewReader(b), &c); e != nil {
		return c, e
	}
	return c.normalized()
}
func (c ScannerConfig) normalized() (ScannerConfig, error) {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8444"
	}
	host, port, e := net.SplitHostPort(c.Listen)
	ip := net.ParseIP(host)
	if e != nil || ip == nil || port == "" || !ip.IsLoopback() && !c.AllowRemote {
		return c, errors.New("scanner listener needs a literal IP and explicit remote opt-in")
	}
	if c.RequestsPerMinute == 0 {
		c.RequestsPerMinute = 30
	}
	if c.ConnectionsPerMinute == 0 {
		c.ConnectionsPerMinute = 120
	}
	if c.MaxConcurrent == 0 {
		c.MaxConcurrent = 2
	}
	if c.RequestsPerMinute < 1 || c.RequestsPerMinute > 600 || c.ConnectionsPerMinute < 1 || c.ConnectionsPerMinute > 600 || c.MaxConcurrent < 1 || c.MaxConcurrent > 4 {
		return c, errors.New("scanner request budgets invalid")
	}
	return c, nil
}
func (c ScannerConfig) TLS() (*tls.Config, error) {
	certPEM, e := os.ReadFile(c.CertificateFile)
	if e != nil || len(certPEM) > 65536 {
		return nil, errors.New("scanner server certificate unavailable")
	}
	keyPEM, e := privatefile.Read(c.PrivateKeyFile)
	if e != nil {
		return nil, errors.New("private scanner TLS key unavailable")
	}
	cert, e := tls.X509KeyPair(certPEM, keyPEM)
	if e != nil {
		return nil, errors.New("scanner certificate/key mismatch")
	}
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, errors.New("scanner server certificate outside validity period")
	}
	cert.Leaf = leaf
	ca, e := os.ReadFile(c.ClientCAFile)
	if e != nil || len(ca) > 65536 {
		return nil, errors.New("scanner client CA unavailable")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("scanner client CA invalid")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, NextProtos: []string{"http/1.1"}}, nil
}
func certificateDigest(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return hex.EncodeToString(h[:])
}

// A new TLS connection is required for every request in this bounded profile.
// Connection admission bounds both handshake work and HTTP denial-audit volume.
type scannerListener struct {
	net.Listener
	runtime *ScannerRuntime
}

func (l scannerListener) Accept() (net.Conn, error) {
	for {
		conn, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		if l.runtime.allow("transport", l.runtime.config.ConnectionsPerMinute) {
			select {
			case l.runtime.connectionSlots <- struct{}{}:
				return &scannerConnection{Conn: conn, release: func() { <-l.runtime.connectionSlots }}, nil
			default:
			}
		}
		l.runtime.transportRejected.Add(1)
		conn.Close()
	}
}
func (s *ScannerRuntime) Serve(listener net.Listener) error {
	return s.http.ServeTLS(scannerListener{listener, s}, "", "")
}
func (s *ScannerRuntime) Close() error             { return s.http.Close() }
func (s *ScannerRuntime) HTTPServer() *http.Server { return s.http }

type scannerConnection struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *scannerConnection) Close() error { e := c.Conn.Close(); c.once.Do(c.release); return e }
