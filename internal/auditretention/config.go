// Package auditretention retains independently verified audit event bodies.
package auditretention

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/privatefile"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type Config struct {
	SourceURL         string `json:"source_url"`
	CredentialFile    string `json:"credential_file"`
	CAFile            string `json:"ca_file"`
	WitnessConfig     string `json:"witness_config"`
	AllowLoopbackHTTP bool   `json:"allow_loopback_http"`
	IntervalSeconds   int    `json:"interval_seconds"`
	StaleSeconds      int    `json:"stale_seconds"`
	MaxLagRecords     int64  `json:"max_lag_records"`
	MaxBytes          int64  `json:"max_bytes"`
}

func ReadConfig(path string) (Config, error) {
	var cfg Config
	b, e := privatefile.Read(path)
	if e != nil {
		return cfg, errors.New("private retention configuration unavailable")
	}
	if e = auditlog.Decode(bytes.NewReader(b), &cfg); e != nil {
		return cfg, e
	}
	return cfg.normalized()
}
func (c Config) normalized() (Config, error) {
	if c.IntervalSeconds == 0 {
		c.IntervalSeconds = 5
	}
	if c.StaleSeconds == 0 {
		c.StaleSeconds = 30
	}
	if c.MaxLagRecords == 0 {
		c.MaxLagRecords = 128
	}
	if c.MaxBytes == 0 {
		c.MaxBytes = 256 << 20
	}
	if c.IntervalSeconds < 1 || c.IntervalSeconds > 300 || c.StaleSeconds < c.IntervalSeconds*3 || c.StaleSeconds > 3600 || c.MaxLagRecords < 0 || c.MaxLagRecords > 100000 || c.MaxBytes < 256<<10 || c.MaxBytes > 1<<30 {
		return c, errors.New("invalid retention budgets")
	}
	if c.CredentialFile == "" || c.WitnessConfig == "" {
		return c, errors.New("source and observer credential references required")
	}
	if _, e := c.sourceClient(); e != nil {
		return c, e
	}
	return c, nil
}
func (c Config) sourceClient() (*http.Client, error) {
	origin, e := url.Parse(c.SourceURL)
	if e != nil || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || origin.Opaque != "" || (origin.Path != "" && origin.Path != "/") {
		return nil, errors.New("invalid retention source origin")
	}
	ip := net.ParseIP(origin.Hostname())
	if origin.Scheme != "https" && !(origin.Scheme == "http" && c.AllowLoopbackHTTP && ip != nil && ip.IsLoopback()) {
		return nil, errors.New("verified HTTPS or explicit literal-loopback rehearsal required")
	}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if c.CAFile != "" {
		b, e := os.ReadFile(c.CAFile)
		if e != nil {
			return nil, errors.New("source CA unavailable")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, errors.New("invalid source CA")
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("source redirects forbidden") }}, nil
}
func sourceSecret(path string) (string, error) {
	b, e := privatefile.Read(path)
	if e != nil {
		return "", errors.New("private source credential unavailable")
	}
	s := strings.TrimSpace(string(b))
	if len(s) < 16 || len(s) > 4096 || strings.ContainsAny(s, "\r\n\x00") {
		return "", errors.New("invalid source credential")
	}
	return s, nil
}
