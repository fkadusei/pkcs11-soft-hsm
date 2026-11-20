package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"
)

const clientVersion = "0.1.0"
const maxResponse int64 = 16 << 20
const maxSecret int64 = 4096

type Config struct {
	URL, Credential, Token, PIN, CAFile, ClientCert, ClientKey string
	Timeout                                                    time.Duration
}

func endpoint(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("URL must be an HTTP(S) base address without credentials, query or fragment")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if u.Scheme != "https" && !(u.Scheme == "http" && (strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback()))) {
		return nil, errors.New("remote endpoints require HTTPS; HTTP is allowed only for literal loopback or localhost")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/v1/probe"
	u.RawPath = ""
	return u, nil
}
func privateFile(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", errors.New("cannot open private input file")
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() {
		return "", errors.New("private input must be a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return "", errors.New("private input file must have no group/other permissions; use chmod 600")
	}
	data, e := io.ReadAll(io.LimitReader(f, maxSecret+1))
	if e != nil || int64(len(data)) > maxSecret {
		return "", errors.New("private input is unreadable or exceeds 4096 bytes")
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}
func credentialInput(reader io.Reader) (string, error) {
	data, e := io.ReadAll(io.LimitReader(reader, maxSecret+1))
	if e != nil || int64(len(data)) > maxSecret {
		return "", errors.New("credential input is unreadable or exceeds 4096 bytes")
	}
	return strings.TrimSpace(string(data)), nil
}
func probe(ctx context.Context, c Config) (Result, error) {
	var out Result
	target, e := endpoint(c.URL)
	if e != nil {
		return out, e
	}
	if c.Timeout <= 0 || c.Timeout > 5*time.Minute {
		return out, errors.New("timeout must be greater than zero and no longer than 5m")
	}
	if c.Credential == "" || strings.ContainsAny(c.Credential, "\r\n\t ") {
		return out, errors.New("management credential must be nonempty and contain no whitespace")
	}
	if (c.Token == "") != (c.PIN == "") {
		return out, errors.New("authenticated inventory requires both token and PIN")
	}
	if len(c.Token) > 32 {
		return out, errors.New("token selector exceeds the API limit of 32 bytes")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		roots, e := x509.SystemCertPool()
		if e != nil {
			roots = x509.NewCertPool()
		}
		pem, e := os.ReadFile(c.CAFile)
		if e != nil || !roots.AppendCertsFromPEM(pem) {
			return out, errors.New("CA file could not be loaded as PEM certificates")
		}
		tlsConfig.RootCAs = roots
	}
	if (c.ClientCert == "") != (c.ClientKey == "") {
		return out, errors.New("client certificate and private key must be supplied together")
	}
	if c.ClientCert != "" {
		if target.Scheme != "https" {
			return out, errors.New("mTLS client credentials require HTTPS")
		}
		key, e := privateFile(c.ClientKey)
		if e != nil {
			return out, e
		}
		file, e := os.Open(c.ClientCert)
		if e != nil {
			return out, errors.New("client certificate unavailable")
		}
		certificate, e := io.ReadAll(io.LimitReader(file, 65537))
		file.Close()
		if e != nil || len(certificate) > 65536 {
			return out, errors.New("client certificate size invalid")
		}
		pair, e := tls.X509KeyPair(certificate, []byte(key))
		if e != nil {
			return out, errors.New("client certificate/private-key mismatch")
		}
		tlsConfig.Certificates = []tls.Certificate{pair}
	}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: tlsConfig, DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: c.Timeout}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: c.Timeout, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	method := http.MethodGet
	var body io.Reader
	if c.Token != "" {
		method = http.MethodPost
		data, _ := json.Marshal(struct {
			Token string `json:"token"`
			PIN   string `json:"pin"`
		}{c.Token, c.PIN})
		body = bytes.NewReader(data)
	}
	request, e := http.NewRequestWithContext(ctx, method, target.String(), body)
	if e != nil {
		return out, errors.New("could not create probe request")
	}
	request.Header.Set("Authorization", "Bearer "+c.Credential)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "hsm-probe/"+clientVersion)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, e := client.Do(request)
	if e != nil {
		if errors.Is(e, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return out, errors.New("probe timed out; no automatic retry was made")
		}
		return out, errors.New("probe connection or TLS verification failed; no automatic retry was made")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		// Response bodies are deliberately not echoed: a proxy/server could reflect secrets.
		switch response.StatusCode {
		case 401:
			return out, errors.New("HTTP 401: management authentication failed")
		case 403:
			return out, errors.New("HTTP 403: role or request authorization denied")
		case 422:
			return out, errors.New("HTTP 422: discovery, token or PIN rejected; inspect lab audit before retrying")
		default:
			return out, fmt.Errorf("HTTP %d: probe did not succeed; redirects and retries are disabled", response.StatusCode)
		}
	}
	kind, _, e := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if e != nil || kind != "application/json" {
		return out, errors.New("probe response must be application/json")
	}
	data, e := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if e != nil {
		return out, errors.New("probe response could not be read")
	}
	if int64(len(data)) > maxResponse {
		return out, errors.New("probe response exceeds the 16 MiB client limit")
	}
	// A server/proxy must not reflect authentication inputs into a report.
	for _, secret := range []string{c.Credential, c.PIN} {
		if secret != "" {
			encoded, _ := json.Marshal(secret)
			if bytes.Contains(data, encoded[1:len(encoded)-1]) {
				return out, errors.New("probe response unexpectedly contains authentication input")
			}
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	var report Report
	if decoder.Decode(&report) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return out, errors.New("probe returned invalid or multiple JSON documents")
	}
	if e = report.validate(c.Token); e != nil {
		return out, e
	}
	mode := "public token key objects"
	if c.Token != "" {
		mode = "authenticated metadata for selected token"
	}
	out = Result{ClientVersion: clientVersion, Target: target.String(), CollectedAt: time.Now().UTC().Format(time.RFC3339Nano), InventoryRequest: mode, SelectedToken: c.Token, Report: report}
	return out, nil
}
