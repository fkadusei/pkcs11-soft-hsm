package auditlog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"example.com/soft-hsm/internal/privatefile"
)

type Config struct {
	URL               string `json:"url"`
	Stream            string `json:"stream"`
	PublicKey         string `json:"public_key"`
	CredentialFile    string `json:"credential_file"`
	CAFile            string `json:"ca_file"`
	AllowLoopbackHTTP bool   `json:"allow_loopback_http"`
	TimeoutMS         int    `json:"timeout_ms"`
}
type Client struct {
	config     Config
	key        ed25519.PublicKey
	credential string
	http       *http.Client
}

func ReadConfig(path string) (*Config, error) {
	b, e := privatefile.Read(path)
	if e != nil {
		return nil, errors.New("private witness configuration unavailable")
	}
	var cfg Config
	if e = Decode(bytes.NewReader(b), &cfg); e != nil {
		return nil, e
	}
	return &cfg, nil
}
func NewClient(cfg Config) (*Client, error) {
	parsed, e := url.Parse(cfg.URL)
	if e != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") || !ValidStream(cfg.Stream) {
		return nil, errors.New("invalid witness origin or stream")
	}
	ip := net.ParseIP(parsed.Hostname())
	if parsed.Scheme != "https" && !(cfg.AllowLoopbackHTTP && parsed.Scheme == "http" && ip != nil && ip.IsLoopback()) {
		return nil, errors.New("verified HTTPS required for witness access")
	}
	key, e := hex.DecodeString(cfg.PublicKey)
	if e != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("invalid pinned witness public key")
	}
	credential, e := privatefile.Read(cfg.CredentialFile)
	if e != nil {
		return nil, errors.New("private witness credential unavailable")
	}
	secret := strings.TrimSpace(string(credential))
	if !ValidDigest(secret) {
		return nil, errors.New("invalid witness credential")
	}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if cfg.CAFile != "" {
		b, e := os.ReadFile(cfg.CAFile)
		if e != nil {
			return nil, errors.New("witness CA unavailable")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, errors.New("invalid witness CA")
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	if cfg.TimeoutMS == 0 {
		cfg.TimeoutMS = 2000
	}
	if cfg.TimeoutMS < 100 || cfg.TimeoutMS > 3000 {
		return nil, errors.New("witness timeout must be 100..3000 milliseconds")
	}
	return &Client{config: cfg, key: key, credential: secret, http: &http.Client{Transport: transport, Timeout: time.Duration(cfg.TimeoutMS) * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("witness redirects forbidden") }}}, nil
}
func (c *Client) Config() Config { return c.config }
func (c *Client) call(path string, body any, nonce string) (Checkpoint, error) {
	var checkpoint Checkpoint
	encoded, e := json.Marshal(body)
	if e != nil {
		return checkpoint, e
	}
	request, e := http.NewRequest("POST", strings.TrimSuffix(c.config.URL, "/")+path, bytes.NewReader(encoded))
	if e != nil {
		return checkpoint, errors.New("invalid witness request")
	}
	request.Header.Set("Authorization", "Bearer "+c.credential)
	request.Header.Set("Content-Type", "application/json")
	response, e := c.http.Do(request)
	if e != nil {
		return checkpoint, errors.New("witness unavailable or transport verification failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return checkpoint, errors.New("witness rejected checkpoint request")
	}
	b, e := io.ReadAll(io.LimitReader(response.Body, 8193))
	if e != nil || len(b) > 8192 {
		return checkpoint, errors.New("invalid witness response size")
	}
	if e = Decode(bytes.NewReader(b), &checkpoint); e != nil {
		return checkpoint, e
	}
	if e = checkpoint.Verify(c.key, c.config.Stream, nonce); e != nil {
		return checkpoint, e
	}
	return checkpoint, nil
}
func (c *Client) Head() (Checkpoint, error) {
	nonce := make([]byte, 32)
	if _, e := rand.Read(nonce); e != nil {
		return Checkpoint{}, e
	}
	n := hex.EncodeToString(nonce)
	return c.call("/v1/head", Query{Stream: c.config.Stream, Nonce: n}, n)
}
func (c *Client) Commit(link Link) (Checkpoint, error) {
	checkpoint, e := c.call("/v1/commit", link, "")
	if e == nil && (checkpoint.Sequence != link.Sequence || checkpoint.Head != link.Head) {
		e = errors.New("witness acknowledged another checkpoint")
	}
	return checkpoint, e
}

// VerifyRetained authenticates an earlier observer checkpoint using the independently pinned key.
func (c *Client) VerifyRetained(checkpoint Checkpoint) error {
	if !ValidDigest(checkpoint.Nonce) {
		return errors.New("retained observer checkpoint lacks a freshness query")
	}
	return checkpoint.Verify(c.key, c.config.Stream, checkpoint.Nonce)
}
