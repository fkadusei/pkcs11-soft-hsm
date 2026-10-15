package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"example.com/soft-hsm/internal/privatefile"
)

type managementClient struct {
	URL, Secret string
	HTTP        *http.Client
}

func newManagementClient(endpoint, secret string) (*managementClient, error) {
	u, e := url.Parse(endpoint)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return nil, errors.New("URL must be an HTTP(S) origin without credentials, query or fragment")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" && u.Hostname() != "::1")) {
		return nil, errors.New("remote endpoints require HTTPS")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &managementClient{strings.TrimRight(endpoint, "/"), secret, &http.Client{Timeout: 90 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (c *managementClient) request(method, path string, body any, out any) error {
	var data []byte
	var e error
	if body != nil {
		data, e = json.Marshal(body)
		if e != nil {
			return e
		}
	}
	req, e := http.NewRequest(method, c.URL+path, bytes.NewReader(data))
	if e != nil {
		return e
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.Secret)
	res, e := c.HTTP.Do(req)
	if e != nil {
		return errors.New("management request failed; inspect status before retrying")
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if e != nil {
		return e
	}
	if res.StatusCode >= 300 {
		return fmt.Errorf("management request rejected (HTTP %d)", res.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

type savedIssue struct {
	ID         string `json:"issue_id"`
	Name       string `json:"name"`
	Role       string `json:"role"`
	Credential string `json:"credential,omitempty"`
	ActivateBy int64  `json:"activate_by"`
	TTL        int64  `json:"ttl_seconds"`
	Kind       string `json:"kind"`
}

func activateSaved(c *managementClient, path string) error {
	secret, e := privatefile.Read(path)
	if e != nil {
		return e
	}
	ticket, e := privatefile.Read(path + ".pending.json")
	if e != nil {
		return fmt.Errorf("read activation ticket: %w", e)
	}
	var issue savedIssue
	if e = json.Unmarshal(ticket, &issue); e != nil {
		return e
	}
	next := *c
	next.Secret = strings.TrimSpace(string(secret))
	var meta map[string]any
	if e = next.request("POST", "/api/v1/credentials/activate", map[string]string{"issue_id": issue.ID}, &meta); e != nil {
		return fmt.Errorf("activation not confirmed; keep both files and resume with credential activate --output FILE: %w", e)
	}
	if e = next.request("GET", "/api/v1/me", nil, nil); e != nil {
		return fmt.Errorf("activation verification failed; keep saved files: %w", e)
	}
	// Keep the non-secret ticket for idempotent recovery of an uncertain response.
	fmt.Printf("Credential saved privately: %s\nIdentity: %s (%s)\nActivation verified. Previous credentials and browser sessions for this identity are invalid.\n", path, issue.Name, issue.Role)
	return nil
}
func credentialCommand(c *managementClient, args []string) error {
	if len(args) == 0 {
		return errors.New("credential requires save|onboard|rotate|recover|activate|status|revoke|setup-complete")
	}
	fs := flag.NewFlagSet("credential "+args[0], flag.ContinueOnError)
	output := fs.String("output", "", "new private credential file (never overwritten)")
	name := fs.String("name", "", "identity name")
	role := fs.String("role", "operator", "management role")
	ttl := fs.Duration("ttl", 90*24*time.Hour, "credential lifetime, at most 8760h")
	confirm := fs.String("confirm", "", "exact identity name for revocation")
	retire := fs.Bool("retire-bootstrap", false, "retire bootstrap after verifying individual administrator")
	if e := fs.Parse(args[1:]); e != nil {
		return e
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected credential arguments")
	}
	switch args[0] {
	case "save":
		if e := privatefile.Available(*output); e != nil {
			return e
		}
		if e := c.request("GET", "/api/v1/me", nil, nil); e != nil {
			return e
		}
		if e := privatefile.Write(*output, []byte(c.Secret+"\n")); e != nil {
			return e
		}
		fmt.Printf("Verified credential saved privately: %s (mode 0600)\n", *output)
		return nil
	case "activate":
		return activateSaved(c, *output)
	case "status":
		var v any
		if e := c.request("GET", "/api/v1/credentials", nil, &v); e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(v)
	case "revoke":
		if *name == "" || *confirm != *name {
			return errors.New("provide --name and matching --confirm")
		}
		return c.request("POST", "/api/v1/identities/"+url.PathEscape(*name)+"/credentials/revoke", map[string]string{"confirm": *confirm}, nil)
	case "setup-complete":
		return c.request("POST", "/api/v1/onboarding/complete", map[string]bool{"retire_bootstrap": *retire}, nil)
	case "onboard", "rotate", "recover":
		if e := privatefile.Available(*output); e != nil {
			return e
		}
		if e := privatefile.Available(*output + ".pending.json"); e != nil {
			return e
		}
		if *ttl < time.Second || *ttl > 365*24*time.Hour || *ttl%time.Second != 0 {
			return errors.New("ttl must be whole seconds between 1s and 8760h")
		}
		body := map[string]any{"ttl_seconds": int64(*ttl / time.Second)}
		path := "/api/v1/credentials/rotate"
		if args[0] == "onboard" {
			if *name == "" {
				return errors.New("name required")
			}
			path = "/api/v1/credentials/issues"
			body["name"] = *name
			body["role"] = *role
		}
		if args[0] == "recover" {
			if *name == "" {
				return errors.New("name required")
			}
			path = "/api/v1/identities/" + url.PathEscape(*name) + "/credentials/recover"
		}
		var issue savedIssue
		if e := c.request("POST", path, body, &issue); e != nil {
			return e
		}
		secret := issue.Credential
		issue.Credential = ""
		ticket, e := json.MarshalIndent(issue, "", "  ")
		if e != nil {
			return e
		}
		// Saving the ticket and credential precedes the state transition; errors leave old access intact.
		if e = privatefile.Write(*output+".pending.json", append(ticket, '\n')); e != nil {
			return e
		}
		if e = privatefile.Write(*output, []byte(secret+"\n")); e != nil {
			return fmt.Errorf("credential was not activated; choose a new output and issue again: %w", e)
		}
		return activateSaved(c, *output)
	}
	return errors.New("unknown credential command")
}
