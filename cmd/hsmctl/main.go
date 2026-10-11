package main

import (
	"bytes"
	"encoding/json"
	"filippo.io/age"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	url := flag.String("url", "http://127.0.0.1:8080", "management service URL")
	tokenFile := flag.String("token-file", os.Getenv("HSM_CREDENTIAL_FILE"), "private management credential file")
	flag.Parse()
	args := flag.Args()
	if len(args) == 2 && args[0] == "recovery-key" {
		key, err := age.GenerateX25519Identity()
		if err != nil {
			fatal(err)
		}
		f, err := os.OpenFile(args[1], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			fatal(err)
		}
		_, err = f.WriteString(key.String() + "\n")
		if err != nil {
			fatal(err)
		}
		if err = f.Close(); err != nil {
			fatal(err)
		}
		fmt.Println(key.Recipient().String())
		return
	}
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: hsmctl [--url URL --token-file FILE] status|tokens|probe|audit|policy|identities|labs|request METHOD /api/v1/PATH [JSON-FILE|-]\n       hsmctl recovery-key PRIVATE-FILE\nBodies come from files or stdin; credentials and PINs never belong in command arguments.")
		os.Exit(2)
	}
	method, path := "GET", "/api/v1/"+args[0]
	var body []byte
	switch args[0] {
	case "status", "tokens", "probe", "audit", "policy", "identities", "labs":
	case "request":
		if len(args) < 3 || len(args) > 4 {
			fatal(fmt.Errorf("request requires METHOD PATH and optional JSON file"))
		}
		method, path = args[1], args[2]
		if !strings.HasPrefix(path, "/api/v1/") {
			fatal(fmt.Errorf("path must start with /api/v1/"))
		}
		if len(args) == 4 {
			var err error
			if args[3] == "-" {
				body, err = io.ReadAll(io.LimitReader(os.Stdin, 96<<20))
			} else {
				body, err = os.ReadFile(args[3])
			}
			if err != nil {
				fatal(err)
			}
		}
	default:
		fatal(fmt.Errorf("unknown command"))
	}
	secret, err := os.ReadFile(*tokenFile)
	if err != nil {
		fatal(fmt.Errorf("read credential file: %w", err))
	}
	req, err := http.NewRequest(method, strings.TrimRight(*url, "/")+path, bytes.NewReader(body))
	if err != nil {
		fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(secret)))
	req.Header.Set("Content-Type", "application/json")
	res, err := (&http.Client{Timeout: 90 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		fatal(err)
	}
	defer res.Body.Close()
	output, err := io.ReadAll(io.LimitReader(res.Body, 96<<20))
	if err != nil {
		fatal(err)
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, output, "", "  ") == nil {
		output = pretty.Bytes()
	}
	fmt.Println(string(output))
	if res.StatusCode >= 300 {
		os.Exit(1)
	}
}
func fatal(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
