package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

func run(args []string, in io.Reader, out, errout io.Writer) int {
	f := flag.NewFlagSet("hsm-probe", flag.ContinueOnError)
	f.SetOutput(errout)
	address := f.String("url", "http://127.0.0.1:8084", "management API base URL; remote endpoints require verified HTTPS")
	file := f.String("credential-file", "", "private management credential file")
	stdin := f.Bool("credential-stdin", false, "read management credential from stdin; no token/PIN values in command arguments")
	token := f.String("token", "", "token serial for authenticated private/secret key metadata")
	pinfile := f.String("pin-file", "", "private normal-user PIN file; requires --token")
	ca := f.String("ca-file", "", "additional trusted CA certificates in PEM format")
	clientCert := f.String("client-cert", "", "public mTLS client certificate")
	clientKey := f.String("client-key", "", "private mTLS client key")
	timeout := f.Duration("timeout", 120*time.Second, "request timeout, maximum 5m; no automatic retries")
	asJSON := f.Bool("json", false, "emit a versioned JSON result envelope with the validated API metadata")
	output := f.String("output", "", "write a new report file with mode 0600; refuses overwrite")
	version := f.Bool("version", false, "print client version")
	if e := f.Parse(args); e != nil {
		if e == flag.ErrHelp {
			return 0
		}
		return 2
	}
	fail := func(message string) int { fmt.Fprintln(errout, "hsm-probe:", message); return 1 }
	if *version {
		fmt.Fprintln(out, "hsm-probe", clientVersion)
		return 0
	}
	if f.NArg() != 0 {
		return fail("unexpected positional arguments")
	}
	if _, e := endpoint(*address); e != nil {
		return fail(e.Error())
	}
	if (*file == "") == (!*stdin) {
		return fail("choose exactly one of --credential-file or --credential-stdin")
	}
	if (*token == "") != (*pinfile == "") {
		return fail("--token and --pin-file must be supplied together")
	}
	var secret string
	var e error
	if *stdin {
		secret, e = credentialInput(in)
	} else {
		secret, e = privateFile(*file)
	}
	if e != nil {
		return fail(e.Error())
	}
	pin := ""
	if *pinfile != "" {
		pin, e = privateFile(*pinfile)
		if e != nil {
			return fail(e.Error())
		}
	}
	result, e := probe(context.Background(), Config{URL: *address, Credential: secret, Token: *token, PIN: pin, CAFile: *ca, ClientCert: *clientCert, ClientKey: *clientKey, Timeout: *timeout})
	secret = ""
	pin = ""
	if e != nil {
		return fail(e.Error())
	}
	var report bytes.Buffer
	if *asJSON {
		encoder := json.NewEncoder(&report)
		encoder.SetIndent("", "  ")
		e = encoder.Encode(result)
	} else {
		e = textReport(&report, result)
	}
	if e != nil {
		return fail("could not format probe metadata")
	}
	if *output != "" {
		dest, e := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return fail("cannot create output file; destination must be new")
		}
		_, e = dest.Write(report.Bytes())
		closeErr := dest.Close()
		if e != nil || closeErr != nil {
			os.Remove(*output)
			return fail("could not write complete report file")
		}
		fmt.Fprintln(out, "Probe report saved to", *output)
	} else {
		if _, e = out.Write(report.Bytes()); e != nil {
			return fail("could not write report output")
		}
	}
	return 0
}
func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
