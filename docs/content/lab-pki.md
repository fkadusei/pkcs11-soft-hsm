Blurb: Produce a certificate signing request with a token key, then verify the request signature independently.

## What this exercise proves

A certificate signing request contains a subject, a public key, and a signature made by the corresponding private key. A certificate authority decides whether to issue a certificate; a valid request signature alone does not establish the identity of its subject.

The example keeps the private key behind PKCS#11 and signs the request's CertificationRequestInfo. It writes a PEM request that OpenSSL can inspect and verify.

## Prerequisites

Complete [signing](lab-signing.html), then prepare `HSM_PIN_FILE` and `HSM_TOKEN_LABEL` in the client shell. The demonstration subject is a lab identity, not a trusted production identity.

```sh
python3 /opt/examples/python/csr.py /tmp/hsm-lab.csr.pem
openssl req -in /tmp/hsm-lab.csr.pem -noout -verify -subject
```

**Expected:** the example's PASS message, OpenSSL's successful self-signature verification, and the lab subject. The public key is safe to inspect; the private key is not written to the PEM file.

## Understand the data flow

The example uses a local ASN.1 library for request encoding. The request's public-key information comes from the token's public object. Only the request body travels to PKCS#11 for signing. The finished signature is attached to the request and verified outside the engine.

## Negative check

The script verifies that a changed request body does not validate under the original signature. A malformed or altered request must not become acceptable because the original key was protected.

## Moving toward issuance and TLS

A real CA workflow must authorize the requested identity, choose extensions and policy, and retain issuance evidence. A TLS application must load the target HSM provider and prove its handshake path uses the intended token key. This CSR lab is a foundation for those workflows, not their complete qualification.

## Cleanup

The example's private key is a session object. Retain the request only if you need exercise evidence; it does not provide a usable private key after the session closes. For a real enrollment flow, use a persistent key with a stable ID and retain the engine object for the certificate's lifetime.
