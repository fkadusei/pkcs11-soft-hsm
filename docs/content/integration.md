Blurb: Run the same signing workflow through three language bindings and verify each result independently.

## Prepare the token and PIN file

Initialize a token named `development-signing` in the console. The application examples use its normal user PIN, not the SO PIN or management credential.

Open a shell in the client sidecar:

```sh
kubectl -n hsm-lab exec -it deployment/hsm-lab -c client -- bash
```

Inside that shell, create a private, temporary PIN file without putting the PIN in shell history:

```sh
umask 077
read -r -s -p 'Token user PIN: ' token_pin
printf '\n'
printf '%s' "$token_pin" > /tmp/application.pin
unset token_pin
export HSM_PIN_FILE=/tmp/application.pin
export HSM_TOKEN_LABEL=development-signing
export HSM_PKCS11_MODULE=/opt/p11-kit-client.so
```

The file remains in the client sidecar's temporary volume. Remove it after the exercise. The server does not store submitted user PINs in its management database.

## Python

```sh
python3 /opt/examples/python/sign.py
```

**Expected:** `PASS Python PKCS#11 signing; independent verification and modified-message rejection`. The example uses PyKCS11 for key generation and signing, then Python cryptography for verification.

## Go

```sh
/opt/examples/go-sign
```

**Expected:** the equivalent Go PASS message. `crypto/rsa` verifies the signature independently of the PKCS#11 wrapper. The source is `examples/go/main.go`.

## Java

Java's SunPKCS11 configuration selects a slot-list index. Identify the current index of your token rather than assuming zero:

```sh
export HSM_SLOT_INDEX=$(python3 -c 'import os,PyKCS11 as P;p=P.PyKCS11Lib();p.load(os.environ["HSM_PKCS11_MODULE"]);print(next(i for i,s in enumerate(p.getSlotList(True)) if p.getTokenInfo(s).label.strip()==os.environ["HSM_TOKEN_LABEL"]))')
java /opt/examples/java/Sign.java
```

**Expected:** the Java PASS message. SunPKCS11 holds the private key; the separate SunRsaSign provider verifies the public result.

## Check the failure path

Each example changes the message and requires independent verification to reject it. Try an incorrect PIN only in a disposable token: the persistent retry counter applies across application processes.

## Cleanup and migration

The signing examples create session keys and destroy or release them when finished. Remove `/tmp/application.pin`. For hardware, configure the vendor's module and token selection, generate new keys there, and repeat the positive and negative checks. Provider compatibility is demonstrated per workflow, not assumed from the PKCS#11 name.
