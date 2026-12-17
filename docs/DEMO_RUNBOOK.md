# CISV demonstration runbook

The coursework asks for a video demonstrating features, attack prevention, and use cases. Record your own run and describe what each result means.

## 1. Show PKI and two identities

```sh
python -m cisv.cli init-ca --store ./demo-pki
python -m cisv.cli issue --store ./demo-pki --name Alice --out ./demo-alice
python -m cisv.cli issue --store ./demo-pki --name Bob --out ./demo-bob
```

Use separate strong passwords when prompted. Show that the root private key and signer private keys are encrypted, and explain that the root private key should be kept offline.

## 2. Sign and verify an artifact

```sh
printf 'sha256:example-container-digest' > ./image.digest
python -m cisv.cli sign --cert ./demo-alice/cert.pem --key ./demo-alice/key.pem --artifact ./image.digest --out ./image.sig.json
python -m cisv.cli verify --root ./demo-pki/root-cert.pem --crl ./demo-pki/revocations.pem --artifact ./image.digest --signature ./image.sig.json
```

Explain that the statement binds the artifact's SHA-256 digest to the certificate identity, and that the verifier independently checks the digest, signature, issuing root, validity, and revocation list.

## 3. Demonstrate hybrid encryption

```sh
python -m cisv.cli encrypt --recipient-cert ./demo-bob/cert.pem --root ./demo-pki/root-cert.pem --crl ./demo-pki/revocations.pem --input ./image.digest --output ./image.enc.json
python -m cisv.cli decrypt --key ./demo-bob/key.pem --input ./image.enc.json --output ./image.decoded
```

Show that only Bob's private key recovers the plaintext and explain AES-GCM data encryption plus RSA-OAEP wrapping of the random AES key.

## 4. Run the attack demonstrations

```sh
python -m unittest discover -s tests -v
```

Point to the tests for digest tampering, signature modification, expired and revoked certificates, an untrusted CA, signer identity impersonation, ciphertext modification, and Kubernetes admission rejection of mutable tags. Explain the expected denial in each case. The tests create throwaway keys and certificates in temporary directories.

## 5. Show the CI and admission path

Show `.github/workflows/cisv.yml`, the immutable digest captured from the registry, and the signature bundle named by digest. Explain that the cluster admission adapter uses a read-only mounted bundle, a root certificate and current CRL, an exact signer-subject allowlist, TLS, digest pinning, and fail-closed policy. Do not present the bundle handoff or Kubernetes sample manifest as production registry automation.
