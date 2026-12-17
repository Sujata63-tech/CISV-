# CISV - Container Image Signing and Verification

CISV is a coursework prototype that demonstrates a small X.509 public key infrastructure, signed artifacts, hybrid file encryption, and container image digest verification. It is not a drop-in replacement for a production image signing system.

## Assessment coverage

| Brief requirement | CISV feature |
|---|---|
| PKI and identity management | Offline root CA, issued signer certificates, identity names, validity checks and issuer-signed revocation list |
| Authenticated artifacts | SHA-256 content digest and RSA-PSS signature over canonical metadata; verification identifies signer and rejects tampering |
| Confidentiality | AES-256-GCM for file data; RSA-OAEP wraps only the random AES key |
| Key lifecycle | Separate root, signer and recipient keys; encrypted private-key storage; issuance and revocation commands |
| Multi-user / attacks | Alice and Bob signer identities, untrusted identity, changed content/signature, expired/revoked/untrusted certificate scenarios |
| Open-source engineering | Install instructions, examples, tests, CI workflow, license and security notes |
| Container workflow | Build/push by digest, sign digest metadata in CI, verify before deployment; admission webhook is a documented integration target |

## Install

Requires Python 3.10+.

```sh
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -e .
```

## Quick start

Keep the CA private key offline and back it up securely. The commands below are a local demonstration only.

```sh
cisv init-ca --store ./demo-pki
cisv issue --store ./demo-pki --name alice --out ./alice
cisv sign --cert ./alice/cert.pem --key ./alice/key.pem --artifact ./example.txt --out ./example.cisv.json
cisv verify --root ./demo-pki/root-cert.pem --crl ./demo-pki/revocations.pem --artifact ./example.txt --signature ./example.cisv.json
cisv encrypt --recipient-cert ./alice/cert.pem --root ./demo-pki/root-cert.pem --crl ./demo-pki/revocations.pem --input ./example.txt --output ./example.enc.json
cisv decrypt --key ./alice/key.pem --input ./example.enc.json --output ./example.dec.txt
cisv revoke --store ./demo-pki --serial <serial-number>
```

Do not commit private keys, tokens, or production signing secrets. Use a GitHub Actions secret or a managed key service for a demonstration pipeline, and prefer short-lived workload identity certificates in a real deployment. Pin container images by digest. Do not treat a tag as an immutable identity.

## GitHub Actions and Kubernetes

The example workflow builds an image, pushes it, captures its registry digest, signs the digest statement, and verifies that statement before publishing a signature bundle. Configure registry credentials and the signer certificate/key as protected GitHub environment secrets. The Kubernetes adapter accepts only digest-pinned images whose bundle is mounted in its read-only bundle volume and whose certificate subject is explicitly allowlisted. The workflow artifact must be copied to that volume by your deployment process; the prototype does not yet fetch OCI referrers from a registry. Apply [k8s/admission.yaml](k8s/admission.yaml) after replacing its image, TLS CA bundle, and trust/signature volume setup. Its `failurePolicy: Fail` rejects deployments if the verifier is unavailable. For a production cluster, use a maintained signing format and verifier (for example, OCI referrers plus a policy controller), protected root bundle, and managed key service.

## Security model and limitations

The root certificate is the trust anchor. The issuer signs leaf certificates and revocation lists. Signatures use RSA-PSS with SHA-256; certificates use RSA-3072 and SHA-256. Files use AES-256-GCM with a fresh random key and nonce; RSA-OAEP/SHA-256 encrypts that key. These are established library implementations, not custom primitives. The signed statement binds a content digest to a certificate identity and timestamp. Verification must use a root certificate obtained through a trusted channel.

This prototype has no transparency log, timestamp authority, online OCSP service, HSM integration, automated key rotation, registry referrer support, or Kubernetes admission server. Its local CA database and revocation list are educational. A compromised CA key defeats the trust model; revoke and replace affected identities, rotate credentials, and investigate signatures created during the compromise window. For production, prefer Sigstore/Cosign or an equivalent reviewed ecosystem and use hardware-backed or workload identity keys.

## Tests

```sh
python -m unittest discover -s tests -v
```

The security tests cover accepted signatures, content and signature modification, revocation, untrusted roots, and hybrid-encryption tampering. Each rejection demonstrates the control preventing a specific attack.

## Coursework deliverables to complete

- Record your own design decisions, experiments, implementation challenges, and improvements in the 2,500-word report. Attribute external sources and disclose AI assistance as required by the brief.
- Record a demo showing two legitimate identities, an unauthorized identity, certificate issue/revocation, successful sign/verify and encryption/decryption, and at least three attack failures.
- Add your repository and video links to the final report. Do not invent test evidence: run the tests and capture real output.

## License

MIT. See [LICENSE](LICENSE).
