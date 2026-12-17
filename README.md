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
| Container workflow | Build/push by digest, sign digest metadata in CI, verify before deployment; TLS Kubernetes AdmissionReview webhook and sample manifest |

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
When issuing a certificate, CISV asks for the CA key password and then a separate password for the new signer key.

```sh
python -m cisv.cli init-ca --store ./demo-pki
python -m cisv.cli issue --store ./demo-pki --name alice --out ./alice
python -m cisv.cli sign --cert ./alice/cert.pem --key ./alice/key.pem --artifact ./example.txt --out ./example.cisv.json
python -m cisv.cli verify --root ./demo-pki/root-cert.pem --crl ./demo-pki/revocations.pem --artifact ./example.txt --signature ./example.cisv.json
python -m cisv.cli encrypt --recipient-cert ./alice/cert.pem --root ./demo-pki/root-cert.pem --crl ./demo-pki/revocations.pem --input ./example.txt --output ./example.enc.json
python -m cisv.cli decrypt --key ./alice/key.pem --input ./example.enc.json --output ./example.dec.txt
python -m cisv.cli revoke --store ./demo-pki --serial <serial-number>
python -m cisv.cli refresh-crl --store ./demo-pki
```

Do not commit private keys, tokens, or production signing secrets. Use a GitHub Actions secret or a managed key service for a demonstration pipeline, and prefer short-lived workload identity certificates in a real deployment. The local CRL expires after seven days; renew it with `refresh-crl`, then update any GitHub/Kubernetes trust copy. Pin container images by digest. Do not treat a tag as an immutable identity.

## Build and sign a real Docker image (Windows PowerShell)

Install and start Docker Desktop with Linux containers enabled. From the project folder, check that both the client and engine are available:

```powershell
docker --version
docker info
```

Build and run the CISV CLI container:

```powershell
docker build -t cisv:demo .
docker run --rm cisv:demo
```

To test signing against an actual registry digest, start a local registry (for learning only; it has no TLS or access control), tag and push the image, then sign the exact digest returned by the registry. This assumes you already created `demo-pki` and `demo-alice` with the quick-start commands above.

```powershell
docker run -d --name cisv-registry -p 127.0.0.1:5000:5000 registry:3
docker tag cisv:demo localhost:5000/cisv:demo
docker push localhost:5000/cisv:demo
$repoDigest = docker image inspect --format='{{index .RepoDigests 0}}' localhost:5000/cisv:demo
$repoDigest
$digest = $repoDigest.Split('@')[1]
$digest | Set-Content -NoNewline -Encoding ascii .\image.digest
python -m cisv.cli sign --cert .\demo-alice\cert.pem --key .\demo-alice\key.pem --artifact .\image.digest --out .\image.sig.json
python -m cisv.cli verify --root .\demo-pki\root-cert.pem --crl .\demo-pki\revocations.pem --artifact .\image.digest --signature .\image.sig.json
```

The verifier should print `VERIFIED: CN=Alice`. To see rejection, change the digest file and run the verify command again; it should report a digest mismatch. The registry's local HTTP setup is only for this test. Remove it when finished with `docker rm -f -v cisv-registry`.

## GitHub Actions and Kubernetes

The example workflow builds an image, pushes it, captures its registry digest, signs the digest statement, and verifies it before publishing a signature-bundle artifact. [GitHub setup instructions](docs/GITHUB_SETUP.md) cover the required secrets and first push. The TLS Kubernetes AdmissionReview server accepts only digest-pinned images with a signature in its read-only ConfigMap and an allowlisted certificate subject. [Kubernetes setup instructions](k8s/README.md) cover its TLS, trust data, bundle, and namespace opt-in. The workflow artifact must currently be copied into the mounted bundle ConfigMap by your deployment process; CISV does not fetch OCI referrers automatically. Its `failurePolicy: Fail` rejects matching deployments if the verifier is unavailable. For production, use a maintained signing format and policy controller, protected trust bundle, and managed key service.

## Security model and limitations

The root certificate is the trust anchor. The issuer signs leaf certificates and revocation lists. Signatures use RSA-PSS with SHA-256; certificates use RSA-3072 and SHA-256. Files use AES-256-GCM with a fresh random key and nonce; RSA-OAEP/SHA-256 encrypts that key. These are established library implementations, not custom primitives. The signed statement binds a content digest to a certificate identity and timestamp. Verification must use a root certificate obtained through a trusted channel.

This prototype has no transparency log, timestamp authority, online OCSP service, HSM integration, automated key rotation, or automatic registry referrer retrieval. Its local CA database and revocation list are educational. The admission server is a basic reference implementation without production hardening or high availability. A compromised CA key defeats the trust model; revoke and replace affected identities, rotate credentials, and investigate signatures created during the compromise window. For production, prefer Sigstore/Cosign or an equivalent reviewed ecosystem and use hardware-backed or workload identity keys.

## Tests

```sh
python -m unittest discover -s tests -v
```

The security tests cover accepted signatures, content and signature modification, revocation, untrusted roots, and hybrid-encryption tampering. Each rejection demonstrates the control preventing a specific attack.

For a manual walkthrough using Docker, encryption, revocation, and an untrusted CA, see [docs/END_TO_END_VALIDATION.md](docs/END_TO_END_VALIDATION.md).

## Coursework deliverables to complete

- Record your own design decisions, experiments, implementation challenges, and improvements in the 2,500-word report. Attribute external sources and disclose AI assistance as required by the brief.
- Record a demo showing two legitimate identities, an unauthorized identity, certificate issue/revocation, successful sign/verify and encryption/decryption, and at least three attack failures.
- Add your repository and video links to the final report. Do not invent test evidence: run the tests and capture real output.

## License

MIT. See [LICENSE](LICENSE).
