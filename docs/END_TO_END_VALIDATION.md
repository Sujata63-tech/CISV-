# CISV end-to-end validation checklist

Run these commands from the repository folder in PowerShell. Enter the password used for each private key when prompted. The password is not echoed. Keep the root CA private key and demo signing keys out of Git.

## 1. Automated security suite

```powershell
python -m unittest discover -s tests -v
```

Expected: 11 tests pass. They exercise accepted artifact signing, content tampering, signature modification, expired and revoked certificates, untrusted roots and CRL signatures, signer impersonation, AES-GCM tampering, and HTTP/TLS AdmissionReview allow/deny decisions, including Kubernetes' webhook URL query parameters.

## 2. Verify and run the pushed Docker image by immutable digest

The project image has already been pushed to the local test registry as `localhost:5000/cisv:demo`.

```powershell
$repoDigest = docker image inspect --format='{{index .RepoDigests 0}}' localhost:5000/cisv:demo
$digest = $repoDigest.Split('@')[1]
$immutableImage = "localhost:5000/cisv@$digest"
$digest | Set-Content -NoNewline -Encoding ascii .\image.digest
python -m cisv.cli verify --root .\demo-pki\root-cert.pem --crl .\demo-pki\revocations.pem --artifact .\image.digest --signature .\image.sig.json
docker pull $immutableImage
docker run --rm $immutableImage
```

Expected: CISV prints `VERIFIED: CN=Alice`; Docker pulls by digest and runs the CISV CLI help. `docker run` does not invoke signature verification itself; the CISV command above is the verification step.

## 3. Confirm digest tampering is rejected

```powershell
$validDigest = Get-Content -Raw .\image.digest
$badDigest = "sha256:" + ("a" * 64)
Set-Content -NoNewline -Encoding ascii .\image.digest -Value $badDigest
python -m cisv.cli verify --root .\demo-pki\root-cert.pem --crl .\demo-pki\revocations.pem --artifact .\image.digest --signature .\image.sig.json
Set-Content -NoNewline -Encoding ascii .\image.digest -Value $validDigest
```

Expected: the changed value is rejected with `Artifact digest mismatch`. The final command restores the signed digest.

## 4. Exercise hybrid encryption for a second identity

Issue Bob once. If `demo-bob` already exists, use another output folder name.

```powershell
python -m cisv.cli issue --store .\demo-pki --name Bob --out .\demo-bob
python -m cisv.cli encrypt --recipient-cert .\demo-bob\cert.pem --root .\demo-pki\root-cert.pem --crl .\demo-pki\revocations.pem --input .\example.txt --output .\message.enc.json
python -m cisv.cli decrypt --key .\demo-bob\key.pem --input .\message.enc.json --output .\message.dec.txt
(Get-FileHash .\example.txt -Algorithm SHA256).Hash -eq (Get-FileHash .\message.dec.txt -Algorithm SHA256).Hash
```

Expected: the last command prints `True`. Encrypt/decrypt prompts use Bob's key password. For a negative check, try decrypting with Alice's private key; decryption should fail authentication.

## 5. Demonstrate certificate revocation with a throwaway identity

Do not revoke Alice's certificate if you still need it. Issue a separate Carol identity, note the serial printed by the command, sign a file with Carol, revoke Carol, and verify again:

```powershell
python -m cisv.cli issue --store .\demo-pki --name Carol --out .\demo-carol
"revocation demo" | Set-Content -NoNewline -Encoding ascii .\carol.txt
python -m cisv.cli sign --cert .\demo-carol\cert.pem --key .\demo-carol\key.pem --artifact .\carol.txt --out .\carol.sig.json
python -m cisv.cli verify --root .\demo-pki\root-cert.pem --crl .\demo-pki\revocations.pem --artifact .\carol.txt --signature .\carol.sig.json
python -m cisv.cli revoke --store .\demo-pki --serial <Carol-serial>
python -m cisv.cli verify --root .\demo-pki\root-cert.pem --crl .\demo-pki\revocations.pem --artifact .\carol.txt --signature .\carol.sig.json
```

Replace `<Carol-serial>` with the decimal serial printed when issuing the certificate. Expected: first verification succeeds; after revocation it fails with `Signer certificate has been revoked`.

## 6. Demonstrate an untrusted certificate authority

```powershell
python -m cisv.cli init-ca --store .\untrusted-pki
python -m cisv.cli issue --store .\untrusted-pki --name Mallory --out .\mallory
python -m cisv.cli sign --cert .\mallory\cert.pem --key .\mallory\key.pem --artifact .\example.txt --out .\mallory.sig.json
python -m cisv.cli verify --root .\demo-pki\root-cert.pem --crl .\demo-pki\revocations.pem --artifact .\example.txt --signature .\mallory.sig.json
```

Expected: verification rejects Mallory's certificate because it was issued by a different root.

## 7. Integration boundaries and live validation

- The GitHub Actions workflow has been run against the project repository. It tests the source, builds and pushes the image to GHCR by commit tag, signs the registry digest using the GitHub-Actions certificate, verifies it, and uploads a digest-named signature bundle.
- The live Docker Desktop Kubernetes check admitted the signed digest-pinned CISV image. It denied both a tag-only `python:3.12-slim` image and a digest with no matching signature bundle.
- A live deployment uses a TLS serving certificate, the signer CA and current CRL in a Kubernetes Secret, and digest-named signature envelopes in a ConfigMap. Refresh the ConfigMap and deployment image digest when approving a new build.
- The workflow artifact handoff to Kubernetes remains manual in this prototype. It does not fetch OCI referrers, refresh trust automatically, or provide production high availability.
