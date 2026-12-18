# Connect the CISV project to GitHub Actions

This configures the existing local Git repository and the `image-signing` GitHub Actions environment. Do not upload the root private key (`github-pki/root-key.pem`) or any signer key to the Git repository.

## 1. Create and push the GitHub repository

Create an empty GitHub repository (do not initialize it with a README, license, or `.gitignore`). Confirm private keys are ignored, then set its remote and push:

```powershell
git status --short
git ls-files | Select-String '\.(pem|key)$'
git remote add origin https://github.com/OWNER/REPOSITORY.git
git push -u origin main
```

Replace `OWNER/REPOSITORY` with your GitHub account and repository. The `git ls-files` command should print no private-key files.

## 2. Issue a dedicated CI signer certificate

Create a dedicated CA and CI signer identity. Keep the CA private key on your machine and offline when you are not issuing or revoking certificates:

```powershell
python -m cisv.cli init-ca --store .\github-pki
python -m cisv.cli issue --store .\github-pki --name GitHub-Actions --out .\github-pki\signer
```

Choose and confirm a root CA password when creating the CA. Issuance then asks for the CA password and a separate signer-key password. `CISV_KEY_PASSWORD` must contain the signer-key password, not the CA password. This coursework example stores an encrypted long-lived signer key in GitHub Secrets; production CI should use short-lived workload identity or a managed signing service.

## 3. Configure the GitHub environment secrets

In the repository, open **Settings > Environments**, create an environment named `image-signing`, then add these environment secrets:

| Secret | Value |
|---|---|
| `CISV_SIGNER_CERT_B64` | Base64 of `github-pki/signer/cert.pem` |
| `CISV_SIGNER_KEY_B64` | Base64 of `github-pki/signer/key.pem` (the encrypted private key) |
| `CISV_ROOT_CERT_B64` | Base64 of `github-pki/root-cert.pem` |
| `CISV_CRL_B64` | Base64 of `github-pki/revocations.pem` |
| `CISV_KEY_PASSWORD` | Password used when issuing the GitHub-Actions key |

In PowerShell, copy each Base64 value to the clipboard one at a time, then paste it into the matching secret field. These commands do not print the encoded material to the terminal:

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path .\github-pki\signer\cert.pem))) | Set-Clipboard
[Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path .\github-pki\signer\key.pem))) | Set-Clipboard
[Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path .\github-pki\root-cert.pem))) | Set-Clipboard
[Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path .\github-pki\revocations.pem))) | Set-Clipboard
```

For `CISV_KEY_PASSWORD`, paste the password itself. Never create a `CISV_ROOT_KEY_B64` secret. The workflow fails early if required secrets are missing or empty.

## 4. Trigger and inspect the workflow

Push a commit to `main` (or open a pull request to run tests only). On a push, Actions runs tests, builds and pushes the image to GHCR, signs and verifies its immutable registry digest, and uploads a `cisv-signature-bundle-<commit>` artifact. Check the workflow log for `VERIFIED: CN=GitHub-Actions` and record the digest printed by the build job.

The signature is uploaded as a workflow artifact. This prototype does not automatically deploy the image or copy bundles into Kubernetes. Before the CRL's seven-day `nextUpdate` expires, renew it locally and update the GitHub environment secret:

```powershell
python -m cisv.cli refresh-crl --store .\github-pki
[Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path .\github-pki\revocations.pem))) | Set-Clipboard
```

Paste the new value into `CISV_CRL_B64`. Do the same after revoking an identity so CI sees the updated revocation list.
