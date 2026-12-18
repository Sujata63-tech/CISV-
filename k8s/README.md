# Deploy the CISV AdmissionReview verifier

This is an educational, fail-closed webhook setup. It requires a Kubernetes cluster, `kubectl`, the project's Python environment, a published immutable CISV image reference from GitHub Actions, and a signature bundle for that digest. The sample verifier accepts only namespaces labeled `cisv-enforce=true`; its own `cisv-system` namespace is excluded to avoid a bootstrap loop.

## 1. Prepare a signature bundle

Download the `cisv-signature-bundle-<commit>` workflow artifact, or use a signature created locally. The mounted ConfigMap expects files named `<digest-hex>.json`. The supplied manifest allowlists `CN=GitHub-Actions`; if using Alice's local signature instead, change the container argument `--allow-subject=CN=GitHub-Actions` to `--allow-subject=CN=Alice` before applying it. The image itself must also be reachable from the cluster; a local `localhost:5000` registry on Windows may not be reachable from cluster nodes.

```powershell
New-Item -ItemType Directory -Force .\signature-bundle | Out-Null
$hex = (Get-Content -Raw .\image.digest).Split(':')[1]
Copy-Item .\image.sig.json ".\signature-bundle\$hex.json"
```

For more than one allowed image digest, keep each signed envelope in this directory. Kubernetes ConfigMaps have a 1 MiB size limit.

## 2. Create the namespace and mountable trust/bundle data

```powershell
kubectl create namespace cisv-system
kubectl create secret generic cisv-trust -n cisv-system --from-file=root.pem=.\github-pki\root-cert.pem --from-file=revocations.pem=.\github-pki\revocations.pem
kubectl create configmap cisv-signature-bundles -n cisv-system --from-file=.\signature-bundle
```

The CA private key is not copied to Kubernetes. Keep the signature bundle updated as new approved images are built.

Refresh the CRL before its seven-day expiry and after a revocation, then update the mounted Secret:

```powershell
python -m cisv.cli refresh-crl --store .\github-pki
kubectl create secret generic cisv-trust -n cisv-system --from-file=root.pem=.\github-pki\root-cert.pem --from-file=revocations.pem=.\github-pki\revocations.pem --dry-run=client -o yaml | kubectl apply -f -
```

## 3. Create a TLS certificate for the webhook service

Create a dedicated serving CA and server certificate whose SAN matches the Kubernetes Service DNS name. The helper uses the project's `cryptography` dependency and writes ignored key/certificate files under `k8s/`:

```powershell
python .\scripts\create_admission_tls.py
kubectl create secret tls cisv-admission-tls -n cisv-system --cert=.\k8s\admission.crt --key=.\k8s\admission.key
```

## 4. Fill in and apply the manifest

Use the immutable GHCR image digest reported by the workflow, for example `ghcr.io/OWNER/REPOSITORY@sha256:...`. If the package is private, create an `imagePullSecret` and reference it in the Deployment before applying.

```powershell
$imageRef = 'ghcr.io/OWNER/REPOSITORY@sha256:REPLACE_WITH_WORKFLOW_DIGEST'
$caBundle = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path .\k8s\admission-ca.crt)))
$yaml = (Get-Content .\k8s\admission.yaml -Raw).Replace('REPLACE_IMAGE', $imageRef).Replace('REPLACE_CA_BUNDLE', $caBundle)
New-Item -ItemType Directory -Force .\work | Out-Null
Set-Content -Path .\work\admission.rendered.yaml -Value $yaml -Encoding utf8
kubectl apply -f .\work\admission.rendered.yaml
kubectl rollout status deployment/cisv-admission -n cisv-system
```

The rendered manifest contains public certificate material but is kept under ignored `work/`. The TLS private key stays in the Kubernetes Secret and local ignored PEM file. Reissue and rotate the serving certificate before it expires.

## 5. Enforce policy in a test namespace

Label only a namespace dedicated to this test; unpinned images there will be rejected:

```powershell
kubectl create namespace cisv-demo
kubectl label namespace cisv-demo cisv-enforce=true
$imageRef = 'ghcr.io/OWNER/REPOSITORY@sha256:REPLACE_WITH_WORKFLOW_DIGEST'
kubectl run cisv-verified --image=$imageRef --restart=Never -n cisv-demo --dry-run=server -o yaml
kubectl run cisv-untagged --image=python:3.12-slim --restart=Never -n cisv-demo --dry-run=server -o yaml
kubectl run cisv-unsigned --image=ghcr.io/OWNER/REPOSITORY@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --restart=Never -n cisv-demo --dry-run=server -o yaml
```

The signed digest-pinned image should return a Pod manifest. The tag-only image should be denied with `Image is not pinned by SHA-256 digest`; the unknown digest should be denied because no signature bundle exists for it. Server-side dry-run tests admission without creating Pods. The admission controller checks Pods, Pod ephemeral-container updates, and Deployments. Remove the test namespace with `kubectl delete namespace cisv-demo` when finished.

This adapter reads local mounted bundles and does not fetch OCI referrers, refresh trust bundles, or provide high availability guarantees. Use a maintained signing ecosystem and policy controller for production.
