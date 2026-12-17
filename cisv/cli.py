"""Command line interface for CISV."""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from .admission import serve as serve_admission
from .core import (CISVError, create_ca, decrypt_file, encrypt_file,
                   issue_certificate, refresh_crl, revoke_certificate, sign_artifact, verify_artifact)


def _password(confirm: bool = False, prompt: str = "Private-key password") -> str:
    password = getpass.getpass(f"{prompt}: ")
    if len(password) < 12:
        raise CISVError("Use a password of at least 12 characters")
    if confirm and password != getpass.getpass(f"Repeat {prompt.lower()}: "):
        raise CISVError("Passwords do not match")
    return password


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cisv", description="CISV PKI artifact security prototype")
    sub = p.add_subparsers(dest="command", required=True)
    ca = sub.add_parser("init-ca", help="create a self-signed root CA and initial CRL")
    ca.add_argument("--store", type=Path, required=True)
    issue = sub.add_parser("issue", help="issue a code-signing identity certificate")
    issue.add_argument("--store", type=Path, required=True); issue.add_argument("--name", required=True)
    issue.add_argument("--out", type=Path, required=True); issue.add_argument("--days", type=int, default=365)
    revoke = sub.add_parser("revoke", help="revoke a signer certificate by decimal serial number")
    revoke.add_argument("--store", type=Path, required=True); revoke.add_argument("--serial", type=int, required=True)
    refresh = sub.add_parser("refresh-crl", help="renew the CA-signed CRL without clearing revocations")
    refresh.add_argument("--store", type=Path, required=True)
    sign = sub.add_parser("sign", help="sign artifact content and identity metadata")
    sign.add_argument("--cert", type=Path, required=True); sign.add_argument("--key", type=Path, required=True)
    sign.add_argument("--artifact", type=Path, required=True); sign.add_argument("--out", type=Path, required=True)
    verify = sub.add_parser("verify", help="verify signature, digest, certificate chain and revocation")
    verify.add_argument("--root", type=Path, required=True); verify.add_argument("--crl", type=Path, required=True)
    verify.add_argument("--artifact", type=Path, required=True); verify.add_argument("--signature", type=Path, required=True)
    enc = sub.add_parser("encrypt", help="encrypt a file using AES-GCM and recipient RSA-OAEP")
    enc.add_argument("--recipient-cert", type=Path, required=True); enc.add_argument("--input", type=Path, required=True)
    enc.add_argument("--output", type=Path, required=True); enc.add_argument("--root", type=Path, required=True)
    enc.add_argument("--crl", type=Path, required=True)
    dec = sub.add_parser("decrypt", help="decrypt an encrypted file using recipient private key")
    dec.add_argument("--key", type=Path, required=True); dec.add_argument("--input", type=Path, required=True)
    dec.add_argument("--output", type=Path, required=True)
    admission = sub.add_parser("serve-admission", help="run the Kubernetes HTTPS admission verifier")
    admission.add_argument("--signatures", type=Path, required=True, help="directory with <digest>.json envelopes")
    admission.add_argument("--root", type=Path, required=True); admission.add_argument("--crl", type=Path, required=True)
    admission.add_argument("--allow-subject", action="append", required=True, help="exact X.509 subject, repeatable")
    admission.add_argument("--tls-cert", type=Path, required=True); admission.add_argument("--tls-key", type=Path, required=True)
    admission.add_argument("--address", default="0.0.0.0"); admission.add_argument("--port", type=int, default=8443)
    return p


def main() -> None:
    args = parser().parse_args()
    try:
        if args.command == "init-ca":
            create_ca(args.store, _password(True, "Root CA key password")); print(f"Created root CA in {args.store}")
        elif args.command == "issue":
            ca_password = _password(prompt="CA private-key password")
            signer_password = _password(True, f"{args.name} signer-key password")
            serial = issue_certificate(args.store, args.name, args.out, ca_password, args.days,
                                       signer_password=signer_password)
            print(f"Issued certificate for {args.name}; serial={serial}")
        elif args.command == "revoke":
            revoke_certificate(args.store, args.serial, _password(prompt="CA private-key password")); print(f"Revoked serial {args.serial}")
        elif args.command == "refresh-crl":
            refresh_crl(args.store, _password(prompt="CA private-key password")); print(f"Refreshed revocation list in {args.store}")
        elif args.command == "sign":
            sign_artifact(args.artifact, args.cert, args.key, args.out,
                          _password(prompt="Signer private-key password")); print(f"Signed {args.artifact}")
        elif args.command == "verify":
            identity = verify_artifact(args.artifact, args.signature, args.root, args.crl)
            print(f"VERIFIED: {identity}")
        elif args.command == "encrypt":
            encrypt_file(args.input, args.recipient_cert, args.output, args.root, args.crl)
            print(f"Encrypted {args.input}")
        elif args.command == "decrypt":
            decrypt_file(args.input, args.key, args.output,
                         _password(prompt="Recipient private-key password")); print(f"Decrypted to {args.output}")
        elif args.command == "serve-admission":
            serve_admission(args.address, args.port, args.signatures, args.root, args.crl,
                            set(args.allow_subject), args.tls_cert, args.tls_key)
    except (CISVError, OSError) as exc:
        print(f"cisv: error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
