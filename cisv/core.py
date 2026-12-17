"""PKI, signature, revocation, and hybrid encryption operations for CISV."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID


class CISVError(Exception):
    """Expected validation or input error suitable for a CLI message."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _name(common_name: str) -> x509.Name:
    if not common_name or len(common_name) > 64:
        raise CISVError("Identity name must contain 1 to 64 characters")
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _write_private(path: Path, key: rsa.RSAPrivateKey, password: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode("utf-8")),
    )
    path.write_bytes(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass  # Windows ACLs govern access; document and restrict them there.


def _load_private(path: Path, password: str):
    try:
        return serialization.load_pem_private_key(path.read_bytes(), password.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise CISVError("Cannot unlock private key; check the path and password") from exc


def _cert(path: Path) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(path.read_bytes())
    except (ValueError, OSError) as exc:
        raise CISVError(f"Cannot read certificate: {path}") from exc


def create_ca(store: Path, password: str) -> None:
    store.mkdir(parents=True, exist_ok=True)
    if any((store / filename).exists() for filename in ("root-key.pem", "root-cert.pem", "revocations.pem")):
        raise CISVError(f"CA files already exist in {store}; refusing to replace the trust anchor")
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    now = _utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name("CISV Coursework Root"))
        .issuer_name(_name("CISV Coursework Root"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
            key_encipherment=False, data_encipherment=False, key_agreement=False,
            key_cert_sign=True, crl_sign=True, encipher_only=None, decipher_only=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    _write_private(store / "root-key.pem", key, password)
    (store / "root-cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (store / "revocations.pem").write_bytes(_new_crl(cert, key).public_bytes(serialization.Encoding.PEM))


def _new_crl(ca_cert: x509.Certificate, ca_key, revoked=()) -> x509.CertificateRevocationList:
    now = _utcnow()
    builder = (x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject)
        .last_update(now).next_update(now + timedelta(days=7)))
    for item in revoked:
        builder = builder.add_revoked_certificate(item)
    return builder.sign(ca_key, hashes.SHA256())


def issue_certificate(store: Path, name: str, out: Path, ca_password: str, days: int = 365,
                      signer_password: str | None = None) -> int:
    if not 1 <= days <= 825:
        raise CISVError("Certificate lifetime must be between 1 and 825 days")
    if (out / "key.pem").exists() or (out / "cert.pem").exists():
        raise CISVError(f"Identity files already exist in {out}; refusing to overwrite keys")
    root_cert = _cert(store / "root-cert.pem")
    ca_key = _load_private(store / "root-key.pem", ca_password)
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    now = _utcnow()
    cert = (x509.CertificateBuilder().subject_name(_name(name)).issuer_name(root_cert.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=True,
            key_encipherment=True, data_encipherment=False, key_agreement=False,
            key_cert_sign=False, crl_sign=False, encipher_only=None, decipher_only=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CODE_SIGNING,
            x509.oid.ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .sign(ca_key, hashes.SHA256()))
    out.mkdir(parents=True, exist_ok=True)
    _write_private(out / "key.pem", key, ca_password if signer_password is None else signer_password)
    (out / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert.serial_number


def revoke_certificate(store: Path, serial: int, password: str) -> None:
    root_cert = _cert(store / "root-cert.pem")
    ca_key = _load_private(store / "root-key.pem", password)
    crl_path = store / "revocations.pem"
    old = _load_verified_crl(root_cert, crl_path)
    revoked = list(old)
    if any(r.serial_number == serial for r in revoked):
        return
    item = x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(_utcnow()).build()
    crl = _new_crl(root_cert, ca_key, [*revoked, item])
    crl_path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))


def refresh_crl(store: Path, password: str) -> None:
    """Renew the issuer-signed CRL while preserving every existing revocation."""
    root_cert = _cert(store / "root-cert.pem")
    ca_key = _load_private(store / "root-key.pem", password)
    crl_path = store / "revocations.pem"
    old_crl = _load_verified_crl(root_cert, crl_path)
    renewed = _new_crl(root_cert, ca_key, list(old_crl))
    crl_path.write_bytes(renewed.public_bytes(serialization.Encoding.PEM))


def _verify_trust(cert: x509.Certificate, root: x509.Certificate, crl: x509.CertificateRevocationList) -> None:
    now = _utcnow()
    if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
        raise CISVError("Signer certificate is expired or not yet valid")
    if cert.issuer != root.subject:
        raise CISVError("Signer certificate was issued by an untrusted authority")
    try:
        if root.subject != root.issuer or not root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise CISVError("Trust anchor is not a self-issued CA certificate")
        root_usage = root.extensions.get_extension_for_class(x509.KeyUsage).value
        if not root_usage.key_cert_sign or not root_usage.crl_sign:
            raise CISVError("Trust anchor key usage does not permit certificate and CRL signing")
        cert_usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not cert_usage.digital_signature:
            raise CISVError("Signer certificate does not permit digital signatures")
        if x509.oid.ExtendedKeyUsageOID.CODE_SIGNING not in cert.extensions.get_extension_for_class(
            x509.ExtendedKeyUsage
        ).value:
            raise CISVError("Signer certificate is not valid for code signing")
        if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise CISVError("CA certificates cannot be used as artifact signer identities")
    except x509.ExtensionNotFound as exc:
        raise CISVError("Certificate is missing required X.509 constraints") from exc
    try:
        root.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
            padding.PKCS1v15(), cert.signature_hash_algorithm)
    except (InvalidSignature, TypeError) as exc:
        raise CISVError("Signer certificate is not trusted (issuer signature invalid)") from exc
    try:
        root.public_key().verify(crl.signature, crl.tbs_certlist_bytes,
            padding.PKCS1v15(), crl.signature_hash_algorithm)
    except (InvalidSignature, TypeError) as exc:
        raise CISVError("Revocation list signature is invalid") from exc
    if crl.issuer != root.subject or crl.next_update_utc < now:
        raise CISVError("Revocation list is untrusted or stale")
    if any(item.serial_number == cert.serial_number for item in crl):
        raise CISVError("Signer certificate has been revoked")


def _canonical(data: dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_artifact(artifact: Path, cert_path: Path, key_path: Path, out: Path, password: str) -> None:
    cert = _cert(cert_path)
    key = _load_private(key_path, password)
    if key.public_key().public_numbers() != cert.public_key().public_numbers():
        raise CISVError("Private key does not match signer certificate")
    statement = {"format": "cisv-statement-v1", "algorithm": "RSASSA-PSS-SHA256",
        "subject": cert.subject.rfc4514_string(), "serial": format(cert.serial_number, "x"),
        "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(), "signed_at": _utcnow().isoformat()}
    signature = key.sign(_canonical(statement), padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    out.write_text(json.dumps({"statement": statement, "certificate_pem": cert.public_bytes(
        serialization.Encoding.PEM).decode("ascii"), "signature_b64": base64.b64encode(signature).decode("ascii")},
        indent=2), encoding="utf-8")


def verify_artifact(artifact: Path, signature_path: Path, root_path: Path, crl_path: Path) -> str:
    try:
        envelope = json.loads(signature_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CISVError("Malformed signature envelope") from exc
    return verify_signed_bytes(artifact.read_bytes(), envelope, root_path, crl_path)


def verify_signed_bytes(content: bytes, envelope: dict[str, Any], root_path: Path, crl_path: Path) -> str:
    try:
        statement = envelope["statement"]
        cert = x509.load_pem_x509_certificate(envelope["certificate_pem"].encode("ascii"))
        signature = base64.b64decode(envelope["signature_b64"], validate=True)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise CISVError("Malformed signature envelope") from exc
    if not isinstance(statement, dict):
        raise CISVError("Malformed signature envelope")
    if statement.get("format") != "cisv-statement-v1" or statement.get("algorithm") != "RSASSA-PSS-SHA256":
        raise CISVError("Unsupported signed statement format or algorithm")
    if statement.get("sha256") != hashlib.sha256(content).hexdigest():
        raise CISVError("Artifact digest mismatch")
    root, crl = _cert(root_path), _crl(crl_path)
    _verify_trust(cert, root, crl)
    if statement.get("subject") != cert.subject.rfc4514_string() or statement.get("serial") != format(cert.serial_number, "x"):
        raise CISVError("Signed identity does not match signer certificate")
    try:
        cert.public_key().verify(signature, _canonical(statement),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    except InvalidSignature as exc:
        raise CISVError("Digital signature is invalid") from exc
    return cert.subject.rfc4514_string()


def _crl(path: Path) -> x509.CertificateRevocationList:
    try:
        return x509.load_pem_x509_crl(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise CISVError(f"Cannot read revocation list: {path}") from exc


def _load_verified_crl(root: x509.Certificate, path: Path) -> x509.CertificateRevocationList:
    crl = _crl(path)
    if crl.issuer != root.subject:
        raise CISVError("Current revocation list belongs to a different issuer")
    try:
        root.public_key().verify(crl.signature, crl.tbs_certlist_bytes,
                                 padding.PKCS1v15(), crl.signature_hash_algorithm)
    except (InvalidSignature, TypeError) as exc:
        raise CISVError("Current revocation list signature is invalid") from exc
    return crl


def encrypt_file(source: Path, recipient_cert_path: Path, out: Path,
                 root_path: Path, crl_path: Path) -> None:
    cert = _cert(recipient_cert_path)
    _verify_encrypt_cert(cert)
    _verify_trust(cert, _cert(root_path), _crl(crl_path))
    aes_key, nonce = AESGCM.generate_key(bit_length=256), secrets.token_bytes(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, source.read_bytes(), b"CISV-ENC-v1")
    wrapped = cert.public_key().encrypt(aes_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
        algorithm=hashes.SHA256(), label=b"CISV-ENC-v1"))
    envelope = {"format": "cisv-encrypted-v1", "recipient": cert.subject.rfc4514_string(),
        "key_b64": base64.b64encode(wrapped).decode("ascii"), "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii")}
    out.write_text(json.dumps(envelope, indent=2), encoding="utf-8")


def _verify_encrypt_cert(cert: x509.Certificate) -> None:
    now = _utcnow()
    if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
        raise CISVError("Recipient certificate is expired or not yet valid")
    if not isinstance(cert.public_key(), rsa.RSAPublicKey):
        raise CISVError("Recipient certificate must contain an RSA key")
    try:
        if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_encipherment:
            raise CISVError("Recipient certificate does not permit key encipherment")
    except x509.ExtensionNotFound as exc:
        raise CISVError("Recipient certificate has no key-usage constraints") from exc


def decrypt_file(source: Path, recipient_key_path: Path, out: Path, password: str) -> None:
    try:
        envelope = json.loads(source.read_text(encoding="utf-8"))
        if envelope["format"] != "cisv-encrypted-v1":
            raise CISVError("Unsupported encrypted file format")
        wrapped = base64.b64decode(envelope["key_b64"], validate=True)
        nonce = base64.b64decode(envelope["nonce_b64"], validate=True)
        ciphertext = base64.b64decode(envelope["ciphertext_b64"], validate=True)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise CISVError("Malformed encrypted file") from exc
    key = _load_private(recipient_key_path, password)
    try:
        aes_key = key.decrypt(wrapped, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(), label=b"CISV-ENC-v1"))
        plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, b"CISV-ENC-v1")
    except (ValueError, InvalidTag) as exc:
        raise CISVError("Recipient key mismatch or encrypted content authentication failed") from exc
    out.write_bytes(plaintext)
