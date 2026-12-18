"""Security behavior tests: every failure case maps to a stated attack."""

import base64
import hashlib
import http.client
import json
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from cisv.core import (CISVError, create_ca, decrypt_file, encrypt_file,
                       issue_certificate, refresh_crl, revoke_certificate, sign_artifact, verify_artifact)
from cisv.admission import create_server, evaluate

PASSWORD = "coursework-demo-password"


class CISVSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.store, self.alice, self.bob = self.base / "pki", self.base / "alice", self.base / "bob"
        create_ca(self.store, PASSWORD)
        self.alice_serial = issue_certificate(self.store, "Alice", self.alice, PASSWORD)
        issue_certificate(self.store, "Bob", self.bob, PASSWORD)
        self.artifact, self.signature = self.base / "image.digest", self.base / "image.sig.json"
        self.artifact.write_text("sha256:0123456789abcdef", encoding="utf-8")
        sign_artifact(self.artifact, self.alice / "cert.pem", self.alice / "key.pem", self.signature, PASSWORD)

    def tearDown(self):
        self.temp.cleanup()

    def verify(self, store=None, artifact=None, signature=None):
        store = store or self.store
        return verify_artifact(artifact or self.artifact, signature or self.signature,
                               store / "root-cert.pem", store / "revocations.pem")

    def test_legitimate_identity_verifies(self):
        self.assertEqual(self.verify(), "CN=Alice")

    def test_signer_key_can_use_a_password_distinct_from_the_ca_key(self):
        ci_key_password = "separate-ci-key-password"
        ci_identity = self.base / "ci-identity"
        issue_certificate(self.store, "GitHub-Actions", ci_identity, PASSWORD,
                          signer_password=ci_key_password)
        serialization.load_pem_private_key((self.store / "root-key.pem").read_bytes(), PASSWORD.encode())
        serialization.load_pem_private_key((ci_identity / "key.pem").read_bytes(), ci_key_password.encode())
        output = self.base / "ci-signature.json"
        sign_artifact(self.artifact, ci_identity / "cert.pem", ci_identity / "key.pem",
                      output, ci_key_password)
        self.assertEqual(self.verify(signature=output), "CN=GitHub-Actions")

    def test_tampered_artifact_is_rejected(self):
        self.artifact.write_text("sha256:attacker-modified", encoding="utf-8")
        with self.assertRaisesRegex(CISVError, "digest mismatch"):
            self.verify()

    def test_modified_signature_is_rejected(self):
        envelope = json.loads(self.signature.read_text())
        envelope["signature_b64"] = "AAAA"
        self.signature.write_text(json.dumps(envelope))
        with self.assertRaisesRegex(CISVError, "signature is invalid"):
            self.verify()

    def test_revoked_certificate_is_rejected(self):
        revoke_certificate(self.store, self.alice_serial, PASSWORD)
        refresh_crl(self.store, PASSWORD)
        with self.assertRaisesRegex(CISVError, "revoked"):
            self.verify()

    def test_crl_refresh_rejects_a_list_not_signed_by_its_root(self):
        other_store = self.base / "other-pki"
        create_ca(other_store, PASSWORD)
        (self.store / "revocations.pem").write_bytes((other_store / "revocations.pem").read_bytes())
        with self.assertRaisesRegex(CISVError, "signature is invalid"):
            refresh_crl(self.store, PASSWORD)

    def test_expired_signer_certificate_is_rejected(self):
        root = x509.load_pem_x509_certificate((self.store / "root-cert.pem").read_bytes())
        ca_key = serialization.load_pem_private_key((self.store / "root-key.pem").read_bytes(), PASSWORD.encode())
        signer_cert = x509.load_pem_x509_certificate((self.alice / "cert.pem").read_bytes())
        now = datetime.now(timezone.utc)
        expired = (x509.CertificateBuilder().subject_name(signer_cert.subject).issuer_name(root.subject)
            .public_key(signer_cert.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=3)).not_valid_after(now - timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=True,
                key_encipherment=True, data_encipherment=False, key_agreement=False,
                key_cert_sign=False, crl_sign=False, encipher_only=None, decipher_only=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
            .sign(ca_key, hashes.SHA256()))
        envelope = json.loads(self.signature.read_text())
        envelope["certificate_pem"] = expired.public_bytes(serialization.Encoding.PEM).decode()
        envelope["statement"]["serial"] = format(expired.serial_number, "x")
        signer_key = serialization.load_pem_private_key((self.alice / "key.pem").read_bytes(), PASSWORD.encode())
        envelope["signature_b64"] = base64.b64encode(signer_key.sign(
            json.dumps(envelope["statement"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256()
        )).decode()
        self.signature.write_text(json.dumps(envelope))
        with self.assertRaisesRegex(CISVError, "expired"):
            self.verify()

    def test_untrusted_authority_and_identity_impersonation_are_rejected(self):
        other_store = self.base / "other-pki"
        create_ca(other_store, PASSWORD)
        with self.assertRaisesRegex(CISVError, "not trusted"):
            self.verify(store=other_store)

        bob_cert = x509.load_pem_x509_certificate((self.bob / "cert.pem").read_bytes())
        bob_key = serialization.load_pem_private_key((self.bob / "key.pem").read_bytes(), PASSWORD.encode())
        envelope = json.loads(self.signature.read_text())
        statement = envelope["statement"]
        statement["subject"] = "CN=Alice"  # attacker claims Alice while presenting Bob's certificate
        envelope["certificate_pem"] = bob_cert.public_bytes(serialization.Encoding.PEM).decode()
        envelope["signature_b64"] = base64.b64encode(bob_key.sign(
            json.dumps(statement, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256()
        )).decode()
        self.signature.write_text(json.dumps(envelope))
        with self.assertRaisesRegex(CISVError, "does not match"):
            self.verify()

    def test_hybrid_encryption_round_trip_and_tamper_detection(self):
        encrypted, decrypted = self.base / "encrypted.json", self.base / "decrypted.bin"
        encrypt_file(self.artifact, self.alice / "cert.pem", encrypted,
                     self.store / "root-cert.pem", self.store / "revocations.pem")
        decrypt_file(encrypted, self.alice / "key.pem", decrypted, PASSWORD)
        self.assertEqual(decrypted.read_bytes(), self.artifact.read_bytes())
        envelope = json.loads(encrypted.read_text())
        envelope["ciphertext_b64"] = "AAAA"
        encrypted.write_text(json.dumps(envelope))
        with self.assertRaisesRegex(CISVError, "authentication failed"):
            decrypt_file(encrypted, self.alice / "key.pem", decrypted, PASSWORD)

    def test_admission_allows_trusted_digest_and_fails_closed(self):
        image_bytes = b"test image manifest"
        digest = hashlib.sha256(image_bytes).hexdigest()
        statement_file = self.base / "statement.txt"
        statement_file.write_text(f"sha256:{digest}", encoding="ascii")
        envelope_path = self.base / f"{digest}.json"
        sign_artifact(statement_file, self.alice / "cert.pem", self.alice / "key.pem", envelope_path, PASSWORD)
        pod = {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
               "request": {"uid": "request-1", "object": {"spec": {"containers": [
                   {"image": f"example.test/app@sha256:{digest}"}]}}}}
        allow = evaluate(pod, self.base, self.store / "root-cert.pem", self.store / "revocations.pem",
                         {"CN=Alice"})
        self.assertTrue(allow["response"]["allowed"])
        pod["request"]["object"]["spec"]["containers"][0]["image"] = "example.test/app:latest"
        deny = evaluate(pod, self.base, self.store / "root-cert.pem", self.store / "revocations.pem",
                        {"CN=Alice"})
        self.assertFalse(deny["response"]["allowed"])

    def test_admission_https_endpoint_accepts_and_rejects_reviews(self):
        digest = hashlib.sha256(b"container manifest").hexdigest()
        statement_file = self.base / "https-statement.txt"
        statement_file.write_text(f"sha256:{digest}", encoding="ascii")
        signature_file = self.base / f"{digest}.json"
        sign_artifact(statement_file, self.alice / "cert.pem", self.alice / "key.pem", signature_file, PASSWORD)

        tls_key = serialization.load_pem_private_key((self.alice / "key.pem").read_bytes(), PASSWORD.encode())
        tls_key_path = self.base / "tls-key.pem"
        tls_key_path.write_bytes(tls_key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        tls_cert_path = self.alice / "cert.pem"
        server = create_server("127.0.0.1", 0, self.base, self.store / "root-cert.pem",
                               self.store / "revocations.pem", {"CN=Alice"}, tls_cert_path, tls_key_path)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        context = ssl._create_unverified_context()  # Certificate trust is separately tested by the Kubernetes API server.

        def request(image, path="/validate"):
            connection = http.client.HTTPSConnection("127.0.0.1", server.server_port, context=context)
            review = {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
                      "request": {"uid": "http-test", "object": {"spec": {"containers": [{"image": image}]}}}}
            connection.request("POST", path, body=json.dumps(review), headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            body = json.loads(response.read())
            connection.close()
            return response.status, body

        try:
            status, accepted = request(f"registry.example/cisv@sha256:{digest}")
            self.assertEqual(status, 200)
            self.assertTrue(accepted["response"]["allowed"])
            status, accepted_with_query = request(
                f"registry.example/cisv@sha256:{digest}", "/validate?timeout=5s")
            self.assertEqual(status, 200)
            self.assertTrue(accepted_with_query["response"]["allowed"])
            status, rejected = request("registry.example/cisv:latest")
            self.assertEqual(status, 200)
            self.assertFalse(rejected["response"]["allowed"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
