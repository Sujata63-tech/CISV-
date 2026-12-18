"""Fail-closed Kubernetes AdmissionReview verifier for digest-addressed images."""

from __future__ import annotations

import json
import re
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .core import CISVError, verify_signed_bytes

_DIGEST = re.compile(r"^(.+)@sha256:([0-9a-f]{64})$")


def evaluate(review: dict[str, Any], signatures: Path, root: Path, crl: Path,
             allowed_subjects: set[str]) -> dict[str, Any]:
    request = review.get("request") or {}
    uid = request.get("uid", "")
    errors: list[str] = []
    try:
        spec = request["object"]["spec"]
        pod_spec = spec.get("template", {}).get("spec", spec)
        containers = [*pod_spec.get("containers", []), *pod_spec.get("initContainers", []),
                      *pod_spec.get("ephemeralContainers", [])]
        if not containers:
            errors.append("Admission object contains no container images")
        for container in containers:
            image = container.get("image", "")
            match = _DIGEST.fullmatch(image)
            if not match:
                errors.append(f"Image is not pinned by SHA-256 digest: {image}")
                continue
            digest = match.group(2)
            envelope_path = signatures / f"{digest}.json"
            try:
                envelope = json.loads(envelope_path.read_text(encoding="utf-8"))
                identity = verify_signed_bytes(f"sha256:{digest}".encode("ascii"), envelope, root, crl)
                if identity not in allowed_subjects:
                    errors.append(f"Image signer is outside the admission allowlist: {identity}")
            except (OSError, ValueError, CISVError) as exc:
                errors.append(f"Image verification failed for {image}: {exc}")
    except (KeyError, TypeError, AttributeError):
        errors.append("Admission request is malformed")
    response: dict[str, Any] = {"uid": uid, "allowed": not errors}
    if errors:
        response["status"] = {"code": 403, "message": "; ".join(errors)}
    return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": response}


def create_server(address: str, port: int, signatures: Path, root: Path, crl: Path,
                  allowed_subjects: set[str], tls_cert: Path, tls_key: Path) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self.send_error(400)
                return
            # Kubernetes may append query parameters (such as timeout=5s) to
            # the configured webhook path. Route by URL path, not full target.
            if urlsplit(self.path).path != "/validate" or not 0 < content_length <= 1_048_576:
                self.send_error(400)
                return
            try:
                body = json.loads(self.rfile.read(content_length))
                answer = evaluate(body, signatures, root, crl, allowed_subjects)
            except (ValueError, TypeError, json.JSONDecodeError):
                self.send_error(400)
                return
            output = json.dumps(answer).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(output)))
            self.end_headers()
            self.wfile.write(output)

        def log_message(self, format, *args):  # noqa: A002 - BaseHTTPRequestHandler API
            return

    server = ThreadingHTTPServer((address, port), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(tls_cert), str(tls_key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def serve(address: str, port: int, signatures: Path, root: Path, crl: Path,
          allowed_subjects: set[str], tls_cert: Path, tls_key: Path) -> None:
    create_server(address, port, signatures, root, crl, allowed_subjects, tls_cert, tls_key).serve_forever()
