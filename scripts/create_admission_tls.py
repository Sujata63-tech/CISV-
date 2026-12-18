"""Create a local CA and TLS certificate for the CISV Kubernetes webhook."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def main() -> None:
    output = Path("k8s")
    output.mkdir(exist_ok=True)
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CISV Admission CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    service_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    service_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "cisv-admission.cisv-system.svc")]
    )
    sans = [
        x509.DNSName("cisv-admission.cisv-system.svc"),
        x509.DNSName("cisv-admission.cisv-system.svc.cluster.local"),
    ]
    service_cert = (
        x509.CertificateBuilder()
        .subject_name(service_name)
        .issuer_name(ca_cert.subject)
        .public_key(service_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    files = {
        "admission-ca.key": ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        "admission-ca.crt": ca_cert.public_bytes(serialization.Encoding.PEM),
        "admission.key": service_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        "admission.crt": service_cert.public_bytes(serialization.Encoding.PEM),
    }
    for name, data in files.items():
        (output / name).write_bytes(data)

    print("Created webhook CA and service certificate in k8s/.")
    print("The CA private key stays local; use admission.crt and admission.key for the TLS Secret.")


if __name__ == "__main__":
    main()
