from __future__ import annotations

import datetime as dt
import ipaddress
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class Pki:
    def __init__(self, out: Path):
        self.out = Path(out)
        self.out.mkdir(parents=True, exist_ok=True)
        now = dt.datetime.now(dt.timezone.utc)
        self._now = now
        self._ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mcp test CA")])
        self._ca_name = ca_name
        self._ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
                    .public_key(self._ca_key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=2))
                    .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                    .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                                 content_commitment=False, key_encipherment=False,
                                                 data_encipherment=False, key_agreement=False,
                                                 encipher_only=False, decipher_only=False), critical=True)
                    .sign(self._ca_key, hashes.SHA256()))
        self.ca_file = str(self.out / "ca.pem")
        Path(self.ca_file).write_bytes(self._ca.public_bytes(serialization.Encoding.PEM))
        self.files: dict = {}

    def issue(self, name: str, tag: str = "") -> tuple:
        key = ec.generate_private_key(ec.SECP256R1())
        now = self._now
        leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                .issuer_name(self._ca_name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=2))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(name),
                                                            x509.DNSName("localhost"),
                                                            x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                               critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH,
                                                      ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                .sign(self._ca_key, hashes.SHA256()))
        stem = f"{name}{('-' + tag) if tag else ''}"
        cert_file, key_file = str(self.out / f"{stem}.pem"), str(self.out / f"{stem}.key")
        Path(cert_file).write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        Path(key_file).write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                     serialization.PrivateFormat.TraditionalOpenSSL,
                                                     serialization.NoEncryption()))
        self.files[stem] = (cert_file, key_file)
        return cert_file, key_file

    def tls(self, name: str, tag: str = ""):
        import mcp_remote as mr
        stem = f"{name}{('-' + tag) if tag else ''}"
        if stem not in self.files:
            self.issue(name, tag)
        cert_file, key_file = self.files[stem]
        return mr.TlsConfig(ca_file=self.ca_file, cert_file=cert_file, key_file=key_file)


def make_pki(out, names=()) -> Pki:
    pki = Pki(Path(out))
    for n in names:
        pki.issue(n)
    return pki


if __name__ == "__main__":
    p = make_pki(Path(sys.argv[1]), sys.argv[2:])
    print("authority:", p.ca_file)
    for stem, (c, k) in p.files.items():
        print(stem, c, k)
