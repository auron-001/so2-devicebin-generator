#!/usr/bin/env python3
"""Генерирует wsl_harness/keystore_cert.h — ECDSA P-256 self-signed cert (clean_ecdsa),
который fake JNI отдаёт как keystore-аттестацию (getCertificateChain -> getEncoded).

Запуск:  python tools/make_keystore_cert.py
Нужен:   pip install cryptography
"""
import os, datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "wsl_harness", "keystore_cert.h")

key = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, u"Android Keystore Key")])
cert = (x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime.datetime(2024, 1, 1))
        .not_valid_after(datetime.datetime(2030, 1, 1))
        .sign(key, hashes.SHA256()))
der = cert.public_bytes(serialization.Encoding.DER)

with open(os.path.normpath(OUT), "w") as f:
    f.write("static const unsigned char KS_CERT[%d]={" % len(der))
    f.write(",".join(str(b) for b in der))
    f.write("};\nstatic const int KS_CERT_LEN=%d;\n" % len(der))
print("keystore_cert.h записан (%d байт DER) -> %s" % (len(der), os.path.normpath(OUT)))
