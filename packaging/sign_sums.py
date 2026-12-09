#!/usr/bin/env python3
"""Signiert SHA256SUMS.txt fuer die Update-Pruefung von WG-AutoSwitch.

    python3 packaging/sign_sums.py <privater-schluessel.pem> <SHA256SUMS.txt>

Schreibt <SHA256SUMS.txt>.sig: ECDSA P-256 ueber SHA-256, 64 Byte r||s (big endian) - das Format,
das BCryptVerifySignature erwartet. Danach wird die Signatur mit dem oeffentlichen Schluessel aus
packaging/release-signing-key.pub.pem geprueft, und es wird kontrolliert, dass derselbe Schluessel
in src/release_key.h eingebaut ist. Nur Python-Standardbibliothek und openssl.
"""
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PUB_PEM = os.path.join(ROOT, "packaging", "release-signing-key.pub.pem")
KEY_HEADER = os.path.join(ROOT, "src", "release_key.h")


def der_int(buf, i):
    if buf[i] != 0x02:
        raise ValueError("DER: INTEGER erwartet")
    n = buf[i + 1]
    if n >= 0x80:
        raise ValueError("DER: Laenge zu gross")
    v = int.from_bytes(buf[i + 2:i + 2 + n], "big")
    if v.bit_length() > 256:
        raise ValueError("DER: Wert zu gross")
    return v, i + 2 + n


def der_to_raw(der):
    if der[0] != 0x30:
        raise ValueError("DER: SEQUENCE erwartet")
    if der[1] >= 0x80:
        raise ValueError("DER: unerwartete Laenge")
    if der[1] + 2 != len(der):
        raise ValueError("DER: Laenge passt nicht")
    r, i = der_int(der, 2)
    s, i = der_int(der, i)
    if i != len(der):
        raise ValueError("DER: Restdaten")
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def raw_to_der(raw):
    def enc(b):
        b = b.lstrip(b"\x00") or b"\x00"
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b
    body = enc(raw[:32]) + enc(raw[32:])
    return b"\x30" + bytes([len(body)]) + body


def pub_xy(pem_path):
    der = subprocess.run(["openssl", "pkey", "-pubin", "-in", pem_path, "-outform", "DER"],
                         check=True, capture_output=True).stdout
    # SubjectPublicKeyInfo fuer P-256 endet mit 0x04 || X || Y
    if len(der) != 91 or der[-65] != 0x04:
        raise ValueError("Kein unkomprimierter P-256-Schluessel: " + pem_path)
    return der[-64:]


def embedded_keys():
    text = open(KEY_HEADER, encoding="utf-8").read()
    keys = []
    for block in re.findall(r"\{([^{}]*)\}", text):
        vals = re.findall(r"0x([0-9a-fA-F]{2})", block)
        if len(vals) == 64:
            keys.append(bytes(int(v, 16) for v in vals))
    return keys


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    key, sums = sys.argv[1], sys.argv[2]
    with tempfile.TemporaryDirectory() as tmp:
        der_path = os.path.join(tmp, "sig.der")
        subprocess.run(["openssl", "dgst", "-sha256", "-sign", key, "-out", der_path, sums], check=True)
        raw = der_to_raw(open(der_path, "rb").read())
        # Gegenprobe: genau die geschriebenen 64 Byte mit dem veroeffentlichten Schluessel pruefen.
        chk = os.path.join(tmp, "chk.der")
        open(chk, "wb").write(raw_to_der(raw))
        subprocess.run(["openssl", "dgst", "-sha256", "-verify", PUB_PEM, "-signature", chk, sums],
                       check=True, capture_output=True)
    signer_pub = subprocess.run(["openssl", "pkey", "-in", key, "-pubout"], check=True,
                                capture_output=True).stdout
    with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
        f.write(signer_pub)
        signer_pem = f.name
    try:
        if pub_xy(signer_pem) != pub_xy(PUB_PEM):
            sys.exit("Der private Schluessel passt nicht zu packaging/release-signing-key.pub.pem")
    finally:
        os.unlink(signer_pem)
    if pub_xy(PUB_PEM) not in embedded_keys():
        sys.exit("packaging/release-signing-key.pub.pem ist nicht in src/release_key.h eingebaut")
    with open(sums + ".sig", "wb") as f:
        f.write(raw)
    print("Signiert:", sums + ".sig")


if __name__ == "__main__":
    main()
