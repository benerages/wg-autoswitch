#!/usr/bin/env python3
"""Signiert SHA256SUMS.txt fuer die Update-Pruefung von WG-AutoSwitch.

    python3 packaging/sign_sums.py <privater-schluessel.pem> <SHA256SUMS.txt>
            [--pub <oeffentlicher-schluessel.pem>] [--key-header <release_key.h>]
    python3 packaging/sign_sums.py --emit-header <schluessel.pem> <release_key_test.h>

Schreibt <SHA256SUMS.txt>.sig: ECDSA P-256 ueber SHA-256, 64 Byte r||s (big endian) - das Format,
das BCryptVerifySignature erwartet. Danach wird die Signatur mit dem oeffentlichen Schluessel aus
packaging/release-signing-key.pub.pem geprueft, und es wird kontrolliert, dass derselbe Schluessel
in src/release_key.h eingebaut ist. Nur Python-Standardbibliothek und openssl.

Nur fuer den CI-Test des In-App-Updates (Wegwerfschluessel, nie fuer Releases):
  --emit-header  schreibt fuer einen (privaten oder oeffentlichen) P-256-Schluessel einen Header im
                 Format von src/release_key.h (build.cmd mit WGAS_TEST_KEY_DIR bindet ihn ein).
  --pub / --key-header  pruefen gegen diesen Schluessel bzw. Header statt gegen die echten Dateien.
"""
import argparse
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


def pub_xy(pem_path, private=False):
    cmd = ["openssl", "pkey", "-in", pem_path, "-pubout", "-outform", "DER"] if private else \
          ["openssl", "pkey", "-pubin", "-in", pem_path, "-outform", "DER"]
    der = subprocess.run(cmd, check=True, capture_output=True).stdout
    # SubjectPublicKeyInfo fuer P-256 endet mit 0x04 || X || Y
    if len(der) != 91 or der[-65] != 0x04:
        raise ValueError("Kein unkomprimierter P-256-Schluessel: " + pem_path)
    return der[-64:]


def embedded_keys(header):
    text = open(header, encoding="utf-8").read()
    keys = []
    for block in re.findall(r"\{([^{}]*)\}", text):
        vals = re.findall(r"0x([0-9a-fA-F]{2})", block)
        if len(vals) == 64:
            keys.append(bytes(int(v, 16) for v in vals))
    return keys


def is_private_pem(path):
    return b"PRIVATE KEY" in open(path, "rb").read()


def emit_header(key, out):
    xy = pub_xy(key, private=is_private_pem(key))
    rows = []
    for i in range(0, 64, 16):
        rows.append(", ".join("0x%02x" % b for b in xy[i:i + 16]))
    body = ",\n      ".join(rows)
    text = ("#pragma once\n"
            "// release_key_test.h - von packaging/sign_sums.py --emit-header erzeugt.\n"
            "// NUR fuer den CI-Test des In-App-Updates: Wegwerfschluessel, nie ausliefern.\n\n"
            "namespace wgas {\n\n"
            "inline constexpr unsigned char kReleaseKeys[][64] = {\n"
            "    { " + body + " },\n"
            "};\n\n"
            "} // namespace wgas\n")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    if embedded_keys(out) != [xy]:
        sys.exit("Erzeugter Header laesst sich nicht wieder lesen: " + out)
    print("Header geschrieben:", out)


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--emit-header":
        emit_header(sys.argv[2], sys.argv[3])
        return
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("key")
    ap.add_argument("sums")
    ap.add_argument("--pub", default=PUB_PEM)
    ap.add_argument("--key-header", default=KEY_HEADER)
    args = ap.parse_args()
    key, sums, pub_pem, key_header = args.key, args.sums, args.pub, args.key_header
    with tempfile.TemporaryDirectory() as tmp:
        der_path = os.path.join(tmp, "sig.der")
        subprocess.run(["openssl", "dgst", "-sha256", "-sign", key, "-out", der_path, sums], check=True)
        raw = der_to_raw(open(der_path, "rb").read())
        # Gegenprobe: genau die geschriebenen 64 Byte mit dem veroeffentlichten Schluessel pruefen.
        chk = os.path.join(tmp, "chk.der")
        open(chk, "wb").write(raw_to_der(raw))
        subprocess.run(["openssl", "dgst", "-sha256", "-verify", pub_pem, "-signature", chk, sums],
                       check=True, capture_output=True)
    if pub_xy(key, private=True) != pub_xy(pub_pem):
        sys.exit("Der private Schluessel passt nicht zu " + pub_pem)
    if pub_xy(pub_pem) not in embedded_keys(key_header):
        sys.exit(pub_pem + " ist nicht in " + key_header + " eingebaut")
    with open(sums + ".sig", "wb") as f:
        f.write(raw)
    print("Signiert:", sums + ".sig")


if __name__ == "__main__":
    main()
