#pragma once
// release_key.h - oeffentliche Schluessel, mit denen Releases signiert werden (Update-Pruefung).
//
// Der Release-Workflow signiert SHA256SUMS.txt mit ECDSA P-256 / SHA-256 (packaging/sign_sums.py);
// die Signatur liegt als SHA256SUMS.txt.sig (64 Byte r||s) im Release. Ein Update wird nur
// installiert, wenn diese Signatur zu einem der Schluessel hier passt und die Pruefsumme des
// Pakets in der signierten Datei steht.
//
// Format je Schluessel: X||Y (je 32 Byte, big endian). Gegenstueck des ersten Eintrags:
// packaging/release-signing-key.pub.pem. Der private Schluessel liegt nur als GitHub-Secret
// WGAS_RELEASE_SIGNING_KEY vor. Schluesselwechsel: neuen Schluessel hier ERGAENZEN, mindestens ein
// Release mit beiden ausliefern, erst danach den alten entfernen.
//
// Nur fuer den Ende-zu-Ende-Test des In-App-Updates in CI: WGAS_TEST_RELEASE_KEY ersetzt diese
// Schluessel durch release_key_test.h (Wegwerfschluessel, von packaging/sign_sums.py --emit-header
// erzeugt; build.cmd setzt beides, wenn WGAS_TEST_KEY_DIR gesetzt ist, und baut dann nach
// build\test-<arch>). Solche Programme werden nie ausgeliefert.

#ifdef WGAS_TEST_RELEASE_KEY
#include "release_key_test.h"
#else

namespace wgas {

inline constexpr unsigned char kReleaseKeys[][64] = {
    { 0xaa, 0xed, 0xb7, 0x8b, 0x95, 0xee, 0xa4, 0x9e, 0x77, 0xc4, 0x59, 0x4a, 0x65, 0xc6, 0x7b, 0x63,
      0x56, 0xb6, 0xdc, 0xc5, 0x0c, 0xa4, 0x0d, 0x35, 0x78, 0x2e, 0x18, 0xee, 0x27, 0x9f, 0xd9, 0x72,
      0x43, 0x78, 0x86, 0xeb, 0xfd, 0xa8, 0x37, 0x5b, 0xcd, 0x00, 0x38, 0x48, 0xc3, 0x78, 0x08, 0x6f,
      0xdd, 0x33, 0xa0, 0xa3, 0x79, 0x39, 0xa3, 0x01, 0x32, 0x8d, 0xad, 0x7b, 0x06, 0x3e, 0x4a, 0x03 },
};

} // namespace wgas

#endif // WGAS_TEST_RELEASE_KEY
