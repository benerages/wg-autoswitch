#!/usr/bin/env python3
"""Erzeugt src/app.ico (Symbol von wgas-gui.exe) aus der Form von docs/images/logo.svg.

Aufruf: python3 packaging/make_icon.py
Nur noetig, wenn sich das Logo aendert; src/app.ico ist eingecheckt. Braucht nur die Standardbibliothek.
"""
import math
import struct
import zlib
from pathlib import Path

# Groessen, die Windows 11 bei 100 bis 400 % fuer Titelleiste, Taskleiste, Startmenue und Explorer verlangt.
SIZES = (16, 20, 24, 30, 32, 36, 40, 48, 60, 64, 72, 80, 96, 256)
BMP_MAX = 48                    # bis hier unkomprimiert, darueber PNG
TOP, BOTTOM = (0x5A, 0x9B, 0xFF), (0x25, 0x63, 0xEB)   # Farbverlauf des Logos
CHECK = ((8.9, 12.1), (11.0, 14.3), (15.1, 10.1))
Y0, Y1 = 3.5, 21.5              # Hoehe des Schilds im 24er-Raster


def bezier(points, steps):
    """Punkte einer Bezierkurve beliebigen Grades, ohne den Startpunkt."""
    out = []
    for i in range(1, steps + 1):
        p, t = list(points), i / steps
        while len(p) > 1:
            p = [((1 - t) * a[0] + t * b[0], (1 - t) * a[1] + t * b[1]) for a, b in zip(p, p[1:])]
        out.append(p[0])
    return out


def outline():
    p = [(6.5, 3.5), (17.5, 3.5)]
    p += bezier([(17.5, 3.5), (19, 3.5), (19, 5)], 12) + [(19, 11.5)]
    p += bezier([(19, 11.5), (19, 16.5), (15.5, 19.8), (12, 21.5)], 32)
    p += bezier([(12, 21.5), (8.5, 19.8), (5, 16.5), (5, 11.5)], 32) + [(5, 5)]
    return p + bezier([(5, 5), (5, 3.5), (6.5, 3.5)], 12)[:-1]


def spans(poly, y):
    xs = sorted(a[0] + (y - a[1]) * (b[0] - a[0]) / (b[1] - a[1])
                for a, b in zip(poly, poly[1:] + poly[:1]) if (a[1] > y) != (b[1] > y))
    return list(zip(xs[::2], xs[1::2]))


def seg_dist(x, y, a, b):
    dx, dy = b[0] - a[0], b[1] - a[1]
    t = min(1.0, max(0.0, ((x - a[0]) * dx + (y - a[1]) * dy) / (dx * dx + dy * dy)))
    return math.hypot(a[0] + t * dx - x, a[1] + t * dy - y)


def render(size):
    """RGBA-Zeilen von oben nach unten, nicht vormultipliziert."""
    n = 4 if size > 96 else 8                       # Unterabtastung je Achse
    half = 0.8 if size >= 40 else 1.0               # Haken in kleinen Groessen kraeftiger
    margin = 0 if size <= 24 else size / 32         # oben und unten
    scale = (Y1 - Y0) / (size - 2 * margin)
    ox, oy = 12 - size / 2 * scale, Y0 - margin * scale
    poly, rows = outline(), []
    for py in range(size):
        lines = [(y, spans(poly, y)) for y in (oy + (py + (s + 0.5) / n) * scale for s in range(n))]
        t = min(1.0, max(0.0, (oy + (py + 0.5) * scale - Y0) / (Y1 - Y0)))
        base, row = [a + (b - a) * t for a, b in zip(TOP, BOTTOM)], bytearray()
        for px in range(size):
            cov = white = 0
            for y, sp in lines:
                for s in range(n):
                    x = ox + (px + (s + 0.5) / n) * scale
                    if any(l <= x < r for l, r in sp):
                        cov += 1
                        white += min(seg_dist(x, y, *CHECK[:2]), seg_dist(x, y, *CHECK[1:])) < half
            w = white / cov if cov else 0
            row += bytes(round(c + (255 - c) * w) if cov else 0 for c in base)
            row.append(round(255 * cov / (n * n)))
        rows.append(bytes(row))
    return rows


def bmp(size, rows):
    head = struct.pack('<IiiHHIIiiII', 40, size, size * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    color = b''.join(bytes((r[i + 2], r[i + 1], r[i], r[i + 3])) for r in reversed(rows) for i in range(0, len(r), 4))
    mask = b''
    for r in reversed(rows):                        # 1 = durchsichtig; Zeilen auf 4 Byte ausgerichtet
        bits = ''.join('0' if a else '1' for a in r[3::4]).ljust((size + 31) // 32 * 32, '0')
        mask += int(bits, 2).to_bytes(len(bits) // 8, 'big')
    return head + color + mask


def png(size, rows):
    def chunk(tag, data):
        return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', zlib.crc32(tag + data))
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(b''.join(b'\0' + r for r in rows), 9)) + chunk(b'IEND', b''))


def main():
    images = [(s, (bmp if s <= BMP_MAX else png)(s, render(s))) for s in SIZES]
    head, offset = struct.pack('<HHH', 0, 1, len(images)), 6 + 16 * len(images)
    for s, data in images:
        head += struct.pack('<BBBBHHII', s % 256, s % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    out = Path(__file__).resolve().parent.parent / 'src' / 'app.ico'
    out.write_bytes(head + b''.join(d for _, d in images))
    print(f'{out}: {out.stat().st_size} Bytes, {len(images)} Groessen')


if __name__ == '__main__':
    main()
