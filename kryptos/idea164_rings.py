"""Idea 164: a key drawn as a picture on the worksheet.

The message is written in a grid. A symmetric pattern is drawn round one point (rings with a pair of
compasses, diamonds, square frames, or a mirror / point / four-fold symmetry), and the key letter of a cell
depends only on the cell's place in the pattern: its ring number, or the class of cells it is mirrored onto.

Coordinates are doubled so that cell centres (even, even), cell corners (odd, odd) and edge mid-points are
all whole numbers: cell (row r, column c) sits at (2r, 2c), a centre is (y, x).

A geometry setting is (w, off, y, x, pat, L):
  w, off  worksheet width and the number of cells before the first K4 letter (1 = the '?' is a cell,
          27 at width 31 = the carved 4+31+31+31 layout)
  pat     E rings by rounded Euclid distance, F rings by Euclid distance rounded down, M diamonds (Manhattan),
          C square frames (Chebyshev), G distance from the nearest edge of the grid;
          lr left-right mirror, tb top-bottom mirror, pt point symmetry, d2 both mirrors, r4 quarter turns,
          d4 full square symmetry, vs / hs distance from a vertical / horizontal line only
  L       0, or the length of a key word repeated outward (ring number mod L), ring patterns only
"""
from math import isqrt

from . import CRIBS
from .ciphers.substitution import AZ, KRYPTOS_ALPHABET as KR

POS = sorted(CRIBS)
PL = [CRIBS[i] for i in POS]
ALL = list(range(97))
RING = ("E", "F", "M", "C", "G")
MIRROR = ("lr", "tb", "pt", "d2", "r4", "d4", "vs", "hs")
PERIODS = tuple(range(3, 13))
NP = 24
PAIR = [[0] * NP for _ in range(NP)]
_n = 0
for _a in range(NP):
    for _b in range(_a + 1, NP):
        PAIR[_a][_b] = _n
        _n += 1
NPAIR = _n      # 276


def layouts(smoke=False):
    out = []
    for w in ((14, 19, 21, 31) if smoke else range(4, 50)):
        out += [(w, 0), (w, 1)]
    out.append((31, 27))
    return out


def rows_of(w, off):
    return (96 + off) // w + 1


def centres(w, off):
    R = rows_of(w, off)
    return [(y, x) for y in range(-2, 2 * R + 1) for x in range(-2, 2 * w + 1)]


def ring_numbers(w, off, y, x, pat, positions=POS):
    R = rows_of(w, off)
    out = []
    for i in positions:
        r, c = divmod(i + off, w)
        dy, dx = abs(2 * r - y), abs(2 * c - x)
        if pat == "E":
            out.append((isqrt(dy * dy + dx * dx) + 1) // 2)
        elif pat == "F":
            out.append(isqrt(dy * dy + dx * dx) // 2)
        elif pat == "M":
            out.append((dy + dx) // 2)
        elif pat == "C":
            out.append(max(dy, dx) // 2)
        else:
            out.append(min(r, R - 1 - r, c, w - 1 - c))
    return out


def mirror_labels(w, off, y, x, pat, positions=POS):
    out = []
    for i in positions:
        r, c = divmod(i + off, w)
        dy, dx = 2 * r - y, 2 * c - x
        if pat == "lr":
            out.append((r, abs(dx)))
        elif pat == "tb":
            out.append((abs(dy), c))
        elif pat == "pt":
            out.append(max((dy, dx), (-dy, -dx)))
        elif pat == "d2":
            out.append((abs(dy), abs(dx)))
        elif pat == "r4":
            out.append(max((dy, dx), (-dx, dy), (-dy, -dx), (dx, -dy)))
        elif pat == "d4":
            out.append(tuple(sorted((abs(dy), abs(dx)))))
        elif pat == "vs":
            out.append(abs(dx))
        else:
            out.append(abs(dy))
    return out


def labels(setting, positions=POS):
    w, off, y, x, pat, L = setting
    if pat in RING:
        d = ring_numbers(w, off, y, x, pat, positions)
        return [v % L for v in d] if L else d
    return mirror_labels(w, off, y, x, pat, positions)


def canon(lab):
    d = {}
    return bytes([d.setdefault(v, len(d)) for v in lab])


def base(d):
    """Ring numbers of the 24 clue cells, as differences from the first, mod 26."""
    d0 = d[0]
    return bytes([(v - d0) % 26 for v in d[1:]])


def settings_of(lay):
    """Every geometry setting of one layout, with its labels on the clue cells: yields (setting, labels)."""
    w, off = lay
    yield (w, off, 0, 0, "G", 0), ring_numbers(w, off, 0, 0, "G")
    for y, x in centres(w, off):
        for pat in RING[:4]:
            yield (w, off, y, x, pat, 0), ring_numbers(w, off, y, x, pat)
        for pat in MIRROR:
            if (pat in ("lr", "vs") and y != -2) or (pat in ("tb", "hs") and x != -2):
                continue
            yield (w, off, y, x, pat, 0), mirror_labels(w, off, y, x, pat)


def geometry(lay, want=None, want_base=None):
    """One layout. Without `want`: ({partition: count}, {ring base: count}, settings).
    With `want` / `want_base` (sets): the settings that give those partitions / ring bases."""
    parts, bases, n = {}, {}, 0
    found, foundb = [], []
    for st, lab in settings_of(lay):
        variants = [(st, lab)]
        if st[4] in RING:
            b = base(lab)
            if want is None:
                bases[b] = bases.get(b, 0) + 1
            elif want_base and b in want_base:
                foundb.append((b, st))
            variants += [(st[:5] + (L,), [v % L for v in lab]) for L in PERIODS]
        for s2, l2 in variants:
            n += 1
            p = canon(l2)
            if want is None:
                parts[p] = parts.get(p, 0) + 1
            elif p in want:
                found.append((p, s2))
    if want is None:
        return parts, bases, n
    return found, foundb


def full_mask(p):
    """(bit mask of every pair of clue cells in the same class, number of classes)."""
    cls = {}
    for i, v in enumerate(p):
        cls.setdefault(v, []).append(i)
    m = 0
    for g in cls.values():
        for a in range(len(g)):
            ra = PAIR[g[a]]
            for b in range(a + 1, len(g)):
                m |= 1 << ra[g[b]]
    return m, len(cls)


def low_two(m):
    b1 = (m & -m).bit_length() - 1
    m &= m - 1
    if not m:
        return b1, None
    return b1, (m & -m).bit_length() - 1


def equal_mask(seq):
    """Bit mask of the pairs of clue cells that carry the same value."""
    m = 0
    for a in range(NP):
        ra, va = PAIR[a], seq[a]
        for b in range(a + 1, NP):
            if seq[b] == va:
                m |= 1 << ra[b]
    return m


EQP = equal_mask(PL)


def test1_mask(ct):
    """Pairs that break 'same class + same plain letter <=> same cipher letter' if they share a class."""
    return EQP ^ equal_mask([ct[i] for i in POS])


def tableau_layouts(m):
    if m == AZ:
        return (("AZ/AZ", AZ, AZ), ("AZ/KR", AZ, KR), ("KR/AZ", KR, AZ), ("KR/KR", KR, KR))
    if m == KR:
        return ()
    return (("M/M", m, m), ("M/AZ", m, AZ), ("AZ/M", AZ, m), ("M/KR", m, KR), ("KR/M", KR, m))


def encrypt(pt, key, A, B, form):
    ia = {c: i for i, c in enumerate(A)}
    if form == "vig":
        return "".join(B[(ia[p] + k) % 26] for p, k in zip(pt, key))
    return "".join(B[(k - ia[p]) % 26] for p, k in zip(pt, key))


def decrypt(ct, key, A, B, form):
    """key: list of key values, None where unknown (gives '.')."""
    ib = {c: i for i, c in enumerate(B)}
    out = []
    for c, k in zip(ct, key):
        if k is None:
            out.append(".")
        elif form == "vig":
            out.append(A[(ib[c] - k) % 26])
        else:
            out.append(A[(k - ib[c]) % 26])
    return "".join(out)


def forced_key(ct, A, B, form):
    ia = {c: i for i, c in enumerate(A)}
    ib = {c: i for i, c in enumerate(B)}
    s = 1 if form == "beau" else -1
    return [(ib[ct[i]] + s * ia[p]) % 26 for i, p in zip(POS, PL)]


def class_key(setting, kclue):
    """Key values on all 97 cells that the clue cells force through the pattern (None elsewhere);
    None if the clue cells disagree inside a class."""
    lab = labels(setting, ALL)
    f = {}
    for i, k in zip(POS, kclue):
        if f.setdefault(lab[i], k) != k:
            return None
    return [f.get(v) for v in lab], f, lab


def linear_fit(f):
    """f: {ring number: key value}. All (a, b) with key = a * ring + b mod 26."""
    out = []
    items = list(f.items())
    for a in range(26):
        b = (items[0][1] - a * items[0][0]) % 26
        if all((a * d + b) % 26 == k for d, k in items):
            out.append((a, b))
    return out


def word_fits(setting, f, lab, words_by_len, M):
    """Key words spelled outward, one letter per ring. Yields (word, convention, full key list).

    Repeating word (L > 0): the word has L letters, any rotation. Otherwise the word starts at the
    smallest ring of the grid and must reach the largest."""
    L = setting[5]
    for cname, X in (("A-Z", AZ), ("KRYPTOS", KR), ("tableau", M)):
        if cname == "tableau" and M in (AZ, KR):
            continue
        ix = {c: i for i, c in enumerate(X)}
        if L:
            for w in words_by_len.get(L, ()):
                for s in range(L):
                    if all(w[(r + s) % L] == X[k] for r, k in f.items()):
                        yield w, cname, [ix[w[(r + s) % L]] for r in lab]
        else:
            lo, hi = min(lab), max(lab)
            for n in range(hi - lo + 1, 23):
                for w in words_by_len.get(n, ()):
                    if all(w[r - lo] == X[k] for r, k in f.items()):
                        yield w, cname, [ix[w[r - lo]] for r in lab]
