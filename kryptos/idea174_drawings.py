"""Idea 174: a chart with a few unrelated alphabets, the alphabet of each cell chosen by a drawing.

Model. The 97 cells are laid on graph paper (a grid of some width, or the carved 4+31+31+31 lines).
A drawing gives every cell one of k classes (a stripe, a frame, a ring, a spiral arm ...). Each class
has its own substitution alphabet, unrelated to the others. Nothing is a shift.

Model-free part. With free alphabets a labelling FITS the clue letters iff inside each class the clue
pairs are a one-to-one map: no plain letter with two cipher letters, no cipher letter from two plain
letters. Two clue cells that break this must sit in different classes: that is a graph on the 24 clue
cells (`conflicts`), and the fewest alphabets any labelling can have is its chromatic number
(`min_classes`, exact).

Dictionary part. A class is filled by a keyword alphabet S (plain, or one of the two transposition
mixes) in one of four forms against a base B (A-Z or KRYPTOS), with any offset d per class:

    enc/B:  C = S[B.index(P) + d]        dec/B:  C = B[S.index(P) + d]

`scan` lists, for every class with at least MIN_EXACT clue cells, the dictionary alphabets that fit;
classes with fewer clue cells are filled from the theme alphabets only (`theme_table`). `read`
then picks one alphabet per class to make the best English on the big quadgram model.
"""
import math
import random

from . import CRIBS
from .ciphers.substitution import AZ, KRYPTOS_ALPHABET as KR
from .round11 import english97

N = 97
POS = sorted(CRIBS)
PT = [CRIBS[i] for i in POS]
NC = len(POS)
FORMS = (("enc", AZ), ("enc", KR), ("dec", AZ), ("dec", KR))
FORM_NAMES = ("enc/AZ", "enc/KR", "dec/AZ", "dec/KR")
MIN_EXACT = 4            # classes with this many clue cells are filled from the whole dictionary
KS = (2, 3, 4, 5, 6)


# ------------------------------------------------------------------ the model-free part

def conflicts(ct, pos=POS, pt=None):
    """Pairs (a, b) of clue-cell indices that cannot share an alphabet."""
    pt = pt or [CRIBS[i] for i in pos]
    out = []
    for a in range(len(pos)):
        for b in range(a + 1, len(pos)):
            if (pt[a] == pt[b]) != (ct[pos[a]] == ct[pos[b]]):
                out.append((a, b))
    return out


def min_classes(ct, pos=POS, pt=None):
    """(k, colouring): the fewest classes any labelling of the clue cells can have (exact)."""
    n = len(pos)
    adj = [0] * n
    for a, b in conflicts(ct, pos, pt):
        adj[a] |= 1 << b
        adj[b] |= 1 << a
    order = sorted(range(n), key=lambda v: -bin(adj[v]).count("1"))

    def go(idx, classes, k):
        if idx == n:
            return list(classes)
        v = order[idx]
        for c in range(min(len(classes) + 1, k)):
            if c == len(classes):
                classes.append(1 << v)
                r = go(idx + 1, classes, k)
                if r:
                    return r
                classes.pop()
            elif not classes[c] & adj[v]:
                classes[c] |= 1 << v
                r = go(idx + 1, classes, k)
                if r:
                    return r
                classes[c] &= ~(1 << v)
        return None

    for k in range(1, n + 1):
        r = go(0, [], k)
        if r:
            return k, r
    raise AssertionError


def pair_masks(ct):
    return [(1 << a) | (1 << b) for a, b in conflicts(ct)]


def fitting(parts, ct):
    """Indices of the clue partitions (tuples of class masks) that fit ct with free alphabets."""
    pm = pair_masks(ct)
    memo = {}
    out = []
    for idx, part in enumerate(parts):
        for m in part:
            ok = memo.get(m)
            if ok is None:
                ok = memo[m] = not any(m & p == p for p in pm)
            if not ok:
                break
        else:
            out.append(idx)
    return out


# ------------------------------------------------------------------ layouts and drawings

def layouts(widths=range(2, 50)):
    """[(name, [(row, col)] * 97, height, width)]"""
    out = []
    for w in widths:
        out.append(("grid%d" % w, [(i // w, i % w) for i in range(N)], (N + w - 1) // w, w))
    for name, c0 in (("carved", 27), ("carved-left", 0), ("carved-left-?", 1)):
        out.append((name, [(0, c0 + i) if i < 4 else ((i - 4) // 31 + 1, (i - 4) % 31) for i in range(N)], 4, 31))
    return out


def _spiral_index(h, w):
    idx, t, b, l, r, n = {}, 0, h - 1, 0, w - 1, 0
    while t <= b and l <= r:
        for c in range(l, r + 1):
            idx[(t, c)] = n
            n += 1
        for rr in range(t + 1, b + 1):
            idx[(rr, r)] = n
            n += 1
        if t < b:
            for c in range(r - 1, l - 1, -1):
                idx[(b, c)] = n
                n += 1
        if l < r:
            for rr in range(b - 1, t, -1):
                idx[(rr, l)] = n
                n += 1
        t, b, l, r = t + 1, b - 1, l + 1, r - 1
    return idx


def _tri(i):
    t = int((math.sqrt(8 * i + 1) - 1) / 2)
    while t * (t + 1) // 2 > i:
        t -= 1
    while (t + 1) * (t + 2) // 2 <= i:
        t += 1
    return t, i - t * (t + 1) // 2


def _zig(x, m):
    q = 2 * (m - 1)
    x %= q
    return x if x < m else q - x


def drawings(layout, ks=KS, families=None):
    """Yield (family, description, labels) for every drawing of the library on one layout."""
    name, rc, h, w = layout
    want = lambda f: families is None or f in families
    R = [p[0] for p in rc]
    C = [p[1] for p in rc]
    if want("stripes"):
        for a in range(0, 6):
            for b in range(-5, 6):
                if (a, b) == (0, 0) or (a == 0 and b < 0):
                    continue
                v = [a * R[i] + b * C[i] for i in range(N)]
                for t in (1, 2, 3, 4):
                    vt = [x // t for x in v]
                    for k in ks:
                        yield "stripes", "(%d*row%+d*col)//%d mod %d" % (a, b, t, k), [x % k for x in vt]
    if want("frames"):
        d = [min(R[i], C[i], h - 1 - R[i], w - 1 - C[i]) for i in range(N)]
        for t in (1, 2, 3):
            for k in ks:
                yield "frames", "border distance//%d mod %d" % (t, k), [(x // t) % k for x in d]
                yield "frames", "border distance//%d capped %d" % (t, k), [min(x // t, k - 1) for x in d]
    if want("rings"):
        for j in range(N):
            r0, c0 = rc[j]
            dr = [abs(R[i] - r0) for i in range(N)]
            dc = [abs(C[i] - c0) for i in range(N)]
            for mname, d in (("square", [max(x, y) for x, y in zip(dr, dc)]),
                             ("diamond", [x + y for x, y in zip(dr, dc)]),
                             ("round", [int(math.sqrt(x * x + y * y) + 0.5) for x, y in zip(dr, dc)])):
                for t in (1, 2, 3):
                    dt = [x // t for x in d]
                    for k in ks:
                        yield "rings", "%s rings about cell %d, //%d mod %d" % (mname, j, t, k), [x % k for x in dt]
                        yield "rings", "%s rings about cell %d, //%d capped %d" % (mname, j, t, k), \
                            [min(x, k - 1) for x in dt]
    if want("spiral"):
        sp = _spiral_index(h, w)
        s = [sp[p] for p in rc]
        for t in (1, 2, 3, 4):
            for k in ks:
                yield "spiral", "spiral route index//%d mod %d" % (t, k), [(x // t) % k for x in s]
        rm, cm = (h - 1) / 2.0, (w - 1) / 2.0
        th = [math.atan2(R[i] - rm, C[i] - cm) for i in range(N)]
        rad = [math.hypot(R[i] - rm, C[i] - cm) for i in range(N)]
        for tw in (0, 0.15, -0.15, 0.3, -0.3, 0.6, -0.6):
            for k in ks:
                for ph in (0, 1):
                    yield "spiral", "%d spiral arms, twist %.2f, phase %d" % (k, tw, ph), \
                        [int(math.floor(k * ((th[i] + tw * rad[i]) / (2 * math.pi)) + ph / 2.0 + 1e-9)) % k
                         for i in range(N)]
    if want("checker"):
        for a in (1, 2, 3, 4):
            for b in (1, 2, 3, 4):
                v = [R[i] // a + C[i] // b for i in range(N)]
                v2 = [(R[i] // a) % 2 * 2 + (C[i] // b) % 2 for i in range(N)]
                yield "checker", "four-tile row//%d col//%d" % (a, b), v2
                for k in ks:
                    yield "checker", "checker row//%d + col//%d mod %d" % (a, b, k), [x % k for x in v]
        for b in range(2, 9):
            v = [(C[i] + (R[i] % 2) * (b // 2)) // b for i in range(N)]
            for k in ks:
                yield "brick", "bricks of %d mod %d" % (b, k), [x % k for x in v]
                yield "brick", "bricks of %d + row mod %d" % (b, k), [(v[i] + R[i]) % k for i in range(N)]
    if want("triangle"):
        tr = [_tri(i) for i in range(N)]
        for k in ks:
            yield "triangle", "triangle row mod %d" % k, [t % k for t, j in tr]
            yield "triangle", "place in triangle row mod %d" % k, [j % k for t, j in tr]
            yield "triangle", "place from row end mod %d" % k, [(t - j) % k for t, j in tr]
            yield "triangle", "triangle row + place mod %d" % k, [(t + j) % k for t, j in tr]
        if h > 1 and w > 1:
            s1 = [int(C[i] * (h - 1) > R[i] * (w - 1)) for i in range(N)]
            s2 = [int((w - 1 - C[i]) * (h - 1) > R[i] * (w - 1)) for i in range(N)]
            yield "triangle", "above main diagonal", s1
            yield "triangle", "above anti diagonal", s2
            yield "triangle", "four triangles of the two diagonals", [2 * x + y for x, y in zip(s1, s2)]
    if want("fold"):
        for nm, d in (("col", [min(C[i], w - 1 - C[i]) for i in range(N)]),
                      ("row", [min(R[i], h - 1 - R[i]) for i in range(N)]),
                      ("text", [min(i, N - 1 - i) for i in range(N)])):
            for t in (1, 2, 3, 4):
                for k in ks:
                    yield "fold", "%s fold distance//%d mod %d" % (nm, t, k), [(x // t) % k for x in d]
                    yield "fold", "%s fold distance//%d capped %d" % (nm, t, k), [min(x // t, k - 1) for x in d]
        for m in ks:
            if m >= 2:
                yield "fold", "col accordion of %d" % m, [_zig(C[i], m) for i in range(N)]
                yield "fold", "row accordion of %d" % m, [_zig(R[i], m) for i in range(N)]
                yield "fold", "text accordion of %d" % m, [_zig(i, m) for i in range(N)]
    if want("quadrant"):
        for rs in [None] + list(range(1, h)):
            for cs in [None] + list(range(1, w)):
                if rs is None and cs is None:
                    continue
                yield "quadrant", "split row %s col %s" % (rs, cs), \
                    [(0 if rs is None else 2 * (R[i] >= rs)) + (0 if cs is None else (C[i] >= cs)) for i in range(N)]


def canon(labels):
    seen = {}
    return bytes(seen.setdefault(x, len(seen)) for x in labels)


def period_of(lab, pmax=26):
    """Smallest p <= pmax with lab[i] == lab[i+p] everywhere (a plain periodic key), or 0."""
    for p in range(1, pmax + 1):
        if all(lab[i] == lab[i + p] for i in range(N - p)):
            return p
    return 0


def clue_part(lab):
    """The partition of the 24 clue cells: a sorted tuple of class masks."""
    m = {}
    for a, i in enumerate(POS):
        m[lab[i]] = m.get(lab[i], 0) | (1 << a)
    return tuple(sorted(m.values()))


def library_for(layout, ks=KS):
    """{canonical labels: (family, 'layout: description')} for one layout, 2..6 classes used."""
    out = {}
    for fam, desc, lab in drawings(layout, ks):
        c = canon(lab)
        if 2 <= max(c) + 1 <= max(ks) and c not in out:
            out[c] = (fam, "%s: %s" % (layout[0], desc))
    return out


# ------------------------------------------------------------------ the dictionary part

def fit_offsets(S, ctc, form):
    """Per clue cell, the one offset d at which alphabet S maps its plain letter to its cipher letter."""
    kind, B = FORMS[form]
    if kind == "enc":
        return [(S.index(c) - B.index(p)) % 26 for p, c in zip(PT, ctc)]
    return [(B.index(c) - S.index(p)) % 26 for p, c in zip(PT, ctc)]


def decoder(S, form, d):
    """26-letter string T: plain = T[AZ.index(cipher)]."""
    kind, B = FORMS[form]
    if kind == "enc":
        return "".join(B[(S.index(c) - d) % 26] for c in AZ)
    return "".join(S[(B.index(c) - d) % 26] for c in AZ)


def encrypt(pt, labels, alphas):
    """alphas[class] = (S, form, d)."""
    out = []
    for i, p in enumerate(pt):
        S, form, d = alphas[labels[i]]
        kind, B = FORMS[form]
        out.append(S[(B.index(p) + d) % 26] if kind == "enc" else B[(S.index(p) + d) % 26])
    return "".join(out)


def _submasks(F, need, lo):
    bits = [b for b in range(NC) if F >> b & 1]
    if len(bits) > 12:
        return [m for m in need if m & F == m]
    out = []
    for x in range(1, 1 << len(bits)):
        if bin(x).count("1") >= lo:
            m = 0
            for j, b in enumerate(bits):
                if x >> j & 1:
                    m |= 1 << b
            if m in need:
                out.append(m)
    return out


_G = {}


def scan_init(jobs):
    """jobs = [(text name, clue cipher letters, set of needed class masks)]"""
    _G["jobs"] = jobs


def scan_work(chunk):
    """For each job, the (mask, name, alphabet, form, d) of dictionary alphabets that fill a needed class."""
    out = []
    for ji, (_, ctc, need) in enumerate(_G["jobs"]):
        if not need:
            continue
        lo = min(bin(m).count("1") for m in need)
        for name, S in chunk:
            for form in range(4):
                ds = fit_offsets(S, ctc, form)
                by = {}
                for a, d in enumerate(ds):
                    by[d] = by.get(d, 0) | (1 << a)
                for d, F in by.items():
                    if bin(F).count("1") >= lo:
                        for m in _submasks(F, need, lo):
                            out.append((ji, m, name, S, form, d))
    return len(chunk) * 4 * len(_G["jobs"]), out


def theme_table(theme, ctc):
    """[(name, S, form, offsets per clue cell)] for the theme alphabets."""
    return [(name, S, form, fit_offsets(S, ctc, form)) for name, S in theme for form in range(4)]


def loose_candidates(mask, table):
    """Theme alphabets for a class with few clue cells: every fitting offset; d = 0 if it has none."""
    bits = [a for a in range(NC) if mask >> a & 1]
    out = []
    for name, S, form, ds in table:
        if not bits:
            out.append((name, S, form, 0))
        elif all(ds[a] == ds[bits[0]] for a in bits):
            out.append((name, S, form, ds[bits[0]]))
    return out


def read(ct, lab, cands, big, rng, enum_limit=3000, restarts=2):
    """Choose one candidate per class for the best English. cands[class] = [(name, S, form, d)].

    Returns (score, text, [chosen candidate per class], how: 'all'|'climb') or None if a class is empty."""
    k = len(cands)
    if any(not c for c in cands):
        return None
    cells = [[i for i in range(N) if lab[i] == c] for c in range(k)]
    cidx = [AZ.index(ch) for ch in ct]
    memo = {}

    def dec(c, j):
        key = (c, j)
        if key not in memo:
            _, S, form, d = cands[c][j]
            T = decoder(S, form, d)
            memo[key] = [(i, T[cidx[i]]) for i in cells[c]]
        return memo[key]

    def text(choice):
        t = [""] * N
        for c in range(k):
            for i, ch in dec(c, choice[c]):
                t[i] = ch
        return "".join(t)

    total = 1
    for c in cands:
        total *= len(c)
    best = None
    if total <= enum_limit:
        choice = [0] * k
        while True:
            t = text(choice)
            s = big.score(t)
            if best is None or s > best[0]:
                best = (s, t, list(choice))
            c = 0
            while c < k:
                choice[c] += 1
                if choice[c] < len(cands[c]):
                    break
                choice[c] = 0
                c += 1
            if c == k:
                break
        how = "all"
    else:
        how = "climb"
        for r in range(restarts):
            choice = [rng.randrange(len(c)) for c in cands]
            cur = big.score(text(choice))
            improved = True
            while improved:
                improved = False
                for c in sorted(range(k), key=lambda c: len(cands[c])):
                    if len(cands[c]) == 1:
                        continue
                    keep = choice[c]
                    for j in range(len(cands[c])):
                        choice[c] = j
                        s = big.score(text(choice))
                        if s > cur + 1e-12:
                            cur, keep, improved = s, j, True
                    choice[c] = keep
            if best is None or cur > best[0]:
                best = (cur, text(choice), list(choice))
    return best[0], best[1], [cands[c][j][:1] + cands[c][j][2:] for c, j in enumerate(best[2])], how


def read_init(big_path, theme, jobs, exact):
    """jobs[name] = (ct, [(labels bytes, description)]); exact[name] = {mask: [(name, S, form, d)]}"""
    from .score import Quadgrams
    _G.update(big=Quadgrams(big_path), theme=theme, rjobs=jobs, exact=exact, tables={})


def read_work(chunk):
    """chunk = [(text name, drawing index)] -> [(text name, drawing index, result or None, loose classes)]"""
    out = []
    for tname, di in chunk:
        ct, draws = _G["rjobs"][tname]
        lab, _ = draws[di]
        if tname not in _G["tables"]:
            _G["tables"][tname] = (theme_table(_G["theme"], [ct[i] for i in POS]), {})
        table, lmemo = _G["tables"][tname]
        k = max(lab) + 1
        masks = [0] * k
        for a, i in enumerate(POS):
            masks[lab[i]] |= 1 << a
        cands, loose, dead = [], 0, False
        for m in masks:
            if bin(m).count("1") >= MIN_EXACT:
                c = _G["exact"][tname].get(m, [])
                if not c:
                    dead = True
                    break
                cands.append(c)
            else:
                cands.append(None)
        if dead:
            out.append((tname, di, None, 0))
            continue
        for c, m in enumerate(masks):
            if cands[c] is None:
                loose += 1
                if m not in lmemo:
                    lmemo[m] = loose_candidates(m, table)
                cands[c] = lmemo[m]
        rng = random.Random(hash((tname, di)) & 0xffffff)
        out.append((tname, di, read(ct, lab, cands, _G["big"], rng), loose))
    return out


def planted_text(rng):
    t = list(english97(rng))
    for i, ch in CRIBS.items():
        t[i] = ch
    return "".join(t)
