"""Idea 169: a stretched alphabet strip.  C = round(a * x(P) + k[i]) on a ring, so neighbouring plain letters merge.

Everything is exact.  A scale a = p/q is held as two whole numbers and the key k is measured in units of 1/(2q)
letters.  For one plain place x and one cipher place y the set of keys k that send x to y is a set of unit cells on
a circle of M letters (M = 26 for a strip that wraps, 50 or 52 for a strip that reflects at its end).  That set is
kept as one Python integer used as a bit mask (bit u = the key lies in the open cell (u, u+1) / 2q), so "is there a
key for this cell of the key" is an AND of masks: interval intersection with no search.

The masks use rounding down, C = floor(a x + k).  The other rounding rules are the same family with the key moved:
nearest = k + 1/2, up = k + 1 (minus a hair).  A WHOLE-number key under each rounding rule is one bit in every 2q:
floor -> bit 0, up -> bit 2q-1, nearest (halves up) -> bit q, nearest (halves down) -> bit q-1.
"""
from kryptos import CRIBS
from kryptos.round9 import ALPHAS

KRYPTOS_ALPHABET = ALPHAS["KR"]
from kryptos.round9 import keyword_alphabet

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
POS = sorted(CRIBS)
THEME = ["PALIMPSEST", "ABSCISSA", "BERLIN", "CLOCK", "BERLINCLOCK", "SHADOW", "SANBORN", "SCHEIDT", "LANGLEY",
         "EGYPT", "CARTER", "WEBSTER", "NORTHEAST", "EASTNORTHEAST", "LUCID", "ILLUSION", "IQLUSION", "DIGETAL",
         "MATRIX", "COMPASS", "LODESTONE", "MEDUSA", "WELTZEITUHR", "PROJECTION", "SCALE", "SCREEN", "LIGHT",
         "INVISIBLE", "POINT", "LAYER", "MESSAGE", "DELIVER", "TUTANKHAMUN", "QUARTZ", "COPPER", "CIPHER",
         "ENIGMA", "SECRET"]
ALPHABETS = [("AZ", AZ), ("KRYPTOS", KRYPTOS_ALPHABET)] + [(w, keyword_alphabet(w)) for w in THEME]
CORE = ("AZ", "KRYPTOS")
WRAPS = {"wrap": 26, "fold50": 50, "fold52": 52}
ROWS = [0] * 4 + [1] * 31 + [2] * 31 + [3] * 31          # K4 on the carved rows: OBKR ends a row, then 31, 31, 31
WHOLE = ("floor", "ceil", "nearest_up", "nearest_down")


def scales(step=1):
    """(label, p, q): 0.30 .. 3.00 in hundredths, then the exact ratios."""
    out = [("%.2f" % (p / 100.0), p, 100) for p in range(30, 301, step)]
    out += [("24/26", 12, 13), ("12/26", 6, 13), ("26/31", 26, 31), ("21/26", 21, 26), ("2/3", 2, 3), ("1/2", 1, 2)]
    return out


def fold(j, wrap):
    if wrap == "wrap":
        return j % 26
    if wrap == "fold50":                                   # 0..25 then 24..1: the end letter is not repeated
        r = j % 50
        return r if r <= 25 else 50 - r
    r = j % 52                                             # 0..25 then 25..0: the end letter is repeated
    return r if r < 26 else 51 - r


class Build:
    """All key masks for one scale and one kind of strip end."""

    def __init__(self, p, q, wrap):
        self.p, self.q, self.wrap = p, q, wrap
        self.M = WRAPS[wrap]
        self.N = N = self.M * 2 * q
        self.full = (1 << N) - 1
        w = 2 * q
        by_y = [[0] * 26 for _ in range(26)]               # by_y[y][x]
        for x in range(26):
            s = 2 * p * x
            for j in range(s // w, (s + N - 1) // w + 1):
                lo, hi = max(0, j * w - s), min(N, (j + 1) * w - s)
                if hi > lo:
                    by_y[fold(j, wrap)][x] |= ((1 << (hi - lo)) - 1) << lo
        self.by_y = by_y
        self.R = []
        for y in range(26):
            m = 0
            for x in range(26):
                m |= by_y[y][x]
            self.R.append(m)
        self.rfull = all(m == self.full for m in self.R)
        base = sum(1 << (u * w) for u in range(self.M))
        self.comb = {"floor": base, "ceil": base << (w - 1), "nearest_up": base << q, "nearest_down": base << (q - 1)}

    def rotr(self, m, s):
        s %= self.N
        return m if not s else ((m >> s) | (m << (self.N - s))) & self.full

    def rotl(self, m, s):
        return self.rotr(m, self.N - (s % self.N))


def encrypt(pt, p, q, wrap, pa, ca, key_units):
    """Plain arithmetic, independent of the masks.  key_units[i] is the key at letter i in units of 1/(2q)."""
    return "".join(ca[fold((2 * p * pa.index(ch) + key_units[i]) // (2 * q), wrap)] for i, ch in enumerate(pt))


def whole_key(word_places, q, rounding="nearest_up", n=97):
    """Key units for a repeating whole-number key under a rounding rule."""
    add = {"floor": 0, "ceil": 2 * q - 1, "nearest_up": q, "nearest_down": q - 1}[rounding]
    L = len(word_places)
    return [2 * q * word_places[i % L] + add for i in range(n)]


def _layouts():
    out = []
    for L in range(1, 27):
        out.append(("period", L, [i % L for i in range(97)]))
    out.append(("rows", 0, ROWS))
    full = []
    for kind, L, cellof in out:
        g = {}
        for j, i in enumerate(POS):
            g.setdefault(cellof[i], []).append(j)
        groups = sorted(g.items(), key=lambda kv: -len(kv[1]))
        clue_letters = sum(1 for i in range(97) if cellof[i] in g)
        full.append((kind, L, cellof, groups, 24 - len(groups), clue_letters))
    return full


LAYOUTS = _layouts()
EXCESS = {(k, L): e for k, L, _, _, e, _ in LAYOUTS}


class Text:
    """A cipher text with its clue letters, indexed in every alphabet once."""

    def __init__(self, ct, cribs=None, alphabets=ALPHABETS):
        self.ct = ct
        self.cribs = dict(CRIBS if cribs is None else cribs)
        self.px = {n: [a.index(self.cribs[i]) for i in POS] for n, a in alphabets}
        self.cy = {n: [a.index(c) for c in ct] for n, a in alphabets}


def scan(B, T, alphabets=ALPHABETS, frac_pairs=CORE, do_prog=True):
    """Every key shape for one scale/strip on one text.  Yields survivors:
    (kind, param, plain alphabet, cipher alphabet, excess, whole-key rules that fit, mask per letter or None)."""
    by_y, R, full, N, q = B.by_y, B.R, B.full, B.N, B.q
    rotr = B.rotr
    names = [n for n, _ in alphabets]
    for pn in names:
        px = T.px[pn]
        for cn in names:
            cyall = T.cy[cn]
            cm = [by_y[cyall[i]][px[j]] for j, i in enumerate(POS)]
            if not all(cm):
                continue
            for kind, L, cellof, groups, excess, _ in LAYOUTS:
                cellm = {}
                for cell, idxs in groups:
                    m = cm[idxs[0]]
                    for j in idxs[1:]:
                        m &= cm[j]
                        if not m:
                            break
                    if not m:
                        break
                    cellm[cell] = m
                else:
                    ok = True
                    if not B.rfull:
                        for i in range(97):
                            c = cellof[i]
                            m = cellm.get(c, full) & R[cyall[i]]
                            if not m:
                                ok = False
                                break
                            cellm[c] = m
                    if ok:
                        whole = [w for w in WHOLE if all(m & B.comb[w] for m in cellm.values())]
                        yield (kind, L, pn, cn, excess, whole, [cellm.get(cellof[i], full) for i in range(97)])
            if not do_prog:
                continue
            core = pn in frac_pairs and cn in frac_pairs
            ds = range(2, N, 2) if core else range(2 * q, N, 2 * q)
            c0, c1, i0, i1 = cm[0], cm[1], POS[0], POS[1]
            for d in ds:
                m = rotr(c0, d * i0) & rotr(c1, d * i1)
                if not m:
                    continue
                for j in range(2, 24):
                    m &= rotr(cm[j], d * POS[j])
                    if not m:
                        break
                if m and not B.rfull:
                    for i in range(97):
                        m &= rotr(R[cyall[i]], d * i)
                        if not m:
                            break
                if m:
                    whole = [w for w in WHOLE if m & B.comb[w]] if d % (2 * q) == 0 else []
                    yield ("progressive", d, pn, cn, 22, whole, [B.rotl(m, d * i) for i in range(97)])


def allowed(B, T, pn, cn, pmasks, alphabets=None):
    """The plain letters each cipher letter can stand for (clue letters fixed)."""
    pa = dict(alphabets or ALPHABETS)[pn]
    cy = T.cy[cn]
    out = []
    for i in range(97):
        if i in T.cribs:
            out.append(T.cribs[i])
            continue
        row, m = B.by_y[cy[i]], pmasks[i]
        out.append("".join(pa[x] for x in range(26) if row[x] & m))
    return out


def consistent(B, T, pn, cn, cellof, text, alphabets=None):
    """Does one key per cell give the whole reading?  (The read takes the union over each cell's interval.)"""
    pa = dict(alphabets or ALPHABETS)[pn]
    cy = T.cy[cn]
    cell = {}
    for i, ch in enumerate(text):
        cell[cellof[i]] = cell.get(cellof[i], B.full) & B.by_y[cy[i]][pa.index(ch)]
    return all(cell.values())


def read(sets, logp, floor, beam=200):
    """Viterbi over quadgrams, restricted to the allowed letters; states are the last three letters, the best
    `beam` states are kept (exact whenever three neighbouring sets multiply to at most `beam`)."""
    states = {"": (0.0, "")}
    get = logp.get
    for letters in sets:
        if not letters:
            return floor, ""
        new = {}
        for st, (sc, tx) in states.items():
            for ch in letters:
                qd = st + ch
                s2 = sc + get(qd, floor) if len(qd) == 4 else sc
                key = qd[-3:]
                old = new.get(key)
                if old is None or s2 > old[0]:
                    new[key] = (s2, tx + ch)
        if len(new) > beam:
            new = dict(sorted(new.items(), key=lambda kv: -kv[1][0])[:beam])
        states = new
    sc, tx = max(states.values())
    return sc / (len(sets) - 3), tx
