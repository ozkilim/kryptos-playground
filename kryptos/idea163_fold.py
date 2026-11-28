"""Idea 163: the strip folded in half (or as an accordion): facing letters share a key letter.

Geometry, clue constraints and the two cipher forms.

Positions are 0-indexed here. A single fold is named by t = i + j, the sum of two facing positions
(the idea's 1-indexed "fold sum" s is t + 2, so s = 98 is t = 96). An accordion fold has panels of w
letters and a phase c: positions i and j lie on each other when j = i or j = c - i modulo 2w.

Form A (pierced fold): the key letter is the same at all positions that lie on each other; otherwise free.
        Modes: VV / BB (both layers Vigenere / Beaufort; variant Beaufort gives the same equalities as VV),
        VB / BV (one layer Vigenere, the other Beaufort), VN (Vigenere on one layer, variant on the other).
Form B: the key letter at i is the letter facing it: the plain letter ('P') or the cipher letter ('C'),
        looked up in the plain-side ('a') or cipher-side ('b') alphabet of the tableau.
"""
from . import CRIBS, K4
from .ciphers.substitution import AZ, KRYPTOS_ALPHABET as KR

N = 97
POS = sorted(CRIBS)
PL = [CRIBS[i] for i in POS]
AIDX = {p: a for a, p in enumerate(POS)}
MODES = ("VV", "BB", "VB", "BV", "VN")
_BLOCK = {"VV": (0, 0), "BB": (1, 1), "VB": (0, 1), "BV": (1, 0), "VN": (0, 2)}
FORMS = ("vig", "beau", "var")
WIDTHS = range(14, 50)


def settings(smoke=False):
    """Every fold: ('fold', t) for single folds, ('acc', w, c) for accordions."""
    out = [("fold", t) for t in range(1, 2 * N - 2)]
    for w in (range(14, 50, 7) if smoke else WIDTHS):
        out += [("acc", w, c) for c in range(2 * w)]
    return out


def name(st):
    if st[0] == "fold":
        return "single fold, facing places add to s=%d (1-indexed)" % (st[1] + 2)
    return "accordion, panels of %d, phase %d" % (st[1], st[2])


def cls_side(st, i):
    """(class label, side 0/1) of position i. Positions with one label lie on each other."""
    if st[0] == "fold":
        d = 2 * i - st[1]
        return abs(d), (1 if d > 0 else 0)
    w = st[1]
    y = (2 * i - st[2]) % (4 * w)
    return min(y, 4 * w - y), (1 if y > 2 * w else 0)


def facing(st, i, way):
    """The position whose letter is the key for i, or None.
    Single fold: the position lying on i; way 'both' (each layer keyed by the other), 'lo' (only the first
    layer is keyed, by the second) or 'hi'. Accordion: the mirror of i in the 'next' or 'prev' crease."""
    if st[0] == "fold":
        j = st[1] - i
        if (way == "lo" and i > j) or (way == "hi" and i < j):
            return None
    else:
        w2 = 2 * st[1]
        r = (2 * i - st[2]) % w2
        if r == 0:
            return None
        j = i + (w2 - r) if way == "next" else i - r
    return j if 0 <= j < N and j != i else None


def ways(st):
    return ("both", "lo", "hi") if st[0] == "fold" else ("next", "prev")


def layouts(m):
    """[(name, plain alphabet, cipher alphabet)] for keyword alphabet m (the five layouts of round 11)."""
    if m == AZ:
        return [("AZ/AZ", AZ, AZ), ("AZ/KR", AZ, KR), ("KR/AZ", KR, AZ), ("KR/KR", KR, KR)]
    return [("M/M", m, m), ("M/AZ", m, AZ), ("AZ/M", AZ, m), ("M/KR", m, KR), ("KR/M", KR, m)]


# ------------------------------------------------------------------ form A
def a_groups(st, mode):
    """Groups (2+ members) of indices into the 72-vector K = kv + kb + (-kv) that must hold equal values."""
    b = _BLOCK[mode]
    g = {}
    for a, i in enumerate(POS):
        c, s = cls_side(st, i)
        g.setdefault(c, []).append(b[s] * 24 + a)
    return sorted(tuple(sorted(v)) for v in g.values() if len(v) > 1)


def groups_mask(groups):
    """(bit mask of chain pairs, lowest pair bit, number of checks)."""
    mask, low, n = 0, None, 0
    for g in groups:
        for x, y in zip(g, g[1:]):
            bit = x * 72 + y
            mask |= 1 << bit
            low = bit if low is None or bit < low else low
            n += 1
    return mask, low, n


def kvec(ct, A, B):
    """The 72 forced key values: Vigenere, Beaufort, variant Beaufort."""
    ia, ib = {c: i for i, c in enumerate(A)}, {c: i for i, c in enumerate(B)}
    kv = [(ib[ct[i]] - ia[CRIBS[i]]) % 26 for i in POS]
    kb = [(ib[ct[i]] + ia[CRIBS[i]]) % 26 for i in POS]
    return kv + kb + [(-v) % 26 for v in kv]


def a_pass(ct, st, mode, A, B):
    K = kvec(ct, A, B)
    return all(len({K[x] for x in g}) == 1 for g in a_groups(st, mode))


def a_forced(ct, st, mode, A, B):
    """Form A read-out: the plain letters forced at every place ('.' where the key is free)."""
    K = kvec(ct, A, B)
    b = _BLOCK[mode]
    shared = {}
    for a, i in enumerate(POS):
        c, s = cls_side(st, i)
        shared.setdefault(c, K[b[s] * 24 + a])
    ib = {c: i for i, c in enumerate(B)}
    out = []
    for i in range(N):
        c, s = cls_side(st, i)
        if c not in shared:
            out.append(".")
            continue
        k, y = shared[c], ib[ct[i]]
        out.append(A[(y - k) % 26 if b[s] == 0 else (k - y) % 26 if b[s] == 1 else (y + k) % 26])
    return "".join(out)


def a_encrypt(pt, st, mode, A, B, classkey):
    """classkey: {class label: value 0-25} (the shared value); missing classes raise KeyError."""
    b = _BLOCK[mode]
    ia = {c: i for i, c in enumerate(A)}
    out = []
    for i, ch in enumerate(pt):
        c, s = cls_side(st, i)
        k, x = classkey[c], ia[ch]
        y = (x + k) % 26 if b[s] == 0 else (k - x) % 26 if b[s] == 1 else (x - k) % 26
        out.append(B[y])
    return "".join(out)


def random_classkey(st, rng):
    return {cls_side(st, i)[0]: rng.randrange(26) for i in range(N)}


# ------------------------------------------------------------------ form B
def b_constraints(st, way, form, kind):
    """[(index into K, facing position j)]: K[index] must equal the key value of the letter at j.
    kind 'P': facing plain letter (both places must be clue places); 'C': facing cipher letter."""
    blk = FORMS.index(form)
    out = []
    for a, i in enumerate(POS):
        j = facing(st, i, way)
        if j is None or (kind == "P" and j not in CRIBS):
            continue
        out.append((blk * 24 + a, j))
    return out


def xvec(ct, alpha, kind):
    """Key value of the letter at every position (-1 where unknown)."""
    ix = {c: i for i, c in enumerate(alpha)}
    if kind == "C":
        return [ix[c] for c in ct]
    return [ix[CRIBS[i]] if i in CRIBS else -1 for i in range(N)]


def b_pass(ct, st, way, form, kind, kalpha, A, B):
    K, X = kvec(ct, A, B), xvec(ct, kalpha, kind)
    return all(K[k] == X[j] for k, j in b_constraints(st, way, form, kind))


def b_decrypt(ct, st, way, form, kalpha, A, B):
    """Form B with the facing CIPHER letter as key: every place with a facing letter is read directly."""
    ib, ik = {c: i for i, c in enumerate(B)}, {c: i for i, c in enumerate(kalpha)}
    out = []
    for i in range(N):
        j = facing(st, i, way)
        if j is None:
            out.append(".")
            continue
        y, k = ib[ct[i]], ik[ct[j]]
        out.append(A[(y - k) % 26 if form == "vig" else (k - y) % 26 if form == "beau" else (y + k) % 26])
    return "".join(out)


def _enc(x, k, form):
    return (x + k) % 26 if form == "vig" else (k - x) % 26 if form == "beau" else (x - k) % 26


def b_encrypt_plain(pt, st, way, form, kalpha, A, B, rng):
    """Key = facing PLAIN letter (random key letter where nothing faces)."""
    ia, ik = {c: i for i, c in enumerate(A)}, {c: i for i, c in enumerate(kalpha)}
    out = []
    for i, ch in enumerate(pt):
        j = facing(st, i, way)
        k = ik[pt[j]] if j is not None else rng.randrange(26)
        out.append(B[_enc(ia[ch], k, form)])
    return "".join(out)


def b_encrypt_cipher(pt, st, way, form, kalpha, A, B, rng):
    """Key = facing CIPHER letter; one-way only ('lo', 'hi', 'next', 'prev'). Places with nothing facing
    get random key letters and are enciphered first."""
    assert way != "both"
    ia, ik = {c: i for i, c in enumerate(A)}, {c: i for i, c in enumerate(kalpha)}
    ct = [None] * N
    order = range(N - 1, -1, -1) if way in ("lo", "next") else range(N)
    for i in order:
        j = facing(st, i, way)
        k = ik[ct[j]] if j is not None else rng.randrange(26)
        ct[i] = B[_enc(ia[pt[i]], k, form)]
    return "".join(ct)


# ------------------------------------------------------------------ hidden alphabet (rows for idea 143's solver)
def _term(row, letter, coef):
    row[ord(letter) - 65] = (row[ord(letter) - 65] + coef) % 26


def hidden_rows_a(ct, st, mode):
    """x[letter] = place in ONE hidden alphabet used for plain, cipher and key. One row per check."""
    rows = []
    for g in a_groups(st, mode):
        for u, v in zip(g, g[1:]):
            row = [0] * 26
            for idx, sign in ((u, 1), (v, -1)):
                blk, i = idx // 24, POS[idx % 24]
                e = {0: (1, -1), 1: (1, 1), 2: (-1, 1)}[blk]      # coefficients of x[C], x[P]
                _term(row, ct[i], sign * e[0])
                _term(row, CRIBS[i], sign * e[1])
            rows.append(row)
    return rows


def hidden_rows_b(ct, st, way, form, kind):
    """x[C] = x[P] + x[key letter] + constant (and the Beaufort / variant forms); the constant is absorbed
    by moving the alphabet, because every row's coefficients add to +-1."""
    rows = []
    for k, j in b_constraints(st, way, form, kind):
        i = POS[k % 24]
        row = [0] * 26
        _term(row, ct[i], 1)
        _term(row, CRIBS[i], -1 if form != "beau" else 1)
        _term(row, ct[j] if kind == "C" else CRIBS[j], -1 if form != "var" else 1)
        rows.append(row)
    return rows


def hidden_shift_ok(ct, st, way, form, kind, alpha):
    """Independent check of a form-B witness: C - P - K (etc.) is one constant at every clue place."""
    ix = {c: i for i, c in enumerate(alpha)}
    vals = set()
    for k, j in b_constraints(st, way, form, kind):
        i = POS[k % 24]
        kk = ix[ct[j] if kind == "C" else CRIBS[j]]
        y, x = ix[ct[i]], ix[CRIBS[i]]
        vals.add((y - x - kk) % 26 if form == "vig" else (y + x - kk) % 26 if form == "beau" else (y - x + kk) % 26)
    return len(vals) <= 1


def hidden_a_ok(ct, st, mode, alpha):
    return a_pass(ct, st, mode, alpha, alpha)


__all__ = ["K4"]
