"""Idea 182: the key restarts at every word.

Model: number(C) = +-number(P) + k[place in word] + d[word]  (mod 26)
k has one value per place in a word (the same for every word); d is one extra shift per word
(free, or s * word number, or 0). Everything the 24 clue letters say about this model is a set of
"four-corner" checks: for two words w, w' and two places p, p' that both words have,
v(w,p) - v(w,p') = v(w',p) - v(w',p'), where v = number(C) -+ number(P).
"""
import math

from . import wordkeys
from .ciphers.substitution import AZ

POS = list(range(21, 34)) + list(range(63, 74))
PLAIN = "EASTNORTHEASTBERLINCLOCK"
LAYS = ("M/M", "M/AZ", "AZ/M")
FORMS = ("vig", "beau")
_IZ = {c: i for i, c in enumerate(AZ)}


def ci(pos):
    return pos - 21 if pos < 34 else 13 + pos - 63


def segmentations(max_off=3):
    """[(name, [(start, length, places before the first clue letter)])]. An offset o > 0 means EAST is
    the tail of a longer word (its letters stand at places o+1..o+4)."""
    out = []
    for o in range(max_off + 1):
        for n1, w1 in (("EAST|NORTHEAST", [(21, 4, o), (25, 9, 0)]), ("EAST|NORTH|EAST", [(21, 4, o), (25, 5, 0), (30, 4, 0)])):
            for n2, w2 in (("BERLIN|CLOCK", [(63, 6, 0), (69, 5, 0)]), ("BERLINCLOCK", [(63, 11, 0)])):
                out.append((("(%d letters before) " % o if o else "") + n1 + " / " + n2, w1 + w2))
    return out


def analyse(seg):
    """Symbolic solve. Returns (checks, kexpr, dexpr): checks = [(a, b, c, d)] meaning
    v[a] + v[b] - v[c] - v[d] = 0; kexpr[place] / dexpr[word] = {clue index: coefficient}, gauge d[0] = 0."""
    edges = [(ci(s + j), w, o + j) for w, (s, L, o) in enumerate(seg) for j in range(L)]
    kx, dx, checks, used = {}, {0: {}}, [], set()

    def sub(e, x):
        r = {e: 1}
        for i, c in x.items():
            r[i] = r.get(i, 0) - c
            if not r[i]:
                del r[i]
        return r
    progress = True
    while progress:
        progress = False
        for e, w, p in edges:
            if e in used:
                continue
            if w in dx and p not in kx:
                kx[p] = sub(e, dx[w])
            elif p in kx and w not in dx:
                dx[w] = sub(e, kx[p])
            elif p in kx and w in dx:
                r = sub(e, kx[p])
                r = {i: c for i, c in ((i, r.get(i, 0) - dx[w].get(i, 0)) for i in set(r) | set(dx[w])) if c}
                plus = [i for i, c in r.items() if c == 1]
                minus = [i for i, c in r.items() if c == -1]
                assert len(plus) == 2 and len(minus) == 2 and len(r) == 4, r
                checks.append(tuple(plus + minus))
            else:
                continue
            used.add(e)
            progress = True
    assert len(used) == len(edges) and len(dx) == len(seg)
    return checks, kx, dx


SEGS = segmentations()
ANALYSIS = [analyse(seg) for _, seg in SEGS]
CHECKS = [a[0] for a in ANALYSIS]


def values(m, cl, lay, form):
    """v for the 24 clue letters: number(C) - number(P) (vig) or number(C) + number(P) (beau)."""
    im = {c: i for i, c in enumerate(m)}
    ia, ib = (im if lay[0] == "M" else _IZ), (im if lay.endswith("/M") else _IZ)
    sg = -1 if form == "vig" else 1
    return [(ib[c] + sg * ia[p]) % 26 for p, c in zip(PLAIN, cl)]


def solve(v, si):
    """k {place: value} and d [per word] (gauge d[0] = 0) if all checks hold, else None."""
    checks, kx, dx = ANALYSIS[si]
    if any((v[a] + v[b] - v[c] - v[d]) % 26 for a, b, c, d in checks):
        return None
    ev = lambda x: sum(c * v[i] for i, c in x.items()) % 26
    return {p: ev(x) for p, x in kx.items()}, [ev(dx[w]) for w in range(len(dx))]


def subforms(si, d):
    """Which narrower d rules a full pass also obeys."""
    seg = SEGS[si][1]
    nb1 = sum(1 for s, _, _ in seg if s < 63)
    steps = [(d[w + 1] - d[w]) % 26 for w in range(len(seg) - 1) if w + 1 != nb1]
    return {"d=0": not any(d), "d=s*n": len(set(steps)) <= 1}


# ------------------------------------------------------------------ the parallel scan
_T = None


def init(texts):
    global _T
    _T = [(label, [ct[i] for i in POS]) for label, ct in texts]
    _T = [(label, cl, [_IZ[c] for c in cl]) for label, cl in _T]


XPZ = [_IZ[c] for c in PLAIN]
KEEP = 5


def work(chunk):
    """For every (alphabet, text, layout, form, word split): how many four-corner checks fail."""
    out = [[[0] * 16, []] for _ in _T]
    for name, m in chunk:
        im = {c: i for i, c in enumerate(m)}
        xpm = [im[c] for c in PLAIN]
        for ti, (label, cl, xcz) in enumerate(_T):
            xcm = [im[c] for c in cl]
            hist, keep = out[ti]
            for li, (a, b) in enumerate(((xpm, xcm), (xpm, xcz), (XPZ, xcm))):
                if li and m == AZ:
                    continue
                for fi in (0, 1):
                    v = [y - x for x, y in zip(a, b)] if fi == 0 else [y + x for x, y in zip(a, b)]
                    for si, chk in enumerate(CHECKS):
                        f = 0
                        for p, q, r, s in chk:
                            if (v[p] + v[q] - v[r] - v[s]) % 26:
                                f += 1
                        hist[f] += 1
                        if f <= KEEP:
                            keep.append((f, name, m, LAYS[li], FORMS[fi], si))
    return out


# ------------------------------------------------------------------ the any-tableau gate for d = 0
def gate_d0(ct, seg):
    """With d = 0 and ANY alphabet per place: same plain letter at the same place must give the same
    cipher letter, and the same cipher letter the same plain letter. Returns the conflicts."""
    enc, dec, bad = {}, {}, []
    for s, L, o in seg:
        for j in range(L):
            p, c, pl = o + j, ct[s + j], PLAIN[ci(s + j)]
            if enc.setdefault((p, pl), c) != c or dec.setdefault((p, c), pl) != pl:
                bad.append((p + 1, pl, c))
    return bad


# ------------------------------------------------------------------ building and reading messages
def encipher(words, m, lay, form, k, dvals):
    """words: the plaintext words in order; dvals: one shift per word."""
    pa, ca = (m if lay[0] == "M" else AZ), (m if lay.endswith("/M") else AZ)
    out = []
    for w, word in enumerate(words):
        for j, ch in enumerate(word):
            K = k[j] + dvals[w]
            x = pa.index(ch)
            out.append(ca[(x + K) % 26 if form == "vig" else (K - x) % 26])
    return "".join(out)


SHORT = ["THE", "OF", "AND", "TO", "A", "IN", "IS", "IT", "I", "THAT", "WAS", "HE", "FOR", "ON", "AS", "AT", "BY", "BE", "WE",
         "OR", "AN", "NO", "SO", "IF", "MY", "UP", "DO", "ME", "US", "GO"]
_LEX = None


def lexicon():
    """word -> log10 probability, from the frequency-ordered common-word list (Zipf by rank)."""
    global _LEX
    if _LEX is None:
        _LEX = {}
        order = SHORT + [w for w in wordkeys.common_words() if len(w) >= 3]
        for r, w in enumerate(order):
            _LEX.setdefault(w, math.log10(0.1 / (r + 2)))
    return _LEX


JUNK = -7.0


def read(ct, m, lay, form, si, k, d, rule="free", max_first=24):
    """Best word-by-word reading of the whole text given k (and d of the clue words).

    rule 'free': every other word may take any of 26 shifts. rule 'step': d = d[EAST] + s * (word number
    difference), s from the clue words, the word number of EAST tried from 1 to max_first.
    Viterbi over word breaks with a word-frequency score. Returns (score, text, words)."""
    lex = lexicon()
    pa, ca = (m if lay[0] == "M" else AZ), (m if lay.endswith("/M") else AZ)
    ic = {c: i for i, c in enumerate(ca)}
    sg = -1 if form == "vig" else 1
    n, seg = len(ct), SEGS[si][1]
    lmax = 0
    while lmax in k:
        lmax += 1
    base = [[(sg * (k[p] - ic[ct[i]])) % 26 if sg == 1 else (ic[ct[i]] - k[p]) % 26 for p in range(lmax)] for i in range(n)]

    def word(i, L, dw):
        return "".join(pa[(base[i + j][j] + sg * dw) % 26] for j in range(L))
    forced = {s - o: (L + o, w) for w, (s, L, o) in enumerate(seg)}
    fstarts = sorted(forced)

    def room(i):
        nxt = [s for s in fstarts if s > i]
        return min(lmax, (nxt[0] if nxt else n) - i)
    if rule == "free":
        best = {0: (0.0, None, None)}
        for i in range(n):
            if i not in best:
                continue
            sc = best[i][0]
            if i in forced:
                L, w = forced[i]
                cands = [(L, word(i, L, d[w]), 0.0)]
            else:
                cands = [(1, "?", JUNK)]
                for L in range(1, room(i) + 1):
                    for dw in range(26):
                        t = word(i, L, dw)
                        if t in lex:
                            cands.append((L, t, lex[t]))
            for L, t, s2 in cands:
                if i + L not in best or best[i + L][0] < sc + s2:
                    best[i + L] = (sc + s2, i, t)
        words, i = [], n
        while i:
            sc, j, t = best[i]
            words.append(t)
            i = j
        words.reverse()
        return best[n][0], "".join(words), words
    nb1 = sum(1 for s, _, _ in seg if s < 63)
    s = (d[1] - d[0]) % 26
    top = None
    for n1 in range(1, max_first + 1):
        best = {(0, 1): (0.0, None, None)}
        for i in range(n):
            for num in range(1, 60):
                if (i, num) not in best:
                    continue
                sc = best[(i, num)][0]
                dw = (s * (num - n1)) % 26
                if i in forced:
                    L, w = forced[i]
                    if (dw - d[w]) % 26 or (w == 0 and num != n1):
                        continue
                    cands = [(L, word(i, L, dw), 0.0)]
                else:
                    cands = []
                    for L in range(1, room(i) + 1):
                        t = word(i, L, dw)
                        cands.append((L, t, lex[t]) if t in lex else (L, t.lower(), JUNK * L))
                for L, t, s2 in cands:
                    key = (i + L, num + 1)
                    if key not in best or best[key][0] < sc + s2:
                        best[key] = (sc + s2, (i, num), t)
        ends = [(v[0], key) for key, v in best.items() if key[0] == n]
        if not ends:
            continue
        sc, key = max(ends)
        if top is None or sc > top[0]:
            words = []
            while key != (0, 1):
                _, prev, t = best[key]
                words.append(t)
                key = prev
            words.reverse()
            top = (sc, "".join(words).upper(), words, n1)
    return top[:3] if top else (JUNK * n, "?" * n, [])
