"""Helpers for idea 168: a clock dial of n marks geared against the 26-letter ring.

The hand moves m marks per letter, which is 26*m/n letters, and the key is the whole letter it has
reached: k_i = floor(phase + i*26*m/n). With the phase in steps of 1/(2n) this one floor form also gives
round (phase + 1/2) and ceil (phase + (2n-1)/2n), because i*26*m/n is always a multiple of 1/n.

  hand(n, m, g, places)   floor((g + 52*m*i) / 2n)                       one hand
  two hands               hour hand (n, m, g1) + minute hand (n, m*r, g2), r = 12 or 60
  reverse gearing         the plain letter x is read off as a cell of the n-ring, the ring is turned m
                          cells per letter, and the cell is read back as a letter (gear_fits)

Everything is tested on the 24 clue letters only up to an added constant (and, with a key word of period
p on top, up to one constant per place mod p), so key streams are stored as differences.
"""
from math import gcd

from .ciphers.substitution import AZ, KRYPTOS_ALPHABET
from .data import CRIBS
from .idea92_hidden import plan

POS = sorted(CRIBS)
PLAIN = [CRIBS[i] for i in POS]
NAMED = (12, 24, 60, 28, 30, 31, 97, 98)
TWO = (12, 24, 60, 28, 30, 31)
RATIOS = (12, 60)
PERIODS = tuple(range(1, 9))
TYPES = "VBW"                 # Vigenere c-p = k, Beaufort c+p = k, variant p-c = k
LAYOUTS = ("V", "B", "hpAZ", "hpKR", "hcAZ", "hcKR")
_FIXED = {"AZ": AZ, "KR": KRYPTOS_ALPHABET}


# ------------------------------------------------------------------ key streams

def hand(n, m, g, places):
    d = 2 * n
    return [(g + 52 * m * i) // d for i in places]


def stream(label, places):
    """Key values (mod 26) of a labelled setting at the given places."""
    if label[0] == "1":
        _, n, m, g = label
        return [x % 26 for x in hand(n, m, g, places)]
    _, n, m, g1, r, g2 = label
    return [(x + y) % 26 for x, y in zip(hand(n, m, g1, places), hand(n, m * r, g2, places))]


def norm(vals):
    v0 = vals[0]
    return bytes((v - v0) % 26 for v in vals)


def build_streams(ns, two=TWO, ratios=RATIOS):
    """({difference vector at the clue places: label}, number of settings stood for)."""
    out, count, nset = {}, 0, set(ns)
    for n in ns:
        for m in range(1, n):
            count += 2 * n
            if gcd(m, n) != 1 and n // gcd(m, n) in nset:
                continue                      # the same hand on a smaller dial, already listed
            for g in range(2 * n):
                out.setdefault(norm(hand(n, m, g, POS)), ("1", n, m, g))
    for n in two:
        for m in range(1, n):
            hs = {}
            for g in range(2 * n):
                hs.setdefault(norm(hand(n, m, g, POS)), g)
            for r in ratios:
                ms = {}
                for g in range(2 * n):
                    ms.setdefault(norm(hand(n, m * r, g, POS)), g)
                count += 4 * n * n
                for a, g1 in hs.items():
                    for b, g2 in ms.items():
                        out.setdefault(bytes((x + y) % 26 for x, y in zip(a, b)), ("2", n, m, g1, r, g2))
    return out, count


def pairs(p):
    first, out = {}, []
    for j, i in enumerate(POS):
        if i % p in first:
            out.append((j, first[i % p]))
        else:
            first[i % p] = j
    return out


PAIRS = {p: pairs(p) for p in PERIODS}


def sig(v, p):
    """What is left of a 24-value vector once a key word of period p may add anything."""
    return bytes((v[j] - v[r]) % 26 for j, r in PAIRS[p])


def build_sigs(streams, periods=PERIODS):
    return {p: {sig(v, p): v for v in streams} for p in periods}


# ------------------------------------------------------------------ known alphabets

G = {}


def needed(alph, cl, t):
    """Key values the clue letters need on this alphabet."""
    idx = {ch: i for i, ch in enumerate(alph)}
    pp = [idx[ch] for ch in PLAIN]
    cc = [idx[ch] for ch in cl]
    if t == "V":
        return [(c - p) % 26 for c, p in zip(cc, pp)]
    if t == "B":
        return [(c + p) % 26 for c, p in zip(cc, pp)]
    return [(p - c) % 26 for c, p in zip(cc, pp)]


def known_work(chunk):
    sigs, cts = G["sigs"], G["cts"]
    periods = sorted(sigs)
    hits = []
    for name, alph in chunk:
        idx = {ch: i for i, ch in enumerate(alph)}
        pp = [idx[ch] for ch in PLAIN]
        for cname, cl in cts:
            cc = [idx[ch] for ch in cl]
            for t in TYPES:
                if t == "V":
                    d = [(c - p) % 26 for c, p in zip(cc, pp)]
                elif t == "B":
                    d = [(c + p) % 26 for c, p in zip(cc, pp)]
                else:
                    d = [(p - c) % 26 for c, p in zip(cc, pp)]
                for p in periods:
                    s = bytes((d[j] - d[r]) % 26 for j, r in PAIRS[p])
                    if s in sigs[p]:
                        hits.append((cname, name, alph, t, p, sigs[p][s]))
                        break
    return hits


def known_decrypt(ct, alph, t, p, label):
    idx = {ch: i for i, ch in enumerate(alph)}
    k = stream(label, range(len(ct)))
    const = {}
    for i in POS:
        c, q = idx[ct[i]], idx[CRIBS[i]]
        d = c - q if t == "V" else c + q if t == "B" else q - c
        const[i % p] = (d - k[i]) % 26
    out = []
    for i, ch in enumerate(ct):
        c, kk = idx[ch], k[i] + const.get(i % p, 0)
        out.append(alph[(c - kk if t == "V" else kk - c if t == "B" else c + kk) % 26])
    return "".join(out)


def known_encrypt(pt, alph, t, label, word=""):
    idx = {ch: i for i, ch in enumerate(alph)}
    k = stream(label, range(len(pt)))
    out = []
    for i, ch in enumerate(pt):
        kk = k[i] + (idx[word[i % len(word)]] if word else 0)
        q = idx[ch]
        out.append(alph[(q + kk if t == "V" else kk - q if t == "B" else q - kk) % 26])
    return "".join(out)


# ------------------------------------------------------------------ one hidden alphabet

def _sp(f):
    m = len(POS)
    return (tuple((j, f[j] % 26) for j in range(m) if f[j] % 26), f[m] % 26, sum(f[:m]) % 26)


def prep(layout, ct):
    pl = plan(layout, ct, CRIBS)
    c26 = [_sp(f) for f in pl["c26"]]
    return {"layout": layout,
            "free": [f for f in c26 if f[2] == 0], "dep": [f for f in c26 if f[2]],
            "c2": [_sp(f) for f in pl["c2"]], "cvals": pl["cvals"],
            "comps": [(c["letters"], c["signs"], [_sp(f) for f in c["forms"]], c["mode"],
                       _sp(c["anchor"]) if c["anchor"] is not None else None) for c in pl["comps"]]}


def _ev(f, v, c):
    return (sum(co * v[j] for j, co in f[0]) + f[1] + f[2] * c) % 26


def _place(comps, v, c):
    opts = []
    for letters, signs, forms, mode, anchor in comps:
        vals = [_ev(f, v, c) for f in forms]
        if mode == "abs":
            roots = (0,)
        elif mode == "anchored":
            w = _ev(anchor, v, c)
            roots = (w // 2, w // 2 + 13)
        else:
            roots = range(26)
        cand = []
        for r in roots:
            ps = [(s * r + x) % 26 for s, x in zip(signs, vals)]
            if len(set(ps)) == len(ps):
                cand.append(ps)
        if not cand:
            return None
        opts.append((letters, cand))
    opts.sort(key=lambda o: -len(o[0]))
    used, res = set(), {}

    def rec(j):
        if j == len(opts):
            return True
        letters, cand = opts[j]
        for ps in cand:
            if used.isdisjoint(ps):
                used.update(ps)
                if rec(j + 1):
                    res.update(zip(letters, ps))
                    return True
                used.difference_update(ps)
        return False

    return res if rec(0) else None


def hidden_test(pr, v):
    """(constant, {letter: place}) if the key differences v fit some alphabet with distinct places."""
    for terms, const, _ in pr["free"]:
        if (sum(co * v[j] for j, co in terms) + const) % 26:
            return None
    for c in pr["cvals"]:
        if any(_ev(f, v, c) for f in pr["dep"]) or any(_ev(f, v, c) % 2 for f in pr["c2"]):
            continue
        placed = _place(pr["comps"], v, c)
        if placed is not None:
            return c, placed
    return None


def hidden_work(job):
    cname, ct, layout = job
    pr = prep(layout, ct)
    hits = []
    for v in G["vecs"]:
        r = hidden_test(pr, v)
        if r:
            hits.append((cname, layout, v, r[0], r[1]))
    return hits


def hidden_read(layout, ct, label, c, placed):
    """Partial decryption: letters whose place is known, '?' elsewhere."""
    k = stream(label, range(len(ct)))
    k0 = k[POS[0]]
    k = [(x - k0 + c) % 26 for x in k]
    inv = {q: ch for ch, q in placed.items()}
    out = []
    for i, ch in enumerate(ct):
        if layout in ("V", "B"):
            if ch not in placed:
                out.append("?")
                continue
            q = (placed[ch] - k[i]) % 26 if layout == "V" else (k[i] - placed[ch]) % 26
            out.append(inv.get(q, "?"))
        elif layout.startswith("hp"):
            out.append(inv.get((_FIXED[layout[2:]].index(ch) - k[i]) % 26, "?"))
        else:
            out.append(_FIXED[layout[2:]][(placed[ch] - k[i]) % 26] if ch in placed else "?")
    return "".join(out)


def hidden_encrypt(pt, x, label):
    """Layout V on the alphabet x: X[C] = X[P] + k."""
    k = stream(label, range(len(pt)))
    return "".join(x[(x.index(ch) + k[i]) % 26] for i, ch in enumerate(pt))


# ------------------------------------------------------------------ reverse gearing

def gear_tables(n, a, b):
    """Letter -> cell (a/52 of a cell added before the floor) and cell -> letter (b/2n added)."""
    return ([((2 * n * x + a) // 52) % n for x in range(26)],
            [((52 * x + b) // (2 * n)) % 26 for x in range(n)])


def gear_fits(cc, pp, n, a, b):
    """All (m, c0) with letter(cell(p_i) + i*m + c0) = c_i on the 24 clue letters."""
    t1, t2 = gear_tables(n, a, b)
    cells = [x for x in range(n) if t2[x] == cc[0]]
    if not cells:
        return []
    t0, i0 = t1[pp[0]], POS[0]
    rest = [(POS[j], t1[pp[j]], cc[j]) for j in range(1, len(POS))]
    out = []
    for m in range(n):
        base = t0 + i0 * m
        for x in cells:
            c0 = (x - base) % n
            for i, t, c in rest:
                if t2[(t + i * m + c0) % n] != c:
                    break
            else:
                out.append((m, c0))
    return out


def gear_phases(n, full):
    return [(a, b) for a in (range(52) if full else (0, 26, 51)) for b in (0, n, 2 * n - 1)]


def gear_work(job):
    cname, cl, aname, alph, full, ns = job
    idx = {ch: i for i, ch in enumerate(alph)}
    pp = [idx[ch] for ch in PLAIN]
    cc = [idx[ch] for ch in cl]
    hits, tested = [], 0
    for n in ns:
        for a, b in gear_phases(n, full):
            tested += n * n
            for m, c0 in gear_fits(cc, pp, n, a, b):
                hits.append((cname, aname, alph, n, a, b, m, c0))
    return hits, tested


def gear_encrypt(pt, alph, n, a, b, m, c0):
    t1, t2 = gear_tables(n, a, b)
    return "".join(alph[t2[(t1[alph.index(ch)] + i * m + c0) % n]] for i, ch in enumerate(pt))


def gear_read(ct, alph, n, a, b, m, c0):
    """For each place the plain letters that encipher to the cipher letter (0, 1 or several)."""
    t1, t2 = gear_tables(n, a, b)
    out = []
    for i, ch in enumerate(ct):
        c = alph.index(ch)
        out.append("".join(alph[x] for x in range(26) if t2[(t1[x] + i * m + c0) % n] == c))
    return out


def gear_text(cands):
    return "".join(c if len(c) == 1 else "?" for c in cands)
