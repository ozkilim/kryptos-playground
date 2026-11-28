"""Idea 173 helpers: a key that only moves at "descents" of the message.

A finger rests on a strip of letters (an alphabet, or the 30-cell carved row: the alphabet plus
its first four letters again). To find the next letter the finger moves forward; if the letter
is not ahead of it, the reader drops to the next line and the key steps. So the key is a
function of the number of steps n(i) so far, and inside a clue word the steps are known.

A "mode" is (order name, strip, source, lag):
  strip  = (rev, ext, strict): strip read backwards / 4 extra cells / a repeated letter steps
  source = "P" (plain letters drive the finger) or "C" (cipher letters)
  lag    = 0: the step at letter i already changes the key of letter i; 1: only of letter i+1
"""
from kryptos import CRIBS
from kryptos.ciphers.substitution import AZ, KRYPTOS_ALPHABET
from kryptos.data import DATA_DIR
from kryptos.round11 import streams

KR = KRYPTOS_ALPHABET
POS = sorted(CRIBS)
PLAIN = [CRIBS[i] for i in POS]
NB1 = 13                                   # clue letters in the first block
JS = [j for j in range(1, len(POS)) if j != NB1]
STRIPS = [(rev, ext, strict) for rev in (0, 1) for ext in (0, 4) for strict in (1, 0)]
MINCHK = 8                                 # fits with fewer equalities are chance; not kept
LAYOUT_HIDDEN = ("V", "B", "hpAZ", "hpKR", "hcAZ", "hcKR")


def _table(rev, ext, strict):
    strip = list(range(26)) + list(range(ext))
    if rev:
        strip.reverse()
    occ = [[p for p, q in enumerate(strip) if q == x] for x in range(26)]
    tab = []
    for f in range(-1, len(strip)):
        row = []
        for q in range(26):
            c = [p for p in occ[q] if (p > f if strict else p >= f)]
            row.append((0, c[0]) if c else (1, occ[q][0]))
        tab.append(row)
    return tab, occ


TAB = {key: _table(*key) for key in STRIPS}


def tseq(tab, qs, f=-1):
    """Step flags for the letters qs (numbers in the order alphabet), finger starting at f."""
    out = []
    for q in qs:
        t, f = tab[f + 1][q]
        out.append(t)
    return out


def mask(d):
    """Bit j set when clue letters j-1 and j (same block) have the same step count."""
    return sum(1 << j for j in JS if d[j] == d[j - 1])


def plain_runs(oi):
    """{mask: [(strip, 'P', lag, d, None)]}: step counts of the 24 clue letters, each block from 0.

    The unknowns just before a block (which copy of a doubled letter the finger is on; for lag 1
    whether the first clue letter itself was a step) are tried every way."""
    blocks = ([oi[c] for c in PLAIN[:NB1]], [oi[c] for c in PLAIN[NB1:]])
    out = {}
    for key in STRIPS:
        tab, occ = TAB[key]
        for lag in (0, 1):
            opts = []
            for qs in blocks:
                o = set()
                for f0 in occ[qs[0]]:
                    t = tseq(tab, qs[1:], f0)
                    if lag == 0:
                        d = [0]
                        for x in t:
                            d.append(d[-1] + x)
                        o.add(tuple(d))
                    else:
                        for bit in (0, 1):
                            d = [0, bit]
                            for x in t[:-1]:
                                d.append(d[-1] + x)
                            o.add(tuple(d))
                opts.append(sorted(o))
            for d1 in opts[0]:
                for d2 in opts[1]:
                    out.setdefault(mask(d1 + d2), []).append((key, "P", lag, d1 + d2, None))
    return out


def cipher_n(oi, ct, key, lag):
    """Step count at every letter when the cipher letters drive the finger from the start."""
    t = tseq(TAB[key][0], [oi[c] for c in ct])
    n, s = [], 0
    for i in range(len(ct)):
        if lag == 0:
            s += t[i]
        elif i:
            s += t[i - 1]
        n.append(s)
    return n


def cipher_runs(oi, ct):
    out = {}
    head = ct[:POS[-1] + 1]
    for key in STRIPS:
        for lag in (0, 1):
            n = cipher_n(oi, head, key, lag)
            d = tuple(n[i] - n[POS[0]] for i in POS[:NB1]) + tuple(n[i] - n[POS[NB1]] for i in POS[NB1:])
            out.setdefault(mask(d), []).append((key, "C", lag, d, n[POS[NB1]] - n[POS[0]]))
    return out


def cipher_masks(oi, ct):
    qs = [oi[c] for c in ct[:POS[-1] + 1]]
    out = set()
    for key in STRIPS:
        t = tseq(TAB[key][0], qs)
        out.add(sum(1 << j for j in JS if not t[POS[j]]))
        out.add(sum(1 << j for j in JS if not t[POS[j] - 1]))
    return out


def index(alph):
    return {c: i for i, c in enumerate(alph)}


def all_runs(ct, m):
    """{mask: [(order name, strip, source, lag, d, gap)]} for the orders A-Z, KRYPTOS and m."""
    out = {}
    orders = [("AZ", AZ), ("KR", KR)] + ([("M", m)] if m not in (AZ, KR) else [])
    for oname, o in orders:
        oi = index(o)
        for src in (plain_runs(oi), cipher_runs(oi, ct)):
            for mk, entries in src.items():
                out.setdefault(mk, []).extend((oname,) + e for e in entries)
    return out


# ------------------------------------------------------------------ the dictionary scan

G = {}
_POP = {}


def init(texts):
    G["texts"] = [(name, ct, [ct[i] for i in POS]) for name, ct in texts]
    G["plain"] = set(plain_runs(index(AZ))) | set(plain_runs(index(KR)))
    G["ciph"] = {name: cipher_masks(index(AZ), ct) | cipher_masks(index(KR), ct) for name, ct in texts}


def scan_work(chunk):
    """Every (alphabet, layout, form, step pattern): is the key constant between steps?

    Returns (fits with >= MINCHK equalities, {text: {(equalities, violations 0/1): count}}, tested)."""
    fits, hist, tested = [], {name: {} for name, _, _ in G["texts"]}, 0
    for aname, m in chunk:
        own = m not in (AZ, KR)
        pm = G["plain"]
        if own:
            oi = index(m)
            pm = pm | set(plain_runs(oi))
        tested += (10 if own else 8) * (96 if own else 64)
        for name, ct, cl in G["texts"]:
            masks = pm | G["ciph"][name]
            if own:
                masks = masks | cipher_masks(oi, ct)
            h = hist[name]
            for lay, form, k, _, _ in streams(m, PLAIN, cl):
                e = sum(1 << j for j in JS if k[j] != k[j - 1])
                for mk in masks:
                    v = e & mk
                    if v & (v - 1):
                        continue
                    n = _POP.get(mk)
                    if n is None:
                        n = _POP[mk] = bin(mk).count("1")
                    kk = (n, 1 if v else 0)
                    h[kk] = h.get(kk, 0) + 1
                    if not v and n >= MINCHK:
                        fits.append((name, aname, m, lay, form, mk))
    return fits, hist, tested


# ------------------------------------------------------------------ key rules and reading

def rules(k, d):
    """Key rules that explain the clue key values k given step counts d (each block from 0)."""
    out = []
    for s in range(1, 26):
        r = [(k[j] - s * d[j]) % 26 for j in range(len(k))]
        if len(set(r[:NB1])) == 1 and len(set(r[NB1:])) == 1:
            out.append(("prog", s))
    for length in range(1, 14):
        w, ok = {}, True
        for j in range(NB1):
            if w.setdefault(d[j] % length, k[j]) != k[j]:
                ok = False
                break
        if not ok:
            continue
        for o in range(length):
            w2 = dict(w)
            if all(w2.setdefault((o + d[j]) % length, k[j]) == k[j] for j in range(NB1, len(k))):
                out.append(("word", length, tuple(w.get(r) for r in range(length))))
                break
        if out and out[-1][0] == "word":
            break
    return out


def keyval(rule, h, n):
    if rule[0] == "prog":
        return (h + rule[1] * n) % 26
    return rule[2][(h + n) % rule[1]]


def lay_alphabets(lay, m):
    a, b = lay.split("/")
    names = {"M": m, "AZ": AZ, "KR": KR}
    return names[a], names[b]


def encrypt(pt, a, b, form, order, strip, src, lag, rule, h=0):
    tab, oi = TAB[strip][0], index(order)
    f = fc = -1
    n = pend = 0
    out = []
    for ch in pt:
        if src == "P":
            t, f = tab[f + 1][oi[ch]]
            if lag == 0:
                n += t
            else:
                n += pend
                pend = t
        else:
            n += pend
        k = keyval(rule, h, n)
        x = a.index(ch)
        c = b[(x + k) % 26 if form == "vig" else (k - x) % 26]
        out.append(c)
        if src == "C":
            pend, fc = tab[fc + 1][oi[c]]
    return "".join(out)


_BIG = None


def bigmodel():
    global _BIG
    if _BIG is None:
        from kryptos.score import Quadgrams
        q = Quadgrams(DATA_DIR / "english" / "quadgrams_big.txt")
        _BIG = (q.logp, q.floor)
    return _BIG


def big(text):
    logp, fl = bigmodel()
    return sum(logp.get(text[i:i + 4], fl) for i in range(len(text) - 3)) / max(1, len(text) - 3)


def decode(ct, a, b, form, order, strip, src, lag, rule, cribs=CRIBS, width=200):
    """Read the whole text left to right, every start of the key, keeping the `width` most
    English partial readings; the clue letters are forced. Returns [(score, text, h)]."""
    logp, fl = bigmodel()
    tab, oi = TAB[strip][0], index(order)
    ib = index(b)
    nc = cipher_n(oi, ct, strip, lag) if src == "C" else None
    starts = range(26) if rule[0] == "prog" else range(rule[1])
    wstart = rule[2] if rule[0] == "word" else None
    done = []
    for h in starts:
        beam = [(0.0, "", -1, 0, 0, wstart)]
        for i, c in enumerate(ct):
            y, want, new = ib[c], cribs.get(i), []
            for sc, text, f, n, pend, w in beam:
                if src == "C":
                    nopts = (nc[i],)
                elif lag == 0:
                    nopts = (n, n + 1) if i else (n,)
                else:
                    nopts = (n + pend,)
                for n2 in nopts:
                    if w is None:
                        k = (h + rule[1] * n2) % 26
                    else:
                        k = w[(h + n2) % rule[1]]
                    xs = range(26) if k is None else ((y - k) % 26 if form == "vig" else (k - y) % 26,)
                    for x in xs:
                        ch = a[x]
                        if want and ch != want:
                            continue
                        f2 = p2 = 0
                        if src == "P":
                            p2, f2 = tab[f + 1][oi[ch]]
                            if lag == 0 and i and p2 != n2 - n:
                                continue
                        w2 = w
                        if k is None:
                            r = (h + n2) % rule[1]
                            w2 = w[:r] + ((y - x) % 26 if form == "vig" else (y + x) % 26,) + w[r + 1:]
                        t2 = text + ch
                        new.append((sc + (logp.get(t2[-4:], fl) if i >= 3 else 0.0), t2, f2, n2, p2, w2))
            if len(new) > width:
                new.sort(key=lambda s: -s[0])
                del new[width:]
            beam = new
            if not beam:
                break
        done.extend((s[0] / (len(ct) - 3), s[1], h) for s in beam)
    done.sort(key=lambda s: -s[0])
    return done


def read_fit(ct, m, lay, form, mk, limit=40):
    """Every mode behind a fitting step pattern, every key rule, read in full. -> list of dicts."""
    cl = [ct[i] for i in POS]
    k = next(s[2] for s in streams(m, PLAIN, cl) if s[0] == lay and s[1] == form)
    a, b = lay_alphabets(lay, m)
    out = []
    for oname, strip, src, lag, d, gap in all_runs(ct, m).get(mk, []):
        order = {"AZ": AZ, "KR": KR, "M": m}[oname]
        rs = rules(k, d)
        rec = {"order": oname, "strip": strip, "source": src, "lag": lag, "d": d,
               "rules": [r[:2] for r in rs], "reads": []}
        for rule in rs:
            for sc, text, h in decode(ct, a, b, form, order, strip, src, lag, rule)[:limit]:
                rec["reads"].append((round(sc, 3), text, rule[:2], h))
        out.append(rec)
    return out


# ------------------------------------------------------------------ one hidden alphabet

def hidden_vectors(ct):
    """{key differences on the 24 clue letters: label} for a progressive key (step s = 1..25).

    Plain-driven: the count between the blocks is unknown (free e). Cipher-driven: it is known."""
    out = {}
    for oname, o in (("AZ", AZ), ("KR", KR)):
        oi = index(o)
        for entries in plain_runs(oi).values():
            for strip, src, lag, d, _ in entries:
                for s in range(1, 26):
                    v1 = tuple(s * x % 26 for x in d[:NB1])
                    for e in range(26):
                        v = v1 + tuple((s * x + e) % 26 for x in d[NB1:])
                        out.setdefault(v, (oname, strip, src, lag, s, e))
        for entries in cipher_runs(oi, ct).values():
            for strip, src, lag, d, gap in entries:
                for s in range(1, 26):
                    v = tuple(s * x % 26 for x in d[:NB1]) + tuple(s * (x + gap) % 26 for x in d[NB1:])
                    out.setdefault(v, (oname, strip, src, lag, s, None))
    return out


def hidden_work(job):
    from kryptos import idea168_clock as C
    name, ct, layout = job
    pr = C.prep(layout, ct)
    vecs = hidden_vectors(ct)
    hits = []
    for v, label in vecs.items():
        r = C.hidden_test(pr, v)
        if r:
            hits.append((name, layout, label, r[0], r[1]))
    return hits, len(vecs)


def hidden_read(layout, ct, label, c, placed):
    """Partial reading of a cipher-driven hidden-alphabet fit ('?' where the place is unknown)."""
    oname, strip, src, lag, s, _ = label
    if src != "C":
        return None
    n = cipher_n(index({"AZ": AZ, "KR": KR}[oname]), ct, strip, lag)
    k = [(c + s * (x - n[POS[0]])) % 26 for x in n]
    inv = {q: ch for ch, q in placed.items()}
    fixed = {"AZ": AZ, "KR": KR}
    out = []
    for i, ch in enumerate(ct):
        if layout in ("V", "B"):
            if ch not in placed:
                out.append("?")
                continue
            q = (placed[ch] - k[i]) % 26 if layout == "V" else (k[i] - placed[ch]) % 26
            out.append(inv.get(q, "?"))
        elif layout.startswith("hp"):
            out.append(inv.get((fixed[layout[2:]].index(ch) - k[i]) % 26, "?"))
        else:
            out.append(fixed[layout[2:]][(placed[ch] - k[i]) % 26] if ch in placed else "?")
    return "".join(out)
