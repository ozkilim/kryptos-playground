"""Idea 177: is each K4 cipher letter the plain letter's Morse code with a dot or dash added or cut?

One coding (International Morse) and three relations between two letters, all fixed before any number was
computed:

  SUB  one letter's Morse is a subsequence of the other's (marks only added, or only cut; any number)
  ED1  the two Morse strings are at most one edit apart (one mark added, cut or changed)
  SYM  as ED1, but the plain letter's Morse may first be read backwards and/or with dots and dashes swapped

Every relation holds for a letter with itself and is symmetric, so "candidates for a cipher letter" and
"cipher letters a plain letter may become" are the same set.
"""
import bisect
import random

from .data import CRIBS, K4
from .idea159_shapes import big

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
MORSE = dict(zip(AZ, (".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- "
                      "...- .-- -..- -.-- --..").split()))
assert len(set(MORSE.values())) == 26
POS = sorted(CRIBS)
BLOCKS = [[i for i in POS if i < 40], [i for i in POS if i >= 40]]
RELS = ("SUB", "ED1", "SYM")


def subseq(a, b):
    it = iter(b)
    return all(ch in it for ch in a)


def edit(a, b):
    prev = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        cur = [i]
        for j, y in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[-1] + 1, prev[j - 1] + (x != y)))
        prev = cur
    return prev[-1]


_SWAP = str.maketrans(".-", "-.")


def forms(m):
    return {m, m[::-1], m.translate(_SWAP), m[::-1].translate(_SWAP)}


def related(rel, p, c):
    a, b = MORSE[p], MORSE[c]
    if rel == "SUB":
        return subseq(a, b) or subseq(b, a)
    if rel == "ED1":
        return edit(a, b) <= 1
    return min(edit(f, b) for f in forms(a)) <= 1


SET = {r: {a: "".join(b for b in AZ if related(r, a, b)) for a in AZ} for r in RELS}
OK = {r: {a + b for a in AZ for b in SET[r][a]} for r in RELS}
for _r in RELS:
    assert all((b + a) in OK[_r] for a in AZ for b in SET[_r][a]), "relations must be symmetric"


def pairs_of(ct, cribs=CRIBS):
    return [(cribs[i], ct[i]) for i in sorted(cribs)]


def stats(pairs):
    """Three counts: how many pairs satisfy SUB, ED1, SYM."""
    return [sum((p + c) in OK[r] for p, c in pairs) for r in RELS]


# ------------------------------------------------------------------ controls for the clue-pair counts
def null_across(pairs, rng, n):
    """Same plain and cipher letters, cipher letters shuffled over all 24 clue places."""
    pl, cl = [p for p, _ in pairs], [c for _, c in pairs]
    for _ in range(n):
        rng.shuffle(cl)
        yield list(zip(pl, cl))


def null_within(pairs, rng, n, sizes=(13, 11)):
    """Cipher letters shuffled inside each clue block only."""
    pl, cl = [p for p, _ in pairs], [c for _, c in pairs]
    cuts, s = [], 0
    for z in sizes:
        cuts.append((s, s + z))
        s += z
    for _ in range(n):
        out = []
        for a, b in cuts:
            part = cl[a:b]
            rng.shuffle(part)
            out += part
        yield list(zip(pl, out))


def null_k4_places(pairs, rng, n, ct=K4):
    """Clue plain letters against the cipher letters of 24 random places of the whole text (a shuffled K4)."""
    pl = [p for p, _ in pairs]
    s = list(ct)
    for _ in range(n):
        yield list(zip(pl, rng.sample(s, len(pl))))


def p_values(obs, sample):
    """Per-statistic p (share of the control at or above obs) and the corrected p of the best of them."""
    n = len(sample)
    k = len(obs)
    cols = [sorted(row[j] for row in sample) for j in range(k)]

    def tail(j, x):
        return (n - bisect.bisect_left(cols[j], x)) / n

    ps = [(1 + round(tail(j, obs[j]) * n)) / (1 + n) for j in range(k)]
    floor = min(tail(j, obs[j]) for j in range(k))
    cache = {}

    def t(j, x):
        if (j, x) not in cache:
            cache[(j, x)] = tail(j, x)
        return cache[(j, x)]

    hits = sum(1 for row in sample if min(t(j, row[j]) for j in range(k)) <= floor + 1e-12)
    return ps, (1 + hits) / (1 + n), [sum(c) / n for c in cols]


# ------------------------------------------------------------------ reading all 97 letters
def candidates(ct, cribs, rel):
    return [cribs[i] if i in cribs else SET[rel][ch] for i, ch in enumerate(ct)]


def viterbi(cands, model=None):
    """Best text by summed quadgram log-probability; returns (mean log10 per quadgram, text)."""
    model = model or big()
    get, fl = model.logp.get, model.floor
    states = {"": (0.0, "")}
    for opts in cands:
        new = {}
        for ctx, (sc, txt) in states.items():
            for ch in opts:
                q = ctx + ch
                s2 = sc + (get(q, fl) if len(q) == 4 else 0.0)
                key = q[-3:]
                if key not in new or s2 > new[key][0]:
                    new[key] = (s2, txt + ch)
        states = new
    sc, txt = max(states.values())
    return sc / max(1, len(cands) - 3), txt


def read(ct, cribs, rel, model=None):
    return viterbi(candidates(ct, cribs, rel), model)


def encrypt(pt, rng, rel="ED1"):
    """Plant: every plain letter becomes a random related letter (a different one whenever one exists)."""
    out = []
    for ch in pt:
        opts = [x for x in SET[rel][ch] if x != ch] or [ch]
        out.append(rng.choice(opts))
    return "".join(out)


def plant(seed, rel, text=None):
    from .round11 import english97
    rng = random.Random(seed * 7919 + RELS.index(rel))
    pt = text or english97(rng)
    ct = encrypt(pt, rng, rel)
    return pt, ct, {i: pt[i] for i in POS}
