"""Idea 157: a strip cipher with unrelated strips, each place in the line has its own keyword alphabet.

Model. The line is cut into places; place j has its own strip S_j, a keyword-mixed alphabet made from
its own word. Strip j is used at text position i when j = i mod n (period n), or when j = number of
letters since the last cipher W ("W" layout). Four forms of one strip against a plain component B
(A-Z or the KRYPTOS alphabet):

    enc:  C = S_j[ B.index(P) + d ]        dec:  C = B[ S_j.index(P) + d ]

Offset rules: "d0" (d = 0), "one-d" (one d for the whole message), "block-d" (one d per block of n
letters, or per W-segment: the generatrix of a strip device).

The true strip device, C = S_j[S_j.index(P) + d], is not searched: see `true_strip_dead`.

Everything is exact on the clue letters: `fit_index` lists, per clue pair and offset, the alphabets
that fit; `exact` joins the strips on the shared offsets. Survivors are read by coordinate ascent
(`Reader`) on the big English model.
"""
import math
import os
import random
import unicodedata

from .ciphers.substitution import AZ, KRYPTOS_ALPHABET as KR
from .round9 import keyword_alphabet
from .round11 import mixes

SMOKE = os.environ.get("KRYPTOS_SMOKE")
FORMS = (("enc", "AZ"), ("enc", "KR"), ("dec", "AZ"), ("dec", "KR"))
BASE = {"AZ": AZ, "KR": KR}
RULES = ("d0", "one-d", "block-d")
BLOCK_NMAX = 13          # block-d is only decidable (and only run) for periods up to this
MONO = {c: math.log10(f) for c, f in zip("ETAOINSHRDLCUMWFGYPBVKJXQZ",
                                         (12.7, 9.1, 8.2, 7.5, 7.0, 6.7, 6.3, 6.1, 6.0, 4.3, 4.0, 2.8, 2.8, 2.4,
                                          2.4, 2.2, 2.0, 2.0, 1.9, 1.5, 1.0, 0.8, 0.15, 0.15, 0.1, 0.07))}


def fname(form):
    return "%s/%s" % form


# ------------------------------------------------------------------ the cipher

def layout(n, ct):
    """(strip_of, block_of) for period n, or for the W-restart form when n is None."""
    if n:
        return [i % n for i in range(len(ct))], [i // n for i in range(len(ct))]
    so, bo, j, b = [], [], 0, 0
    for ch in ct:
        so.append(j)
        bo.append(b)
        j += 1
        if ch == "W":
            j, b = 0, b + 1
    return so, bo


def encrypt(pt, strips, form, n=None, rule="d0", d=0, dblock=None):
    """strips[j] = alphabet of place j. n None: strips restart after each cipher W."""
    kind, b = form
    B = BASE[b]
    out, j, blk = [], 0, 0
    for i, ch in enumerate(pt):
        if n:
            j, blk = i % n, i // n
        dd = 0 if rule == "d0" else d if rule == "one-d" else dblock[blk]
        S = strips[j]
        c = S[(B.index(ch) + dd) % 26] if kind == "enc" else B[(S.index(ch) + dd) % 26]
        out.append(c)
        if not n:
            j += 1
            if c == "W":
                j, blk = 0, blk + 1
    return "".join(out)


def dvec(S, form, pl, cl):
    """The offset each clue pair needs on alphabet S."""
    B = BASE[form[1]]
    if form[0] == "enc":
        return tuple((S.index(c) - B.index(p)) % 26 for p, c in zip(pl, cl))
    return tuple((B.index(c) - S.index(p)) % 26 for p, c in zip(pl, cl))


def true_strip_dead(ct, cribs, strip_of, block_of, rule):
    """C = S[S.index(P) + d]: a letter that stands for itself forces d = 0 in its block, and then
    every other clue letter of that block must stand for itself too. True if that fails."""
    pos = sorted(cribs)
    for i in pos:
        if ct[i] == cribs[i]:
            for k in pos:
                same = rule != "block-d" or block_of[k] == block_of[i]
                if same and ct[k] != cribs[k]:
                    return True
    return False


# ------------------------------------------------------------------ exact fit on the clue letters

def fit_index(alphas, form, ct, cribs):
    """F[k][d] = set of alphabet numbers that send clue pair k the right way with offset d."""
    pos = sorted(cribs)
    pl, cl = [cribs[i] for i in pos], [ct[i] for i in pos]
    F = [{} for _ in pos]
    for a, S in enumerate(alphas):
        for k, d in enumerate(dvec(S, form, pl, cl)):
            s = F[k].get(d)
            if s is None:
                F[k][d] = {a}
            else:
                s.add(a)
    return F


def exact(F, pos, strip_of, block_of, rule, cap=20000):
    """Join the strips on the shared offsets. -> ([(dmap, {strip: alphabet set})], capped)."""
    groups = {}
    for k, i in enumerate(pos):
        groups.setdefault(block_of[i] if rule == "block-d" else 0, []).append(k)
    order = sorted(groups, key=lambda b: -len(groups[b]))
    dvals = (0,) if rule == "d0" else range(26)
    out = []

    def rec(bi, cur, dmap):
        if len(out) >= cap:
            return
        if bi == len(order):
            out.append((dict(dmap), cur))
            return
        b = order[bi]
        for d in dvals:
            new = dict(cur)
            for k in groups[b]:
                s = F[k].get(d)
                if not s:
                    break
                j = strip_of[pos[k]]
                if j in new:
                    s = new[j] & s
                    if not s:
                        break
                new[j] = s
            else:
                dmap[b] = d
                rec(bi + 1, new, dmap)
                del dmap[b]

    rec(0, {}, {})
    return out, len(out) >= cap


def n_sets(sol):
    """log10 of the number of strip sets (clue-bearing strips only) in one solution."""
    return sum(math.log10(len(s)) for s in sol[1].values())


def log_add(logs):
    if not logs:
        return None
    m = max(logs)
    return m + math.log10(sum(10 ** (x - m) for x in logs))


# ------------------------------------------------------------------ reading the other 73 letters

class Reader:
    """Coordinate ascent over the strips' alphabets (and the free block offsets) on English quadgrams."""

    def __init__(self, big, alphas, form):
        self.logp, self.floor = big.logp, big.floor
        self.alphas, self.form = alphas, form
        self.B = BASE[form[1]]
        self.Binv = {c: i for i, c in enumerate(self.B)}
        self._t = {}

    def table(self, a):
        """(IN, OUT): P = OUT[(IN[C] - d) % 26]."""
        t = self._t.get(a)
        if t is None:
            S = self.alphas[a]
            t = ({c: i for i, c in enumerate(S)}, self.B) if self.form[0] == "enc" else (self.Binv, S)
            self._t[a] = t
        return t

    def read(self, ct, strip_of, block_of, rule, dmap, cands, rng, restarts=2, sweeps=8):
        """-> (mean log10 per quadgram, plaintext, {strip: alphabet number}, {block: d})."""
        N = len(ct)
        logp, floor = self.logp, self.floor
        strips = sorted(set(strip_of))
        cand = {j: sorted(cands[j]) if j in cands else list(range(len(self.alphas))) for j in strips}
        blk = block_of if rule == "block-d" else [0] * N
        dfix = dict(dmap) if rule != "d0" else {0: 0}
        free = sorted(set(blk) - set(dfix))
        pos_s = {j: [i for i in range(N) if strip_of[i] == j] for j in strips}
        pos_b = {b: [i for i in range(N) if blk[i] == b] for b in free}

        def starts(ps):
            return sorted({s for i in ps for s in range(max(0, i - 3), min(i, N - 4) + 1)})
        st_s = {j: starts(pos_s[j]) for j in strips}
        st_b = {b: starts(pos_b[b]) for b in free}
        best = None
        for r in range(restarts):
            dd = dict(dfix)
            for b in free:
                dd[b] = 0 if r == 0 else rng.randrange(26)
            pt = ["?"] * N
            pick = {}

            def letters_for(j, a):
                IN, OUT = self.table(a)
                return [OUT[(IN[ct[i]] - dd[blk[i]]) % 26] for i in pos_s[j]]

            def put(ps, ls):
                for i, ch in zip(ps, ls):
                    pt[i] = ch

            def local(st):
                return sum(logp.get(pt[s] + pt[s + 1] + pt[s + 2] + pt[s + 3], floor) for s in st)

            for j in strips:
                if r == 0:      # start from the candidate with the most English letter counts
                    a = max(cand[j], key=lambda a: sum(MONO[c] for c in letters_for(j, a)))
                else:
                    a = rng.choice(cand[j])
                pick[j] = a
                put(pos_s[j], letters_for(j, a))
            for _ in range(sweeps):
                changed = False
                order = [("s", j) for j in strips if len(cand[j]) > 1] + [("b", b) for b in free]
                rng.shuffle(order)
                for kind, x in order:
                    if kind == "s":
                        ps, st = pos_s[x], st_s[x]
                        cur, cur_sc = pick[x], local(st)
                        for a in cand[x]:
                            if a == pick[x]:
                                continue
                            put(ps, letters_for(x, a))
                            sc = local(st)
                            if sc > cur_sc + 1e-9:
                                cur, cur_sc = a, sc
                        if cur != pick[x]:
                            changed = True
                        pick[x] = cur
                        put(ps, letters_for(x, cur))
                    else:
                        ps, st = pos_b[x], st_b[x]
                        tabs = [self.table(pick[strip_of[i]]) for i in ps]
                        cur, cur_sc = dd[x], local(st)
                        for d in range(26):
                            put(ps, [OUT[(IN[ct[i]] - d) % 26] for i, (IN, OUT) in zip(ps, tabs)])
                            sc = local(st)
                            if sc > cur_sc + 1e-9:
                                cur, cur_sc = d, sc
                        if cur != dd[x]:
                            changed = True
                        dd[x] = cur
                        put(ps, [OUT[(IN[ct[i]] - cur) % 26] for i, (IN, OUT) in zip(ps, tabs)])
                if not changed:
                    break
            sc = local(range(N - 3)) / (N - 3)
            if best is None or sc > best[0]:
                best = (sc, "".join(pt), dict(pick), dict(dd))
        return best


# ------------------------------------------------------------------ word lists

def plain_letters(s):
    s = unicodedata.normalize("NFKD", s.upper())
    return "".join(c for c in s if "A" <= c <= "Z")


def theme_alphabets(with_mixes=True):
    """[(name, alphabet)]: A-Z, KRYPTOS, the theme words and the words of K1-K3 and the Morse text."""
    from . import wordkeys
    from . import idea106_words as W6
    words = list(wordkeys.theme_words())
    for _, ws in W6.word_texts(full=False):
        words += ws
    seen, out = {AZ}, [("(A-Z)", AZ)]
    for w in ["KRYPTOS"] + words:
        if len(w) < 3:
            continue
        for tag, m in (mixes(w) if with_mixes else (("", keyword_alphabet(w)),)):
            if m not in seen:
                seen.add(m)
                out.append((w + tag, m))
    return out


def word_alphabet(w, mix):
    """Keyword alphabet of w in mixing style 0, 1 or 2 (plain keyword alphabet if w is too short to mix)."""
    ms = list(mixes(w)) if w else [("", AZ)]
    return ms[mix][1] if mix < len(ms) else ms[0][1]


def word_sequences():
    """[(name, [words])]: K1-K3 and the Morse text as running words, in every spelling style."""
    from . import idea106_words as W6
    return W6.word_texts(full=True)


def clock_sequences():
    """[(name, [24 strings])]: the World Clock facets as 24 strips, every rotation, both directions."""
    import json
    from .data import DATA_DIR
    facets = json.load(open(DATA_DIR / "weltzeituhr_1989.json"))["facets"]
    facets = sorted(facets, key=lambda f: f.get("order_on_drum", 0))
    out = []
    for era in ("cities_1989", "cities_post_1997"):
        for style in ("first city", "all cities joined"):
            names = []
            for f in facets:
                cities = f.get(era) or f.get("cities_post_1997") or []
                cities = [plain_letters(c) for c in cities if plain_letters(c)]
                names.append("" if not cities else cities[0] if style == "first city" else "".join(cities))
            for rot in range(24):
                for rev in (False, True):
                    seq = names[rot:] + names[:rot]
                    if rev:
                        seq = seq[::-1]
                    out.append(("clock %s, %s, start facet %d%s" % (era, style, rot, " backwards" if rev else ""), seq))
    return out


# ------------------------------------------------------------------ strips given in order (parts b, c)

def gauge(ds, blocks):
    """(pairs with d = 0, most pairs sharing one d, pairs agreeing block by block)."""
    g0 = ds.count(0)
    g1 = max(ds.count(v) for v in set(ds))
    gb = 0
    for ks in blocks:
        vals = [ds[k] for k in ks]
        gb += max(vals.count(v) for v in set(vals))
    return g0, g1, gb


def ordered_strips(ct, cribs, seqs, periods, w_form=True, slide=True):
    """Strips 1..n are consecutive items of a list. -> (tests, best gauges, exact passes).

    Every window of every sequence (slide) or the sequence as it stands, 3 mixing styles, 4 forms."""
    pos = sorted(cribs)
    pl, cl = [cribs[i] for i in pos], [ct[i] for i in pos]
    cache = {}
    tests, best, passes = 0, [0, 0, 0], []
    lays = [(n, layout(n, ct)) for n in periods] + ([(None, layout(None, ct))] if w_form else [])
    for n, (so, bo) in lays:
        js = [so[i] for i in pos]
        L = max(so) + 1
        blocks = {}
        for k, i in enumerate(pos):
            blocks.setdefault(bo[i], []).append(k)
        blocks = list(blocks.values())
        wins = {}
        for name, seq in seqs:
            for t in (range(0, len(seq) - L + 1) if slide else ([0] if len(seq) >= L else [])):
                wins.setdefault(tuple(seq[t:t + L]), (name, t))
        for win, (name, t) in wins.items():
            for mix in range(3):
                for form in FORMS:
                    ds = []
                    for k, j in enumerate(js):
                        key = (win[j], mix, form)
                        v = cache.get(key)
                        if v is None:
                            v = cache[key] = dvec(word_alphabet(win[j], mix), form, pl, cl)
                        ds.append(v[k])
                    g = gauge(ds, blocks)
                    tests += 1
                    for x in range(3):
                        if g[x] > best[x]:
                            best[x] = g[x]
                    if g[2] == len(pos):
                        rule = "d0" if g[0] == len(pos) else "one-d" if g[1] == len(pos) else "block-d"
                        passes.append((n, name, t, mix, form, rule, win))
    return tests, tuple(best), passes


def read_ordered(big, ct, cribs, hit, rng):
    """Decrypt an exact pass of ordered_strips. -> (score, plaintext)."""
    n, name, t, mix, form, rule, win = hit
    so, bo = layout(n, ct)
    alphas = [word_alphabet(w, mix) for w in win]
    pos = sorted(cribs)
    ds = [dvec(alphas[so[i]], form, [cribs[i]], [ct[i]])[0] for i in pos]
    dmap = {0: ds[0]} if rule != "block-d" else {bo[i]: d for i, d in zip(pos, ds)}
    sc, pt, _, _ = Reader(big, alphas, form).read(ct, so, bo, rule, dmap, {j: [j] for j in range(len(alphas))}, rng)
    return sc, pt


# ------------------------------------------------------------------ one text, the whole battery

_G = {}


def init(theme, dictionary, seqs, clock, big_path):
    from .score import Quadgrams
    _G.update(theme=theme, dictionary=dictionary, seqs=seqs, clock=clock, big=Quadgrams(big_path))


def periods():
    return [8, 11, 13] if SMOKE else list(range(2, 27))


def theme_part(ct, cribs, alphas, big, rng, ns=None, max_read=40, forms=FORMS, rules=RULES):
    """-> rows (form, n, rule, d-assignments, log10 strip sets, capped, best score, text, setting), tests."""
    pos = sorted(cribs)
    rows, tests = [], 0
    for form in forms:
        F = fit_index([m for _, m in alphas], form, ct, cribs)
        rd = Reader(big, [m for _, m in alphas], form)
        for n in (periods() if ns is None else ns) + [None]:
            so, bo = layout(n, ct)
            for rule in rules:
                if rule == "block-d" and n and n > BLOCK_NMAX:
                    continue
                tests += len(alphas) * len(set(so[i] for i in pos)) * (1 if rule == "d0" else 26)
                sols, capped = exact(F, pos, so, bo, rule)
                if not sols:
                    rows.append((form, n, rule, 0, None, False, None, None, None))
                    continue
                total = log_add([n_sets(s) for s in sols])
                lim = max_read if n and n <= BLOCK_NMAX else max(4, max_read // 4)
                todo = sols if len(sols) <= lim else rng.sample(sols, lim)
                best = None
                for dmap, cur in todo:
                    r = rd.read(ct, so, bo, rule, dmap, cur, rng, restarts=2 if len(todo) > 4 else 3)
                    if best is None or r[0] > best[0]:
                        best = r
                sc, pt, pick, dd = best
                setting = "d=%s strips=%s" % (",".join("%s:%d" % (b, dd[b]) for b in sorted(dd)),
                                              " ".join(alphas[pick[j]][0] for j in sorted(pick)))
                rows.append((form, n, rule, len(sols), total, capped, sc, pt, setting))
    return rows, tests


def dict_part(ct, cribs, alphas, big, rng, ns=None, read_cap=20000, forms=FORMS):
    """Dictionary strips: counts for d0 and one-d, and a reading for d0 where every strip carries a clue.

    -> rows (form, n, log10 sets d0, log10 sets one-d, best d0 score, text, setting), tests."""
    pos = sorted(cribs)
    rows, tests = [], 0
    for form in forms:
        F = fit_index([m for _, m in alphas], form, ct, cribs)
        rd = Reader(big, [m for _, m in alphas], form)
        for n in (periods() if ns is None else ns) + [None]:
            so, bo = layout(n, ct)
            tests += len(alphas) * len(set(so[i] for i in pos)) * 27
            s0, _ = exact(F, pos, so, bo, "d0")
            s1, _ = exact(F, pos, so, bo, "one-d")
            c0 = log_add([n_sets(s) for s in s0])
            c1 = log_add([n_sets(s) for s in s1])
            sc = pt = setting = None
            if s0:
                dmap, cur = s0[0]
                if len(cur) == len(set(so)) and max(len(v) for v in cur.values()) <= read_cap:
                    sc, pt, pick, _ = rd.read(ct, so, bo, "d0", dmap, cur, rng, restarts=4)
                    setting = " ".join(alphas[pick[j]][0] for j in sorted(pick))
            rows.append((form, n, c0, c1, sc, pt, setting))
        del F
    return rows, tests


def run_text(args):
    """The whole battery on one ciphertext (K4 or a shuffled K4)."""
    label, ct, cribs, seed = args[0]
    rng = random.Random(seed)
    big = _G["big"]
    out = {"label": label, "ct": ct}
    out["theme"], t1 = theme_part(ct, cribs, _G["theme"], big, rng)
    t2, g2, p2 = ordered_strips(ct, cribs, _G["seqs"], periods())
    t3, g3, p3 = ordered_strips(ct, cribs, _G["clock"], [24], w_form=False, slide=False)
    out["seq"] = (t2, g2, [(h[:6], read_ordered(big, ct, cribs, h, rng)) for h in p2[:20]], len(p2))
    out["clock"] = (t3, g3, [(h[:6], read_ordered(big, ct, cribs, h, rng)) for h in p3[:20]], len(p3))
    out["dict"], t4 = dict_part(ct, cribs, _G["dictionary"], big, rng)
    out["tests"] = t1 + t2 + t3 + t4
    return [out]
