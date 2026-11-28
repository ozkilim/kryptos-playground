"""Idea 185: two letter charts, the top one see-through and flipped or turned for each letter.

A chart is a grid of H x W cells holding the 26 letters once each (spare cells are blank).  The plain letter is
found on the top sheet; the cipher letter is the letter of the bottom chart that lies under it.  The top sheet can
be laid in any position that keeps it on the grid: as is, flipped left-right, flipped top-bottom, turned half
round (4 positions), and for a square also the two diagonal flips and the two quarter turns (8 positions).

    cipher = B[ g( cell of plain in A ) ]        g = the position (a permutation of the cells)

Facts used by the exact test:
  * cells fall into orbits under the positions; a plain letter and all its cipher partners sit in the same orbit,
    so letters linked by clue pairs must share one orbit (orbit size = at most 4 or 8);
  * replacing A by hA and every g by g h^-1 changes nothing, so the first position used can be taken as "as is".
"""
from kryptos import CRIBS, K4

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
CPOS = sorted(CRIBS)
RECT_SHAPES = [(1, 26), (2, 13), (2, 14), (2, 15), (3, 9), (3, 10), (4, 7), (5, 6)]
SQUARE = (6, 6)


def group(H, W, square=None):
    """The positions of the top sheet as cell permutations (g[cell] = cell it lands on). Index 0 = as is."""
    if square is None:
        square = H == W
    fs = [lambda r, c: (r, c), lambda r, c: (r, W - 1 - c), lambda r, c: (H - 1 - r, c),
          lambda r, c: (H - 1 - r, W - 1 - c)]
    if square and H == W:
        fs += [lambda r, c: (c, r), lambda r, c: (W - 1 - c, H - 1 - r), lambda r, c: (c, H - 1 - r),
               lambda r, c: (W - 1 - c, r)]
    out = []
    for f in fs:
        g = []
        for x in range(H * W):
            r, c = f(*divmod(x, W))
            g.append(r * W + c)
        out.append(tuple(g))
    return out


NAMES = ["as-is", "flip-LR", "flip-TB", "half-turn", "flip-diag", "flip-anti", "quarter-R", "quarter-L"]


def orbits(grp):
    n, seen, out = len(grp[0]), set(), []
    for x in range(n):
        if x not in seen:
            o = sorted({g[x] for g in grp})
            seen.update(o)
            out.append(o)
    return out


def clue_pairs(ct=K4):
    return [(CRIBS[i], ct[i]) for i in CPOS]


def encipher(pt, A, B, grp, flips):
    """A, B: dict letter -> cell. flips: one group index per letter. None if a letter lands on a blank cell."""
    inv = {v: k for k, v in B.items()}
    out = []
    for ch, f in zip(pt, flips):
        y = grp[f][A[ch]]
        if y not in inv:
            return None
        out.append(inv[y])
    return "".join(out)


# ---------------------------------------------------------------- free position: an exact packing test

def components(pairs):
    """Connected groups of the clue graph: list of (plain letters, cipher letters)."""
    par = {}

    def find(x):
        while par.setdefault(x, x) != x:
            par[x] = par[par[x]]
            x = par[x]
        return x
    for p, c in pairs:
        par[find(("p", p))] = find(("c", c))
    comp = {}
    for x in list(par):
        comp.setdefault(find(x), [set(), set()])[0 if x[0] == "p" else 1].add(x[1])
    return sorted(((sorted(a), sorted(b)) for a, b in comp.values()), key=lambda t: -max(len(t[0]), len(t[1])))


def pack_free(pairs, grp):
    """Free position per letter: can the clue graph be laid on two charts?  Exact.  Returns (A, B) or None.
    Within an orbit every cell reaches every cell, so only the orbit sizes matter."""
    orb = orbits(grp)
    comps = components(pairs)
    capp, capc = [len(o) for o in orb], [len(o) for o in orb]
    where = [None] * len(comps)

    def rec(k):
        if k == len(comps):
            return True
        a, b = len(comps[k][0]), len(comps[k][1])
        tried = set()
        for j in range(len(orb)):
            key = (capp[j], capc[j])
            if key in tried or capp[j] < a or capc[j] < b:
                continue
            tried.add(key)
            capp[j] -= a
            capc[j] -= b
            where[k] = j
            if rec(k + 1):
                return True
            capp[j] += a
            capc[j] += b
        return False
    if not rec(0):
        return None
    A, B, usedA, usedB = {}, {}, {}, {}
    for k, (ps, cs) in enumerate(comps):
        o = orb[where[k]]
        for p in ps:
            A[p] = o[usedA.setdefault(where[k], 0)]
            usedA[where[k]] += 1
        for c in cs:
            B[c] = o[usedB.setdefault(where[k], 0)]
            usedB[where[k]] += 1
    return A, B


def free_flips(pairs, A, B, grp):
    """The position used at each clue pair for charts A, B (None if some pair is impossible)."""
    out = []
    for p, c in pairs:
        f = [i for i, g in enumerate(grp) if g[A[p]] == B[c]]
        if not f:
            return None
        out.append(f[0])
    return out


# ---------------------------------------------------------------- known positions: find the two charts

def charts(triples, grp, orb=None):
    """triples: (plain, cipher, g) with g a cell permutation.  Find cells for the letters with B[c] = g[A[p]] for
    every triple, different letters of a sheet in different cells.  Exact.  Returns (A, B) or None."""
    n = len(grp[0])
    orb = orb or orbits(grp)
    oid = {x: k for k, o in enumerate(orb) for x in o}
    adj = {}
    for p, c, g in triples:
        ginv = [0] * n
        for x, y in enumerate(g):
            ginv[y] = x
        adj.setdefault(("p", p), []).append((("c", c), g))
        adj.setdefault(("c", c), []).append((("p", p), ginv))
    # components and, for each, every way to lay it out (start cell of its first node -> full layout)
    seen, comps = set(), []
    for start in adj:
        if start in seen:
            continue
        lays = []
        for x0 in range(n):
            lay, stack, ok = {start: x0}, [start], True
            while stack and ok:
                u = stack.pop()
                for v, g in adj[u]:
                    y = g[lay[u]]
                    if v in lay:
                        if lay[v] != y:
                            ok = False
                            break
                    else:
                        lay[v] = y
                        stack.append(v)
            if ok:
                pc = [x for (s, _), x in lay.items() if s == "p"]
                cc = [x for (s, _), x in lay.items() if s == "c"]
                if len(set(pc)) == len(pc) and len(set(cc)) == len(cc):
                    lays.append((lay, frozenset(pc), frozenset(cc), oid[x0]))
            if x0 == 0:
                seen.update(lay)
                if not ok:      # mark the whole component as seen even on failure
                    stack = list(lay)
                    while stack:
                        u = stack.pop()
                        for v, _ in adj[u]:
                            if v not in seen:
                                seen.add(v)
                                stack.append(v)
        if not lays:
            return None
        comps.append(lays)
    comps.sort(key=len)
    chosen = []

    def rec(k, usedp, usedc, touched):
        if k == len(comps):
            return True
        fresh = set()
        for lay, pc, cc, o in comps[k]:
            if pc & usedp or cc & usedc:
                continue
            if o not in touched:            # untouched orbits of one size are interchangeable
                if len(orb[o]) in fresh and min(orb[o]) != fresh_first.get((k, len(orb[o]))):
                    continue
                fresh.add(len(orb[o]))
                fresh_first[(k, len(orb[o]))] = min(orb[o])
            chosen.append(lay)
            if rec(k + 1, usedp | pc, usedc | cc, touched | {o}):
                return True
            chosen.pop()
        return False
    fresh_first = {}
    if not rec(0, frozenset(), frozenset(), frozenset()):
        return None
    A, B = {}, {}
    for lay in chosen:
        for (s, ch), x in lay.items():
            (A if s == "p" else B)[ch] = x
    return A, B


def flip_lists(pairs, classes, grp, cap=2000, budget=200000):
    """Positions are constant within a class (classes[k] = class of clue pair k; e.g. position mod L).
    Counts the lists of positions (first class = as-is, which loses nothing) for which two charts exist.
    Returns (count, example (flip list, A, B) or None, complete?).  Exact when complete is True."""
    order = []
    for c in classes:
        if c not in order:
            order.append(c)
    orb = orbits(grp)
    by = {c: [k for k, cc in enumerate(classes) if cc == c] for c in order}
    for c in order:                       # one position = one substitution: must be one-to-one
        m, r = {}, {}
        for k in by[c]:
            p, q = pairs[k]
            if m.setdefault(p, q) != q or r.setdefault(q, p) != p:
                return 0, None, True
    state = {"count": 0, "ex": None, "nodes": 0, "complete": True}
    assign = []

    def rec(d):
        if state["count"] >= cap or state["nodes"] >= budget:
            state["complete"] = False
            return
        if d == len(order):
            state["count"] += 1
            return
        for gi in ([0] if d == 0 else range(len(grp))):
            assign.append(gi)
            state["nodes"] += 1
            tr = [(pairs[k][0], pairs[k][1], grp[assign[j]]) for j in range(d + 1) for k in by[order[j]]]
            sol = charts(tr, grp, orb)
            if sol:
                if d + 1 == len(order) and state["ex"] is None:
                    state["ex"] = (dict(zip(order, assign)), sol[0], sol[1])
                rec(d + 1)
            assign.pop()
            if state["count"] >= cap or state["nodes"] >= budget:
                state["complete"] = False
                return
    rec(0)
    return state["count"], state["ex"], state["complete"]


def period_classes(L, positions=CPOS):
    return [i % L for i in positions]


WORD_SPLITS = {
    "EAST|NORTHEAST|BERLIN|CLOCK": [21, 25, 63, 69],
    "EASTNORTHEAST|BERLINCLOCK": [21, 63],
    "EAST|NORTH|EAST|BERLIN|CLOCK": [21, 25, 30, 63, 69],
}


def word_classes(starts, positions=CPOS):
    return [max(s for s in starts if s <= i) for i in positions]


def check(pairs, classes, ex, grp):
    """An example from flip_lists really reproduces the clue pairs."""
    fl, A, B = ex
    return (len(set(A.values())) == len(A) and len(set(B.values())) == len(B)
            and all(grp[fl[cl]][A[p]] == B[c] for (p, c), cl in zip(pairs, classes)))


# ---------------------------------------------------------------- planting

def plant_charts(rng, H, W, grp, pt):
    """Two random charts on which every letter of pt can be enciphered in every position: the letter cells are
    whole orbits, plus at most a part orbit that holds only letters the text does not use."""
    orb = orbits(grp)
    for _ in range(2000):
        rng.shuffle(orb)
        cells, part = [], []
        for o in orb:
            if len(cells) + len(o) <= 26:
                cells += o
            elif not part and len(cells) < 26:
                part = o[:]
        r = 26 - len(cells)
        if r > len(part):
            continue
        unused = [ch for ch in AZ if ch not in pt]
        if r > len(unused):
            continue
        rng.shuffle(unused)
        A, B = {}, {}
        restA = [ch for ch in AZ if ch not in unused[:r]]
        rng.shuffle(restA)
        allB = list(AZ)
        rng.shuffle(allB)
        pa, pb = rng.sample(part, r) if r else [], rng.sample(part, r) if r else []
        for ch, x in zip(unused[:r], pa):
            A[ch] = x
        ca = cells[:]
        rng.shuffle(ca)
        for ch, x in zip(restA, ca):
            A[ch] = x
        cb = cells + pb
        rng.shuffle(cb)
        for ch, x in zip(allB, cb):
            B[ch] = x
        return A, B
    return None


# ---------------------------------------------------------------- Part B: keyword charts and reading

def fill(alphabet, H, W, how):
    """dict letter -> cell for a 26-letter alphabet written into the grid; spare cells stay blank."""
    cells = []
    if how == "rows":
        cells = list(range(H * W))
    elif how == "columns":
        cells = [r * W + c for c in range(W) for r in range(H)]
    elif how == "boustrophedon":
        for r in range(H):
            cs = range(W) if r % 2 == 0 else range(W - 1, -1, -1)
            cells += [r * W + c for c in cs]
    else:
        raise ValueError(how)
    return {ch: x for ch, x in zip(alphabet, cells)}


def candidates(A, B, grp):
    """For each cipher letter, the plain letters that can lie over it in some position."""
    invA = {x: ch for ch, x in A.items()}
    out = {}
    for c, y in B.items():
        s = set()
        for g in grp:
            for x in range(len(g)):
                if g[x] == y and x in invA:
                    s.add(invA[x])
        out[c] = "".join(sorted(s))
    return out


def viterbi(ct, cand, logp, floor, forced=None):
    """Best-scoring plaintext (sum of quadgram log10) with pt[i] in cand[ct[i]].  forced: {pos: letter} kept when
    the letter is a candidate there.  Returns (mean quadgram score, text)."""
    opts = []
    for i, c in enumerate(ct):
        o = cand.get(c, "")
        if forced and i in forced and forced[i] in o:
            o = forced[i]
        if not o:
            return floor, ""
        opts.append(o)
    get = logp.get
    beams = {a + b + c: (0.0, None) for a in opts[0] for b in opts[1] for c in opts[2]}
    back = []
    for i in range(3, len(ct)):
        new = {}
        for st, (sc, _) in beams.items():
            for ch in opts[i]:
                s2 = sc + get(st + ch, floor)
                ns = st[1:] + ch
                cur = new.get(ns)
                if cur is None or s2 > cur[0]:
                    new[ns] = (s2, st)
        back.append(new)
        beams = new
    st = max(beams, key=lambda s: beams[s][0])
    best = beams[st][0]
    out = [st]
    for new in reversed(back):
        st = new[st][1]
        out.append(st[0])
    text = "".join(reversed(out[1:])) + out[0] if len(out) > 1 else out[0]
    # out[0] is the last 3 letters; earlier entries are first letters of earlier states (collected backwards)
    return best / (len(ct) - 3), text
