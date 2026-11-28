"""Idea 167 helpers: a key that is in ABC order (it only ever moves forward).

The key is the alphabet stretched under the message (AAAABBBBCCCC...) or any text with its
letters sorted. Whatever the text, the 24 key letters under the clues must then be in
non-decreasing order. Three parts:

  scan      for a known tableau: the 24 forced key values, read as letters in three ways
            (number on the tableau = "own order", or as a letter of A-Z / KRYPTOS / the tableau
            alphabet placed in another of those three orders), forwards and backwards. For each
            reading count the descents (places where the key goes back) over all 23 neighbour
            pairs, inside the clue blocks only (22 pairs) and inside the carved rows only
            (21 pairs), and the longest run without a descent inside a block.
  hidden    for a hidden alphabet: a backtracking search that decides whether ANY alphabet makes
            the key values non-decreasing (0 or 1 wrap).
  read      for a setting that passes: the key between the clues is boxed in by known letters;
            a Viterbi over the big quadgram model picks the step places (key can stay or advance).
"""
from operator import gt, lt

from .ciphers.substitution import AZ, KRYPTOS_ALPHABET
from .data import CRIBS, DATA_DIR
from .round11 import POS

KR = KRYPTOS_ALPHABET
PL = [CRIBS[i] for i in POS]
FORMS = ("vig", "beau", "var")            # k = C - P, C + P, P - C
ROW_STARTS = (0, 4, 35, 66)               # carved rows of K4 (0-indexed first letters)
GAP_PAIR, ROW_PAIR = 12, 15               # neighbour pairs 33->63 (between the blocks) and 65->66 (row break)
KEEP_ALL, KEEP_RUN = 3, 11                # near misses kept: <= 3 descents in 23 pairs, run >= 11
_IZ = {c: i for i, c in enumerate(AZ)}
_IK = {c: i for i, c in enumerate(KR)}
_ID = bytes(range(256))
_REV = bytes(25 - i for i in range(26)) + bytes(230)


def _table(label, order):
    """value = place in `order` of the key letter label[k]."""
    io = {c: i for i, c in enumerate(order)}
    return bytes(io[label[k]] for k in range(26)) + bytes(230)


_AZKR, _KRAZ = _table(AZ, KR), _table(KR, AZ)


def layouts(m):
    im = {c: i for i, c in enumerate(m)}
    if m == AZ:
        return (("AZ/AZ", _IZ, _IZ), ("AZ/KR", _IZ, _IK), ("KR/AZ", _IK, _IZ), ("KR/KR", _IK, _IK))
    return (("M/M", im, im), ("M/AZ", im, _IZ), ("AZ/M", _IZ, im), ("M/KR", im, _IK), ("KR/M", _IK, im))


def maps(m):
    """[(name, table)]: how a key value k becomes a rank that should only go up."""
    out = [("own order", _ID), ("AZ letter in KR order", _AZKR), ("KR letter in AZ order", _KRAZ)]
    if m != AZ and m != KR:
        out += [("AZ letter in M order", _table(AZ, m)), ("M letter in AZ order", _table(m, AZ)),
                ("KR letter in M order", _table(KR, m)), ("M letter in KR order", _table(m, KR))]
    return out


def key_values(ia, ib, form, pl, cl):
    if form == "vig":
        return bytes((ib[c] - ia[p]) % 26 for p, c in zip(pl, cl))
    if form == "beau":
        return bytes((ib[c] + ia[p]) % 26 for p, c in zip(pl, cl))
    return bytes((ia[p] - ib[c]) % 26 for p, c in zip(pl, cl))


def measure(v):
    """v: 24 ranks. ((descents all, in blocks, in rows, longest block run) going up, same going down)."""
    out = []
    for f in (bytes(map(gt, v, v[1:])), bytes(map(lt, v, v[1:]))):
        n = f.count(1)
        nb = n - f[GAP_PAIR]
        run = 1 + max(map(len, f[:GAP_PAIR].split(b"\x01") + f[GAP_PAIR + 1:].split(b"\x01")))
        out.append((n, nb, nb - f[ROW_PAIR], run))
    return out


# ------------------------------------------------------------------ the scan (pool workers)

_S = {}


def init(texts):
    _S["cl"] = [[ct[i] for i in POS] for _, ct in texts]


def work(chunk):
    """Per text: [hist all (24), hist blocks (23), hist rows (22), hist run (14)], kept near misses."""
    cls = _S["cl"]
    hists = [[[0] * 24, [0] * 23, [0] * 22, [0] * 14] for _ in cls]
    keeps = [[] for _ in cls]
    for name, m in chunk:
        lays, mps = layouts(m), maps(m)
        for lay, ia, ib in lays:
            a = [ia[p] for p in PL]
            for ti, cl in enumerate(cls):
                b = [ib[c] for c in cl]
                ha, hb, hr, hl = hists[ti]
                for form in FORMS:
                    if form == "vig":
                        k = bytes([(y - x) % 26 for x, y in zip(a, b)])
                    elif form == "beau":
                        k = bytes([(y + x) % 26 for x, y in zip(a, b)])
                    else:
                        k = bytes([(x - y) % 26 for x, y in zip(a, b)])
                    for mn, tb in mps:
                        v = k.translate(tb)
                        for di, f in enumerate((bytes(map(gt, v, v[1:])), bytes(map(lt, v, v[1:])))):
                            n = f.count(1)
                            nb = n - f[12]
                            nr = nb - f[15]
                            run = 1 + max(map(len, f[:12].split(b"\x01") + f[13:].split(b"\x01")))
                            ha[n] += 1
                            hb[nb] += 1
                            hr[nr] += 1
                            hl[run] += 1
                            if n <= KEEP_ALL or nb == 0 or nr == 0 or run >= KEEP_RUN:
                                keeps[ti].append((n, nb, nr, run, name, m, lay, form, mn, "up" if di == 0 else "down"))
    return hists, keeps


# ------------------------------------------------------------------ enciphering (planted texts)

def stretched_key(n, start="A", each=4):
    """AAAABBBBCCCC... as letters (wraps past Z)."""
    s = _IZ[start]
    return "".join(AZ[(s + i // each) % 26] for i in range(n))


def sorted_text_key(text, n=97):
    return "".join(sorted(text[:n]))


def rank_table(m, mn, direction):
    tb = dict(maps(m))[mn][:26]
    return tb if direction == "up" else bytes(25 - x for x in tb)


def encipher(pt, m, lay, form, mn, direction, ranks):
    """ranks: the key as ranks 0..25 (0 = first letter of the order), one per letter."""
    _, ia, ib = next(x for x in layouts(m) if x[0] == lay)
    tb = rank_table(m, mn, direction)
    inv = {r: k for k, r in enumerate(tb)}
    cta = {i: c for c, i in ib.items()}
    out = []
    for p, r in zip(pt, ranks):
        k, x = inv[r % 26], ia[p]
        y = (k + x) % 26 if form == "vig" else (k - x) % 26 if form == "beau" else (x - k) % 26
        out.append(cta[y])
    return "".join(out)


def decipher_table(ct, m, lay, form, mn, direction):
    """pt[i][rank] = the plaintext letter at place i if the key rank there is `rank`."""
    _, ia, ib = next(x for x in layouts(m) if x[0] == lay)
    tb = rank_table(m, mn, direction)
    inv = {r: k for k, r in enumerate(tb)}
    pta = {i: c for c, i in ia.items()}
    out = []
    for c in ct:
        y = ib[c]
        row = []
        for r in range(26):
            k = inv[r]
            row.append(pta[(y - k) % 26 if form == "vig" else (k - y) % 26 if form == "beau" else (y + k) % 26])
        out.append(row)
    return out


# ------------------------------------------------------------------ reading a setting that passes

_BIG = None


def big():
    global _BIG
    if _BIG is None:
        from .score import Quadgrams
        _BIG = Quadgrams(DATA_DIR / "english" / "quadgrams_big.txt")
    return _BIG


def _viterbi(tab, lo, hi, logp, floor):
    """Best text with unrolled key u[i] in lo[i]..hi[i], u non-decreasing. Returns (score, u list)."""
    n = len(tab)
    for i in range(1, n):
        lo[i] = max(lo[i], lo[i - 1])
    for i in range(n - 2, -1, -1):
        hi[i] = min(hi[i], hi[i + 1])
    if any(lo[i] > hi[i] for i in range(n)):
        return None
    # state (u[i-2], u[i-1], u[i]) -> (score, back pointer)
    states = {}
    for u0 in range(lo[0], hi[0] + 1):
        for u1 in range(max(u0, lo[1]), hi[1] + 1):
            for u2 in range(max(u1, lo[2]), hi[2] + 1):
                states[(u0, u1, u2)] = 0.0
    back = []
    get = logp.get
    for i in range(3, n):
        row = tab[i]
        new, bk = {}, {}
        l, h = lo[i], hi[i]
        for (u0, u1, u2), s in states.items():
            tri = tab[i - 3][u0 % 26] + tab[i - 2][u1 % 26] + tab[i - 1][u2 % 26]
            for u3 in range(max(u2, l), h + 1):
                t = s + get(tri + row[u3 % 26], floor)
                key = (u1, u2, u3)
                if t > new.get(key, -1e18):
                    new[key] = t
                    bk[key] = u0
        states = new
        back.append(bk)
        if not states:
            return None
    key = max(states, key=states.get)
    score = states[key]
    us = list(key)
    for bk in reversed(back):
        u0 = bk[tuple(us[:3])]
        us.insert(0, u0)
    return score, us


def read(ct, m, lay, form, mn, direction, mode="one wrap", cribs=CRIBS):
    """Best English reading of a setting whose clue key values pass.

    mode "no wrap": key rank non-decreasing over all 97 letters.
    mode "one wrap": at most one wrap past the last letter of the order, anywhere.
    mode "rows": the key starts again (anywhere) at each carved row, never goes back inside a row.
    Returns (score per quadgram on the big model, text, key ranks) or None if no key fits.
    """
    q = big()
    tab = decipher_table(ct, m, lay, form, mn, direction)
    n = len(ct)
    known = {i: tab[i].index(p) for i, p in cribs.items()}
    pos = sorted(known)
    best = None
    if mode == "rows":
        row = [sum(1 for s in ROW_STARTS if s <= i) - 1 for i in range(n)]
        lo = [26 * row[i] + known.get(i, 0) for i in range(n)]
        hi = [26 * row[i] + known.get(i, 25) for i in range(n)]
        scen = [(lo, hi)]
    else:
        scen = []
        desc = [j for j in range(1, len(pos)) if known[pos[j]] < known[pos[j - 1]]]
        if len(desc) == 0:
            offs = [[0] * len(pos)]
            if mode == "one wrap":
                offs.append([26] * len(pos))                                        # wrap before the first clue
                offs.append([0 if p < 60 else 26 for p in pos])                     # wrap between the clues
            top = 25 if mode == "no wrap" else 51
        elif len(desc) == 1 and mode == "one wrap":
            offs = [[0 if j < desc[0] else 26 for j in range(len(pos))]]
            top = 51
        else:
            return None
        for off in offs:
            lo, hi = [0] * n, [top] * n
            for j, p in enumerate(pos):
                lo[p] = hi[p] = known[p] + off[j]
            scen.append((lo, hi))
    for lo, hi in scen:
        r = _viterbi(tab, lo, hi, q.logp, q.floor)
        if r and (best is None or r[0] > best[0]):
            best = r
    if best is None:
        return None
    score, us = best
    text = "".join(tab[i][u % 26] for i, u in enumerate(us))
    return score / (n - 3), text, [u % 26 for u in us]


# ------------------------------------------------------------------ hidden alphabet: is ANY alphabet monotone?

HIDDEN_LAYOUTS = ("same", "ptX/AZ", "ptX/KR", "ctX/AZ", "ctX/KR")


FULL = (1 << 26) - 1
ORDER = "chain"


def _rot(mask, t):
    t %= 26
    return ((mask << t) | (mask >> (26 - t))) & FULL if t else mask


def _refl(mask):
    """bit i -> bit (-i mod 26)."""
    out = mask & 1
    for i in range(1, 26):
        if mask >> i & 1:
            out |= 1 << (26 - i)
    return out


_IV = {}


def _interval(lo, hi):
    """(mask of lo..hi, its reflection)."""
    r = _IV.get((lo, hi))
    if r is None:
        m = ((1 << (hi - lo + 1)) - 1) << lo
        r = _IV[(lo, hi)] = (m, _refl(m))
    return r


def _bits(mask):
    while mask:
        low = mask & -mask
        yield low.bit_length() - 1
        mask ^= low


class _Cap(Exception):
    pass


def hidden_cp(pl, cl, layout, form, direction, breaks, cap=20000):
    """Constraint search: is there a hidden alphabet with rank v[j] <= v[j+1] for every neighbour
    pair j -> j+1 that is not in `breaks`? rank v = k going up, 25 - k going down;
    k = place(C) - place(P) (vig), place(C) + place(P) (beau), place(P) - place(C) (var).
    Returns (True, {letter: place}) / (False, None) / (None, None) when the node cap is hit."""
    n = len(pl)
    hp = layout == "same" or layout.startswith("ptX")
    hc = layout == "same" or layout.startswith("ctX")
    fx = {"AZ": _IZ, "KR": _IK}.get(layout[-2:])
    sa, sb = {"vig": (-1, 1), "beau": (1, 1), "var": (1, -1)}[form]
    c0 = 0
    if direction == "down":
        sa, sb, c0 = -sa, -sb, 25
    hidden = sorted(set((pl if hp else []) + (cl if hc else [])))
    hid = {c: i for i, c in enumerate(hidden)}
    dom0 = [FULL] * len(hidden)
    pa = [hid[p] if hp else -1 - fx[p] for p in pl]       # variable index, or -1 - fixed place
    pb = [hid[c] if hc else -1 - fx[c] for c in cl]
    chain = [j not in breaks for j in range(n - 1)]         # chain[j]: v[j] <= v[j+1]
    if layout == "same" and hidden:
        # sliding the whole alphabet by c changes no key value (vig, var) or adds 2c (beau: c = 13 changes nothing)
        dom0[0] = 1 if form != "beau" else (1 << 13) - 1
    nodes = [0]
    order = []                                              # hidden letters in the order the chain meets them
    for j in range(n):
        for t in (pa[j], pb[j]):
            if t >= 0 and t not in order:
                order.append(t)

    def propagate(dom, lo, hi):
        changed = True
        while changed:
            changed = False
            for j in range(1, n):
                if chain[j - 1] and lo[j] < lo[j - 1]:
                    lo[j] = lo[j - 1]
            for j in range(n - 2, -1, -1):
                if chain[j] and hi[j] > hi[j + 1]:
                    hi[j] = hi[j + 1]
            for j in range(n):
                if lo[j] > hi[j]:
                    return False
                im, irf = _interval(lo[j], hi[j])
                a, b = pa[j], pb[j]
                da = dom[a] if a >= 0 else 1 << (-1 - a)
                db = dom[b] if b >= 0 else 1 << (-1 - b)
                na = nb = nv = 0
                if a == b and a >= 0:
                    for av in _bits(da):
                        v = ((sa + sb) * av + c0) % 26
                        if im >> v & 1:
                            na |= 1 << av
                            nv |= 1 << v
                    nb = na
                else:
                    same_alpha = a >= 0 and b >= 0
                    for av in _bits(da):
                        t = c0 + sa * av
                        # v = t + sb * b  ->  b = sb * (v - t)
                        bm = (_rot(im, -t) if sb == 1 else _rot(irf, t)) & db
                        if same_alpha:
                            bm &= ~(1 << av)
                        if bm:
                            na |= 1 << av
                            nb |= bm
                            nv |= _rot(bm, t) if sb == 1 else _rot(_refl(bm), t)
                if not na or not nb:
                    return False
                nv &= im
                if not nv:
                    return False
                l2, h2 = (nv & -nv).bit_length() - 1, nv.bit_length() - 1
                if l2 != lo[j] or h2 != hi[j]:
                    lo[j], hi[j] = l2, h2
                    changed = True
                if a >= 0 and na != dom[a]:
                    dom[a] = na
                    changed = True
                if b >= 0 and b != a and nb != dom[b]:
                    dom[b] = nb
                    changed = True
            # all different: a letter with one place takes it from the others
            single = 0
            for i, d in enumerate(dom):
                if d & (d - 1) == 0:
                    if single & d:
                        return False
                    single |= d
            for i, d in enumerate(dom):
                if d & (d - 1) and d & single:
                    d &= ~single
                    if not d:
                        return False
                    dom[i] = d
                    changed = True
        return True

    def search(dom, lo, hi):
        nodes[0] += 1
        if nodes[0] > cap:
            raise _Cap
        if not propagate(dom, lo, hi):
            return None
        bi = -1
        if ORDER == "d":
            for j in range(n):
                if lo[j] < hi[j]:
                    for v in range(lo[j], hi[j] + 1):
                        l2, h2 = list(lo), list(hi)
                        l2[j] = h2[j] = v
                        r = search(list(dom), l2, h2)
                        if r is not None:
                            return r
                    return None
        if ORDER != "dom":
            for i in order:
                if dom[i] & (dom[i] - 1):
                    bi = i
                    break
        else:
            best = 99
            for i in order:
                c = bin(dom[i]).count("1")
                if 1 < c < best:
                    best, bi = c, i
        if bi < 0:
            return dom
        for v in _bits(dom[bi]):
            d2 = list(dom)
            d2[bi] = 1 << v
            r = search(d2, list(lo), list(hi))
            if r is not None:
                return r
        return None

    try:
        r = search(dom0, [0] * n, [25] * n)
    except _Cap:
        return None, None
    if r is None:
        return False, None
    return True, {c: r[i].bit_length() - 1 for c, i in hid.items()}


def scope_breaks(scope):
    return {"all": set(), "blocks": {GAP_PAIR}, "rows": {GAP_PAIR, ROW_PAIR}}[scope]


def hidden_decide(cl, layout, form, direction, wraps, scope, cap=20000):
    """wraps 0 or 1: with one wrap, try every place for it. (True/False/None, solution, wrap pair)."""
    base = scope_breaks(scope)
    tries = [None] if wraps == 0 else [j for j in range(len(cl) - 1) if j not in base]
    unknown = False
    for e in tries:
        ok, sol = hidden_cp(PL, cl, layout, form, direction, base | ({e} if e is not None else set()), cap)
        if ok:
            return True, sol, e
        unknown |= ok is None
    return (None if unknown else False), None, None


def hidden_cases(scopes=("all", "blocks", "rows")):
    """Every hidden-alphabet case: (layout, form, direction, wraps, scope)."""
    return [(lay, form, d, w, sc) for lay in HIDDEN_LAYOUTS for form in ("vig", "beau") for d in ("up", "down")
            for w in (0, 1) for sc in scopes]


def hidden_jobs(label, cl, cap):
    """One job per case and per place of the wrap."""
    out = []
    for lay, form, d, w, sc in hidden_cases():
        base = scope_breaks(sc)
        for e in ([None] if w == 0 else [j for j in range(len(cl) - 1) if j not in base]):
            out.append((label, cl, lay, form, d, w, sc, e, cap))
    return out


def hidden_job(args):
    label, cl, layout, form, direction, wraps, scope, e, cap = args
    ok, sol = hidden_cp(PL, cl, layout, form, direction, scope_breaks(scope) | ({e} if e is not None else set()), cap)
    if ok:
        assert hidden_check(sol, cl, layout, form, direction, wraps, scope)
    return label, (layout, form, direction, wraps, scope), ok, sol


def hidden_check(sol, cl, layout, form, direction, wraps, scope):
    """Independent check of a solution: distinct places and the descents it really has."""
    fixed = {"AZ": _IZ, "KR": _IK}
    fx = fixed.get(layout[-2:])
    xa = sol if (layout == "same" or layout.startswith("ptX")) else fx
    xb = sol if (layout == "same" or layout.startswith("ctX")) else fx
    if len(set(sol.values())) != len(sol):
        return False
    v = key_values(xa, xb, form, PL, cl)
    if direction == "down":
        v = bytes(25 - t for t in v)
    (n, nb, nr, _), _ = measure(v)
    return {"all": n, "blocks": nb, "rows": nr}[scope] <= wraps


def complete_alphabet(sol):
    """A full 26-letter alphabet from the places the search fixed (free letters fill the holes in A-Z order)."""
    out = [None] * 26
    for c, i in sol.items():
        out[i] = c
    rest = iter(c for c in AZ if c not in sol)
    return "".join(c if c else next(rest) for c in out)
