"""Idea 165 helpers: the message written as a pyramid (lines of growing length), key by upright column.

A layout gives every one of the 97 letters a line number and a "column class". Key rules:
  (a) key = K[class]                 one free key letter per upright column (or per slanted line)
  (b) key = K[class] + A[line]       the same plus a free letter per line
The clue letters turn into exact conditions on a key stream (the key values a tableau forces at the 24 clue
letters): (a) pairs of clue letters that must have equal key, (b) signed sums of key values that must be 0
mod 26 (one per independent closed loop in the lines-and-columns graph).
"""
from collections import defaultdict

from . import CRIBS

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KR = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
POS = sorted(CRIBS)
N = 97
STEPS = (1, 2, 4, 6)
FIRSTS = tuple(range(1, 9))
CLASSES = ("centre", "centre-floor", "centre-ceil", "left", "right", "left-slant", "right-slant")
MIN_CHECKS = 8


def line_lengths(step, first, cells):
    out, tot, ln = [], 0, first
    while tot < cells:
        out.append(ln)
        tot += ln
        ln += step
    return out


def cells_of(step, first, apex_up=True, fill="start", qmark=False):
    """[(line, j, line length)] for the 97 letters. fill 'start': text begins in the first cell and the last
    line is short; 'end': the empty cells come first so the last line is full. qmark: the '?' before K4
    takes the cell before the first letter."""
    n = N + (1 if qmark else 0)
    lens = line_lengths(step, first, n)
    if not apex_up:
        lens = lens[::-1]
    grid = [(r, j, ln) for r, ln in enumerate(lens) for j in range(ln)]
    pad = len(grid) - n if fill == "end" else 0
    off = pad + (1 if qmark else 0)
    return grid[off:off + N]


def class_of(kind, r, j, ln):
    if kind == "centre":
        return 2 * j - ln + 1          # exact centring (half cells when lengths differ in parity)
    if kind == "centre-floor":
        return j - ln // 2
    if kind == "centre-ceil":
        return j - (ln + 1) // 2
    if kind == "left":
        return j                        # left-aligned column = line parallel to the left side of a centred pyramid
    if kind == "right":
        return ln - 1 - j               # right-aligned column = line parallel to the right side
    if kind == "left-slant":
        return j + r                    # the other diagonal of a left-aligned triangle
    if kind == "right-slant":
        return ln - 1 - j + r
    raise ValueError(kind)


def _canon(seq):
    m = {}
    return tuple(m.setdefault(x, len(m)) for x in seq)


class Layout:
    def __init__(self, step, first, apex_up, fill, qmark, kind):
        self.spec = (step, first, "apex up" if apex_up else "apex down", fill, "?" if qmark else "no ?", kind)
        cells = cells_of(step, first, apex_up, fill, qmark)
        self.line = [c[0] for c in cells]
        self.col = [class_of(kind, *c) for c in cells]
        self.sig = (_canon(self.line), _canon(self.col))
        self.cl = [self.line[i] for i in POS]
        self.cc = [self.col[i] for i in POS]

    def name(self):
        return "step %d first %d %s fill-%s %s key-by-%s" % self.spec

    # ---- rule (a)
    def groups(self):
        g = defaultdict(list)
        for t, c in enumerate(self.cc):
            g[c].append(t)
        return [v for v in g.values()]

    def checks_a(self):
        return 24 - len(set(self.cc))

    def pairs_a(self):
        return [(v[0], x) for v in self.groups() for x in v[1:]]

    # ---- rule (b)
    def conds_b(self):
        """Independent loop conditions: lists of (clue index, +-1) whose signed key sum must be 0 mod 26."""
        adj = defaultdict(list)
        for t in range(24):
            u, v = ("L", self.cl[t]), ("C", self.cc[t])
            adj[u].append((v, t))
            adj[v].append((u, t))
        pot, used, conds = {}, set(), []
        for root in sorted(adj):
            if root in pot:
                continue
            pot[root] = {}
            stack = [root]
            while stack:
                u = stack.pop()
                for v, t in adj[u]:
                    if t in used:
                        continue
                    used.add(t)
                    if v not in pot:           # k_t = pot[u] + pot[v]
                        p = {t: 1}
                        for i, c in pot[u].items():
                            p[i] = p.get(i, 0) - c
                        pot[v] = {i: c for i, c in p.items() if c}
                        stack.append(v)
                    else:
                        p = {t: 1}
                        for w in (u, v):
                            for i, c in pot[w].items():
                                p[i] = p.get(i, 0) - c
                        cond = tuple(sorted((i, c) for i, c in p.items() if c))
                        if cond[0][1] < 0:
                            cond = tuple((i, -c) for i, c in cond)
                        conds.append(cond)
        return conds

    def checks_b(self):
        return len(self.conds_b())


def all_layouts():
    """Distinct layouts (same lines and same classes for all 97 letters = one layout)."""
    seen, out = set(), []
    for step in STEPS:
        for first in FIRSTS:
            for apex_up in (True, False):
                for fill in ("start", "end"):
                    for qmark in (False, True):
                        for kind in CLASSES:
                            lay = Layout(step, first, apex_up, fill, qmark, kind)
                            if lay.sig not in seen:
                                seen.add(lay.sig)
                                out.append(lay)
    return out


# ---------------------------------------------------------------- test with no alphabet

def no_alphabet(lay, ct, rule_groups=None):
    """Rule (a) for ANY tableau: two clue letters in one class have the same plain letter exactly when they
    have the same cipher letter. Returns (clashes, agreeing pairs, pairs compared)."""
    clash = agree = pairs = 0
    for g in (rule_groups or lay.groups()):
        for x in range(len(g)):
            for y in range(x + 1, len(g)):
                i, j = POS[g[x]], POS[g[y]]
                pe, ce = CRIBS[i] == CRIBS[j], ct[i] == ct[j]
                pairs += 1
                if pe != ce:
                    clash += 1
                elif pe:
                    agree += 1
    return clash, agree, pairs


def line_groups(lay):
    g = defaultdict(list)
    for t, c in enumerate(lay.cl):
        g[c].append(t)
    return list(g.values())


# ---------------------------------------------------------------- exact test on key streams

class Index:
    """All layouts with 8+ checks, indexed by their first condition, for a fast test of one key stream."""

    def __init__(self, layouts, min_checks=MIN_CHECKS):
        self.layouts = layouts
        self.a = defaultdict(list)          # (i, j) -> [(layout id, other pairs)]
        self.b = defaultdict(list)          # cond -> [(layout id, other conds)]
        self.na = self.nb = 0
        for n, lay in enumerate(layouts):
            if lay.checks_a() >= min_checks:
                p = lay.pairs_a()
                self.a[p[0]].append((n, p[1:]))
                self.na += 1
            c = lay.conds_b()
            if len(c) >= min_checks:
                c.sort(key=len)
                self.b[c[0]].append((n, c[1:]))
                self.nb += 1
        self.a_items = list(self.a.items())
        self.b_items = list(self.b.items())

    def test(self, k):
        """Returns (passes, held): passes = [(rule, layout id, checks)], held = {(rule, conditions held): count}
        for the settings whose first condition held."""
        out, held = [], {}
        for (i, j), lst in self.a_items:
            if k[i] == k[j]:
                for n, rest in lst:
                    h = 1 + sum(k[x] == k[y] for x, y in rest)
                    if h == len(rest) + 1:
                        out.append(("a", n, h))
                    else:
                        held["a", h] = held.get(("a", h), 0) + 1
        for cond, lst in self.b_items:
            s = 0
            for i, c in cond:
                s += c * k[i]
            if s % 26 == 0:
                for n, rest in lst:
                    h = 1 + sum(sum(c * k[i] for i, c in cd) % 26 == 0 for cd in rest)
                    if h == len(rest) + 1:
                        out.append(("b", n, h))
                    else:
                        held["b", h] = held.get(("b", h), 0) + 1
        return out, held


# ---------------------------------------------------------------- tableau, encrypt, decrypt

def tableau(layname, m):
    a, b = layname.split("/")
    pick = {"M": m, "AZ": AZ, "KR": KR}
    return pick[a], pick[b]


def encrypt(pt, lay, K, A, pa, ca, form="vig"):
    ia = {c: i for i, c in enumerate(pa)}
    out = []
    for i, ch in enumerate(pt):
        k = K[lay.col[i]] + (A[lay.line[i]] if A else 0)
        out.append(ca[(ia[ch] + k) % 26] if form == "vig" else ca[(k - ia[ch]) % 26])
    return "".join(out)


def decrypt(ct, lay, K, A, pa, ca, form="vig"):
    ib = {c: i for i, c in enumerate(ca)}
    out = []
    for i, ch in enumerate(ct):
        k = K.get(lay.col[i])
        a = A.get(lay.line[i], None) if A is not None else 0
        if k is None or a is None:
            out.append("?")
            continue
        k += a
        out.append(pa[(ib[ch] - k) % 26] if form == "vig" else pa[(k - ib[ch]) % 26])
    return "".join(out)


def forced_key(ct, lay, pa, ca, form):
    """Rule (a): the key letters the clue letters force, {class: value}; None if they disagree."""
    ia = {c: i for i, c in enumerate(pa)}
    ib = {c: i for i, c in enumerate(ca)}
    K = {}
    for i in POS:
        k = (ib[ct[i]] - ia[CRIBS[i]]) % 26 if form == "vig" else (ib[ct[i]] + ia[CRIBS[i]]) % 26
        if K.setdefault(lay.col[i], k) != k:
            return None
    return K


def complete(ct, lay, rule, pa, ca, form, score, rng, restarts=4, sweeps=8):
    """Fill the key letters the clues leave open by climbing on the English score. The clue letters always
    hold: the key letters they force are fixed (rule a), or move only as whole linked groups (rule b: add t
    to the line letters of a group and take t from its column letters). Returns (score, text, K, A)."""
    cols, lines = sorted(set(lay.col)), sorted(set(lay.line))
    ia = {c: i for i, c in enumerate(pa)}
    ib = [ca.index(ch) for ch in ct]
    kv = {i: ((ib[i] - ia[CRIBS[i]]) if form == "vig" else (ib[i] + ia[CRIBS[i]])) % 26 for i in POS}
    K0, A0, units = {}, {}, []
    if rule == "a":
        for i in POS:
            K0[lay.col[i]] = kv[i]
        A0 = {r: 0 for r in lines}
    else:
        adj = defaultdict(list)
        for i in POS:
            adj["L", lay.line[i]].append((("C", lay.col[i]), i))
            adj["C", lay.col[i]].append((("L", lay.line[i]), i))
        val = {}
        for root in sorted(adj):
            if root in val:
                continue
            val[root] = 0
            stack, comp = [root], [root]
            while stack:
                u = stack.pop()
                for v, i in adj[u]:
                    if v not in val:
                        val[v] = (kv[i] - val[u]) % 26
                        stack.append(v)
                        comp.append(v)
            units.append(([x for t, x in comp if t == "L"], [x for t, x in comp if t == "C"]))
        for (t, x), v in val.items():
            (A0 if t == "L" else K0)[x] = v
        units += [([r], []) for r in lines if r not in A0]
    units += [([], [c]) for c in cols if c not in K0]

    def text(K, A):
        if form == "vig":
            return "".join(pa[(ib[i] - K[lay.col[i]] - A[lay.line[i]]) % 26] for i in range(N))
        return "".join(pa[(K[lay.col[i]] + A[lay.line[i]] - ib[i]) % 26] for i in range(N))

    best = None
    for _ in range(restarts):
        K = {c: K0.get(c, 0) for c in cols}
        A = {r: A0.get(r, 0) for r in lines}

        def shift(u, t):
            for r in u[0]:
                A[r] = (A[r] + t) % 26
            for c in u[1]:
                K[c] = (K[c] - t) % 26

        for u in units:
            shift(u, rng.randrange(26))
        t = text(K, A)
        cur = score(t)
        for _ in range(sweeps):
            moved = False
            for u in units:
                keep = 0
                for d in range(1, 26):
                    shift(u, 1)
                    tt = text(K, A)
                    s = score(tt)
                    if s > cur + 1e-12:
                        cur, t, keep, moved = s, tt, d, True
                shift(u, 1 + keep)
            if not moved:
                break
        if best is None or cur > best[0]:
            best = (cur, t, dict(K), dict(A))
    return best


def key_pattern(lay, K, alphabet, line=None):
    """The key letters along the widest line (the base), '.' where the clues say nothing."""
    cols = sorted(set(lay.col)) if line is None else [c for i, c in enumerate(lay.col) if lay.line[i] == line]
    return "".join(alphabet[K[c] % 26] if c in K else "." for c in cols)
