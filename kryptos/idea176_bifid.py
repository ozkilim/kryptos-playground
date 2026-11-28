"""Helpers for idea 176: periodic bifid on a 26-30 cell rectangle with a free (hidden) grid.

The cipher. One hidden grid of R x C cells holds the symbols (26 letters, optionally '?' as a 27th; spare
cells stay empty). The text is cut into blocks: a first block of `o` symbols (if o > 0), then blocks of L,
the last one short. Inside a block of m plain symbols the row digits are written first and the column digits
after:

    seq = r_0 r_1 ... r_(m-1) c_0 c_1 ... c_(m-1)

and cipher symbol k of the block is the grid cell (row seq[2k], column seq[2k+1]). So a cipher symbol may take
both digits from rows (first half of a block), both from columns (second half), or one of each. Row and
column digits live in one shared value space: a column digit used as a row must be smaller than R, and the
other way round. (Writing the column digits first is the same cipher on the transposed grid, and every shape
is tested with its transpose.)

With the grid free, every known plain letter gives two statements "the row/column of cipher symbol X equals
the row/column of plain letter Y", and every cipher symbol whose digit comes from the other axis must lie
below min(R, C) on that axis, whether its feeder is known or not. `feasible` decides exactly whether ANY grid
of the shape satisfies all of them: union-find, pigeonhole tests, then backtracking over the classes with no
two symbols in one cell and no row or column over its capacity (the placing solver of ideas 139 / 162,
one value space).
"""
import random

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
SYM = AZ + "?"
IDX = {ch: i for i, ch in enumerate(SYM)}
GRIDS = ((2, 13), (13, 2), (3, 9), (9, 3), (4, 7), (7, 4), (5, 6), (6, 5))


def gname(g):
    return "%dx%d" % g


def blocks(n, L, o):
    """[(start, length)] : a first block of o symbols (if o > 0), then blocks of L, the last one short."""
    out = []
    s = 0
    if o:
        out.append((0, min(o, n)))
        s = min(o, n)
    while s < n:
        out.append((s, min(L, n - s)))
        s += L
    return out


def feeders(n, L, o):
    """For every cipher position: ((plain position, axis), (plain position, axis)) feeding its row and column."""
    out = [None] * n
    for s, m in blocks(n, L, o):
        seq = [(s + t, 0) for t in range(m)] + [(s + t, 1) for t in range(m)]
        for k in range(m):
            out[s + k] = (seq[2 * k], seq[2 * k + 1])
    return out


def conditions(ct, cribs, L, o):
    """(equalities, limits, full cells).

    equalities: [((cipher symbol, axis), (plain letter, axis))] for every digit whose feeder is a clue letter.
    limits: {(cipher symbol, axis)} for every cipher digit that comes from the other axis (value < min(R, C)).
    full cells: number of cipher symbols with BOTH feeders known."""
    eq, lim, full = [], set(), 0
    fd = feeders(len(ct), L, o)
    for j, c in enumerate(ct):
        known = 0
        for ax in (0, 1):
            i, pax = fd[j][ax]
            if pax != ax:
                lim.add((c, ax))
            if i in cribs:
                eq.append(((c, ax), (cribs[i], pax)))
                known += 1
        full += known == 2
    return eq, lim, full


class _Limit(Exception):
    pass


def feasible(eq, lim, grid, symbols=AZ, limit=200000):
    """Exact decision: (True, {symbol: (row, col)}) / (False, reason) / (None, None) when the budget runs out.

    reason is "clash" (two symbols forced into one cell), "count" (pigeonhole) or "search"."""
    R, C = grid
    size = (R, C)
    low = min(R, C)
    par = {}

    def find(x):
        root = x
        while par.setdefault(root, root) != root:
            root = par[root]
        while par[x] != root:
            par[x], x = root, par[x]
        return root

    for x, y in eq:
        rx, ry = find(x), find(y)
        if rx != ry:
            par[rx] = ry
    for x in lim:
        find(x)
    letters = sorted({x[0] for x in par})
    cls, dom = {}, []
    lr, lc = [], []
    for ch in letters:
        for ax, store in ((0, lr), (1, lc)):
            r = find((ch, ax))
            if r not in cls:
                cls[r] = len(cls)
                dom.append(max(R, C))
            store.append(cls[r])
    for x in par:
        k = cls[find(x)]
        d = low if x in lim else size[x[1]]
        if d < dom[k]:
            dom[k] = d
    ncls, nl = len(cls), len(letters)
    # quick tests
    seen = set()
    nrow, ncol = [0] * ncls, [0] * ncls
    for n in range(nl):
        key = (lr[n], lc[n])
        if key in seen:
            return False, "clash"
        seen.add(key)
        nrow[lr[n]] += 1
        ncol[lc[n]] += 1
    if max(nrow) > C or max(ncol) > R:
        return False, "count"
    # pigeonhole: symbols confined to the first `low` rows and / or columns
    a = sum(1 for n in range(nl) if dom[lr[n]] <= low)
    b = sum(1 for n in range(nl) if dom[lc[n]] <= low)
    ab = sum(1 for n in range(nl) if dom[lr[n]] <= low and dom[lc[n]] <= low)
    if ab > low * low or a > low * C or b > R * low:
        return False, "count"
    touch = [[] for _ in range(ncls)]
    for n in range(nl):
        touch[lr[n]].append(n)
        if lc[n] != lr[n]:
            touch[lc[n]].append(n)
    order, chosen, score = [], [False] * ncls, [0] * ncls
    while len(order) < ncls:
        k = max((x for x in range(ncls) if not chosen[x]), key=lambda x: (score[x], len(touch[x]), -dom[x]))
        chosen[k] = True
        order.append(k)
        for n in touch[k]:
            score[lr[n]] += 1
            score[lc[n]] += 1
    val = [-1] * ncls
    occ = set()
    rowcnt, colcnt = [0] * max(R, C), [0] * max(R, C)
    used = [0, 0]                      # values handed out so far: [below low, from low up]
    budget = [limit]

    def undo(done):
        for kind, x in reversed(done):
            if kind == 0:
                rowcnt[x] -= 1
            elif kind == 1:
                colcnt[x] -= 1
            else:
                occ.discard(x)

    def assign(k, v):
        val[k] = v
        done = []
        for n in touch[k]:
            rk, ck = lr[n], lc[n]
            if rk == k:
                rowcnt[v] += 1
                done.append((0, v))
                if rowcnt[v] > C:
                    undo(done)
                    val[k] = -1
                    return None
            if ck == k:
                colcnt[v] += 1
                done.append((1, v))
                if colcnt[v] > R:
                    undo(done)
                    val[k] = -1
                    return None
            if val[rk] >= 0 and val[ck] >= 0:
                cell = (val[rk], val[ck])
                if cell in occ:
                    undo(done)
                    val[k] = -1
                    return None
                occ.add(cell)
                done.append((2, cell))
        return done

    def candidates(k):
        # digit names can be permuted (below low: rows and columns together; from low up: the long axis),
        # so new values are handed out in first-use order
        out = [(v, None) for v in range(min(dom[k], used[0], low))]
        if used[0] < min(dom[k], low):
            out.append((used[0], 0))
        if dom[k] > low:
            out += [(v, None) for v in range(low, low + used[1])]
            if low + used[1] < dom[k]:
                out.append((low + used[1], 1))
        return out

    def dfs(d):
        if d == ncls:
            return True
        budget[0] -= 1
        if budget[0] < 0:
            raise _Limit
        k = order[d]
        for v, tok in candidates(k):
            done = assign(k, v)
            if done is None:
                continue
            if tok is not None:
                used[tok] += 1
            if dfs(d + 1):
                return True
            if tok is not None:
                used[tok] -= 1
            undo(done)
            val[k] = -1
        return False

    try:
        ok = dfs(0)
    except _Limit:
        return None, None
    if not ok:
        return False, "search"
    place = {ch: (val[lr[n]], val[lc[n]]) for n, ch in enumerate(letters)}
    # independent check of the answer
    assert len(set(place.values())) == len(place)
    for ch, (r, c) in place.items():
        assert r < R and c < C
    for (x, ax), (y, ay) in eq:
        assert place[x][ax] == place[y][ay]
    for x, ax in lim:
        assert place[x][ax] < low
    if len(symbols) > R * C:
        return False, "count"
    return True, place


def decide(ct, cribs, grid, L, o, symbols=AZ, limit=200000):
    eq, lim, full = conditions(ct, cribs, L, o)
    ok, info = feasible(eq, lim, grid, symbols, limit)
    return ok, info, full


# ---------------------------------------------------------------- grids

def build_grid(place, grid, symbols=AZ, rng=None):
    """A full grid (string of R*C cells, '.' empty) from a partial placing; the rest goes in the free cells."""
    R, C = grid
    cells = ["."] * (R * C)
    for ch, (r, c) in place.items():
        cells[r * C + c] = ch
    rest = [ch for ch in symbols if ch not in place]
    free = [k for k, x in enumerate(cells) if x == "."]
    if rng:
        rng.shuffle(free)
    for ch, k in zip(rest, free):
        cells[k] = ch
    return "".join(cells)


def random_grid(grid, rng, symbols=AZ):
    R, C = grid
    cells = list(symbols) + ["."] * (R * C - len(symbols))
    rng.shuffle(cells)
    return "".join(cells)


FILLS = ("rows", "cols", "rows.first", "cols.first")
EXTRA = ("", "?last", "?first")        # no '?' in the grid; '?' after the alphabet; '?' before it


def keyword_grid(alpha, grid, fill="rows", extra=""):
    """A 26-letter alphabet (with '?' after or before it) written into the grid by rows or by columns;
    spare cells last (or first). None if it does not fit."""
    R, C = grid
    seq = alpha + "?" if extra == "?last" else "?" + alpha if extra == "?first" else alpha
    spare = R * C - len(seq)
    if spare < 0:
        return None
    seq = ("." * spare + seq) if fill.endswith(".first") else (seq + "." * spare)
    if fill.startswith("rows"):
        return seq
    cells = [None] * (R * C)
    for k, ch in enumerate(seq):
        c, r = divmod(k, R)
        cells[r * C + c] = ch
    return "".join(cells)


def flat_positions(cells, C):
    """[row of symbol 0..26] + [column of symbol 0..26]; -1 for a symbol not in the grid."""
    P = [-1] * 54
    for k, ch in enumerate(cells):
        if ch != ".":
            i = IDX[ch]
            P[i], P[27 + i] = divmod(k, C)
    return P


def compile_checks(ct, cribs, grid, L, o):
    """The conditions as index pairs into flat_positions: ([(i, j)] equal, [i] below min(R, C))."""
    eq, lim, _ = conditions(ct, cribs, L, o)
    pairs = sorted({(IDX[x] + 27 * ax, IDX[y] + 27 * ay) for (x, ax), (y, ay) in eq})
    lims = sorted(IDX[x] + 27 * ax for x, ax in lim)
    return pairs, lims


def grid_fits(P, pairs, lims, low):
    for i, j in pairs:
        if P[i] != P[j] or P[i] < 0:
            return False
    for i in lims:
        if P[i] >= low:
            return False
    return True


# ---------------------------------------------------------------- the cipher itself

def encrypt(pt, cells, grid, L, o=0):
    """Periodic bifid. None when a digit pair points outside the grid or at an empty cell."""
    R, C = grid
    pos = {ch: divmod(k, C) for k, ch in enumerate(cells) if ch != "."}
    out = []
    for s, m in blocks(len(pt), L, o):
        try:
            rc = [pos[ch] for ch in pt[s:s + m]]
        except KeyError:
            return None
        seq = [r for r, _ in rc] + [c for _, c in rc]
        for k in range(m):
            r, c = seq[2 * k], seq[2 * k + 1]
            if r >= R or c >= C or cells[r * C + c] == ".":
                return None
            out.append(cells[r * C + c])
    return "".join(out)


def decrypt(ct, cells, grid, L, o=0, bad="#"):
    """Inverse; `bad` where a cipher symbol is not in the grid or the digits point at no symbol."""
    R, C = grid
    pos = {ch: divmod(k, C) for k, ch in enumerate(cells) if ch != "."}
    out = []
    for s, m in blocks(len(ct), L, o):
        seq = []
        for ch in ct[s:s + m]:
            seq += list(pos.get(ch, (-1, -1)))
        for t in range(m):
            r, c = seq[t], seq[m + t]
            ch = cells[r * C + c] if 0 <= r < R and 0 <= c < C else "."
            out.append(bad if ch == "." else ch)
    return "".join(out)


def settings(n, lmax):
    """Every (L, o): block length 2..lmax, block start 0..L-1 (o = 0 is full blocks from the first symbol)."""
    return [(L, o) for L in range(2, lmax + 1) for o in range(min(L, n))]


# ---------------------------------------------------------------- two tests that need no search

def clash_info(eq):
    """Shape-free: merge the equal digits and count pairs of symbols forced into one cell (same row value and
    same column value). Returns (clashing pairs, one example pair or None, size of the largest digit class).
    One clashing pair is enough to rule out every grid of every shape and size."""
    par = {}

    def find(x):
        root = x
        while par.setdefault(root, root) != root:
            root = par[root]
        while par[x] != root:
            par[x], x = root, par[x]
        return root

    for x, y in eq:
        rx, ry = find(x), find(y)
        if rx != ry:
            par[rx] = ry
    groups, size = {}, {}
    for x in list(par):
        r = find(x)
        size[r] = size.get(r, 0) + 1
    for ch in sorted({x[0] for x in par}):
        groups.setdefault((find((ch, 0)), find((ch, 1))), []).append(ch)
    pairs = sum(len(v) * (len(v) - 1) // 2 for v in groups.values())
    ex = next((v[0] + v[1] for v in groups.values() if len(v) > 1), None)
    return pairs, ex, max(size.values()) if size else 0


def corner_symbols(ct, grid, L, o):
    """Text-free: the distinct cipher symbols that must lie in the min(R,C) x min(R,C) corner because one of
    their digits is read from the other axis. More than min(R,C)^2 of them and no grid exists."""
    R, C = grid
    if R == C:
        return 0
    ax = 0 if R > C else 1                  # the long axis: a digit there fed from the short axis is confined
    fd = feeders(len(ct), L, o)
    return len({c for j, c in enumerate(ct) if fd[j][ax][1] != ax})
