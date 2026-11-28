"""Idea 184 helpers: one letter grid, a fixed king-move step, and rows re-stacked every b letters.

The cipher (Phillips style, one grid): find the plain letter in the grid, write the letter one fixed king move
away (dr rows down, dc columns right, wrapping round the edges). After every b letters the ROWS of the grid are
re-stacked by a fixed schedule. Columns never change, so a letter keeps its column for the whole message; only
its height in the stack changes.

Row bookkeeping: `order[i]` is the home row now lying at height i. If a plain letter's home row is r, the
cipher letter's home row is sigma(r) = order[(height(r) + dr) % H], and its column is the plain column + dc.
So every known (plain, cipher) pair gives   row[C] = sigma_block(row[P]),  col[C] = col[P] + dc (mod W)
where sigma_block is KNOWN once shape, step and schedule are fixed. `feasible` decides exactly whether ANY
placing of the letters on the H x W cells satisfies all the pairs.
"""
from kryptos import CRIBS

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
CPOS = sorted(CRIBS)
SHAPES_MAIN = [(2, 13), (13, 2), (3, 9), (9, 3), (4, 7), (7, 4), (5, 6), (6, 5)]
SHAPES_EXTRA = [(5, 5), (2, 14), (14, 2), (2, 15), (15, 2), (3, 10), (10, 3)]
BMAX = 8
PHASE_CAP = 240


def _swap(o, j, k):
    o = list(o)
    o[j], o[k] = o[k], o[j]
    return tuple(o)


def schedules(H):
    """Every row schedule tested: (name, list of row orders for one period; block t uses states[t % period])."""
    ident = tuple(range(H))
    out = []
    # Phillips: the top row is moved down one place per block to the bottom; then the new top row is moved down
    # until it lies just above it; then back to the first square (5 rows: the classic 8 squares)
    st, o = [ident], ident
    for j in range(H - 1):
        o = _swap(o, j, j + 1)
        st.append(o)
    for j in range(H - 2):
        o = _swap(o, j, j + 1)
        st.append(o)
    out.append(("phillips", st))
    # sink: Phillips carried on until the whole stack is upside down, then back to the first square
    st, o = [ident], ident
    for m in range(H - 1):
        for j in range(H - 1 - m):
            o = _swap(o, j, j + 1)
            st.append(o)
    out.append(("sink", st))
    # bubble: top row down to the bottom one place per block, then the next top row, for ever
    st, o = [], ident
    for _ in range(H):
        for j in range(H - 1):
            st.append(o)
            o = _swap(o, j, j + 1)
    out.append(("bubble", st))
    # walk: block t swaps the rows at heights t and t+1 (round the edge), for ever
    st, o, t = [], ident, 0
    while True:
        st.append(o)
        o = _swap(o, t % H, (t + 1) % H)
        t += 1
        if (o == ident and t % H == 0) or len(st) >= PHASE_CAP:
            break
    out.append(("walk", st))
    # rotate: the whole stack moves down one row per block (bottom row goes to the top)
    out.append(("rotate", [tuple((i - t) % H for i in range(H)) for t in range(H)]))
    # swap: two fixed rows change places every block
    for i in range(H):
        for j in range(i + 1, H):
            out.append(("swap%d-%d" % (i, j), [ident, _swap(ident, i, j)]))
    return out


def sigma(order, dr):
    """Home row of the plain letter -> home row of the cipher letter, for the stack `order` and row step dr."""
    H = len(order)
    pos = [0] * H
    for i, r in enumerate(order):
        pos[r] = i
    return tuple(order[(pos[r] + dr) % H] for r in range(H))


def state_index(i, b, off, phase, period):
    return (phase + (i + off) // b) % period


def signatures(H, positions=CPOS):
    """All settings with dr = +1 / -1 for H rows, grouped by what they do at the clue positions.

    Returns {sig: [count, first setting]}; sig = one sigma per clue position; setting = (schedule, phase, b, off, dr).
    """
    sigs = {}
    for name, st in schedules(H):
        per = len(st)
        fw = [sigma(o, 1) for o in st]
        bw = [sigma(o, -1) for o in st]
        for b in range(1, BMAX + 1):
            for off in range(b):
                blk = [(i + off) // b for i in positions]
                for ph in range(per):
                    idx = [(ph + k) % per for k in blk]
                    for dr, tab in ((1, fw), (-1, bw)):
                        s = tuple(tab[k] for k in idx)
                        e = sigs.get(s)
                        if e is None:
                            sigs[s] = [1, (name, ph, b, off, dr)]
                        else:
                            e[0] += 1
    return sigs


def dcs(W, dr_zero=False):
    d = [1] if W == 2 else [1, -1]
    return d if dr_zero else [0] + d


def structure(pairs, W, dc):
    """Column part (does not depend on the row schedule). Returns None if the columns already clash, else a list
    of linked groups: (letters, column offset of each, steps); steps = (pair index, known, new, forward, is_check)."""
    adj = {}
    for i, (p, c) in enumerate(pairs):
        adj.setdefault(p, []).append((i, c, True))
        adj.setdefault(c, []).append((i, p, False))
    seen, comps = set(), []
    for root in sorted(adj):
        if root in seen:
            continue
        col = {root: 0}
        seen.add(root)
        steps, used, queue = [], set(), [root]
        while queue:
            a = queue.pop()
            for i, bl, fwd in adj[a]:
                if i in used:
                    continue
                used.add(i)
                cb = (col[a] + (dc if fwd else -dc)) % W
                if bl in col:
                    if col[bl] != cb:
                        return None
                    steps.append((i, a, bl, fwd, True))
                else:
                    col[bl] = cb
                    seen.add(bl)
                    steps.append((i, a, bl, fwd, False))
                    queue.append(bl)
        comps.append((sorted(col), col, steps))
    comps.sort(key=lambda c: -len(c[0]))
    return comps


_INV = {}


def _inv(s):
    r = _INV.get(s)
    if r is None:
        t = [0] * len(s)
        for a, b in enumerate(s):
            t[b] = a
        r = _INV[s] = tuple(t)
    return r


def feasible(H, W, comps, sig, limit=200000, want=False):
    """Exact: can the letters be put on distinct cells of the H x W grid so that every pair holds?
    Returns True / False / None (node limit); with want=True returns the placing {letter: (row, col)} or that."""
    if comps is None:
        return False
    allopts = []
    for ci, (lets, col, steps) in enumerate(comps):
        opts = []
        root = steps[0][1] if steps else lets[0]
        for h in range(H):
            row = {root: h}
            ok = True
            for i, a, bl, fwd, chk in steps:
                s = sig[i]
                r = s[row[a]] if fwd else _inv(s)[row[a]]
                if chk:
                    if row[bl] != r:
                        ok = False
                        break
                else:
                    row[bl] = r
            if not ok:
                continue
            cells = set((row[x], col[x]) for x in lets)
            if len(cells) != len(lets):
                continue
            for w in range(1 if ci == 0 else W):  # the whole grid may be turned round its columns: fix group 0
                m = 0
                for x in lets:
                    m |= 1 << (row[x] * W + (col[x] + w) % W)
                opts.append((m, h, w, row))
        if not opts:
            return False
        allopts.append(opts)
    nodes = [0]
    pick = [None] * len(allopts)

    def dfs(k, occ):
        if k == len(allopts):
            return True
        for o in allopts[k]:
            if o[0] & occ:
                continue
            nodes[0] += 1
            if nodes[0] > limit:
                return None
            pick[k] = o
            r = dfs(k + 1, occ | o[0])
            if r or r is None:
                return r
        return False

    r = dfs(0, 0)
    if r and want:
        place = {}
        for (lets, col, _), (m, h, w, row) in zip(comps, pick):
            for x in lets:
                place[x] = (row[x], (col[x] + w) % W)
        return place
    return r


def clue_pairs(ct, cribs=CRIBS):
    return [(cribs[i], ct[i]) for i in sorted(cribs)]


def scan_text(ct, shapes, sigtab, limit=200000):
    """Every shape, step, block length, block start, schedule and phase for one ciphertext.
    Returns per shape: [settings, survivors, undecided, examples]."""
    pairs = clue_pairs(ct)
    out = {}
    for H, W in shapes:
        sigs = sigtab[H]
        n = surv = und = 0
        ex = []
        # dr = 0: rows do not matter, one alphabet for the whole message
        ident = (tuple(range(H)),) * len(pairs)
        for dc in dcs(W, True):
            n += 1
            r = feasible(H, W, structure(pairs, W, dc), ident, limit)
            if r:
                surv += 1
                ex.append(("fixed", 0, 0, 0, 0, dc))
            und += r is None
        for dc in dcs(W):
            comps = structure(pairs, W, dc)
            if comps is None:
                n += sum(e[0] for e in sigs.values())
                continue
            for s, (cnt, first) in sigs.items():
                n += cnt
                r = feasible(H, W, comps, s, limit)
                if r:
                    surv += cnt
                    if len(ex) < 3:
                        ex.append(first + (dc,))
                elif r is None:
                    und += cnt
        out["%dx%d" % (H, W)] = [n, surv, und, ex]
    return out


# ---------------------------------------------------------------- the cipher itself (planted tests, keyword grids)

def make_grid(alphabet, H, W, by_columns=False):
    """Letters of `alphabet` written into H x W by rows (or columns); spare cells hold '?'."""
    cells = list(alphabet) + ["?"] * (H * W - len(alphabet))
    if by_columns:
        return [[cells[c * H + r] for c in range(W)] for r in range(H)]
    return [cells[r * W:(r + 1) * W] for r in range(H)]


def crypt(text, grid, setting, decrypt=False):
    """setting = (schedule name, phase, b, off, dr, dc). Encrypt (or decrypt) with the grid's rows re-stacked."""
    H, W = len(grid), len(grid[0])
    name, ph, b, off, dr, dc = setting
    st = [tuple(range(H))] if name == "fixed" else dict(schedules(H))[name]
    b = b or 1
    where = {grid[r][c]: (r, c) for r in range(H) for c in range(W) if grid[r][c] != "?"}
    sg = -1 if decrypt else 1
    tabs = {}
    out = []
    for i, ch in enumerate(text):
        k = state_index(i, b, off, ph, len(st))
        if k not in tabs:
            tabs[k] = sigma(st[k], sg * dr)
        r, c = where[ch]
        out.append(grid[tabs[k][r]][(c + sg * dc) % W])
    return "".join(out)
