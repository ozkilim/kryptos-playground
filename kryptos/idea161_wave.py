"""Tools for idea 161: is the key a rounded wave (a turning clock hand read on graph paper)?

key value at letter i = floor(c + A*sin(w*x_i + phase))  (mod 26),   x_i = the letter's place on the wave.

Floor, ceiling and nearest rounding differ only by a shift of c, and c is free, so one form covers all three.

Two exact tools:

* precheck: a sampled sine obeys u[i+1] + u[i-1] = (2 - L)*u[i] + L*c with L = 2 - 2cos(w). Rounding moves each
  side by a bounded amount, so on every three letters in a row the key values must satisfy
      -2 < K[i+1] + K[i-1] - 2K[i] + L*K[i] - L*c < 2 - L.
  That is a set of half-planes in (L, L*c); phase and amplitude drop out. Necessary, never rejects a true wave.
* fit: for a fixed w the wave is linear in (c, A*cos(phase), A*sin(phase)), so "does a wave pass through all 24
  one-unit boxes" is a small linear program (largest margin). The margin changes at most LIP*dw when w moves by
  dw, so branch and bound over w is exact for every real period, amplitude, phase and centre.
"""
import heapq
import math
import random

from .ciphers.substitution import AZ, KRYPTOS_ALPHABET
from .round11 import POS

ROW, CARVED_OFF = 31, 27          # K4 is carved as 4 + 31 + 31 + 31 letters: letter i sits in column (i + 27) % 31
R_AMP = 13.0                      # largest amplitude
R_POLY = R_AMP / math.cos(math.pi / 8)
W_MIN, W_MAX = 2 * math.pi / 200, 2 * math.pi / 4      # periods 4 to 200 letters
EPS = 1e-7

INDEX = {"line": list(range(97)),
         "carved": [(i + CARVED_OFF) % ROW for i in range(97)],
         "k4rows": [i % ROW for i in range(97)]}
CENTRE = {"line": 47.0, "carved": 15.0, "k4rows": 10.5}


def layouts(m):
    if m == AZ:
        return (("AZ/AZ", AZ, AZ), ("AZ/KR", AZ, KRYPTOS_ALPHABET), ("KR/AZ", KRYPTOS_ALPHABET, AZ),
                ("KR/KR", KRYPTOS_ALPHABET, KRYPTOS_ALPHABET))
    return (("M/M", m, m), ("M/AZ", m, AZ), ("AZ/M", AZ, m), ("M/KR", m, KRYPTOS_ALPHABET),
            ("KR/M", KRYPTOS_ALPHABET, m))


def key_streams(m, pl, cl):
    """(layout, form, 24 key values). vig: k = C - P; beau: k = C + P (variant Beaufort is -vig: also a wave)."""
    for lay, a, b in layouts(m):
        ia = {c: i for i, c in enumerate(a)}
        ib = {c: i for i, c in enumerate(b)}
        x, y = [ia[c] for c in pl], [ib[c] for c in cl]
        yield lay, "vig", [(v - u) % 26 for u, v in zip(x, y)]
        yield lay, "beau", [(v + u) % 26 for u, v in zip(x, y)]


def apply_key(text, m, lay, form, key, encrypt=False):
    a, b = next((a, b) for name, a, b in layouts(m) if name == lay)
    ia = {c: i for i, c in enumerate(a)}
    ib = {c: i for i, c in enumerate(b)}
    out = []
    for ch, k in zip(text, key):
        if encrypt:
            out.append(b[(k + ia[ch]) % 26] if form == "vig" else b[(k - ia[ch]) % 26])
        else:
            out.append(a[(ib[ch] - k) % 26] if form == "vig" else a[(k - ib[ch]) % 26])
    return "".join(out)


# ------------------------------------------------------------------ the three-in-a-row pre-check

def make_plan(variant, pos=POS):
    idx = [INDEX[variant][i] for i in pos]
    tri = [j for j in range(1, len(pos) - 1)
           if pos[j] - pos[j - 1] == 1 and pos[j + 1] - pos[j] == 1
           and idx[j] - idx[j - 1] == 1 and idx[j + 1] - idx[j] == 1]
    pairs = [(a, b) for a in range(len(tri)) for b in range(len(tri)) if a != b]
    random.Random(161).shuffle(pairs)
    eq = [(a, b) for a in range(len(pos)) for b in range(a + 1, len(pos)) if idx[a] == idx[b]]
    return {"idx": idx, "tri": tri, "pairs": pairs, "eq": eq, "xs": [v - CENTRE[variant] for v in idx]}


PLANS = {v: make_plan(v) for v in INDEX}
L_MIN, L_MAX = 2 - 2 * math.cos(W_MIN), 2 - 2 * math.cos(W_MAX)


def precheck(k, plan):
    """[(cut s, L low, L high)] for every unwrapping of the key values that a rounded sine could give."""
    for a, b in plan["eq"]:
        if k[a] != k[b]:
            return []
    out, tri, pairs = [], plan["tri"], plan["pairs"]
    for s in set(k):
        K = [(v - s) % 26 for v in k]
        d = [K[j + 1] + K[j - 1] - 2 * K[j] for j in tri]
        kt = [K[j] for j in tri]
        lo, hi = L_MIN - 1e-9, L_MAX + 1e-9
        for a, b in pairs:
            q = kt[a] + 1 - kt[b]
            r = d[a] - d[b] - 4
            if q > 0:
                x = -r / q
                if x < hi:
                    hi = x
                    if hi < lo:
                        break
            elif q < 0:
                x = -r / q
                if x > lo:
                    lo = x
                    if hi < lo:
                        break
            elif r >= 0:
                break
        else:
            out.append((s, lo, hi))
    return out


# ------------------------------------------------------------------ largest-margin linear program

_DIRS = [(math.cos(t * math.pi / 4), math.sin(t * math.pi / 4)) for t in range(8)]
_M = 60.0


def max_margin(G, K, c_bound=27.0):
    """max t such that K[i] + t <= G[i].x <= K[i] + 1 - t; x = (c, a1, b1, a2, b2 ...), each (a, b) inside an
    octagon around the circle of radius R_AMP. Returns (t, x). Dictionary simplex from the origin."""
    d = len(G[0])
    n = 2 * d + 1
    rows = []
    for g, kv in zip(G, K):
        r1, r2 = [], []
        for v in g:
            r1 += [-v, v]
            r2 += [v, -v]
        rows.append(r1 + [1.0, _M - kv])
        rows.append(r2 + [1.0, _M + kv + 1])
    z = [0.0] * (n + 1)
    for sg in (1.0, -1.0):
        r = z[:]
        r[0], r[1], r[n] = sg, -sg, c_bound
        rows.append(r)
    for h in range((d - 1) // 2):
        ja, jb = 2 * (1 + 2 * h), 2 * (2 + 2 * h)
        for cx, sx in _DIRS:
            r = z[:]
            r[ja], r[ja + 1], r[jb], r[jb + 1], r[n] = cx, -cx, sx, -sx, R_AMP
            rows.append(r)
    obj = z[:]
    obj[n - 1] = 1.0
    row_lab, col_lab = [n + i for i in range(len(rows))], list(range(n))
    for _ in range(400):
        s, best = -1, 1e-9
        for j in range(n):
            if obj[j] > best:
                best, s = obj[j], j
        if s < 0:
            break
        r, ratio = -1, 1e300
        for i, row in enumerate(rows):
            v = row[s]
            if v > 1e-11:
                q = row[n] / v
                if q < ratio:
                    ratio, r = q, i
        if r < 0:
            break
        p = rows[r][s]
        prow = [v / p for v in rows[r]]
        prow[s] = 1.0 / p
        for i, row in enumerate(rows):
            if i != r:
                f = row[s]
                if f:
                    new = [v - f * w for v, w in zip(row, prow)]
                    new[s] = -f / p
                    rows[i] = new
        f = obj[s]
        new = [v - f * w for v, w in zip(obj, prow)]
        new[s] = -f / p
        obj = new
        rows[r] = prow
        row_lab[r], col_lab[s] = col_lab[s], row_lab[r]
    y = [0.0] * n
    for i, v in enumerate(row_lab):
        if v < n:
            y[v] = rows[i][n]
    x = [y[2 * j] - y[2 * j + 1] for j in range(d)]
    return -obj[n] - _M, x


solve_margin = max_margin


def basis_rows(xs, w, mults=(1,)):
    return [[1.0] + [f(mu * w * x) for mu in mults for f in (math.cos, math.sin)] for x in xs]


def wave_values(x, xs, w, mults=(1,)):
    return [math.floor(sum(a * b for a, b in zip(g, x))) for g in basis_rows(xs, w, mults)]


def fit_wave(K, xs, w_lo=W_MIN, w_hi=W_MAX, mults=(1,), max_lp=20000, h_min=1e-9):
    """Branch and bound over the angular step w (most promising cell first). K: unwrapped integer key values
    (any 26-wide window). Returns (status, w, x, best margin seen, LPs used); status 'hit' (a wave passes
    through every box), 'none' (proved impossible on the whole interval) or 'open' (budget ran out or the
    cell shrank to nothing without a decision: reported, never hidden)."""
    lip = R_POLY * max(abs(v) for v in xs) * sum(mults)
    heap, best, used, status = [(0.0, w_lo, w_hi)], -1e9, 0, "none"
    while heap:
        _, lo, hi = heapq.heappop(heap)
        mid, h = (lo + hi) / 2, (hi - lo) / 2
        t, x = max_margin(basis_rows(xs, mid, mults), K)
        used += 1
        if t > best:
            best = t
        if t > EPS:
            return "hit", mid, x, t, used
        if t + lip * h <= 0:
            continue
        if h < h_min:
            status = "open"
            continue
        if used >= max_lp:
            return "open", None, None, best, used
        heapq.heappush(heap, (-t, lo, mid))
        heapq.heappush(heap, (-t, mid, hi))
    return status, None, None, best, used


def unwrap(k, s, centre=13):
    return [(v - s) % 26 - centre for v in k]


def rewrap(vals, s, centre=13):
    return [(v + centre + s) % 26 for v in vals]


# ------------------------------------------------------------------ triangle wave

def tri(u):
    return 1.0 - 4.0 * abs((u % 1.0) - 0.5)


def tri_feasible(K, t, e, a_lo=0.5, a_hi=R_AMP):
    """Interval of amplitudes A with K[i] - e <= c + A*t[i] <= K[i] + 1 + e for some c, or None."""
    lo, hi, n = a_lo, a_hi, len(K)
    for i in range(n):
        ki, ti = K[i] - 1 - 2 * e, t[i]
        for j in range(n):
            dt = ti - t[j]
            r = ki - K[j]
            if dt > 1e-12:
                x = r / dt
                if x > lo:
                    lo = x
                    if lo > hi:
                        return None
            elif dt < -1e-12:
                x = r / dt
                if x < hi:
                    hi = x
                    if lo > hi:
                        return None
            elif r > 0:
                return None
    return lo, hi


def tri_values(xs, nu, psi, A, c):
    return [math.floor(c + A * tri(x * nu - psi)) for x in xs]


def fit_triangle(K, xs, nu_lo=1 / 200.0, nu_hi=1 / 4.0, max_cells=20000, h_min=1e-7):
    """Branch and bound over frequency nu = 1/T and phase psi. Returns (status, (nu, psi, A, c), cells)."""
    xmax = max(abs(v) for v in xs)
    l_nu, l_psi = 4 * R_AMP * xmax, 4 * R_AMP
    stack, used, status = [(nu_lo, nu_hi, 0.0, 1.0)], 0, "none"
    while stack:
        n0, n1, p0, p1 = stack.pop()
        nu, psi, hn, hp = (n0 + n1) / 2, (p0 + p1) / 2, (n1 - n0) / 2, (p1 - p0) / 2
        t = [tri(x * nu - psi) for x in xs]
        used += 1
        if tri_feasible(K, t, l_nu * hn + l_psi * hp) is None:
            continue
        iv = tri_feasible(K, t, -1e-9)
        if iv is not None:
            A = (iv[0] + iv[1]) / 2
            c = (max(k - A * v for k, v in zip(K, t)) + min(k + 1 - A * v for k, v in zip(K, t))) / 2
            if tri_values(xs, nu, psi, A, c) == list(K):
                return "hit", (nu, psi, A, c), used
        if used >= max_cells:
            return "open", None, used
        if hn < h_min and hp < h_min:
            status = "open"
            continue
        if l_nu * hn >= l_psi * hp:
            stack.append((n0, nu, p0, p1))
            stack.append((nu, n1, p0, p1))
        else:
            stack.append((n0, n1, p0, psi))
            stack.append((n0, n1, psi, p1))
    return status, None, used


def best_margin(K, xs, w_lo=W_MIN, w_hi=W_MAX, mults=(1,), tol=0.1, max_lp=6000, floor=-1e9):
    """The largest margin any wave reaches (branch and bound maximum, highest upper bound first, to within
    tol). Negative = no fit: some clue letter's key value is at least that far outside the curve's rounding
    box. `floor`: a margin already reached elsewhere (cells that cannot beat it are dropped).
    Returns (margin, exact) - exact is False if the budget ran out."""
    lip = R_POLY * max(abs(v) for v in xs) * sum(mults)
    heap, best, used = [(0.0, w_lo, w_hi)], floor, 0
    while heap:
        ub, lo, hi = heapq.heappop(heap)
        if -ub <= best + tol:
            break
        if used >= max_lp:
            return best, False
        mid, h = (lo + hi) / 2, (hi - lo) / 2
        t, _ = max_margin(basis_rows(xs, mid, mults), K)
        used += 1
        if t > best:
            best = t
        if t + lip * h > best + tol:
            heapq.heappush(heap, (-(t + lip * h / 2), lo, mid))
            heapq.heappush(heap, (-(t + lip * h / 2), mid, hi))
    return best, True


def feasible_band(K, xs, w, mults=(1,), n=24):
    """Other angular steps around a hit that also fit: [(w, x)] (the 24 letters do not pin w exactly)."""
    out = []
    for sg in (1, -1):
        step, cur = 1e-3 / sum(mults), w
        for _ in range(200):
            if step < 1e-7 or len(out) > 2 * n:
                break
            nw = cur + sg * step
            t, x = max_margin(basis_rows(xs, nw, mults), K)
            if t > EPS:
                out.append((nw, x))
                cur = nw
            else:
                step /= 2
    return out
