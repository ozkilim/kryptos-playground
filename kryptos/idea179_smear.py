"""Idea 179 helpers: a moving total (window smear) with free coefficients.

Two directions, one set of code:

  CP  C[i] = sum_k a_k * P[i - d_k] + e   the cipher letter is a weighted total of plain letters near it
  PC  P[i] = sum_k a_k * C[i - d_k] + e   the plain letter is a weighted total of cipher letters near it

Letters are numbered by their place in an alphabet (plain letters on one, cipher letters on another).
Numbering from 0 or from 1 only changes the constant e, which is free, so it needs no separate test.
A "structure" is (name, direction, lags d_k).  The clue letters give linear equations in the unknowns
(a_0.., e); they are tested exactly mod 2 (bit rows) and mod 13, then every solution mod 26 is carried
through the whole text by back-substitution, which must reproduce every clue letter it reaches.
"""
from math import gcd

from kryptos.round9 import solutions_mod26, solve_mod_p

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
N = 97
WMAX = 5


def structures():
    """Every tap layout tested.  A 1-D window of w+1 = 6 letters at each of its 6 offsets contains every
    narrower window (extra coefficients are 0) and uses a subset of its equations, so w = 5 covers w = 1..5."""
    out = []
    for dirn in ("CP", "PC"):
        for s in range(WMAX + 1):
            out.append(("1D %s window i%+d..i%+d" % (dirn, s - WMAX, s), dirn, tuple(j - s for j in range(WMAX + 1))))
    for width in (7, 14, 21, 31):
        for sign, tag in ((1, "above-left"), (-1, "below-right")):
            lags = tuple(sign * d for d in (0, 1, width - 1, width, width + 1))
            out.append(("2D PC width %d %s" % (width, tag), "PC", lags))
            if width == 7:      # the only width where the clue blocks give CP equations (see docstring of attack)
                out.append(("2D CP width %d %s" % (width, tag), "CP", lags))
    return out


def equations(ct, kp, dirn, lags):
    """[(output letter, (input letters...))] for every place where everything needed is known."""
    out = []
    for i in range(N):
        pos = [i - d for d in lags]
        if min(pos) < 0 or max(pos) >= N:
            continue
        if dirn == "CP":
            if all(p in kp for p in pos):
                out.append((ord(ct[i]) - 65, tuple(ord(kp[p]) - 65 for p in pos)))
        elif i in kp:
            out.append((ord(kp[i]) - 65, tuple(ord(ct[p]) - 65 for p in pos)))
    return out


def prepare(ct, kp, structs=None):
    structs = structs or structures()
    return [(si, dirn, len(lags), equations(ct, kp, dirn, lags)) for si, (_, dirn, lags) in enumerate(structs)]


def numbering(alpha):
    t = [0] * 26
    for i, ch in enumerate(alpha):
        t[ord(ch) - 65] = i
    return t


def ok_mod2(eqs, xp, yp, n):
    """Exact consistency mod 2 by bit rows; stops at the first contradiction."""
    mask = (1 << (n + 1)) - 1
    const = 1 << n
    top = 1 << (n + 1)
    piv = [0] * (n + 1)
    for o, ins in eqs:
        r = const | top if yp[o] else const
        k = 1
        for l in ins:
            if xp[l]:
                r |= k
            k <<= 1
        while True:
            low = r & mask
            if not low:
                if r:
                    return False
                break
            b = (low & -low).bit_length() - 1
            p = piv[b]
            if p:
                r ^= p
            else:
                piv[b] = r
                break
    return True


def rows_of(eqs, x, y, mod=26):
    return [[x[l] % mod for l in ins] + [1] for _, ins in eqs], [y[o] % mod for o, _ in eqs]


def ok_mod13(eqs, x, y):
    rows, rhs = rows_of(eqs, x, y, 13)
    return solve_mod_p(rows, rhs, 13) is not None


def propagate(ct, kp, lags, coef, e, x, y, mod=26):
    """CP back-substitution outward from the known letters.  Returns (values by place, contradictions)."""
    val = {i: x[ord(ch) - 65] % mod for i, ch in kp.items()}
    taps = [(d, a % mod) for d, a in zip(lags, coef) if a % mod]
    if not taps:
        return val, 1
    cn = [y[ord(ch) - 65] % mod for ch in ct]
    bad, changed = 0, True
    checked = set()
    while changed:
        changed = False
        for order in (range(N), range(N - 1, -1, -1)):
            for i in order:
                if i in checked:
                    continue
                pos = [i - d for d, _ in taps]
                if min(pos) < 0 or max(pos) >= N:
                    continue
                unk = [k for k, p in enumerate(pos) if p not in val]
                if not unk:
                    checked.add(i)
                    if (sum(a * val[p] for (_, a), p in zip(taps, pos)) + e - cn[i]) % mod:
                        bad += 1
                elif len(unk) == 1:
                    k = unk[0]
                    a = taps[k][1]
                    if gcd(a, mod) == 1:
                        rest = sum(b * val[p] for j, ((_, b), p) in enumerate(zip(taps, pos)) if j != k)
                        val[pos[k]] = (cn[i] - e - rest) * pow(a, -1, mod) % mod
                        checked.add(i)
                        changed = True
    return val, bad


def complete(ct, kp, dirn, lags, palpha, calpha, limit=20000):
    """Every exact solution mod 26 carried through the text.
    Returns a list of dicts: coef, e, text ('?' where not reached), reached, status."""
    px, cx = numbering(palpha), numbering(calpha)
    x, y = (px, cx) if dirn == "CP" else (cx, px)
    eqs = equations(ct, kp, dirn, lags)
    rows, rhs = rows_of(eqs, x, y)
    sols = solutions_mod26(rows, rhs, limit)
    if sols is None:
        return []
    if sols == "many":
        return [{"status": "many"}]
    out = []
    for sol in sols:
        coef, e = sol[:-1], sol[-1]
        if not any(coef):
            continue
        if dirn == "PC":
            text = []
            for i in range(N):
                pos = [i - d for d in lags]
                if min(pos) < 0 or max(pos) >= N:
                    text.append(kp.get(i, "?"))
                else:
                    text.append(palpha[(sum(a * cx[ord(ct[p]) - 65] for a, p in zip(coef, pos)) + e) % 26])
            status = "read"
        else:
            val, bad = propagate(ct, kp, lags, coef, e, x, y, 26)
            if bad:
                continue
            text = [palpha[val[i]] if i in val else "?" for i in range(N)]
            status = "read"
            if len(val) < N - 2 * max(abs(d) for d in lags):
                # an end coefficient is not invertible mod 26, so not every letter is reached: check again mod 13
                _, bad13 = propagate(ct, kp, lags, coef, e, x, y, 13)
                if bad13:
                    continue
                status = "partial"
        text = "".join(text)
        if any(text[i] != ch for i, ch in kp.items()):
            continue
        out.append({"coef": coef, "e": e, "text": text, "reached": N - text.count("?"), "status": status})
    return out


# ---------------------------------------------------------------- encryptors (planted tests)

def encrypt_cp(pt, lags, coef, e, palpha, calpha):
    px = numbering(palpha)
    out = []
    for i in range(len(pt)):
        t = e
        for d, a in zip(lags, coef):
            if 0 <= i - d < len(pt):
                t += a * px[ord(pt[i - d]) - 65]
        out.append(calpha[t % 26])
    return "".join(out)


def encrypt_pc(pt, lags, coef, e, palpha, calpha):
    """The cipher whose DECRYPTION is the window total: needs lags >= 0 with lag 0 first and a unit coefficient."""
    px, c = numbering(palpha), []
    inv = pow(coef[0], -1, 26)
    for i in range(len(pt)):
        t = px[ord(pt[i]) - 65] - e
        for d, a in zip(lags[1:], coef[1:]):
            if i - d >= 0:
                t -= a * c[i - d]
        c.append(t * inv % 26)
    return "".join(calpha[v] for v in c)


# ---------------------------------------------------------------- hidden numbering (mixed form)

def hidden_edges(ct, kp, w):
    """C[i] - C[i-1] = x(P[i]) - x(P[i-w]): [(plain letter in, plain letter out, i)]."""
    return [(ord(kp[i]) - 65, ord(kp[i - w]) - 65, i) for i in sorted(kp) if i - w in kp and i >= 1]


def hidden_fit(ct, edges, cx):
    """Exact test with a hidden plain numbering x and cipher letters numbered by cx.
    Returns 0 = contradiction, 1 = consistent but two different letters forced to one number, 2 = survivor."""
    parent, pot = {}, {}

    def find(a):
        if a not in parent:
            parent[a], pot[a] = a, 0
        if parent[a] == a:
            return a, 0
        r, p = find(parent[a])
        parent[a], pot[a] = r, (pot[a] + p) % 26
        return r, pot[a]

    for u, v, i in edges:
        wgt = (cx[ord(ct[i]) - 65] - cx[ord(ct[i - 1]) - 65]) % 26      # x(u) - x(v) = wgt
        ru, pu = find(u)
        rv, pv = find(v)
        if ru == rv:
            if (pu - pv - wgt) % 26:
                return 0
        else:
            parent[ru], pot[ru] = rv, (pv + wgt - pu) % 26
    seen = set()
    for a in list(parent):
        r, p = find(a)
        if (r, p) in seen:
            return 1
        seen.add((r, p))
    return 2


def hidden_checks(edges):
    """How many independent checks the edges give (edges minus spanning-forest edges)."""
    parent = {}

    def find(a):
        parent.setdefault(a, a)
        while parent[a] != a:
            a = parent[a]
        return a

    extra = 0
    for u, v, _ in edges:
        ru, rv = find(u), find(v)
        if ru == rv:
            extra += 1
        else:
            parent[ru] = rv
    return extra


def encrypt_hidden(pt, w, xperm, calpha):
    """C[i] = sum of x(P[i-j]) for j < w (the running-total form C[i] = C[i-1] + x(P[i]) - x(P[i-w]))."""
    out = []
    for i in range(len(pt)):
        out.append(calpha[sum(xperm[ord(pt[i - j]) - 65] for j in range(w) if i - j >= 0) % 26])
    return "".join(out)
