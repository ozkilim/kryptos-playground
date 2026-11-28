"""Idea 183 helpers: route feedback. The key letter for place i is the letter at the partner place pi(i),
where pi is a ROUTE on the sheet (K3's grid rotation, a column reading, a decimation), not a fixed step.

  cipher-fed   C[i] = F(P[i], C[pi(i)])     every key letter is known, so each clue letter is one exact check
  plain-fed    C[i] = F(P[i], P[pi(i)])     a check wherever i and pi(i) are both clue places

F is Vigenere, Beaufort or variant Beaufort with plain / cipher / key letters numbered on alphabets A / B / K.
"""
from . import CRIBS, K4  # noqa: F401
from .ciphers.substitution import AZ, KRYPTOS_ALPHABET as KR

POS = sorted(CRIBS)
PL = "".join(CRIBS[i] for i in POS)
CLUE = set(POS)
NONE = 255
FORMS = ("vig", "beau", "var")
HOWS = ("cw", "ccw", "col", "cbous", "bous")

ROUTES = []        # (family, name, partner bytes of 97; 255 = no partner (the '?'))
ROUTE_CP = []      # partner of each of the 24 clue places
ALIAS = {}         # (family, name) -> route id, for every generated route (several names can share one map)


# ------------------------------------------------------------------ routes
def turn(seq, w, how, lead=0):
    """Write seq in rows of w (the first row starts `lead` cells in) and read it off another way:
    cw / ccw = the sheet turned a quarter (K3's move), col = columns downwards, cbous = columns down and up
    in turn, bous = rows left-right and right-left in turn."""
    seq = list(seq)
    if how == "bous":
        rows = {}
        for n, x in enumerate(seq):
            rows.setdefault((n + lead) // w, []).append(x)
        out = []
        for r in sorted(rows):
            out.extend(rows[r] if r % 2 == 0 else rows[r][::-1])
        return out
    cols = [[] for _ in range(w)]
    for n, x in enumerate(seq):
        cols[(n + lead) % w].append(x)
    out = []
    if how == "cw":
        for c in cols:
            out.extend(c[::-1])
    elif how == "ccw":
        for c in cols[::-1]:
            out.extend(c)
    elif how == "col":
        for c in cols:
            out.extend(c)
    else:
        for n, c in enumerate(cols):
            out.extend(c if n % 2 == 0 else c[::-1])
    return out


def partner(seq, inverse=False):
    """seq: the turned sheet as a list of cell numbers (N = 97, or 98 with the '?' as cell 0).
    Place i lies on cell seq[i]; returns the partner place of each of the 97 letters."""
    n = len(seq)
    if inverse:
        inv = [0] * n
        for j, x in enumerate(seq):
            inv[x] = j
        seq = inv
    off = n - 97
    return bytes(seq[i + off] - off if seq[i + off] >= off else NONE for i in range(97))


def gcd(a, b):
    while b:
        a, b = b, a % b
    return a


def all_routes(widths):
    for n in (97, 98):
        base = list(range(n))
        yield "single", ("reverse", n), partner(base[::-1])
        for w in widths:
            for how in HOWS:
                s = turn(base, w, how)
                for inv in (0, 1):
                    yield "single", (how, n, w, inv), partner(s, inv)
            for d1 in ("cw", "ccw"):
                s1 = turn(base, w, d1)
                for w2 in widths:
                    for d2 in ("cw", "ccw"):
                        s = turn(s1, w2, d2)
                        for inv in (0, 1):
                            yield "double", (n, w, d1, w2, d2, inv), partner(s, inv)
        lead = 27 if n == 97 else 26          # the carved rows: (?)OBKR at the right end, then 31 + 31 + 31
        for how in HOWS:
            s1 = turn(base, 31, how, lead)
            for inv in (0, 1):
                yield "carved", (how, n, inv), partner(s1, inv)
            if how in ("cw", "ccw"):
                for w2 in widths:
                    for d2 in ("cw", "ccw"):
                        s = turn(s1, w2, d2)
                        for inv in (0, 1):
                            yield "carved", (how, n, w2, d2, inv), partner(s, inv)
        for a in range(1, n):
            if gcd(a, n) == 1:
                for b in range(n):
                    if (a, b) != (1, 0):
                        yield "decim%d" % n, (a, b), partner([(a * j + b) % n for j in range(n)])


def setup(widths):
    del ROUTES[:], ROUTE_CP[:]
    ALIAS.clear()
    seen = {}
    for fam, name, part in all_routes(widths):
        if all(part[i] == i for i in POS):
            continue
        if part in seen:
            ALIAS[(fam, name)] = seen[part]
            continue
        ALIAS[(fam, name)] = seen[part] = len(ROUTES)
        ROUTES.append((fam, name, part))
        ROUTE_CP.append(bytes(part[i] for i in POS))
    return len(ROUTES)


# ------------------------------------------------------------------ the tableau
def layouts(m):
    if m == AZ:
        return [("AZ", AZ, AZ, AZ)]
    return [("M/M/M", m, m, m), ("AZ/M/M", AZ, m, m), ("AZ/M/AZ", AZ, m, AZ), ("M/AZ/M", m, AZ, m), ("M/AZ/AZ", m, AZ, AZ)]


def enc(p, k, form):
    return (p + k) % 26 if form == "vig" else (k - p) % 26 if form == "beau" else (p - k) % 26


def dec(c, k, form):
    return (c - k) % 26 if form == "vig" else (k - c) % 26 if form == "beau" else (c + k) % 26


def need(p, c, form):
    return (c - p) % 26 if form == "vig" else (c + p) % 26 if form == "beau" else (p - c) % 26


def required(ct, A, B, K, form):
    """The key letter each clue place needs."""
    return "".join(K[need(A.index(p), B.index(ct[i]), form)] for i, p in zip(POS, PL))


def decode_cfed(ct, part, A, B, K, form):
    return "".join("?" if part[i] == NONE else A[dec(B.index(ct[i]), K.index(ct[part[i]]), form)] for i in range(97))


def encrypt_cfed(pt, part, A, B, K, form, rng):
    """Cipher-fed encipherment. A closed loop of the route can only be enciphered if its plain letters add up
    right, so one non-clue plain letter per loop is changed to make it fit: returns (cipher, adjusted plain)."""
    P, C = list(pt), [None] * 97
    preds = {}
    for i in range(97):
        preds.setdefault(part[i], []).append(i)
    stack = []
    for i in range(97):
        if part[i] == NONE:
            C[i] = B[enc(A.index(P[i]), 0, form)]
            stack.append(i)
    while stack:
        j = stack.pop()
        for i in preds.get(j, ()):
            if C[i] is None:
                C[i] = B[enc(A.index(P[i]), K.index(C[j]), form)]
                stack.append(i)
    for i in range(97):
        if C[i] is not None:
            continue
        cyc = [i]
        while part[cyc[-1]] != i:
            cyc.append(part[cyc[-1]])
        free = [x for x in cyc if x not in CLUE]
        s = rng.choice(free) if free else cyc[0]
        cyc = cyc[cyc.index(s):] + cyc[:cyc.index(s)]
        for start in (rng.sample(AZ, 26)):
            C[s] = start
            for x in reversed(cyc[1:]):
                C[x] = B[enc(A.index(P[x]), K.index(C[part[x]]), form)]
            fit = A[dec(B.index(C[s]), K.index(C[part[s]]), form)]
            if free:
                P[s] = fit
                break
            if fit == P[s]:
                break
        else:
            return None, None
    return "".join(C), "".join(P)


def encrypt_pfed(pt, part, A, B, K, form):
    return "".join(B[enc(A.index(pt[i]), 0 if part[i] == NONE else K.index(pt[part[i]]), form)] for i in range(97))


def decode_pfed(ct, part, A, B, K, form):
    """Orbit by orbit from the clue letters: returns (text with ? where nothing is fixed, conflicts)."""
    P = [None] * 97
    for i, ch in CRIBS.items():
        P[i] = ch
    preds = {}
    for i in range(97):
        preds.setdefault(part[i], []).append(i)
    bad, stack = 0, list(CRIBS)
    while stack:
        i = stack.pop()
        j = part[i]
        if j != NONE:                      # the letter at i fixes the key letter at its partner
            v = K[need(A.index(P[i]), B.index(ct[i]), form)]
            if P[j] is None:
                P[j] = v
                stack.append(j)
            elif P[j] != v:
                bad += 1
        for h in preds.get(i, ()):         # the letter at i is the key for h
            v = A[dec(B.index(ct[h]), K.index(P[i]), form)]
            if P[h] is None:
                P[h] = v
                stack.append(h)
            elif P[h] != v:
                bad += 1
    return "".join(c or "?" for c in P), bad


# ------------------------------------------------------------------ the any-tableau gate
def gate(keys, cl, latin=True):
    """keys: the partner letter at each clue place ('?' = none), cl: the cipher letters there.
    False if two places with the same plain and partner letter differ in cipher (or same cipher and partner,
    different plain; with latin also same plain and cipher, different partner). Else the number of repeats."""
    pk, ck, pc, n, seen = {}, {}, {}, 0, set()
    for p, k, c in zip(PL, keys, cl):
        if k == "?":
            continue
        if pk.setdefault((p, k), c) != c or ck.setdefault((c, k), p) != p:
            return False
        if latin and pc.setdefault((p, c), k) != k:
            return False
        n += 1
        seen.add((p, k, c))
    return n - len(seen)


# ------------------------------------------------------------------ bit-parallel counting over routes
def planes(ms):
    """Binary digits (5 planes) of the per-route count of set bits over the masks ms (carry-save adders)."""
    lv, out, w = [list(ms)], [], 0
    while w < len(lv):
        cur = lv[w]
        nxt = []
        while len(cur) >= 3:
            a, b, c = cur.pop(), cur.pop(), cur.pop()
            x = a ^ b
            cur.append(x ^ c)
            nxt.append((a & b) | (c & x))
        if len(cur) == 2:
            a, b = cur.pop(), cur.pop()
            cur.append(a ^ b)
            nxt.append(a & b)
        out.append(cur[0] if cur else 0)
        if nxt:
            lv.append(nxt)
        w += 1
    return out + [0] * (5 - len(out))


def bits(x):
    while x:
        low = x & -x
        yield low.bit_length() - 1
        x ^= low


def make_masks(keys):
    """keys: list of 24-letter strings ('?' = no check). {(clue index, letter): bit mask over the list}."""
    nb = (len(keys) + 7) // 8 + 1
    arr = {}
    for g, key in enumerate(keys):
        for k, ch in enumerate(key):
            if ch != "?":
                a = arr.get((k, ch))
                if a is None:
                    a = arr[(k, ch)] = bytearray(nb)
                a[g >> 3] |= 1 << (g & 7)
    return {kc: int.from_bytes(a, "little") for kc, a in arr.items()}


def cipher_keys(ct):
    """Per route: the partner's cipher letter at each clue place. Returns the translate table."""
    t = bytearray(b"?" * 256)
    for i, ch in enumerate(ct):
        t[i] = ord(ch)
    return bytes(t)


def plain_keys():
    t = bytearray(b"?" * 256)
    for i, ch in CRIBS.items():
        t[i] = ord(ch)
    return bytes(t)


def routes_for(key, table):
    """Route ids whose clue-place partner letters are `key` under the table."""
    kb = key.encode()
    return [r for r, cp in enumerate(ROUTE_CP) if cp.translate(table) == kb]


def hidden_rows(key, cl, form):
    """One hidden alphabet X for plain, cipher and key: X[C] = +-X[P] +- X[K] (a constant is absorbed)."""
    sp, sk = {"vig": (-1, -1), "beau": (1, -1), "var": (-1, 1)}[form]
    rows = []
    for p, k, c in zip(PL, key, cl):
        if k == "?":
            continue
        r = [0] * 26
        r[ord(c) - 65] += 1
        r[ord(p) - 65] += sp
        r[ord(k) - 65] += sk
        rows.append([v % 26 for v in r])
    return rows
