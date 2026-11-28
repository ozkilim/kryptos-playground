"""Idea 171 helpers: the message keyed by its own translation.

The key is the German (Russian, French, ...) rendering of the message written under the English. Then the
key under EASTNORTHEAST must hold the translated compass words and the key under BERLINCLOCK the translated
clock words, a few places to either side.

Part A (known tableau): read the 13 + 11 forced key letters and look for the longest piece (5+ letters) of a
translated phrase inside each block.
Part B (one hidden alphabet): put a phrase under each clue at every shift and ask whether one hidden
alphabet with 26 distinct places can satisfy all the equations (exact search with a node cap).
"""
import sys

from .ciphers import AZ, KRYPTOS_ALPHABET

B1 = list(range(21, 34))
B2 = list(range(63, 74))
POS = B1 + B2
P1, P2 = "EASTNORTHEAST", "BERLINCLOCK"
KR = KRYPTOS_ALPHABET
MINLEN = 5
LONG = 8

# language: (block-1 cores, block-1 prefixes, block-2 cores, block-2 prefixes)
LANGS = {
    "german": (
        ["OSTNORDOST", "OSTNORDOSTEN", "NORDOST", "NORDOSTEN", "OSTEN", "NORDEN", "OSTNORDOESTLICH",
         "NORDOESTLICH", "NORDOSTLICH", "OESTLICH", "OSTLICH", "NORDOSTZUOST", "OSTNORDOSTLICH"],
        ["NACH", "RICHTUNG", "INRICHTUNG", "GEN", "IM", "DER", "DIE", "DEN", "DEM"],
        ["BERLIN", "BERLINER", "UHR", "WELTZEITUHR", "WELTUHR", "BERLINUHR", "BERLINERUHR", "BERLINSUHR",
         "BERLINERWELTZEITUHR", "BERLINERWELTUHR", "URANIAWELTZEITUHR", "UHRINBERLIN", "UHRVONBERLIN"],
        ["DIE", "DER", "EINE", "EINER", "ZUR", "ANDER"]),
    "russian": (
        ["VOSTOK", "SEVEROVOSTOK", "VOSTOKSEVEROVOSTOK", "VOSTOKOSEVEROVOSTOK", "WOSTOK", "SEWEROWOSTOK",
         "WOSTOKSEWEROWOSTOK", "VOSTOCHNY", "SEVEROVOSTOCHNY", "SEVER", "VOSTOKUSEVEROVOSTOKU", "VOSTOKU",
         "SEVEROVOSTOKU"],
        ["NA", "K", "KO"],
        ["BERLIN", "CHASY", "BERLINSKIECHASY", "BERLINSKIYECHASY", "BERLINSKIJECHASY", "CHASI",
         "BERLINSKIECHASI", "TSCHASY", "BERLINSKIETSCHASY", "CASY", "BERLINSKIECASY", "CHASYBERLINA",
         "MIROVYECHASY", "CHASYMIRA", "BERLINSKIE", "BERLINSKIYE", "CHASYVBERLINE"],
        []),
    "french": (
        ["ESTNORDEST", "NORDEST", "LEST", "LENORDEST", "LESTNORDEST", "ORIENT"],
        ["VERS", "A", "AU", "DE", "DU"],
        ["BERLIN", "HORLOGE", "HORLOGEDEBERLIN", "LHORLOGE", "LHORLOGEDEBERLIN", "HORLOGEBERLINOISE",
         "HORLOGEMONDIALE", "HORLOGEUNIVERSELLE", "PENDULE", "PENDULEDEBERLIN", "BERLINOISE"],
        ["LA", "DE", "UNE"]),
    "latin": (
        ["ORIENS", "ORIENTEM", "SEPTENTRIO", "SEPTENTRIONES", "SEPTENTRIONEM", "AQUILO", "AQUILONEM",
         "ORIENSSEPTENTRIO", "ORIENTEMSEPTENTRIONEM", "CAECIAS", "ORIENSAQUILO", "ORIENTEMAQUILONEM"],
        ["AD", "IN"],
        ["BEROLINUM", "BEROLINENSE", "HOROLOGIUM", "HOROLOGIUMBEROLINENSE", "BEROLINI", "HOROLOGIUMBEROLINI",
         "BEROLINENSEHOROLOGIUM", "BEROLINIHOROLOGIUM"],
        []),
    "arabic": (
        ["SHARQ", "SHAMAL", "SHAMALSHARQ", "SHARQSHAMALSHARQ", "ALSHARQ", "ASHSHARQ", "ALSHAMAL",
         "ASHSHAMAL", "SHAMALSHARQI", "SHARQI", "SHAMALI", "SHARQISHAMALISHARQI", "SHARQALSHAMALALSHARQI",
         "ALSHAMALALSHARQI", "SHARQSHAMALSHARQI"],
        [],
        ["BARLIN", "BERLIN", "SAAT", "SAATBARLIN", "SAATUBARLIN", "SAATBERLIN", "SAAH", "SAAHBARLIN",
         "ALSAA", "ALSAAH", "SAATALBARLIN", "SAATBARLINALALAMIYA", "ALSAAALALAMIYA"],
        []),
    "spanish": (
        ["ESTENORESTE", "NORESTE", "ESTENORDESTE", "NORDESTE", "ORIENTE"],
        ["AL", "HACIAEL", "EL"],
        ["BERLIN", "RELOJ", "RELOJDEBERLIN", "ELRELOJ", "ELRELOJDEBERLIN", "RELOJBERLINES", "RELOJMUNDIAL"],
        []),
    "italian": (
        ["ESTNORDEST", "NORDEST", "ORIENTE"],
        ["A", "AD", "VERSO"],
        ["BERLINO", "OROLOGIO", "OROLOGIODIBERLINO", "LOROLOGIO", "LOROLOGIODIBERLINO", "OROLOGIOMONDIALE",
         "OROLOGIOBERLINESE"],
        []),
}
LANG_NAMES = list(LANGS)


def phrases(lang, block, prefixes=True):
    c1, p1, c2, p2 = LANGS[lang]
    cores, pre = (c1, p1) if block == 0 else (c2, p2)
    out = list(cores)
    if prefixes:
        out += [p + c for p in pre for c in cores]
    return sorted(set(out))


def _subs(words, lo=MINLEN):
    return {w[i:j] for w in words for i in range(len(w)) for j in range(i + lo, len(w) + 1)}


SUBS = {(lang, b): _subs(phrases(lang, b)) for lang in LANGS for b in (0, 1)}
# 5-letter pieces -> languages, as bytes keys (0..25), per block
FIVE = [{}, {}]
for (_lang, _b), _s in SUBS.items():
    for _w in _s:
        if len(_w) == MINLEN:
            FIVE[_b].setdefault(_w.encode(), set()).add(_lang)
FIVE_SET = [frozenset(FIVE[0]), frozenset(FIVE[1])]


def longest(block_text, lang, b):
    """Longest piece (5+ letters) of a translated phrase of `lang` inside the key block; (length, piece)."""
    s = SUBS[(lang, b)]
    n = len(block_text)
    for ln in range(n, MINLEN - 1, -1):
        for i in range(n - ln + 1):
            if block_text[i:i + ln] in s:
                return ln, block_text[i:i + ln]
    return 0, ""


def judge(k1, k2):
    """Best reading of the two key blocks over the languages: list of (lang, L1, L2, piece1, piece2) that
    count as hits (5+ in both blocks, or 8+ in one), and the best single-block length."""
    hits, single = [], 0
    for lang in LANGS:
        l1, w1 = longest(k1, lang, 0)
        l2, w2 = longest(k2, lang, 1)
        single = max(single, l1, l2)
        if (l1 >= MINLEN and l2 >= MINLEN) or l1 >= LONG or l2 >= LONG:
            hits.append((lang, l1, l2, w1, w2))
    return hits, single


# ---------------------------------------------------------------- part A: known tableaux

FORMS = ("vig", "beau", "variant")
G = {}


def layouts(m):
    """(name, plain alphabet, cipher alphabet): the five layouts of round 11 (four when M is A-Z)."""
    if m == AZ:
        return (("AZ/AZ", AZ, AZ), ("AZ/KR", AZ, KR), ("KR/AZ", KR, AZ), ("KR/KR", KR, KR))
    return (("M/M", m, m), ("M/AZ", m, AZ), ("AZ/M", AZ, m), ("M/KR", m, KR), ("KR/M", KR, m))


def key_alphabets(m):
    out = [("key on M", m)] if m not in (AZ, KR) else []
    return out + [("key on AZ", AZ), ("key on KR", KR)]


def key_numbers(form, a, b):
    if form == "vig":
        return bytes((y - x) % 26 for x, y in zip(a, b))
    if form == "beau":
        return bytes((y + x) % 26 for x, y in zip(a, b))
    return bytes((x - y) % 26 for x, y in zip(a, b))


def scan_alphabet(name, m, cts, out):
    """Every layout, form and key reading of one alphabet against every text in cts (lists of 24 cipher
    letters). out[ci] = [streams, single 5+ streams, hits list]."""
    f1, f2 = FIVE_SET
    pl = P1 + P2
    tabs = [(kn, ka.encode() + bytes(230)) for kn, ka in key_alphabets(m)]
    for lay, pa, ca in layouts(m):
        ia = {c: i for i, c in enumerate(pa)}
        ib = {c: i for i, c in enumerate(ca)}
        a = [ia[c] for c in pl]
        for ci, cl in enumerate(cts):
            b = [ib[c] for c in cl]
            o = out[ci]
            for form in FORMS:
                kn_ = key_numbers(form, a, b)
                for kname, tab in tabs:
                    k = kn_.translate(tab)
                    o[0] += 1
                    if (k[0:5] in f1 or k[1:6] in f1 or k[2:7] in f1 or k[3:8] in f1 or k[4:9] in f1
                            or k[5:10] in f1 or k[6:11] in f1 or k[7:12] in f1 or k[8:13] in f1
                            or k[13:18] in f2 or k[14:19] in f2 or k[15:20] in f2 or k[16:21] in f2
                            or k[17:22] in f2 or k[18:23] in f2 or k[19:24] in f2):
                        ks = k.decode()
                        hits, single = judge(ks[:13], ks[13:])
                        o[1][single] = o[1].get(single, 0) + 1
                        for lang, l1, l2, w1, w2 in hits:
                            o[2].append((l1 + l2, lang, l1, l2, w1, w2, name, m, lay, form, kname, ks))


def known_init(cts):
    G["cts"] = cts


def known_work(chunk):
    cts = G["cts"]
    out = [[0, {}, []] for _ in cts]
    for name, m in chunk:
        scan_alphabet(name, m, cts, out)
    return out


def encrypt_known(pt, key, m, lay="M/M", form="vig", kalph=None):
    """Planted answers: encipher pt with a running key on a keyword tableau."""
    pa, ca = {n: (p, c) for n, p, c in layouts(m)}[lay]
    ka = kalph or m
    out = []
    for p, k in zip(pt, key):
        x, kv = pa.index(p), ka.index(k)
        y = (x + kv) % 26 if form == "vig" else (kv - x) % 26 if form == "beau" else (x - kv) % 26
        out.append(ca[y])
    return "".join(out)


# ---------------------------------------------------------------- part B: one hidden alphabet

EX = 26
LI = {c: i for i, c in enumerate(AZ)}
# (name, kind): 'a' numeric key (valued on AZ or KR, any added constant E), 'b' key letter on the hidden alphabet
MODELS = [("a:C-P=k+E key AZ", "a", "vig", "AZ"), ("a:P-C=k+E key AZ", "a", "var", "AZ"),
          ("a:C+P=k+E key AZ", "a", "beau", "AZ"), ("a:C-P=k+E key KR", "a", "vig", "KR"),
          ("a:P-C=k+E key KR", "a", "var", "KR"), ("a:C+P=k+E key KR", "a", "beau", "KR"),
          ("b:X[C]=X[P]+X[K]", "b", "vig", None), ("b:X[C]=X[P]-X[K]", "b", "var", None),
          ("b:X[C]=X[K]-X[P]", "b", "beau", None)]
VALS = {"AZ": LI, "KR": {c: i for i, c in enumerate(KR)}}
NODE_CAP = int(__import__('os').environ.get('IDEA171_CAP', '300'))


def equation(model, p, c, k):
    """One clue place as (coefficients {var: coef mod 26}, rhs): plain p, cipher c, key letter k."""
    _, kind, form, val = model
    co = {}

    def add(v, x):
        co[v] = (co.get(v, 0) + x) % 26

    if form == "vig":
        add(LI[c], 1), add(LI[p], -1)
    elif form == "var":
        add(LI[p], 1), add(LI[c], -1)
    else:
        add(LI[c], 1), add(LI[p], 1)
    if kind == "a":
        add(EX, -1)
        rhs = VALS[val][k]
    else:
        add(LI[k], -1)
        rhs = 0
    return {v: x for v, x in co.items() if x}, rhs


RESTARTS = 1
_rng = __import__("random").Random(171)
ORDERS = [tuple(range(26))] + [tuple(_rng.sample(range(26), 26)) for _ in range(7)]


def _roots(c, r):
    """x with c*x = r mod 26."""
    return [x for x in range(26) if (c * x - r) % 26 == 0]


ROOTS = {(c, r): _roots(c, r) for c in range(1, 26) for r in range(26)}


def solve(eqs, shift_free=False, cap=None, restarts=None):
    """solve_once with the candidate places tried in several orders: a fixed order thrashes on systems that
    have many solutions. 'unsat' from any order is final (the search is complete when it ends under the cap)."""
    cap = cap or NODE_CAP
    for r in range(restarts or RESTARTS):
        st, sol = solve_once(eqs, shift_free, cap, ORDERS[r % len(ORDERS)])
        if st != "cap":
            return st, sol
    return "cap", None


def solve_once(eqs, shift_free=False, cap=1000, order=tuple(range(26))):
    """Is there an assignment of the letters to DISTINCT places mod 26 (and any E) satisfying eqs?
    Returns ('sat', {var: value}), ('unsat', None) or ('cap', None)."""
    val = [-1] * 27
    used = [False] * 26
    nodes = [0]
    eqs = [(list(co.items()), rhs) for co, rhs in eqs]
    for co, rhs in eqs:
        if not co and rhs % 26:
            return "unsat", None
    eqs = [e for e in eqs if e[0]]
    deg = [0] * 27
    for co, _ in eqs:
        for v, _x in co:
            deg[v] += 1
    eqs = [(sorted(co, key=lambda t: deg[t[0]]), rhs) for co, rhs in eqs]     # last unknown = busiest
    first = [shift_free]

    def rec():
        nodes[0] += 1
        if nodes[0] > cap:
            return None
        best, bn, bres, bvar, bco = None, 9, 0, None, 0
        for co, rhs in eqs:
            n, res, uv, uc = 0, rhs, None, 0
            for v, x in co:
                t = val[v]
                if t < 0:
                    n += 1
                    uv, uc = v, x
                else:
                    res -= x * t
            if n == 0:
                if res % 26:
                    return False
            elif n < bn:
                best, bn, bres, bvar, bco = co, n, res % 26, uv, uc
                if n == 1:
                    break
        if best is None:
            return True
        v = bvar
        if bn == 1:
            cands = ROOTS[(bco, bres)]
        elif first[0] and v != EX:
            cands = (0,)
        else:
            cands = order
        was_first = first[0]
        if bn > 1 and v != EX:
            first[0] = False
        for x in cands:
            if v != EX:
                if used[x]:
                    continue
                used[x] = True
            val[v] = x
            r = rec()
            if r:
                return True
            val[v] = -1
            if v != EX:
                used[x] = False
            if r is None:
                first[0] = was_first
                return None
        first[0] = was_first
        return False

    r = rec()
    if r is None:
        return "cap", None
    if not r:
        return "unsat", None
    return "sat", {v: val[v] for v in range(27) if val[v] >= 0}


def decide(eqs, shift_free=False):
    """'sat', 'unsat' or 'cap' (undecided). The search first; when it runs out of nodes, attack 93's exact
    listing of the solutions mod 13 (possible when few free directions are left)."""
    st, _ = solve(eqs, shift_free)
    if st != "cap":
        return st
    from .idea93_hidden import solve_injective
    rows, rhs = [], []
    for co, r in eqs:
        row = [0] * 27
        for v, x in co.items():
            row[v] = x
        rows.append(row)
        rhs.append(r)
    sols, status = solve_injective(rows, rhs, max_points=3000, max_sols=1)
    if status == "many":
        return "cap"
    return "sat" if sols else "unsat"


def placements(lang, b, prefixes=False):
    """Every way to lay a translated phrase under a clue block: {tuple of (text position, key letter)}.
    The phrase may hang over either edge; at least 5 of its letters must lie inside the block."""
    blk = B1 if b == 0 else B2
    out = {}
    for w in phrases(lang, b, prefixes):
        for s in range(-len(w) + MINLEN, len(blk) - MINLEN + 1):
            pl = tuple((blk[s + j], w[j]) for j in range(len(w)) if 0 <= s + j < len(blk))
            if len(pl) >= MINLEN and pl not in out:
                out[pl] = (w, s)
    return out


def hidden_init(texts):
    G["texts"] = texts
    sys.setrecursionlimit(10000)


def hidden_task(task):
    """One (text, language, model): single-block filter, then every pair of placements.
    Returns (ti, lang, model index, pairs, {coverage: survivors}, {coverage: undecided}, best survivors)."""
    ti, lang, mi = task
    name, ct, pt = G["texts"][ti]
    model = MODELS[mi]
    shift_free = model[1] == "a" and model[2] != "beau"
    alive = []
    for b in (0, 1):
        ok = []
        for pl, tag in placements(lang, b).items():
            eqs = [equation(model, pt[i], ct[i], k) for i, k in pl]
            st = decide(eqs, shift_free)
            if st != "unsat":
                ok.append((pl, tag, eqs))
        alive.append(ok)
    n1, n2 = len(placements(lang, 0)), len(placements(lang, 1))
    surv, und, best = {}, {}, []
    for pl1, t1, e1 in alive[0]:
        for pl2, t2, e2 in alive[1]:
            st = decide(e1 + e2, shift_free)
            if st == "unsat":
                continue
            cov = len(pl1) + len(pl2)
            d = surv if st == "sat" else und
            d[cov] = d.get(cov, 0) + 1
            if st == "sat":
                best.append((cov, t1, t2))
    best.sort(reverse=True)
    return ti, lang, mi, n1 * n2, surv, und, best[:20]


def encrypt_hidden(pt, key, alpha, model, e=0):
    """Planted answers: encipher with a full hidden alphabet (a 26-letter string) under one of MODELS."""
    _, kind, form, val = model
    x = {c: i for i, c in enumerate(alpha)}
    out = []
    for p, k in zip(pt, key):
        kv = (VALS[val][k] + e) if kind == "a" else x[k]
        y = (x[p] + kv) if form == "vig" else (x[p] - kv) if form == "var" else (kv - x[p])
        out.append(alpha[y % 26])
    return "".join(out)


# ---------------------------------------------------------------- planted material

GERMAN = ("ZWISCHENFEINERSCHATTIERUNGUNDDERABWESENHEITVONLICHTLIEGTDIENUANCEDERTAEUSCHUNGESWARVOELLIG"
          "UNSICHTBARWIEISTDASMOEGLICHSIEBENUTZTENDASERDMAGNETFELDDIEINFORMATIONWURDEGESAMMELTUNDAN"
          "EINENUNBEKANNTENORTUNTERDERERDEUEBERMITTELT")


def german_key(rng, w1="OSTNORDOST", w2="BERLINERUHR", d1=None, d2=None):
    """A 97-letter German key: running German text with the translated clue words under the clues,
    drifted a few places (d1, d2) against the English."""
    o = rng.randrange(len(GERMAN) - 97)
    k = list(GERMAN[o:o + 97])
    d1 = rng.randrange(-2, 4) if d1 is None else d1
    d2 = rng.randrange(-2, 1) if d2 is None else d2
    for w, s in ((w1, 21 + d1), (w2, 63 + d2)):
        k[s:s + len(w)] = w
    return "".join(k[:97]), d1, d2
