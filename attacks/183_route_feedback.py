#!/usr/bin/env python3
"""Idea 183: LAYER TWO read literally: the cipher text, turned by K3's grid rotation, is its own key.

In plain words. K3 was made by turning a sheet of letters twice. Take the K4 sheet, turn it the same way, lay
the turned sheet over the unturned one, and every place i now has a partner place pi(i). The letter at the
partner is the key letter for place i on the tableau:

  cipher-fed   C[i] = F(P[i], C[pi(i)])   all 97 key letters are carved, so each of the 24 clue letters is one
                                          exact check and a route that fits decodes the whole text at once
  plain-fed    C[i] = F(P[i], P[pi(i)])   checked wherever i and pi(i) are both clue places, then decoded orbit
                                          by orbit from the clue letters

Routes pi (kryptos/idea183_route.py), 97 cells or 98 with the '?' in front, each also inverted:
  double   K3's move: rows of w1, quarter turn, rows of w2, quarter turn; w1, w2 = 2..49, either direction
  single   one quarter turn, column reading, column and row boustrophedon at widths 2..49; plain reversal
  carved   the carved rows (?)OBKR + 31 + 31 + 31 read the same five ways, and turned a second time
  decim    i -> a*i + b mod 97 and mod 98 (a coprime)
F: Vigenere, Beaufort, variant Beaufort; alphabets A-Z, KRYPTOS, theme words and every dictionary keyword
alphabet in five layouts (plain / cipher / key numbered on the keyword alphabet or A-Z).

Tests.
  0. Any-tableau gate: two clue places with the same plain and partner letter must have the same cipher letter
     (and the two other ways round). Routes that break it are dropped for every tableau at once.
  1. Exact count of the clue letters that fit, for every route x alphabet x layout x form (bit-parallel over
     the routes). A true setting fits all 24. With ~50,000 routes x 3.3M tableaux, 10-12 fits happen by chance
     thousands of times, so the idea's '10+ of 24' bar is reported but the decision is: all checks fit, or far
     above the shuffled controls.
  2. One hidden alphabet for plain, cipher and key (cipher-fed): exact solver of idea 143 on every route that
     passes the gate; witness alphabets are decoded and scored.
  3. Clue-free read-out: every route on A-Z and KRYPTOS, three forms, decoded in full (cipher-fed) and scored
     with quadgrams; K4's best against shuffled K4s.
Controls: 50 shuffled K4s (routes, gate, theme alphabets), fewer on the dictionary / hidden / read-out stages.
Planted (the script fails unless all are found): K3's own setting (24 then 8) cipher-fed on KRYPTOS; a
decimation cipher-fed Beaufort on PALIMPSEST; a double rotation plain-fed on SHADOW; a rotation on a random
hidden alphabet. NOTE: a cipher-fed route is a closed loop, so it can only be enciphered when the plain letters
on each loop add up right; the planted texts have one non-clue letter per loop changed to make that so.

  python attacks/183_route_feedback.py
"""
import random
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from kryptos import CRIBS, K4  # noqa: E402
from kryptos import idea183_route as R  # noqa: E402
from kryptos import idea143_chains as H  # noqa: E402
from kryptos import wordkeys  # noqa: E402
from kryptos.ciphers.substitution import AZ, KRYPTOS_ALPHABET as KR  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import keyword_alphabet, shuffled_control  # noqa: E402
from kryptos.round11 import SMOKE, dictionary_alphabets, english97, pmap  # noqa: E402
from kryptos.score import quadgram_score, word_coverage  # noqa: E402

WIDTHS = [4, 5, 7, 8, 24, 31] if SMOKE else list(range(2, 50))
NCTRL = 4 if SMOKE else 50          # shuffled K4s: routes, gate, A-Z / KRYPTOS / theme alphabets
NDICT = 1 if SMOKE else 3           # of these, on the whole dictionary
NHID = 1 if SMOKE else 5            # hidden-alphabet solver
NREAD = 2 if SMOKE else 20          # clue-free read-out
CMIN, CDET = 9, 12                  # cipher-fed: counted from 9 fits, listed from 12
PMIN, PDET = 5, 7                   # plain-fed: exact fits with 5+ checks counted, listed from 7

TEXTS = []          # (label, ciphertext)
CIDX = {}           # text index -> (keys, masks, applicable)
PKEYS, PMASK, PN = [], {}, []
TLIST = []
_T = {}


def message(rng):
    pt = list(english97(rng))
    for i, ch in CRIBS.items():
        pt[i] = ch
    return "".join(pt)


def find_route(fam, name):
    return R.ALIAS[(fam, name)]


def planted(rng):
    """[(label, ciphertext, plaintext, spec)]"""
    out = []
    r = find_route("double", (97, 24, "cw", 8, "cw", 0))
    ct, pt = R.encrypt_cfed(message(rng), R.ROUTES[r][2], KR, KR, KR, "vig", rng)
    assert ct, "K3's route has a loop made of clue places only"
    out.append(("planted 1: K3 rotation 24 then 8, cipher-fed Vigenere, KRYPTOS", ct, pt,
                {"mode": "C", "route": r, "alpha": "KRYPTOS", "lay": "M/M/M", "form": "vig"}))
    m = keyword_alphabet("PALIMPSEST")
    for b in range(11, 97):             # the first b whose fixed point is not a clue place
        r = find_route("decim97", (5, b))
        ct, pt = R.encrypt_cfed(message(rng), R.ROUTES[r][2], AZ, m, m, "beau", rng)
        if ct:
            break
    out.append(("planted 2: decimation 5i+%d mod 97, cipher-fed Beaufort, PALIMPSEST" % b, ct, pt,
                {"mode": "C", "route": r, "alpha": "PALIMPSEST", "lay": "AZ/M/M", "form": "beau"}))
    tab = R.plain_keys()
    r = next(r for r, (f, n, _) in enumerate(R.ROUTES)
             if f == "double" and 9 <= 24 - R.ROUTE_CP[r].translate(tab).count(b"?") <= 12)
    m = keyword_alphabet("SHADOW")
    pt = message(rng)
    out.append(("planted 3: double rotation %s, plain-fed variant, SHADOW" % (R.ROUTES[r][1],),
                R.encrypt_pfed(pt, R.ROUTES[r][2], m, AZ, m, "var"), pt,
                {"mode": "P", "route": r, "alpha": "SHADOW", "lay": "M/AZ/M", "form": "var"}))
    return out


def planted_hidden(rng):
    al = "".join(rng.sample(AZ, 26))
    for w in (7, 8, 5, 24, 31, 4):      # the first width whose loops are not made of clue places only
        r = find_route("single", ("cw", 97, w, 0))
        ct, pt = R.encrypt_cfed(message(rng), R.ROUTES[r][2], al, al, al, "vig", rng)
        if ct:
            break
    assert ct
    return ("planted 4: single rotation width %d, cipher-fed Vigenere, hidden alphabet" % w, ct, pt,
            {"route": r, "form": "vig", "alpha": al})


# ------------------------------------------------------------------ stage 0: routes, gate, natural tableaux
def index_work(chunk):
    out = []
    for t in chunk:
        ct = TEXTS[t][1]
        cl = "".join(ct[i] for i in R.POS)
        tab = R.cipher_keys(ct)
        fam = {}
        for r, cp in enumerate(R.ROUTE_CP):
            fam.setdefault(cp.translate(tab).decode(), R.ROUTES[r][0])
        st = Counter()
        keep = []
        for key, f in fam.items():
            st[("keys", f)] += 1
            g2 = R.gate(key, cl, latin=False)
            g3 = R.gate(key, cl)
            if g2 is False:
                st[("dead2", f)] += 1
            if g3 is False:
                st[("dead3", f)] += 1
            else:
                keep.append(key)
                st[("rep", g3)] += 1
        # the natural tableaux, every route (gate or not): how many clue letters fit
        best = {}
        for an, m in (("AZ", AZ), ("KR", KR)):
            for form in R.FORMS:
                req = R.required(ct, m, m, m, form)
                for key, f in fam.items():
                    h = sum(map(str.__eq__, key, req))
                    st[("nat", h)] += 1
                    if h > best.get(f, (0,))[0]:
                        best[f] = (h, an, form, key)
        out.append((t, keep, R.make_masks(keep), st, best))
    return out


def build_plain_index():
    tab = R.plain_keys()
    seen = {}
    for cp in R.ROUTE_CP:
        key = cp.translate(tab).decode()
        if 24 - key.count("?") >= PMIN:
            seen.setdefault(key, None)
    PKEYS.extend(seen)
    PN.extend(24 - k.count("?") for k in PKEYS)
    PMASK.update(R.make_masks(PKEYS))


# ------------------------------------------------------------------ stage 1: known tableaux
def noop():
    pass


def scan_work(chunk):
    """chunk: [(name, alphabet)] -> (histogram, details, units)."""
    hist, det, units = Counter(), [], 0
    planes, bits, need = R.planes, R.bits, R.need
    pmget = PMASK.get
    for name, m in chunk:
        for lay, A, B, K in R.layouts(m):
            pa = [A.index(c) for c in R.PL]
            ib = {c: i for i, c in enumerate(B)}
            for t in TLIST:
                ct = TEXTS[t][1]
                keys, masks = CIDX[t]
                cmget = masks.get
                pc = [ib[ct[i]] for i in R.POS]
                for form in R.FORMS:
                    req = [K[need(p, c, form)] for p, c in zip(pa, pc)]
                    units += 1
                    ms = [x for x in (cmget((k, ch)) for k, ch in enumerate(req)) if x]
                    if len(ms) >= CMIN:
                        b0, b1, b2, b3, b4 = planes(ms)[:5]
                        for g in bits(b4 | (b3 & (b2 | b1 | b0))):
                            n = sum(1 for a, b in zip(keys[g], req) if a == b)
                            napp = 24 - keys[g].count("?")
                            hist[(t, "C", n)] += 1
                            if n == napp:
                                hist[(t, "Cfull")] += 1
                            if n >= CDET or n == napp:
                                det.append((t, "C", n, napp, name, lay, form, keys[g]))
                    ms = [x for x in (pmget((k, ch)) for k, ch in enumerate(req)) if x]
                    if len(ms) >= PMIN:
                        b0, b1, b2, b3, b4 = planes(ms)[:5]
                        for g in bits(b4 | b3 | (b2 & (b1 | b0))):
                            key = PKEYS[g]
                            n = sum(1 for a, b in zip(key, req) if a == b)
                            if n == PN[g] and R.gate(key, [ct[i] for i in R.POS]) is not False:
                                hist[(t, "P", n)] += 1
                                if n >= PDET:
                                    det.append((t, "P", n, n, name, lay, form, key))
    return hist, det, units


# ------------------------------------------------------------------ stage 2: one hidden alphabet
def hidden_work(chunk):
    out = []
    for t, key in chunk:
        ct = TEXTS[t][1]
        cl = "".join(ct[i] for i in R.POS)
        for form in R.FORMS:
            status, detail = H.decide(R.hidden_rows(key, cl, form), tries=3, try_nodes=4000, proof_nodes=60000)
            out.append((t, key, form, status, detail if status == "ok" else ""))
    return out


# ------------------------------------------------------------------ stage 3: clue-free read-out
def read_work(chunk):
    out = []
    for t in chunk:
        ct = TEXTS[t][1]
        top = []
        for an, m in (("AZ", AZ), ("KR", KR)):
            ix = [m.index(c) for c in ct]
            for form in R.FORMS:
                tbl = [[m[R.dec(c, k, form)] for k in range(26)] for c in range(26)]
                rows = [tbl[c] for c in ix]
                for r, (_, _, part) in enumerate(R.ROUTES):
                    text = "".join([rows[i][ix[j]] if j != 255 else "X" for i, j in enumerate(part)])
                    s = quadgram_score(text)
                    if len(top) < 3 or s > top[-1][0]:
                        top.append((s, an, form, r, text))
                        top.sort(reverse=True)
                        del top[3:]
        out.append((t, top))
    return out


def alpha_of(name):
    return AZ if name == "(A-Z)" else keyword_alphabet(name)


def lay_of(name, lay):
    return next(x for x in R.layouts(alpha_of(name)) if x[0] == lay)[1:]


def med(z):
    z = sorted(z)
    return z[len(z) // 2]


if __name__ == "__main__":
    t0 = time.time()
    rng = random.Random(183)
    n = R.setup(WIDTHS)
    fams = Counter(f for f, _, _ in R.ROUTES)
    print("routes: %d distinct partner maps %s" % (n, dict(fams)))
    plants = planted(rng)
    hplant = planted_hidden(rng)
    TEXTS.append(("K4", K4))
    TEXTS.extend(("shuffled %d" % s, shuffled_control(s)) for s in range(1, NCTRL + 1))
    P0 = len(TEXTS)
    TEXTS.extend((p[0], p[1]) for p in plants)
    HT = len(TEXTS)
    TEXTS.append((hplant[0], hplant[1]))
    ctrl = range(1, NCTRL + 1)

    theme = [("(A-Z)", AZ)]
    seen = {AZ}
    for w in ["KRYPTOS"] + wordkeys.theme_words() + ["PALIMPSEST", "SHADOW", "ABSCISSA"]:
        m = keyword_alphabet(w)
        if m not in seen:
            seen.add(m)
            theme.append((w, m))
    dic = [(nm, m) for nm, m in dictionary_alphabets(mixed=False, smoke_limit=400) if m not in seen]
    print("alphabets: %d theme, %d more from the dictionary; layouts 5, forms 3" % (len(theme), len(dic)))

    with Experiment("route feedback: the key letter is the cipher (or plain) letter at the partner cell of a "
                    "grid rotation / column route / decimation",
                    puzzle="k4", notes="%d routes; A-Z, KRYPTOS, %d keyword alphabets x 5 layouts x 3 forms; "
                    "any-tableau gate; hidden-alphabet solver; %d shuffled controls" % (n, len(theme) + len(dic) - 1, NCTRL),
                    cribs_forced=True) as ex:
        # ---- stage 0
        stats, bests = {}, {}
        for res in pmap(index_work, list(range(len(TEXTS))), noop, (), chunk=1):
            for t, keep, masks, st, best in res:
                CIDX[t] = (keep, masks)
                stats[t], bests[t] = st, best
        build_plain_index()
        print("\nstage 0 (%.0f s). any-tableau gate, cipher-fed: routes left of distinct clue patterns" % (time.time() - t0))
        for f in sorted(fams):
            def left(t, kind):
                return stats[t][("keys", f)] - stats[t][(kind, f)]
            print("   %-8s K4: %d patterns, %d pass the two-way gate, %d the three-way gate; shuffled three-way: min %d median %d max %d"
                  % (f, stats[0][("keys", f)], left(0, "dead2"), left(0, "dead3"),
                     min(left(t, "dead3") for t in ctrl), med(left(t, "dead3") for t in ctrl), max(left(t, "dead3") for t in ctrl)))
        tot = sum(len(CIDX[t][0]) for t in range(P0))
        print("   repeats that agree on a passing route (same plain + partner -> same cipher): K4 max %d; shuffled max: %s"
              % (max(k[1] for k in stats[0] if k[0] == "rep"),
                 dict(Counter(max(k[1] for k in stats[t] if k[0] == "rep") for t in ctrl))))
        print("   natural tableaux (A-Z, KRYPTOS x 3 forms), every route, clue letters that fit:")
        print("   K4 histogram: %s" % {h: c for (k, h), c in sorted(stats[0].items(), key=str) if k == "nat"})
        for f in sorted(fams):
            b = bests[0].get(f, (0, "", "", ""))
            z = [bests[t].get(f, (0,))[0] for t in ctrl]
            print("   %-8s K4 best %d of 24 (%s %s); shuffled best: min %d median %d max %d; controls at or above K4: %d of %d"
                  % (f, b[0], b[1], b[2], min(z), med(z), max(z), sum(1 for x in z if x >= b[0]), len(z)))
        print("   plain-fed: %d clue patterns with %d+ checks (most checks on one route: %d)" % (len(PKEYS), PMIN, max(PN)))

        # ---- stage 1
        hist, det, units = Counter(), [], 0
        TLIST[:] = range(len(TEXTS) - 1)
        for h, d, u in pmap(scan_work, theme, noop, (), chunk=4):
            hist.update(h)
            det.extend(d)
            units += u
        print("stage 1 theme alphabets done (%.0f s)" % (time.time() - t0), flush=True)
        thist = Counter(hist)
        TLIST[:] = range(1 + NDICT)
        done = 0
        for h, d, u in pmap(scan_work, dic, noop, (), chunk=150):
            hist.update(h)
            det.extend(d)
            units += u
            done += 1
            if done % 200 == 0:
                print("   %d chunks (%.0f s)" % (done, time.time() - t0), flush=True)
        ex.count(units * (len(CIDX[0][0]) + len(PKEYS)))

        def row(hh, t, mode, lo, hi):
            return [hh[(t, mode, x)] for x in range(lo, hi + 1)]
        print("\nstage 1 (%.0f s): %d tableau settings x texts; cipher-fed routes by clue letters that fit (9..16+), full fits"
              % (time.time() - t0, units))
        print("   theme alphabets (%d), K4:        %s  full %d" % (len(theme), row(thist, 0, "C", 9, 16), thist[(0, "Cfull")]))
        z = [max([x for x in range(9, 25) if thist[(t, "C", x)]] or [8]) for t in ctrl]
        k4b = max([x for x in range(9, 25) if thist[(0, "C", x)]] or [8])
        print("   theme alphabets, best fit: K4 %d; shuffled (%d): %s; controls at or above K4: %d; control full fits: %d"
              % (k4b, len(z), dict(sorted(Counter(z).items())), sum(1 for x in z if x >= k4b), sum(thist[(t, "Cfull")] for t in ctrl)))
        for t in range(1 + NDICT):
            print("   all alphabets, %-12s %s  best %d  full %d" % (TEXTS[t][0] + ":", row(hist, t, "C", 9, 16),
                  max([x for x in range(9, 25) if hist[(t, "C", x)]] or [8]), hist[(t, "Cfull")]))
        print("   plain-fed, exact fits by number of checks (5..12+):")
        print("   theme alphabets, K4:        %s" % row(thist, 0, "P", 5, 12))
        z = [max([x for x in range(5, 25) if thist[(t, "P", x)]] or [4]) for t in ctrl]
        k4p = max([x for x in range(5, 25) if thist[(0, "P", x)]] or [4])
        print("   theme alphabets, most checks on an exact fit: K4 %d; shuffled: %s; controls at or above K4: %d"
              % (k4p, dict(sorted(Counter(z).items())), sum(1 for x in z if x >= k4p)))
        for t in range(1 + NDICT):
            print("   all alphabets, %-12s %s  most checks %d" % (TEXTS[t][0] + ":", row(hist, t, "P", 5, 12),
                  max([x for x in range(5, 25) if hist[(t, "P", x)]] or [4])))

        # K4's best settings, decoded
        tabs = {}

        def routes(t, mode, key):
            if (t, mode) not in tabs:
                tabs[(t, mode)] = R.cipher_keys(TEXTS[t][1]) if mode == "C" else R.plain_keys()
            return R.routes_for(key, tabs[(t, mode)])
        print("\nK4's best settings, decoded:")
        k4 = sorted([d for d in det if d[0] == 0], key=lambda d: (d[1], -d[2]))
        shown = Counter()
        for t, mode, nfit, napp, name, lay, form, key in k4:
            if shown[mode] >= 6:
                continue
            shown[mode] += 1
            A, B, K = lay_of(name, lay)
            for r in routes(0, mode, key)[:2]:
                part = R.ROUTES[r][2]
                if mode == "C":
                    text, bad = R.decode_cfed(K4, part, A, B, K, form), napp - nfit
                else:
                    text, bad = R.decode_pfed(K4, part, A, B, K, form)
                tx = text.replace("?", "X")
                print("   %s-fed %d/%d %s %s %s %s %s: qg %.3f cov %.2f conflicts %d\n      %s"
                      % ("cipher" if mode == "C" else "plain", nfit, napp, name, lay, form, R.ROUTES[r][0], R.ROUTES[r][1],
                         quadgram_score(tx), word_coverage(tx), bad, text))
                ex.add(tx, setting="%s-fed %s %s %s %s %s" % (mode, name, lay, form, R.ROUTES[r][0], R.ROUTES[r][1]))

        # planted
        ok = 0
        for n_, (label, ct, pt, spec) in enumerate(plants):
            t = P0 + n_
            part = R.ROUTES[spec["route"]][2]
            hit = [d for d in det if d[0] == t and d[1] == spec["mode"] and d[2] == d[3] and d[4] == spec["alpha"]
                   and d[5] == spec["lay"] and d[6] == spec["form"] and spec["route"] in routes(t, spec["mode"], d[7])]
            full = [d for d in det if d[0] == t and d[1] == spec["mode"] and d[2] == d[3]
                    and (spec["mode"] == "C" or d[2] >= 9)]
            A, B, K = lay_of(spec["alpha"], spec["lay"])
            if spec["mode"] == "C":
                text, bad = R.decode_cfed(ct, part, A, B, K, spec["form"]), 0
            else:
                text, bad = R.decode_pfed(ct, part, A, B, K, spec["form"])
            same = sum(1 for a, b in zip(text, pt) if a == b)
            wrong = sum(1 for a, b in zip(text, pt) if a != b and a != "?")
            good = bool(hit) and wrong == 0 and bad == 0 and (same == 97 if spec["mode"] == "C" else same >= 40)
            ok += good
            print("%s: %s with %d/%d checks; exact fits of this kind on the text: %d; read back %d/97, wrong %d"
                  % (label, "FOUND" if hit else "missed", hit[0][2] if hit else 0, hit[0][3] if hit else 0, len(full), same, wrong))

        # ---- stage 2
        items = [(t, key) for t in list(range(1 + NHID)) + [HT] for key in CIDX[t][0]]
        hres = Counter()
        wit = []
        for res in pmap(hidden_work, items, noop, (), chunk=300):
            for t, key, form, status, al in res:
                hres[(t, status)] += 1
                if status == "ok":
                    wit.append((t, key, form, al))
        ex.count(len(items) * 3)
        print("\nstage 2 (%.0f s): one hidden alphabet, cipher-fed, routes that pass the gate x 3 forms" % (time.time() - t0))
        for t in list(range(1 + NHID)) + [HT]:
            print("   %-12s impossible %d, possible %d, undecided %d" % (TEXTS[t][0][:12], hres[(t, "none")], hres[(t, "ok")], hres[(t, "undecided")]))
        hb = {}
        for t, key, form, al in wit:
            for r in routes(t, "C", key)[:1]:
                text = R.decode_cfed(TEXTS[t][1], R.ROUTES[r][2], al, al, al, form).replace("?", "X")
                s = quadgram_score(text)
                if t not in hb or s > hb[t][0]:
                    hb[t] = (s, form, r, al, text)
        for t in sorted(hb):
            s, form, r, al, text = hb[t]
            print("   %-12s best witness read-out qg %.3f cov %.2f (%s %s %s, alphabet %s)%s"
                  % (TEXTS[t][0][:12], s, word_coverage(text), form, R.ROUTES[r][0], R.ROUTES[r][1], al, "\n      " + text if t == 0 else ""))
            if t == 0:
                ex.add(text, setting="hidden alphabet %s %s %s %s" % (al, form, R.ROUTES[r][0], R.ROUTES[r][1]))
        hgood = any(t == HT and form == hplant[3]["form"] and hplant[3]["route"] in routes(HT, "C", key) for t, key, form, al in wit)
        print("%s: %s" % (hplant[0], "ACCEPTED (possible, with a witness alphabet)" if hgood else "missed"))
        ok += hgood

        # ---- stage 3
        reads = {}
        for res in pmap(read_work, list(range(1 + NREAD)) + [P0], noop, (), chunk=1):
            for t, top in res:
                reads[t] = top
        ex.count((2 + NREAD) * 6 * n)
        print("\nstage 3 (%.0f s): clue-free read-out, cipher-fed, every route, A-Z and KRYPTOS x 3 forms" % (time.time() - t0))
        for s, an, form, r, text in reads[0]:
            cl = sum(1 for i, ch in CRIBS.items() if text[i] == ch)
            print("   K4 %.3f cov %.2f clue letters %d/24 %s %s %s %s\n      %s" % (s, word_coverage(text), cl, an, form, R.ROUTES[r][0], R.ROUTES[r][1], text))
            ex.add(text, setting="read-out %s %s %s %s" % (an, form, R.ROUTES[r][0], R.ROUTES[r][1]))
        z = sorted(reads[t][0][0] for t in range(1, 1 + NREAD))
        print("   best quadgram score: K4 %.3f; shuffled (%d): min %.3f median %.3f max %.3f; controls at or above K4: %d"
              % (reads[0][0][0], len(z), z[0], med(z), z[-1], sum(1 for x in z if x >= reads[0][0][0])))
        s, an, form, r, text = reads[P0][0]
        rgood = r == plants[0][3]["route"] and text == plants[0][2]
        ok += rgood
        print("   planted 1 read-out: %.3f %s %s %s -> %s" % (s, an, form, R.ROUTES[r][1], "RECOVERED" if rgood else "missed"))

        print("\nplanted: %d/%d; total route x setting tests: %d; %.0f s" % (ok, len(plants) + 2, ex.tried, time.time() - t0))
        if ok != len(plants) + 2:
            print("PLANTED TEST FAILED")
            sys.exit(1)
