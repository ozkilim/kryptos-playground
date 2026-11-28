"""Idea 161: the key is the abscissa of a turning clock hand (a sine wave drawn on graph paper).

ABSCISSA (the x-coordinate) is the K2 key word, the plaintext says BERLIN CLOCK and the copper screen is an
S-curve. The x-coordinate of the tip of a clock hand that turns one step per letter is a sine wave. Lay the
wave over the alphabet strip and read off, for every letter, the alphabet cell it stands in:

    key(i) = round(c + A * sin(2*pi*(i - i0) / T))   (mod 26)

A smooth key that swings across the whole alphabet. The slow-dial test (idea 32) and the linear formula
mining (54, 92) do not cover it.

What is tested, exactly on the 24 clue letters (EASTNORTHEAST at 21-33, BERLINCLOCK at 63-73):

1. ONE HAND, every real period T from 4 to 200 letters, every amplitude up to 13, every phase and centre
   (so every grid in the plan is inside it; floor, ceiling and nearest rounding are the same family because
   the centre is free). Three ways of placing the wave on the text: along the 97 letters ("line"), restarting
   at each carved row ("carved": K4 is carved 4 + 31 + 31 + 31, so the half wave per row is T = 62), and
   restarting every 31 letters from K4's first letter ("k4rows"). Tableaux: Vigenere / Beaufort (variant
   Beaufort is a mirrored wave, so it is covered) on A-Z, KRYPTOS and every dictionary keyword alphabet in
   five layouts. Method: a three-letters-in-a-row pre-check that never rejects a true wave, then an exact
   branch and bound with a small linear program (kryptos/idea161_wave.py).
2. TWO HANDS (hour + minute: periods T and T/12, or T and T/60, minute hand at least 2 letters per turn,
   hour hand up to 720 / 3600 letters), along the line, on A-Z, KRYPTOS and the theme-word alphabets
   (shuffled controls: 1 on all of these, the other 19 on A-Z and KRYPTOS only, to keep the run short).
3. TRIANGLE WAVE (zigzag), period 4 to 200, amplitude 0.5 to 13, three placements, same small tableaux.

A fit must be exact on 24 letters with 4-6 free numbers, so chance fits are not expected. Every fit is
decrypted in full and scored. Controls: the identical run on shuffled K4s. Planted: a 24-step hand with
amplitude 12.5 on a dictionary tableau, a row-restart half wave, a two-hand clock and a triangle wave.

  python attacks/161_sine_clock_hand_key.py
"""
import math
import random
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kryptos import K4, CRIBS  # noqa: E402
from kryptos import wordkeys  # noqa: E402
from kryptos.ciphers.substitution import AZ  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import keyword_alphabet, shuffled_control  # noqa: E402
from kryptos.round11 import POS, SMOKE, dictionary_alphabets, english97, pmap  # noqa: E402
from kryptos.score import quadgram_score, word_coverage  # noqa: E402
from kryptos import idea161_wave as W  # noqa: E402

VARIANTS = ("line", "carved", "k4rows")
TWO = {12: (2 * math.pi / 720, 2 * math.pi / 24), 60: (2 * math.pi / 3600, 2 * math.pi / 120)}
N_TWO_FULL = 1     # shuffled K4s that get the two-hand test on every theme-word alphabet (the rest: A-Z, KRYPTOS)
PLAN_ENE = W.make_plan("line", POS[:13])
_S = {}


def init(ct, cribs, kinds=None):
    _S["p"] = [cribs[i] for i in POS]
    _S["c"] = [ct[i] for i in POS]
    _S["kinds"] = kinds


def sine_stream(k, variant):
    """Exact one-hand test of 24 key values. Returns (passed pre-check, hits, open cells)."""
    plan = W.PLANS[variant]
    if variant == "line" and not W.precheck(k[:13], PLAN_ENE):
        return False, [], 0          # EASTNORTHEAST alone already rules a wave out
    if variant == "line":
        _S["ene"] = _S.get("ene", 0) + 1
    pc = W.precheck(k, plan)
    hits, opened = [], 0
    for s, lo, hi in pc:
        wl = math.acos(1 - min(max(lo, W.L_MIN), 2.0) / 2)
        wh = math.acos(1 - max(min(hi, W.L_MAX), W.L_MIN) / 2)
        st, w, x, t, _ = W.fit_wave(W.unwrap(k, s), plan["xs"], max(wl - 1e-6, W.W_MIN), min(wh + 1e-6, W.W_MAX))
        if st == "hit":
            hits.append(("sine", variant, s, (1,), w, x))
        elif st == "open":
            opened += 1
    return bool(pc), hits, opened


def work_sine(chunk):
    """Tier 1: one hand on every alphabet of the chunk."""
    n, passed, hits, opened = 0, {v: 0 for v in VARIANTS}, [], 0
    _S["ene"] = 0
    for name, m in chunk:
        for lay, form, k in W.key_streams(m, _S["p"], _S["c"]):
            for v in VARIANTS:
                n += 1
                ok, h, o = sine_stream(k, v)
                passed[v] += ok
                opened += o
                hits += [(name, m, lay, form) + x for x in h]
    passed["ene"] = _S["ene"]
    return n, passed, hits, opened


def small_stream(k, kinds):
    """Two hands / triangle / nearest miss on one stream of 24 key values. Returns (tests, hits, open, margin)."""
    n, hits, opened, margin = 0, [], 0, None
    cuts = sorted(set(k))
    if "two" in kinds:
        xs = W.PLANS["line"]["xs"]
        for mult, (wl, wh) in TWO.items():
            n += 1
            for s in cuts:
                st, w, x, t, _ = W.fit_wave(W.unwrap(k, s), xs, wl, wh, mults=(1, mult), max_lp=3000)
                if st == "hit":
                    hits.append(("two", "line", s, (1, mult), w, x))
                elif st == "open":
                    opened += 1
    if "tri" in kinds:
        for v in VARIANTS:
            n += 1
            plan = W.PLANS[v]
            if any(k[a] != k[b] for a, b in plan["eq"]):
                continue
            for s in cuts:
                st, par, _ = W.fit_triangle(W.unwrap(k, s), plan["xs"])
                if st == "hit":
                    hits.append(("tri", v, s, None, None, par))
                elif st == "open":
                    opened += 1
    if "margin" in kinds:
        margin, exact = -1e9, True
        for s in cuts:
            mg, ex = W.best_margin(W.unwrap(k, s), W.PLANS["line"]["xs"], floor=margin)
            margin, exact = max(margin, mg), exact and ex
        opened += not exact
    return n, hits, opened, margin


def work_small(chunk):
    """Tier 2: two hands, triangle wave and (base tableaux only) the nearest miss of one hand."""
    n, hits, opened, margins = 0, [], 0, []
    for item in chunk:
        name, m = item[:2]
        for lay, form, k in W.key_streams(m, _S["p"], _S["c"]):
            if len(item) > 2 and lay != item[2]:
                continue
            a, h, o, mg = small_stream(k, _S["kinds"])
            n += a
            opened += o
            hits += [(name, m, lay, form) + x for x in h]
            if mg is not None:
                margins.append((mg, name, lay, form))
    return n, hits, opened, margins


def readings(ct, hit):
    """Every full decryption a fit allows (the 24 letters do not pin the wave exactly); best first."""
    name, m, lay, form, kind, variant, s, mults, w, x = hit
    xs97 = [v - W.CENTRE[variant] for v in W.INDEX[variant]]
    out = []
    if kind == "tri":
        cands = [("T=%.3f phase=%.3f A=%.2f c=%.2f" % (1 / x[0], x[1], x[2], x[3]), W.tri_values(xs97, *x))]
    else:
        kv = [W.wave_values(x, [xs97[i] for i in POS], w, mults)]
        band = [(w, x)] + W.feasible_band(kv[0], [xs97[i] for i in POS], w, mults)
        cands = []
        for ww, xx in band:
            amps = "+".join("%.2f" % math.hypot(xx[1 + 2 * j], xx[2 + 2 * j]) for j in range(len(mults)))
            cands.append(("T=%.3f A=%s c=%.2f" % (2 * math.pi / ww, amps, xx[0] + 13 + s),
                          W.wave_values(xx, xs97, ww, mults)))
    for desc, vals in cands:
        pt = W.apply_key(ct, m, lay, form, W.rewrap(vals, s))
        out.append((quadgram_score(pt), pt, desc))
    out.sort(reverse=True)
    return out


def search(ct, cribs, alphas, tri_set, two_set, base):
    """The whole test on one ciphertext. Returns a dict of counts, hits (with readings) and nearest misses."""
    res = {"n": 0, "passed": {v: 0 for v in VARIANTS + ("ene",)}, "hits": [], "open": 0, "margins": []}
    for n, passed, hits, opened in pmap(work_sine, alphas, init, (ct, cribs)):
        res["n"] += n
        res["open"] += opened
        res["hits"] += hits
        for v in passed:
            res["passed"][v] += passed[v]
    for items, kinds in ((tri_set, ("tri",)), (two_set, ("two",)), ([(n_, m_, la[0]) for n_, m_ in base for la in W.layouts(m_)], ("margin",))):
        if not items:
            continue
        for n, hits, opened, margins in pmap(work_small, items, init, (ct, cribs, kinds), chunk=1):
            res["n"] += n
            res["open"] += opened
            res["hits"] += hits
            res["margins"] += margins
    res["read"] = []
    for h in res["hits"]:
        r = readings(ct, h)
        res["read"].append((r[0][0], word_coverage(r[0][1]), r[0][1], h[:7], r[0][2], len(r)))
    res["read"].sort(reverse=True)
    res["best_margin"] = max(res["margins"])[0] if res["margins"] else None
    return res


def small_alphabets():
    seen, out = {AZ}, [("(A-Z)", AZ)]
    for w in ["KRYPTOS"] + wordkeys.theme_words():
        m = keyword_alphabet(w)
        if m not in seen:
            seen.add(m)
            out.append((w, m))
    return out


def plant(rng, alphas, kind, variant="line"):
    """Encrypt English with a wave key. Returns (ct, cribs, plaintext, wanted setting)."""
    name, m = rng.choice(alphas)
    lay = rng.choice([x[0] for x in W.layouts(m)])
    form = rng.choice(("vig", "beau"))
    pt = english97(rng)
    xs = [v - W.CENTRE[variant] for v in W.INDEX[variant]]
    c, ph = rng.random() * 26, rng.random() * 2 * math.pi
    if kind == "sine":          # the plan's planted hand: 24 steps a turn, amplitude 12.5
        T = 62.0 if variant != "line" else 24.0
        key = [math.floor(c + 12.5 * math.sin(2 * math.pi * x / T + ph)) % 26 for x in xs]
    elif kind == "two":         # hour hand 144 letters a turn, minute hand 12
        ph2 = rng.random() * 2 * math.pi
        key = [math.floor(c + 8.0 * math.sin(2 * math.pi * x / 144 + ph) + 4.5 * math.sin(2 * math.pi * x / 12 + ph2)) % 26
               for x in xs]
    else:                       # triangle wave, period 34, amplitude 11
        key = [v % 26 for v in W.tri_values(xs, 1 / 34.0, rng.random(), 11.0, c)]
    ct = W.apply_key(pt, m, lay, form, key, encrypt=True)
    return ct, {i: pt[i] for i in CRIBS}, pt, (name, m, lay, form, kind, variant)


def found(res, want, pt):
    """(setting found exactly, letters of the plaintext read back by the best reading of that setting)."""
    for sc, cov, text, h, desc, n in res["read"]:
        if h[:6] == want:
            return True, sum(a == b for a, b in zip(text, pt)), sc
    return False, 0, None


if __name__ == "__main__":
    t0 = time.time()
    alphas = dictionary_alphabets(mixed=False)
    small = small_alphabets()[:12] if SMOKE else small_alphabets()
    base = small[:2]
    n_ctrl = 2 if SMOKE else 20
    with Experiment("sine-wave key: the abscissa of a turning clock hand", puzzle="k4",
                    notes="one hand: any real period 4-200, amplitude <= 13, any phase/centre, 3 placements, %d keyword "
                          "alphabets x 5 layouts x Vig/Beaufort; two hands (T/12, T/60) and triangle wave on %d small "
                          "tableaux; exact on 24 clue letters" % (len(alphas), len(small)), cribs_forced=True) as ex:
        k4 = search(K4, CRIBS, alphas, small, small, base)
        ex.count(k4["n"])
        print("alphabets: %d (+%d small tableaux); key streams x wave kinds tested on K4: %d" % (len(alphas), len(small), k4["n"]))
        print("K4: exact fits %d; undecided cells %d; streams passing the three-in-a-row pre-check %s"
              % (len(k4["hits"]), k4["open"], k4["passed"]))
        print("K4: nearest miss of one hand on A-Z/KRYPTOS tableaux: margin %.3f (0 or more = fit) %s"
              % (k4["best_margin"], max(k4["margins"])[1:]))
        for r in k4["read"][:10]:
            ex.add(r[2], setting=str(r[3]), wave=r[4])
            print("   fit %s %s readings=%d  quadgram %.2f coverage %.2f\n      %s" % (r[3][0:1] + r[3][2:], r[4], r[5], r[0], r[1], r[2]))
        print("   [%.0fs]" % (time.time() - t0), flush=True)
        ctrl = []
        for seed in range(1, n_ctrl + 1):
            c = search(shuffled_control(seed), CRIBS, alphas, small, small if seed <= N_TWO_FULL else base, base)
            ctrl.append(c)
            print("shuffled %2d: fits %d, undecided %d, pre-check %s, nearest miss %.3f, best reading %s  [%.0fs]"
                  % (seed, len(c["hits"]), c["open"], c["passed"], c["best_margin"],
                     ("%.2f" % c["read"][0][0]) if c["read"] else "-", time.time() - t0), flush=True)
        rng = random.Random(161)
        ok, total = 0, 0
        for kind, variant, pool in (("sine", "line", alphas), ("sine", "carved", alphas), ("two", "line", small),
                                    ("tri", "line", small)):
            ct, cribs, pt, want = plant(rng, pool, kind, variant)
            r = search(ct, cribs, alphas if kind == "sine" else [], small if kind == "tri" else [],
                       small if kind == "two" else [], [])
            f, back, sc = found(r, want, pt)
            ok += f
            total += 1
            print("planted %s/%s on %s %s %s -> found=%s, read back %d/97 (quadgram %s; fits in all %d)  [%.0fs]"
                  % (kind, variant, want[0], want[2], want[3], f, back, sc and round(sc, 2), len(r["hits"]), time.time() - t0), flush=True)
        print("planted recovered: %d/%d" % (ok, total))
        cf = [len(c["hits"]) for c in ctrl]
        cm = sorted(c["best_margin"] for c in ctrl)
        cp = sorted(c["passed"]["ene"] for c in ctrl)
        print("controls: fits %s; nearest miss min %.3f median %.3f max %.3f; EASTNORTHEAST-only pre-check passes min %d median %d max %d"
              % (cf, cm[0], cm[len(cm) // 2], cm[-1], cp[0], cp[len(cp) // 2], cp[-1]))
        print("K4 rank: nearest miss better than %d of %d controls; EASTNORTHEAST-only passes (%d) above %d of %d"
              % (sum(k4["best_margin"] > x for x in cm), len(cm), k4["passed"]["ene"], sum(k4["passed"]["ene"] > x for x in cp), len(cp)))
        cb = max([c["read"][0][0] for c in ctrl if c["read"]], default=-99)
        kb = k4["read"][0][0] if k4["read"] else -99
        print("VERDICT:", "K4 has a fit that beats every control - inspect the reading above" if k4["hits"] and kb > cb + 0.5 else
              "no signal (K4 %d fits, best reading %s; shuffled fits %s, best reading %s)"
              % (len(k4["hits"]), kb if k4["hits"] else "-", cf, cb if cb > -99 else "-"))
