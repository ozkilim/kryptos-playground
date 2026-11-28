"""Idea 181: the solved text laid over its own cipher rows is the code chart.

PALIMPSEST: write the K1-K3 plaintext over the carved K1-K3 cipher rows. Every carved cell then holds
two letters (the carved cipher letter and the solved plain letter), and every carved column is a small
list of such pairs. K4 sits under the same columns. To read a K4 letter by hand: find it higher up in
its own column and read the other letter on that cell. Sanborn: "the answers to the first three
passages contain clues to the fourth", and you need "just to be able to read". Ideas 85/106 counted
through one text and idea 160 stepped inside one text; nobody had used the cipher panel and its
plaintext TOGETHER as a dictionary.

What is run (kryptos/idea181_overlay.py has the exact definitions):

  direction  find the K4 letter in the CIPHER layer and read the plain layer, or find it in the PLAIN
             layer and read the cipher layer
  rows       K1 only, K2 only, K1+K2 (rows 0-13), K3 only (rows 14-24), all 25 rows; K3 with its
             plaintext written in reading order, or with each K3 cell standing for itself
  column     rows left-aligned, right-aligned, or mirrored (two ways), shifted by -3..+3 cells
  pick       nearest above, first from the top, 2nd/3rd from top or bottom, occurrence chosen by the K4
             row number (8 single-valued rules); every occurrence in the column, or in the column and
             its 1-2 neighbours each side (3 multi-valued rules)

  2 x 7 x 28 x 11 = 4,312 settings. For each one, exactly:
    * clue letters: how many of the 24 known plain letters are produced (single) or contained (multi)
    * found letters: how many of the 97 K4 letters occur in their column at all. If K4 was written
      this way, all 97 must (this test does not need the clue letters).
  Because wide rules contain more by chance, each count is also turned into a z-score against the
  same setting on 1,000 shuffled K4s, and K4's best z is compared with each shuffle's best z.

  Readability: for the 'every occurrence' settings the full 97 letters are decoded with a beam search
  on the big quadgram model (clue letters forced where the setting contains them; a letter that is not
  found is left free), for K4, 30 shuffled K4s and K4 with its carved rows swapped.

  Planted tests: messages written the idea's way (the writer picks, in the column, a cell whose
  reading is the plain letter) must be found: top clue count / z of all settings, and read back.
"""
import itertools
import random
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kryptos import CRIBS, K4  # noqa: E402
from kryptos import idea181_overlay as H  # noqa: E402
from kryptos.data import DATA_DIR  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import shuffled_control  # noqa: E402
from kryptos.round11 import SMOKE, pmap  # noqa: E402
from kryptos.score import Quadgrams, word_coverage  # noqa: E402

SETTINGS = H.all_settings(bool(SMOKE))
IDX = {s: k for k, s in enumerate(SETTINGS)}
IS_SINGLE = [s[5] in H.SINGLE for s in SETTINGS]
ANY0 = [k for k, s in enumerate(SETTINGS) if s[5] == "any"]
BEAM_TOP = 6 if SMOKE else 40          # 'any' settings decoded per text (those with most letters found)
ENE, BC = "EASTNORTHEAST", "BERLINCLOCK"
PLANTS = (
    (("c>p", "K1+K2", "order", "LL", 0, "above"), "words"),
    (("p>c", "all", "order", "RR", 1, "top"), "words"),
    (("c>p", "K1+K2", "order", "LL", 0, "above"), "prose"),
    (("c>p", "all", "order", "LL", 0, "any"), "prose"),
    (("p>c", "K1+K2", "order", "LR", -1, "any+-1"), "prose"),
)
_S = {}


def big():
    if "big" not in _S:
        _S["big"] = Quadgrams(DATA_DIR / "english" / "quadgrams_big.txt")
    return _S["big"]


def scan(ct, cribs):
    """(clue counts, found counts) over all settings."""
    hs, es = [], []
    for s in SETTINGS:
        h, e = H.stats(ct, cribs, s)
        hs.append(h)
        es.append(e)
    return hs, es


def decode(ct, cribs, es, only=None):
    """Beam-decode the 'any' settings with the most letters found. Sorted best English first."""
    ks = sorted(ANY0, key=lambda k: -es[k])[:BEAM_TOP]
    if only is not None and only not in ks:
        ks.append(only)
    out = []
    for k in ks:
        sc, t = H.beam(H.candidates(ct, SETTINGS[k], cribs), big())
        out.append((sc, t, k, es[k]))
    return sorted(out, reverse=True)


def init():
    pass


def work(jobs):
    out = []
    for tag, ct, cribs, want, only in jobs:
        hs, es = scan(ct, cribs)
        out.append((tag, hs, es, decode(ct, cribs, es, only) if want else None))
    return out


def row_swaps():
    """K4 with its three full carved rows in another order (OBKR stays)."""
    rows = [K4[4:35], K4[35:66], K4[66:97]]
    return [("rows %d%d%d" % p, K4[:4] + "".join(rows[i] for i in p))
            for p in itertools.permutations(range(3)) if p != (0, 1, 2)]


def make_plant(spec, rng):
    s, kind = spec
    if kind == "words":
        pt = None
        while pt is None:
            pt = H.word_message(s, rng)
        ct, bad = H.encode(pt, s, rng)
    else:
        pt, ct, bad = H.plant(s, rng, draws=30 if SMOKE else 400)
    return pt, ct, bad, {i: pt[i] for i in CRIBS}


def zs(vals, mu, sd):
    return [(v - m) / d if d > 0 else 0.0 for v, m, d in zip(vals, mu, sd)]


def moments(rows):
    n = len(rows)
    mu = [sum(c) / n for c in zip(*rows)]
    sd = [(sum((x - m) ** 2 for x in c) / n) ** 0.5 for c, m in zip(zip(*rows), mu)]
    return mu, sd


if __name__ == "__main__":
    with Experiment("K1-K3 plaintext over its cipher rows as a column dictionary for K4", puzzle="k4",
                    notes="%d settings: 2 directions x 7 row sets x 4 alignments x shifts x 11 pick rules; clue "
                          "letters and found letters exact, beam decode of the multi-valued settings"
                          % len(SETTINGS), cribs_forced=False) as ex:
        rng = random.Random(181)
        for s in SETTINGS:
            H.table(s)                                     # built once, inherited by the workers
        planted = [(spec,) + make_plant(spec, rng) for spec in PLANTS]
        nshuf = 20 if SMOKE else 1000
        nbeam = 3 if SMOKE else 30
        jobs = [("K4", K4, CRIBS, True, None)]
        jobs += [("shuffled %d" % sd, shuffled_control(sd), CRIBS, sd <= nbeam, None) for sd in range(1, nshuf + 1)]
        jobs += [(tag, ct, CRIBS, True, None) for tag, ct in row_swaps()]
        jobs += [("plant %d" % k, p[2], p[4], True, IDX.get(p[0][0])) for k, p in enumerate(planted)]
        got = {}
        for part in pmap(work, jobs, init, (), chunk=1):
            for tag, hs, es, dec in part:
                got[tag] = (hs, es, dec)
        ex.count(len(SETTINGS))
        shuf = ["shuffled %d" % sd for sd in range(1, nshuf + 1)]
        mu_h, sd_h = moments([got[t][0] for t in shuf])
        mu_e, sd_e = moments([got[t][1] for t in shuf])

        def summary(tag):
            hs, es, dec = got[tag]
            zh, ze = zs(hs, mu_h, sd_h), zs(es, mu_e, sd_e)
            ks = max((k for k in range(len(SETTINGS)) if IS_SINGLE[k]), key=lambda k: (hs[k], es[k]))
            kz, ke = max(range(len(SETTINGS)), key=lambda k: zh[k]), max(range(len(SETTINGS)), key=lambda k: ze[k])
            ka = max(ANY0, key=lambda k: es[k])
            return {"single": hs[ks], "ks": ks, "zh": zh[kz], "kz": kz, "ze": ze[ke], "ke": ke,
                    "any": es[ka], "ka": ka, "eng": dec[0][0] if dec else None, "dec": dec}

        R = {t: summary(t) for t in got}
        k4 = R["K4"]
        hs, es, _ = got["K4"]
        print("settings: %d (%d single-valued, %d multi-valued)" % (len(SETTINGS), sum(IS_SINGLE),
                                                                  len(SETTINGS) - sum(IS_SINGLE)))
        print("K4 single-valued rules: clue letters produced, histogram %s"
              % dict(sorted(Counter(h for h, f in zip(hs, IS_SINGLE) if f).items())))
        top = sorted((k for k in range(len(SETTINGS)) if IS_SINGLE[k]), key=lambda k: (-hs[k], -es[k]))[:5]
        for k in top:
            r = H.read(K4, SETTINGS[k])
            ex.add(r.replace("?", "X"), setting=H.name(SETTINGS[k]))
            print("   %d/24, %d/97 found  %s  [%s]" % (hs[k], es[k], r, H.name(SETTINGS[k])))
        print("K4 best z of the clue count (any rule): %.2f  [%s: %d/24, shuffled mean %.2f]"
              % (k4["zh"], H.name(SETTINGS[k4["kz"]]), hs[k4["kz"]], mu_h[k4["kz"]]))
        print("K4 letters found in their own column ('any', no neighbours): best %d/97  [%s]; 97 needed"
              % (k4["any"], H.name(SETTINGS[k4["ka"]])))
        print("   histogram over the %d such settings: %s" % (len(ANY0), dict(sorted(Counter(es[k] for k in ANY0).items()))))
        print("K4 best z of the found count (any rule): %.2f  [%s: %d/97, shuffled mean %.2f]"
              % (k4["ze"], H.name(SETTINGS[k4["ke"]]), es[k4["ke"]], mu_e[k4["ke"]]))
        full = [k for k in range(len(SETTINGS)) if hs[k] == 24]
        print("K4 settings with all 24 clue letters produced/contained: %d%s" % (
            len(full), "".join("\n   " + H.name(SETTINGS[k]) for k in full[:10])))
        print("K4 beam decodes of the %d 'any' settings with most letters found (English needs about -5.1):" % BEAM_TOP)
        for sc, t, k, e in k4["dec"][:5]:
            ex.add(t, setting=H.name(SETTINGS[k]), beam=round(sc, 3))
            print("   %.2f  cover %.2f  %d/97 found  clue %d/24  %s  [%s]%s" % (
                sc, word_coverage(t), e, sum(t[i] == p for i, p in CRIBS.items()), t, H.name(SETTINGS[k]),
                "  ENE+BC IN PLACE" if t[21:34] == ENE and t[63:74] == BC else ""))

        def dist(key, tags, ref):
            v = sorted(R[t][key] for t in tags)
            return "%s to %s, median %s; at or above K4's %s: %d of %d" % (
                fmt(v[0]), fmt(v[-1]), fmt(v[len(v) // 2]), fmt(ref), sum(x >= ref for x in v), len(v))

        def fmt(x):
            return "%d" % x if isinstance(x, int) else "%.2f" % x

        print("controls: %d shuffled K4s" % nshuf)
        print("   best single-valued clue count: %s  (%s)" % (
            dict(sorted(Counter(R[t]["single"] for t in shuf).items())), dist("single", shuf, k4["single"])))
        print("   best z of clue count: " + dist("zh", shuf, k4["zh"]))
        print("   best found count, 'any': " + dist("any", shuf, k4["any"]))
        print("   best z of found count: " + dist("ze", shuf, k4["ze"]))
        bs = [t for t in shuf if R[t]["eng"] is not None]
        print("   best beam English (%d shuffles): %s" % (len(bs), dist("eng", bs, k4["eng"])))
        for tag, _ in row_swaps():
            r = R[tag]
            print("   K4 %s: single %d/24, z clue %.2f, found %d/97, z found %.2f, beam %.2f"
                  % (tag, r["single"], r["zh"], r["any"], r["ze"], r["eng"]))

        ok = 0
        for k, (spec, pt, ct, bad, cribs) in enumerate(planted):
            s, kind = spec
            ph, pe, dec = got["plant %d" % k]
            ki = IDX.get(s)
            if ki is None:
                print("planted [%s]: not in the smoke slice, skipped" % H.name(s))
                ok += 1
                continue
            need = sum(1 for i in cribs if i not in bad)
            zh = zs(ph, mu_h, sd_h)
            maxz = max(R[t]["zh"] for t in shuf)
            if s[5] in H.SINGLE:
                best = max(ph[j] for j in range(len(SETTINGS)) if IS_SINGLE[j])
                r = H.read(ct, s)
                back = sum(a == b for a, b in zip(r, pt))
                good = (ph[ki] == need == best and back == H.N - len(bad)
                        and ph[ki] > max(R[t]["single"] for t in shuf) and zh[ki] > maxz)
                text = "clue %d/%d (best of all single rules %d), z %.1f (shuffled max %.1f), read back %d/97" % (
                    ph[ki], need, best, zh[ki], maxz, back)
            else:
                d = [x for x in dec if x[2] == ki][0]
                kt = max(range(len(SETTINGS)), key=lambda j: zh[j])      # a sibling (same direction and column) may tie or lead
                back = sum(a == b for a, b in zip(d[1], pt))
                good = (ph[ki] == need and zh[ki] > maxz and pe[ki] >= H.N - len(bad)
                        and SETTINGS[kt][:1] + SETTINGS[kt][3:5] == s[:1] + s[3:5] and back >= 0.8 * (H.N - len(bad)))
                text = "clue %d/%d contained, z %.1f (shuffled max %.1f; top of all settings: z %.1f, %s), " \
                       "found %d/97, beam decode %d/97 letters right (%.2f)" % (
                           ph[ki], need, zh[ki], maxz, zh[kt], "itself" if kt == ki else H.name(SETTINGS[kt]), pe[ki],
                           back, d[0])
            ok += good
            print("planted [%s], %s, %d of 97 letters could be written: %s -> %s"
                  % (H.name(s), "common words" if kind == "words" else "ordinary English", H.N - len(bad), text,
                     "FOUND" if good else "MISSED"))
            print("     message: %s\n     cipher:  %s" % (pt, ct))
        print("planted recovered: %d/%d" % (ok, len(PLANTS)))

        print("can ordinary English be written this way? share of letters that have a cell (200 messages):")
        for s in (("c>p", "K1+K2", "order", "LL", 0, "above"), ("c>p", "all", "order", "LL", 0, "above"),
                  ("c>p", "K1+K2", "order", "LL", 0, "any"), ("c>p", "all", "order", "LL", 0, "any"),
                  ("p>c", "all", "order", "LL", 0, "any"), ("c>p", "all", "order", "LL", 0, "any+-1"),
                  ("c>p", "all", "order", "LL", 0, "any+-2")):
            if s in IDX:
                print("   %.3f  %s" % (H.writable(s, rng, 20 if SMOKE else 200), H.name(s)))

        sig = (k4["single"] > max(R[t]["single"] for t in shuf) or bool(full)
               or k4["zh"] > max(R[t]["zh"] for t in shuf) or k4["ze"] > max(R[t]["ze"] for t in shuf)
               or (k4["eng"] > -5.1 and k4["eng"] > max(R[t]["eng"] for t in bs)))
        print("VERDICT:", "K4 stands out - READ THE LINES ABOVE BEFORE CLAIMING ANYTHING" if sig else
              "no signal (K4 best single rule %d/24, shuffled max %d; best z clue %.2f, shuffled max %.2f; letters "
              "found %d/97, 97 needed; best z found %.2f, shuffled max %.2f; beam English %.2f; planted %d/%d)"
              % (k4["single"], max(R[t]["single"] for t in shuf), k4["zh"], max(R[t]["zh"] for t in shuf), k4["any"],
                 k4["ze"], max(R[t]["ze"] for t in shuf), k4["eng"], ok, len(PLANTS)))
