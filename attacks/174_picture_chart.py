#!/usr/bin/env python3
"""Idea 174: how few unrelated alphabets can K4 have, and can a simple drawing say which one each cell uses?

The idea in plain words. The auction lot held K4's "coding charts" and Sanborn spoke of "visual
systems". Suppose the chart is a handful of rows of arbitrary letters (unrelated alphabets), and the
row used for a cell is given by where the cell sits in a drawing on graph paper: a stripe, a frame,
a ring, a spiral arm, a shaded shape. That is not a shift, so no tableau test reaches it.

What is run.
  1. Model-free: two clue cells cannot share an alphabet if the same plain letter gives two cipher
     letters or one cipher letter comes from two plain letters. The fewest alphabets any labelling can
     have is the chromatic number of that graph on the 24 clue cells: K4 and 200 shuffled K4s.
  2. A fixed library of drawings with 2-6 classes (diagonal stripes of any slope and thickness, frames,
     square/diamond/round rings about every cell, spiral route and spiral arms, checkers and bricks,
     triangle rows, fold distance and accordion folds, quadrants) on grids of width 2-49 and the carved
     4+31+31+31 layout (right-aligned, left-aligned, left-aligned after the '?'). A drawing FITS if its
     classes are conflict-free. Count the fits for K4 and for 200 shuffles; give each K4 fit its chance
     rate (the share of shuffles the same drawing fits). Drawings that are a plain period <= 26 are
     listed apart (idea 157 covers them).
  3. For every fitting drawing with at most 5 classes (the plan said 4; K4 has too few of those): fill the classes with keyword alphabets
     (dictionary, plain and transposition-mixed, four forms against A-Z or KRYPTOS, any offset per
     class) and decode all 97 letters; judge on the big quadgram model and word coverage. K4, 20
     shuffled K4s and planted messages go through the same code.

The clue letters are forced by construction. With free alphabets a fit alone is weak: the shuffles
say how weak.
"""
import json
import os
import random
import statistics
import sys
import time
from collections import Counter, defaultdict
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from kryptos import K4  # noqa: E402
from kryptos import idea174_drawings as D  # noqa: E402
from kryptos.data import DATA_DIR  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.idea157_strips import theme_alphabets  # noqa: E402
from kryptos.round9 import shuffled_control  # noqa: E402
from kryptos.round11 import SMOKE, dictionary_alphabets, pmap  # noqa: E402
from kryptos.score import Quadgrams, word_coverage  # noqa: E402

BIG = DATA_DIR / "english" / "quadgrams_big.txt"
PROCS = int(os.environ.get("IDEA174_PROCS", "6" if SMOKE else "32"))
N_SHUF = 20 if SMOKE else 200          # shuffles for the model-free counts
N_CTRL = 3 if SMOKE else 20            # shuffles that also get the dictionary completion
WIDTHS = (29, 30, 31, 32) if SMOKE else range(2, 50)
KMAX_READ = 5


def _fit(ct):
    return D.fitting(_PARTS, ct)


def _fit_init(parts):
    global _PARTS
    _PARTS = parts


def plants(alphabets, theme, lib_desc):
    """Three planted messages: (name, plaintext, ciphertext, drawing description, minimum letters to read back)."""
    rng = random.Random(174)
    lays = {x[0]: x for x in D.layouts()}

    def find(desc):
        lay = lays[desc.split(":")[0]]
        return next(D.canon(lab) for _, d, lab in D.drawings(lay) if "%s: %s" % (lay[0], d) == desc)
    plain = [a for a in alphabets[1:5000] if "~" not in a[0]]
    mixed = [a for a in alphabets[1:5000] if "~keyed" in a[0]]
    th = [a for a in theme[1:] if "~" not in a[0]]
    out = []
    # A: the pre-registered one: three keyword alphabets as diagonal stripes on a width-31 grid
    desc = "grid31: (1*row+1*col)//1 mod 3"
    words = rng.sample(plain, 3)
    pt = D.planted_text(rng)
    lab = find(desc)
    out.append(("planted A (3 dictionary alphabets, diagonal stripes, width 31)", pt,
                D.encrypt(pt, lab, [(w[1], 0, 0) for w in words]), desc, [w[0] for w in words], 95, lab))
    # B: mixed alphabets read off KRYPTOS with an offset per class, stripes on the carved layout
    desc = "carved: (1*row+2*col)//1 mod 3"
    words = rng.sample(mixed, 3)
    pt = D.planted_text(rng)
    lab = find(desc)
    out.append(("planted B (3 mixed alphabets, dec/KR, offsets, carved stripes)", pt,
                D.encrypt(pt, lab, [(w[1], 3, d) for w, d in zip(words, (3, 11, 20))]), desc,
                [w[0] for w in words], 95, lab))
    # C: four classes, two of them with no clue cell at all (theme alphabets, offset 0)
    desc = "grid31: split row 1 col 15"
    words = rng.sample(th, 4)
    pt = D.planted_text(rng)
    lab = find(desc)
    out.append(("planted C (4 theme alphabets, quadrants, two classes without clue cells)", pt,
                D.encrypt(pt, lab, [(w[1], 0, 0) for w in words]), desc, [w[0] for w in words], 85, lab))
    return out


def main():
    t0 = time.time()
    big = Quadgrams(BIG)
    shuf = [("shuffled #%d" % (s + 1), shuffled_control(17400 + s)) for s in range(N_SHUF)]

    with Experiment("few unrelated alphabets chosen by a drawing (picture chart)", cribs_forced=True,
                    notes="min classes exact; drawings k=2-6 on widths %s + carved; dictionary fill for k<=%d; "
                          "%d shuffles (counts), %d (readings)" % (
                              "2-49" if not SMOKE else list(WIDTHS), KMAX_READ, N_SHUF, N_CTRL)) as ex:
        # ---------------------------------------------------------------- step 1
        k4_min, k4_col = D.min_classes(K4)
        shuf_min = Counter(D.min_classes(ct)[0] for _, ct in shuf)
        print("STEP 1  fewest alphabets any labelling allows: K4 %d; shuffles %s; conflict pairs K4 %d, "
              "shuffles median %d" % (k4_min, dict(sorted(shuf_min.items())), len(D.conflicts(K4)),
                                      statistics.median(len(D.conflicts(ct)) for _, ct in shuf)))
        print("   one 3-class labelling of the K4 clue cells:",
              ["".join(str(D.POS[a]) + " " for a in range(D.NC) if m >> a & 1).strip() for m in k4_col])

        # ---------------------------------------------------------------- step 2: the library
        lays = D.layouts(WIDTHS)
        lib = {}
        n_raw = 0
        with Pool(PROCS) as pool:
            for part in pool.map(D.library_for, lays):
                for c, v in part.items():
                    n_raw += 1
                    lib.setdefault(c, v)
        canons = list(lib)
        kof = [max(c) + 1 for c in canons]
        per = [D.period_of(c) for c in canons]
        cpart = [D.clue_part(c) for c in canons]
        parts = sorted(set(cpart))
        pidx = {p: i for i, p in enumerate(parts)}
        dpi = [pidx[p] for p in cpart]
        n_per = sum(1 for p in per if p)
        print("STEP 2  library: %d layouts, %d distinct drawings (%d before merging layouts), %d are plain periods "
              "<= 26 (listed apart), %d distinct splits of the clue cells; by classes %s; by family %s" % (
                  len(lays), len(canons), n_raw, n_per, len(parts), dict(sorted(Counter(kof).items())),
                  dict(Counter(v[0] for v in lib.values()).most_common())))
        per_list = Counter((per[i], kof[i]) for i in range(len(canons)) if per[i])
        print("   plain-period drawings (period, classes): count ->", dict(sorted(per_list.items())))

        plant = plants(dictionary_alphabets(mixed=True), theme_alphabets(), lib)
        texts = [("K4", K4)] + shuf + [(p[0], p[2]) for p in plant]
        with Pool(PROCS, initializer=_fit_init, initargs=(parts,)) as pool:
            fits = pool.map(_fit, [ct for _, ct in texts])
        fitset = {name: set(f) for (name, _), f in zip(texts, fits)}
        ex.tried += len(parts) * len(texts)
        rate = Counter()
        for name, _ in shuf:
            rate.update(fitset[name])

        def count(name, k=None, fam=None, periodic=False):
            fs = fitset[name]
            return sum(1 for i in range(len(canons)) if dpi[i] in fs and bool(per[i]) == periodic
                       and (k is None or kof[i] == k) and (fam is None or lib[canons[i]][0] == fam))

        step2 = {}
        for k in D.KS:
            tot = sum(1 for i in range(len(canons)) if kof[i] == k and not per[i])
            a = count("K4", k)
            cs = sorted(count(n, k) for n, _ in shuf)
            step2[k] = {"drawings": tot, "K4": a, "shuffles_min_med_max": [cs[0], statistics.median(cs), cs[-1]],
                        "shuffles_at_or_above_K4": sum(1 for c in cs if c >= a),
                        "shuffles_with_no_fit": sum(1 for c in cs if c == 0)}
            print("   %d classes: %6d drawings; K4 fits %5d; shuffles min/median/max %d/%s/%d, %d of %d at or above "
                  "K4, %d with no fit" % (k, tot, a, cs[0], statistics.median(cs), cs[-1],
                                          step2[k]["shuffles_at_or_above_K4"], len(cs),
                                          step2[k]["shuffles_with_no_fit"]))
        fam_tab = {}
        for fam in sorted({v[0] for v in lib.values()}):
            a = count("K4", fam=fam)
            cs = sorted(count(n, fam=fam) for n, _ in shuf)
            fam_tab[fam] = {"K4": a, "shuffles_median": statistics.median(cs), "shuffles_max": cs[-1],
                            "at_or_above": sum(1 for c in cs if c >= a)}
            print("   family %-9s K4 fits %5d; shuffles median %s max %d; %d of %d at or above K4" % (
                fam, a, statistics.median(cs), cs[-1], fam_tab[fam]["at_or_above"], len(cs)))
        a = count("K4", periodic=True)
        cs = sorted(count(n, periodic=True) for n, _ in shuf)
        print("   plain-period drawings: K4 fits %d; shuffles median %s max %d" % (a, statistics.median(cs), cs[-1]))
        k4_fit = [i for i in range(len(canons)) if dpi[i] in fitset["K4"] and not per[i]]
        k4_rates = {k: sorted(rate[dpi[i]] / len(shuf) for i in k4_fit if kof[i] == k) for k in D.KS}
        for k in D.KS:
            r = k4_rates[k]
            if r:
                print("   chance rate of K4's %d-class fits (share of shuffles the same drawing fits): min %.3f "
                      "median %.3f max %.3f; %d of %d fit no shuffle" % (
                          k, r[0], statistics.median(r), r[-1], sum(1 for x in r if x == 0), len(r)))
        low = sorted(k4_fit, key=lambda i: (kof[i], rate[dpi[i]]))
        for i in [i for i in low if kof[i] <= 3][:40]:
            print("   K4 fit, %d classes, chance %.3f: %s" % (kof[i], rate[dpi[i]] / len(shuf), lib[canons[i]][1]))

        # ---------------------------------------------------------------- step 3: dictionary fill and reading
        alphabets = dictionary_alphabets(mixed=True)
        theme = theme_alphabets()
        read_names = ["K4"] + [n for n, _ in shuf[:N_CTRL]] + [p[0] for p in plant]
        ctof = dict(texts)
        jobs, scan_jobs = {}, []
        for name in read_names:
            fs = fitset[name]
            draws = [(canons[i], lib[canons[i]][1] + (" [period %d]" % per[i] if per[i] else ""))
                     for i in range(len(canons)) if kof[i] <= KMAX_READ and dpi[i] in fs]
            jobs[name] = (ctof[name], draws)
            need = set()
            for lab, _ in draws:
                for m in D.clue_part(lab):
                    if bin(m).count("1") >= D.MIN_EXACT:
                        need.add(m)
            scan_jobs.append((name, [ctof[name][i] for i in D.POS], need))
        exact = {name: defaultdict(list) for name in read_names}
        n_scan = 0
        for n, hits in pmap(D.scan_work, alphabets, D.scan_init, (scan_jobs,), chunk=4000, procs=PROCS):
            n_scan += n
            for ji, m, nm, S, form, d in hits:
                exact[read_names[ji]][m].append((nm, S, form, d))
        exact = {k: dict(v) for k, v in exact.items()}
        ex.tried += n_scan * 26
        print("STEP 3  %d dictionary alphabets (plain and mixed) x 4 forms x 26 offsets against every class with "
              ">= %d clue cells; theme alphabets (%d) for smaller classes" % (len(alphabets), D.MIN_EXACT, len(theme)))
        items = [(name, di) for name in read_names for di in range(len(jobs[name][1]))]
        res = defaultdict(list)
        for out in pmap(D.read_work, items, D.read_init, (BIG, theme, jobs, exact), chunk=20, procs=PROCS):
            for tname, di, r, loose in out:
                res[tname].append((di, r, loose))
        ex.tried += len(items)
        summary_read = {}
        for name in read_names:
            ct, draws = jobs[name]
            rs = res[name]
            filled = [(di, r, loose) for di, r, loose in rs if r]
            kcl = lambda di: max(draws[di][0]) + 1
            # "anchored": at least one class is pinned by >= MIN_EXACT clue cells and a dictionary alphabet
            anch = [x for x in filled if x[2] < kcl(x[0])]
            full = [x for x in filled if x[2] == 0]
            best = max(filled, key=lambda x: x[1][0]) if filled else None
            best_a = max(anch, key=lambda x: x[1][0]) if anch else None
            best_f = max(full, key=lambda x: x[1][0]) if full else None
            summary_read[name] = {
                "drawings": len(draws), "filled": len(filled), "anchored": len(anch), "all_classes_pinned": len(full),
                "best": None if not best else {"score": round(best[1][0], 3), "text": best[1][1],
                                               "coverage": round(word_coverage(best[1][1]), 3),
                                               "drawing": draws[best[0]][1], "alphabets": str(best[1][2]),
                                               "loose": best[2]},
                "best_pinned": None if not best_f else {"score": round(best_f[1][0], 3), "text": best_f[1][1],
                                                        "coverage": round(word_coverage(best_f[1][1]), 3),
                                                        "drawing": draws[best_f[0]][1],
                                                        "alphabets": str(best_f[1][2]), "loose": 0},
                "best_anchored": None if not best_a else {"score": round(best_a[1][0], 3), "text": best_a[1][1],
                                                          "coverage": round(word_coverage(best_a[1][1]), 3),
                                                          "drawing": draws[best_a[0]][1],
                                                          "alphabets": str(best_a[1][2]), "loose": best_a[2]}}
            s = summary_read[name]
            print("   %-12s %5d fitting drawings (<= %d classes); %4d can be filled, %3d with a dictionary-pinned "
                  "class, %3d with every class pinned; best %s cov %s%s" % (
                      name[:12], len(draws), KMAX_READ, len(filled), len(anch), len(full),
                      s["best"] and s["best"]["score"], s["best"] and s["best"]["coverage"],
                      "" if not best_f else "; best with every class pinned %s" % s["best_pinned"]["score"]))
            if name == "K4":
                for di, r, loose in sorted(filled, key=lambda x: -x[1][0])[:10]:
                    print("      K4 %.3f cov %.2f loose %d/%d  %s  %s  %s" % (
                        r[0], word_coverage(r[1]), loose, kcl(di), draws[di][1], r[1], r[2]))
                    ex.add(r[1], drawing=draws[di][1], alphabets=str(r[2]), loose_classes=loose)
        ok = 0
        for pname, pt, pct, desc, words, need, plab in plant:
            k_p = D.min_classes(pct)[0]
            s = summary_read[pname]
            fit_ok = any(c == plab for c, _ in jobs[pname][1])
            # a class filled from theme words with no dictionary pin can overfit by ~0.1: readings are ranked in
            # two tiers (every class pinned / some class loose) and the truth must top the tier it belongs to
            tier = "best_pinned" if all(bin(m).count("1") >= D.MIN_EXACT for m in D.clue_part(plab)) and \
                len(D.clue_part(plab)) == max(plab) + 1 else "best"
            top_all = s["best"] and sum(a == b for a, b in zip(s["best"]["text"], pt))
            s = dict(s, best=s[tier])
            got = s["best"] and sum(a == b for a, b in zip(s["best"]["text"], pt))
            good = bool(fit_ok and got and got >= need)
            ok += good
            print("PLANT   %s: min classes %d; true drawing fits %s; best reading has %s/97 letters right (%s, "
                  "drawing '%s', truth '%s' %s) -> %s" % (pname, k_p, fit_ok, got, s["best"] and s["best"]["score"],
                                                         s["best"] and s["best"]["drawing"], desc, words,
                                                         "RECOVERED" if good else "MISSED") + " [tier %s; overall top reading has %s/97]" % (tier, top_all))
        ctl = [summary_read[n] for n in read_names if n.startswith("shuffled")]
        cb = sorted(c["best"]["score"] for c in ctl if c["best"])
        ca = sorted(c["best_anchored"]["score"] for c in ctl if c["best_anchored"])
        summary = {
            "step1": {"K4_min_classes": k4_min, "shuffles_min_classes": dict(sorted(shuf_min.items()))},
            "library": {"layouts": len(lays), "drawings": len(canons), "plain_periods": n_per,
                        "clue_splits": len(parts)},
            "step2_by_classes": step2, "step2_by_family": fam_tab,
            "K4_fit_chance_rates": {k: ([r[0], statistics.median(r), r[-1]] if r else None)
                                    for k, r in k4_rates.items()},
            "K4_read": summary_read["K4"],
            "controls_read": {"n": len(ctl), "drawings": sorted(c["drawings"] for c in ctl),
                              "filled": sorted(c["filled"] for c in ctl),
                              "anchored": sorted(c["anchored"] for c in ctl),
                              "all_pinned": sorted(c["all_classes_pinned"] for c in ctl),
                              "best_scores": cb, "best_anchored_scores": ca,
                              "best_pinned_scores": sorted(c["best_pinned"]["score"] for c in ctl if c["best_pinned"]),
                              "best_coverage": sorted(c["best"]["coverage"] for c in ctl if c["best"])},
            "planted": "%d/%d" % (ok, len(plant)), "tested": ex.tried, "minutes": round((time.time() - t0) / 60, 1)}
        print("SUMMARY " + json.dumps(summary))
        if ok != len(plant):
            raise SystemExit("planted answers missed")


if __name__ == "__main__":
    main()
