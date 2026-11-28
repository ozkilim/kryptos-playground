#!/usr/bin/env python3
"""Idea 185: flip the stencil. Two letter charts, one see-through, turned over or around for each letter.

In plain words: write the alphabet into a small grid twice, once on a clear sheet (the plain chart) and once on
paper (the cipher chart). Lay the sheet on the paper. To encipher a letter, find it on the sheet and write down the
paper letter under it. Before each letter (or each word, or by a short repeating list) the sheet may be flipped
left-right, flipped top-bottom or turned half round; a square sheet can also be flipped on a diagonal or
quarter-turned. The cut-through copper of the sculpture reads mirrored from the back, which is the clue.

Part A (exact, both charts hidden and arbitrary). The 24 known letter pairs must fit:
  * free position per letter: letters linked by clue pairs must lie in one orbit of the flips (4 or 8 cells);
  * a repeating list of positions of length 1-8, or one position per clue word: solve for the list and the
    charts by an exact search (first position = "as is" loses nothing).
  Grids: 1x26, 2x13, 2x14, 2x15, 3x9, 3x10, 4x7, 5x6 (4 positions) and 6x6 (8 positions; also its 4 flips only).
Part B (readable). Both charts filled from keyword alphabets by rows, columns or boustrophedon, free position per
  letter. Each cipher letter then has at most 4 (8) plain candidates: count how many of the 24 clue letters are
  possible, and read the best text with a quadgram Viterbi (clue letters kept where possible).
Controls: the same on shuffled K4s (50 in A, 20 in B). Planted: English texts with the clue words in place,
  enciphered with random charts and a period-3 (and period-8, per-word, free) list, must be accepted in A;
  keyword-chart plants must be found at 24/24 in B.
"""
import json
import os
import random
import sys
import time
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from kryptos import CRIBS, K4  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import keyword_alphabet, shuffled_control  # noqa: E402
from kryptos.round11 import PROCS, english97  # noqa: E402
from kryptos.score import Quadgrams, word_coverage  # noqa: E402
from kryptos import idea185_flip as F  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
NCTRL_A = 6 if SMOKE else 50
NCTRL_B = 3 if SMOKE else 20
PERIODS = range(1, 9)
KEYWORDS = ["", "KRYPTOS", "PALIMPSEST", "ABSCISSA", "BERLINCLOCK", "SHADOW", "SANBORN", "SCHEIDT"]
if SMOKE:
    KEYWORDS = KEYWORDS[:4]
FILLS = ["rows", "columns", "boustrophedon"]
SHAPES_B = [(2, 13), (4, 7), (6, 6)] if SMOKE else [s for s in F.RECT_SHAPES if s[0] > 1] + [F.SQUARE]
OUT = Path(SMOKE) if SMOKE else Path(__file__).resolve().parent.parent / "results"


def models():
    """(name, H, W, group): every grid with its positions."""
    out = [("%dx%d" % s, s[0], s[1], F.group(*s)) for s in F.RECT_SHAPES]
    out.append(("6x6 (4 flips)", 6, 6, F.group(6, 6, square=False)))
    out.append(("6x6 (8 positions)", 6, 6, F.group(6, 6)))
    return out


def clue_text(rng):
    t = list(english97(rng))
    for i, ch in CRIBS.items():
        t[i] = ch
    return "".join(t)


# ------------------------------------------------------------------ Part A

def part_a(task):
    """One text against every grid: free, per-word and period 1-8. Returns rows of results."""
    label, ct, cap = task
    pairs = F.clue_pairs(ct)
    rows = []
    for name, H, W, grp in models():
        free = F.pack_free(pairs, grp)
        if free:
            assert F.free_flips(pairs, free[0], free[1], grp) is not None
        rows.append((label, name, "free", int(bool(free)), True, None))
        for wname, starts in F.WORD_SPLITS.items():
            cl = F.word_classes(starts)
            n, ex, comp = F.flip_lists(pairs, cl, grp, cap=cap)
            assert ex is None or F.check(pairs, cl, ex, grp)
            rows.append((label, name, "words " + wname, n, comp, None))
        for L in PERIODS:
            cl = F.period_classes(L)
            # if even free positions fail, no list can work
            n, ex, comp = (0, None, True) if not free else F.flip_lists(pairs, cl, grp, cap=cap)
            assert ex is None or F.check(pairs, cl, ex, grp)
            show = None
            if ex and label == "K4":
                show = {"list": [F.NAMES[ex[0][r]] if r in ex[0] else "any" for r in range(L)],
                        "plain_cells": ex[1], "cipher_cells": ex[2]}
            rows.append((label, name, "period %d" % L, n, comp, show))
    return rows


def planted_a(rng):
    """True members of the class: every one must be accepted. Returns list of (description, accepted)."""
    out = []
    plans = [("2x13", "period 3"), ("4x7", "period 3"), ("6x6 (8 positions)", "period 3"), ("5x6", "period 3"),
             ("6x6 (8 positions)", "period 8"), ("3x9", "words EAST|NORTHEAST|BERLIN|CLOCK"),
             ("6x6 (8 positions)", "free"), ("2x14", "free")]
    mods = {m[0]: m for m in models()}
    for name, rule in plans:
        _, H, W, grp = mods[name]
        while True:
            pt = clue_text(rng)
            ch = F.plant_charts(rng, H, W, grp, pt)
            if not ch:
                continue
            A, B = ch
            if rule.startswith("period"):
                L = int(rule.split()[1])
                lst = [rng.randrange(len(grp)) for _ in range(L)]
                if len(set(lst)) < min(L, 3):
                    continue
                flips = [lst[i % L] for i in range(97)]
                cl = F.period_classes(L)
            elif rule.startswith("words"):
                # a new position at every word; the unknown words elsewhere are cut every 5 letters
                starts = sorted(set(F.WORD_SPLITS[rule[6:]]) | set(range(0, 21, 5)) | set(range(34, 63, 5))
                                | set(range(74, 97, 5)))
                prev, flips = None, []
                for i in range(97):
                    if i in starts:
                        prev = rng.choice([g for g in range(len(grp)) if g != prev])
                    flips.append(prev)
                cl = F.word_classes(F.WORD_SPLITS[rule[6:]])
            else:
                flips = [rng.randrange(len(grp)) for _ in range(97)]
                cl = None
            ct = F.encipher(pt, A, B, grp, flips)
            if ct:
                break
        pairs = F.clue_pairs(ct)
        if cl is None:
            sol = F.pack_free(pairs, grp)
            ok = bool(sol) and F.free_flips(pairs, sol[0], sol[1], grp) is not None
        else:
            n, ex, _ = F.flip_lists(pairs, cl, grp, cap=50)
            ok = n > 0 and F.check(pairs, cl, ex, grp)
        out.append(("%s, %s" % (name, rule), ok))
    return out


# ------------------------------------------------------------------ Part B

_QG = None


def chart_list(H, W):
    return [((kw or "A-Z") + "/" + how, F.fill(keyword_alphabet(kw) if kw else F.AZ, H, W, how))
            for kw in KEYWORDS for how in FILLS]


def part_b(task):
    """One text on one grid: every ordered pair of keyword charts. Returns a summary dict."""
    global _QG
    if _QG is None:
        _QG = Quadgrams()
    label, ct, H, W, truth = task
    grp = F.group(H, W)
    cl = chart_list(H, W)
    best_fit, n24, best, tested, true_row = 0, 0, None, 0, None
    seen = {}
    for na, A in cl:
        for nb, B in cl:
            cand = F.candidates(A, B, grp)
            key = tuple(sorted(cand.items()))
            tested += 1
            if key in seen:
                fit, sc, txt = seen[key]
            else:
                fit = sum(CRIBS[i] in cand[ct[i]] for i in F.CPOS)
                sc, txt = F.viterbi(ct, cand, _QG.logp, _QG.floor, forced=CRIBS)
                seen[key] = (fit, sc, txt)
            best_fit = max(best_fit, fit)
            n24 += fit == 24
            row = (fit, sc, txt, na, nb)
            if best is None or (sc, fit) > (best[1], best[0]):
                best = row
            if truth and (na, nb) == truth:
                true_row = row
    return {"label": label, "shape": "%dx%d" % (H, W), "best_fit": best_fit, "n24": n24, "best": best,
            "tested": tested, "true": true_row}


def planted_b(rng):
    """Keyword-chart plants with a free position for every letter."""
    out = []
    for H, W in [(2, 13), (4, 7), (6, 6)]:
        grp = F.group(H, W)
        cl = chart_list(H, W)
        while True:
            (na, A), (nb, B) = rng.choice(cl), rng.choice(cl)
            if na != nb:
                break
        inv = set(B.values())
        pt = clue_text(rng)
        flips = [rng.choice([g for g in range(len(grp)) if grp[g][A[ch]] in inv]) for ch in pt]
        ct = F.encipher(pt, A, B, grp, flips)
        out.append((pt, ("planted %dx%d" % (H, W), ct, H, W, (na, nb))))
    return out


def main():
    t0 = time.time()
    rng = random.Random(185)
    OUT.mkdir(parents=True, exist_ok=True)
    texts_a = [("K4", K4, 2000)] + [("shuffled #%d" % (s + 1), shuffled_control(18500 + s), 1)
                                    for s in range(NCTRL_A)]
    with Experiment("flip the stencil: two letter charts, the top one flipped or turned per letter (free, per "
                    "word, period 1-8); exact any-chart test + keyword charts read by Viterbi",
                    notes="idea 185", cribs_forced=True) as exp:
        # ---- planted, Part A
        pa = planted_a(rng)
        for d, ok in pa:
            print("planted A  %-55s %s" % (d, "accepted" if ok else "REJECTED"))
        assert all(ok for _, ok in pa), "a true member was rejected: the test is broken"

        # ---- Part A on K4 and controls
        with Pool(PROCS) as pool:
            res = pool.map(part_a, texts_a, chunksize=1)
        table, shows = {}, {}
        for rows in res:
            for label, name, rule, n, comp, show in rows:
                e = table.setdefault((name, rule), {"k4": None, "k4_complete": True, "ctrl": 0, "ctrl_undecided": 0})
                if label == "K4":
                    e["k4"], e["k4_complete"] = n, comp
                    if show:
                        shows[(name, rule)] = show
                else:
                    e["ctrl"] += n > 0
                    e["ctrl_undecided"] += (n == 0 and not comp)
                exp.count(1)
        print("\nPart A: how many flip lists fit the 24 clue pairs (K4; capped at 2000) and how many of %d "
              "shuffled K4s have any" % NCTRL_A)
        for (name, rule), e in table.items():
            print("  %-18s %-38s K4 %5s%s   controls %d/%d%s" % (
                name, rule, e["k4"], "" if e["k4_complete"] else "+", e["ctrl"], NCTRL_A,
                " (%d undecided)" % e["ctrl_undecided"] if e["ctrl_undecided"] else ""))
        comps = F.components(F.clue_pairs())
        print("\nK4 clue graph groups (plain letters, cipher letters):", comps)

        # ---- Part B
        plants = planted_b(rng)
        tasks = [t for _, t in plants]
        texts_b = [("K4", K4)] + [("shuffled #%d" % (s + 1), shuffled_control(18500 + s)) for s in range(NCTRL_B)]
        tasks += [(label, ct, H, W, None) for H, W in SHAPES_B for label, ct in texts_b]
        with Pool(PROCS) as pool:
            resb = pool.map(part_b, tasks, chunksize=1)
        qg = Quadgrams()
        pb = []
        print("\nPart B planted (keyword charts, free position per letter):")
        for (pt, _), r in zip(plants, resb[:len(plants)]):
            fit, sc, txt, na, nb = r["true"]
            right = sum(a == b for a, b in zip(pt, txt))
            ok = fit == 24 and r["best_fit"] == 24
            pb.append({"shape": r["shape"], "charts": [na, nb], "fit": fit, "letters_right": right,
                       "viterbi": round(sc, 3), "true_text_score": round(qg.score(pt), 3), "found": ok,
                       "pairs_at_24": r["n24"]})
            print("  %-6s true charts %s over %s: clue fit %d/24, %d/97 letters read right, %d chart pairs at 24/24"
                  % (r["shape"], na, nb, fit, right, r["n24"]))
            print("      read: %s" % txt)
        assert all(p["found"] for p in pb), "Part B plant not found"
        tb = {}
        for r in resb[len(plants):]:
            exp.count(r["tested"])
            e = tb.setdefault(r["shape"], {"k4": None, "ctrl_fit": [], "ctrl_score": [], "ctrl_n24": 0})
            if r["label"] == "K4":
                e["k4"] = r
                fit, sc, txt, na, nb = r["best"]
                if txt:
                    exp.add(txt, shape=r["shape"], plain_chart=na, cipher_chart=nb, clue_fit=fit, viterbi=round(sc, 3))
            else:
                e["ctrl_fit"].append(r["best_fit"])
                e["ctrl_score"].append(r["best"][1])
                e["ctrl_n24"] += r["n24"] > 0
        print("\nPart B on K4 vs %d shuffled K4s" % NCTRL_B)
        sumb = {}
        for shape, e in tb.items():
            fit, sc, txt, na, nb = e["k4"]["best"]
            beat = sum(s >= sc for s in e["ctrl_score"])
            cov = word_coverage(txt) if txt else 0.0
            sumb[shape] = {"k4_best_fit": e["k4"]["best_fit"], "k4_pairs_at_24": e["k4"]["n24"],
                           "k4_best_viterbi": round(sc, 3), "k4_best_text": txt, "k4_charts": [na, nb],
                           "k4_word_coverage": round(cov, 3),
                           "k4_has_clue_words": ("EASTNORTHEAST" in txt and "BERLINCLOCK" in txt),
                           "ctrl_best_fit_max": max(e["ctrl_fit"]), "ctrl_with_24": e["ctrl_n24"],
                           "ctrl_viterbi_max": round(max(e["ctrl_score"]), 3),
                           "ctrl_viterbi_min": round(min(e["ctrl_score"]), 3),
                           "ctrl_at_least_k4": beat}
            print("  %-5s K4 best clue fit %d/24 (controls max %d), chart pairs at 24/24: %d (controls with any: %d)"
                  % (shape, e["k4"]["best_fit"], max(e["ctrl_fit"]), e["k4"]["n24"], e["ctrl_n24"]))
            print("        best Viterbi %.3f, coverage %.2f; %d/%d controls read at least as well (%.3f..%.3f)"
                  % (sc, cov, beat, NCTRL_B, min(e["ctrl_score"]), max(e["ctrl_score"])))
            print("        %s" % txt)
        summary = {
            "planted_a": pa, "planted_b": pb, "controls_a": NCTRL_A, "controls_b": NCTRL_B,
            "part_a": [{"grid": k[0], "rule": k[1], **v, "example": shows.get(k)} for k, v in table.items()],
            "k4_clue_groups": comps, "part_b": sumb, "seconds": round(time.time() - t0, 1),
        }
        (OUT / "idea_185_summary.json").write_text(json.dumps(summary, indent=1))
        print("\nwrote", OUT / "idea_185_summary.json", "in %.0fs" % (time.time() - t0))


if __name__ == "__main__":
    main()
