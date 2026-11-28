"""Idea 172: the World Clock as a code book. Each K4 letter names a city on a facet; the city gives
the plain letter.

The clue: Sanborn said "you'd better delve into that particular clock", and "who says it is even a math
solution". Earlier clock ideas all turned the clock into a shift key. Here there is no arithmetic: walk
round the 24 facets of the Berlin World Clock, one facet per letter. The carved letter picks one of the
cities cut on that facet (for example by its initial) and the plain letter is read off that city (its
last letter, its k-th letter) or off its neighbour (the city above or below, the same line on the next,
previous or opposite facet). Only the plates in data/weltzeituhr_1989.json are needed.

What is run:

  0. Can the code carry English at all? 200 English samples of 97 letters: for every plate set, plate
     mode, reading and schedule, the share of letters that some city on the facet can give.
  1. Feasibility on all 97 letters, no clue: for every schedule (facet = a + b*i mod 24, all a and b; and
     facet = a + b*column of the letter in its carved row of 31), plates 1989-where-known and post-1997,
     both plates / upper only / lower only, count the K4 letters that are the 1st..5th or last letter of
     some city on their facet. (Standing at one facet, b = 0, is left out of parts 0 and 1: its count
     is the same for every shuffle of the text. It stays in part 2.)
  2. Exact on the 24 clue letters: for every ordered pair (g, h) of 11 readings (letters 1-5, last,
     initial of the city above / below, initial of the same line on the next / previous / opposite
     facet) count the clue letters where some city on the facet has g = carved letter and h = plain
     letter (24 needed). Because every ordered pair is run, this covers both roles (carved letter picks
     the city, or plain letter picks the city). Generous (any matching city) and strict (first city from
     the top) are both counted.

K4 is compared with 200 shuffled K4s in parts 1 and 2. Planted: three 97-letter word strings that the
code can carry, encoded the idea's way; each must come out 97/97 feasible, 24/24 on its own letters at
the clue positions, and read back exactly. The best K4 settings are decoded in full and printed.
"""
import json
import multiprocessing
import os
import random
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kryptos import K4, CRIBS  # noqa: E402
from kryptos import idea172_codebook as C  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import shuffled_control  # noqa: E402
from kryptos.round11 import english97  # noqa: E402
from kryptos.score import english_score, word_coverage  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
PROCS = int(os.environ.get("IDEA172_PROCS", "6" if SMOKE else "32"))
NCTRL = int(os.environ.get("IDEA172_CONTROLS", "20" if SMOKE else "200"))
NENG = 20 if SMOKE else 200
PLANTS = [("plant A", "97", "both", "L1", "LAST", "lin"),      # initial picks the city, plain = its last letter
          ("plant B", "89", "both", "L2", "L1", "row"),        # reverse role: plain initial, 2nd letter carved
          ("plant C", "97", "both", "L1", "BELOW", "lin")]     # plain = initial of the city below


def main():
    t0 = time.time()
    rng = random.Random(172)
    clue = "".join(CRIBS[p] for p in C.POS)
    plants = []
    for name, pset, mode, g, h, kind in PLANTS:
        p = C.plant(pset, mode, g, h, kind, rng)
        assert p, "no carryable text for %s" % name
        p["name"] = name
        plants.append(p)
        print("%s %s\n   plain  %s\n   carved %s" % (name, p["setting"], p["spaced"], p["ct"]), flush=True)
    texts = ([("K4", K4, clue)]
             + [("shuffled #%d" % (s + 1), shuffled_control(17200 + s), clue) for s in range(NCTRL)]
             + [(p["name"], p["ct"], "".join(p["pt"][i] for i in C.POS)) for p in plants])
    eng = [english97(rng) for _ in range(NENG)]
    ctx = multiprocessing.get_context("fork")
    C.init(texts, eng)
    nver = sum(v["top"] + v["bottom"] for v in C.VERIFIED)
    print("plates: %d of 48 are verified c.1989 readings; names 1989-set %d, post-1997 set %d"
          % (nver, sum(len(f["top"]) + len(f["bottom"]) for f in C.PLATES["89"]),
             sum(len(f["top"]) + len(f["bottom"]) for f in C.PLATES["97"])))

    with Experiment("World Clock plates as a code book: carved letter picks a city on a facet, city gives the plain",
                    puzzle="k4", cribs_forced=False,
                    notes="2 plate sets x 3 plate modes x %d schedules; feasibility 6 readings; clue test %d (g,h) "
                          "pairs generous+strict; K4 + %d shuffled" % (len(C.SCHEDS), len(C.PAIRS), NCTRL)) as ex:
        # 0. can it carry English?
        jobs = [(s, m, h) for s in C.SETS for m in C.MODES for h in C.READS]
        carry = {"best_mean": (0.0, ""), "best_one": 0, "full": 0}
        with ctx.Pool(PROCS) as pool:
            for job, bm, bo, full in pool.imap_unordered(C.carry_work, jobs):
                if bm[0] > carry["best_mean"][0]:
                    carry["best_mean"] = (round(bm[0], 4), "%s %s" % (job, bm[1]))
                carry["best_one"] = max(carry["best_one"], bo)
                carry["full"] += full
        n_carry = len(jobs) * len(C.WALK)
        print("0. English carried (%d samples x %d settings): best mean share %.3f at %s; best single sample "
              "%d/97; samples carried in full: %d   (%.1f min)"
              % (NENG, n_carry, carry["best_mean"][0], carry["best_mean"][1], carry["best_one"], carry["full"],
                 (time.time() - t0) / 60), flush=True)

        # 1. feasibility on 97 letters
        jobs = [(s, m, g) for s in C.SETS for m in C.MODES for g in C.OWN]
        feas = {name: (-1, "") for name, _, _ in texts}
        feas_init = dict(feas)                       # initial only
        n_feas = 0
        with ctx.Pool(PROCS) as pool:
            for job, res, n in pool.imap_unordered(C.feas_work, jobs):
                n_feas += n
                for name, (cnt, sname) in res.items():
                    if cnt > feas[name][0]:
                        feas[name] = (cnt, "%s %s" % (job, sname))
                    if job[2] == "L1" and cnt > feas_init[name][0]:
                        feas_init[name] = (cnt, "%s %s" % (job, sname))
        print("1. feasibility done (%.1f min)" % ((time.time() - t0) / 60), flush=True)

        # 2. clue letters
        jobs = [(s, m, g, h) for s in C.SETS for m in C.MODES for g, h in C.PAIRS]
        hit = {(name, st): (-1, "") for name, _, _ in texts for st in (False, True)}
        n_clue = 0
        with ctx.Pool(PROCS) as pool:
            for job, res, n in pool.imap_unordered(C.clue_work, jobs, chunksize=2):
                n_clue += n
                for key, (cnt, sname) in res.items():
                    if cnt > hit[key][0]:
                        hit[key] = (cnt, "%s %s" % (job, sname))
        print("2. clue letters done (%.1f min)" % ((time.time() - t0) / 60), flush=True)

        # planted
        ok = 0
        for p in plants:
            nm = p["name"]
            good = feas[nm][0] == 97 and hit[(nm, True)][0] == 24 and hit[(nm, False)][0] == 24
            pset, mode, g, h, sname = p["setting"]
            back = C.decode(p["ct"], pset, mode, g, h, dict(C.SCHEDS)[sname])
            good = good and back == p["pt"]
            ok += good
            print("   %s: feasible %d/97, clue-position letters %d/24 strict, read back %s -> %s"
                  % (nm, feas[nm][0], hit[(nm, True)][0], back == p["pt"], "FOUND" if good else "MISSED"))
        print("planted: %d/%d" % (ok, len(plants)))
        assert ok == len(plants), "a planted answer was missed"

        # K4 against the controls
        def dist(d, key=lambda n: n):
            return sorted(d[key(n)][0] for n, _, _ in texts if n.startswith("shuffled"))
        cf, cfi = dist(feas), dist(feas_init)
        cg, cs = dist(hit, lambda n: (n, False)), dist(hit, lambda n: (n, True))

        def rank(v, ctl):
            return "%d of %d controls are as high or higher" % (sum(c >= v for c in ctl), len(ctl))
        print("K4 feasible letters (any own-letter rule): %d/97 at %s; controls min %d median %d max %d; %s"
              % (feas["K4"][0], feas["K4"][1], cf[0], cf[len(cf) // 2], cf[-1], rank(feas["K4"][0], cf)))
        print("K4 feasible letters (initial only): %d/97 at %s; controls min %d median %d max %d; %s"
              % (feas_init["K4"][0], feas_init["K4"][1], cfi[0], cfi[len(cfi) // 2], cfi[-1],
                 rank(feas_init["K4"][0], cfi)))
        print("K4 clue letters right, generous: %d/24 at %s; controls min %d median %d max %d; %s"
              % (hit[("K4", False)][0], hit[("K4", False)][1], cg[0], cg[len(cg) // 2], cg[-1],
                 rank(hit[("K4", False)][0], cg)))
        print("K4 clue letters right, strict: %d/24 at %s; controls min %d median %d max %d; %s"
              % (hit[("K4", True)][0], hit[("K4", True)][1], cs[0], cs[len(cs) // 2], cs[-1],
                 rank(hit[("K4", True)][0], cs)))

        # decode K4 in full at its best clue setting (and a shuffled K4 the same way, for the eye)
        import ast
        shown = {}
        for nm in ("K4", "shuffled #1"):
            lab = hit[(nm, True)][1]
            job, sname = lab[:lab.index(")") + 1], lab[lab.index(")") + 2:]
            pset, mode, g, h = ast.literal_eval(job)
            ctx_text = dict((n, c) for n, c, _ in texts)[nm]
            text = C.decode(ctx_text, pset, mode, g, h, dict(C.SCHEDS)[sname])
            got = 97 - text.count("?")
            filled = text.replace("?", "X")
            shown[nm] = {"setting": lab, "text": text, "letters_read": got,
                         "english_score": round(english_score(filled), 1),
                         "word_coverage": round(word_coverage(filled), 3)}
            print("   %s best strict clue setting %s: %d/97 letters read\n      %s\n      english_score %.1f "
                  "word_coverage %.3f (unread places filled with X)"
                  % (nm, lab, got, text, shown[nm]["english_score"], shown[nm]["word_coverage"]))
            if nm == "K4":
                ex.add(filled, setting=lab, letters_read=got)
        tested = n_carry + n_feas + n_clue
        ex.tried += tested
        summary = {"schedules": len(C.SCHEDS), "tested_carry": n_carry, "tested_feas": n_feas,
                   "tested_clue": n_clue, "tested": tested, "english_carry": carry,
                   "K4": {"feasible": feas["K4"], "feasible_initial": feas_init["K4"],
                          "clue_generous": hit[("K4", False)], "clue_strict": hit[("K4", True)]},
                   "controls": {"n": NCTRL, "feasible": [cf[0], cf[len(cf) // 2], cf[-1]],
                                "feasible_initial": [cfi[0], cfi[len(cfi) // 2], cfi[-1]],
                                "clue_generous": [cg[0], cg[len(cg) // 2], cg[-1]],
                                "clue_strict": [cs[0], cs[len(cs) // 2], cs[-1]],
                                "ge_K4": {"feasible": sum(c >= feas["K4"][0] for c in cf),
                                          "feasible_initial": sum(c >= feas_init["K4"][0] for c in cfi),
                                          "clue_generous": sum(c >= hit[("K4", False)][0] for c in cg),
                                          "clue_strict": sum(c >= hit[("K4", True)][0] for c in cs)}},
                   "decoded": shown, "planted": "%d/%d" % (ok, len(plants)),
                   "minutes": round((time.time() - t0) / 60, 1)}
        print("SUMMARY " + json.dumps(summary))


if __name__ == "__main__":
    main()
