"""Idea 157: a strip cipher with unrelated strips: each place in the line has its own keyword alphabet.

Scheidt spoke of a simple cipher of the kind given to agents or pilots, run with the right key
word/s, and the auction lot held coding CHARTS (plural). In a strip device every strip is its own
mixed alphabet, not a shift of one alphabet, so none of the tableau tests of rounds 9-11 covers it.

Model (kryptos/idea157_strips.py). Place j of the line has strip S_j, a keyword alphabet made from
its own word. Strip j serves text position i when j = i mod n (n = 2..26), or when j = letters since
the last cipher W (W stands just before EASTNORTHEAST and just after BERLINCLOCK). Against a plain
component B (A-Z or KRYPTOS):   enc  C = S_j[B.index(P) + d]      dec  C = B[S_j.index(P) + d]
with d = 0, one d for the message, or one d per block of n letters / per W-segment (generatrix;
periods up to 13 only, beyond that the clue letters decide nothing).

The textbook strip device C = S_j[S_j.index(P) + d] is settled by proof, not by search: K4 has S -> S
at letter 33 (clue position 32), which forces d = 0 there, and then every clue letter sharing that d
would have to stand for itself. The script prints for which layouts that proof holds.

Parts, all exact on the 24 clue letters (per strip the alphabets that fit, joined on the shared d):
  A  strips from theme words + the words of K1-K3 and the Morse text (keyword alphabet and its two
     transposition-mixed forms), any word on any strip; survivors read by coordinate ascent
  B  consecutive words of K1-K3 / Morse as strips 1..n (every window, every spelling style)
  C  the World Clock's 24 facets as 24 strips (first city or all cities, 1989 and post-1997 lists,
     every rotation, both directions)
  D  the full dictionary (data/web2.txt + common words): counts for d = 0 and one d, and a reading
     for d = 0 where every strip carries a clue letter
Controls: the identical battery on 20 shuffled K4s. Planted answers: see `planted`.

  python attacks/157_unrelated_strips.py
"""
import random
import sys
import time
from multiprocessing import Pool
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kryptos import K4, CRIBS  # noqa: E402
from kryptos.data import DATA_DIR  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import shuffled_control  # noqa: E402
from kryptos.round11 import SMOKE, dictionary_alphabets, english97  # noqa: E402
from kryptos.score import Quadgrams, word_coverage  # noqa: E402
from kryptos import idea157_strips as S  # noqa: E402

BIG = DATA_DIR / "english" / "quadgrams_big.txt"
N_CTRL = 3 if SMOKE else 20
READ_OK = 92      # letters of 97 read back for a planted answer to count (a strip with one clue letter can stay ambiguous)


def agree(a, b):
    return sum(x == y for x, y in zip(a, b))


def planted(theme, dictionary, big):
    """Planted answers. -> (found, total, lines). The first six must be found; the rest are a gauge."""
    rng = random.Random(157)
    lines, found, total = [], 0, 0
    tm = [m for _, m in theme]
    for n, rule, form, must in ((8, "d0", ("enc", "AZ"), True), (8, "one-d", ("dec", "KR"), True),
                                (11, "block-d", ("enc", "KR"), True), (13, "one-d", ("dec", "AZ"), True),
                                (16, "d0", ("enc", "AZ"), False), (20, "d0", ("enc", "AZ"), False),
                                (24, "d0", ("dec", "AZ"), False), (None, "d0", ("enc", "AZ"), False),
                                (None, "block-d", ("dec", "AZ"), False)):
        pt = english97(rng)
        picks = [rng.randrange(2, len(theme)) for _ in range(97)]
        ct = S.encrypt(pt, [tm[a] for a in picks], form, n, rule, rng.randrange(1, 26), [rng.randrange(26) for _ in range(97)])
        cribs = {i: pt[i] for i in CRIBS}
        rows, _ = S.theme_part(ct, cribs, theme, big, rng, ns=[n] if n else [], forms=[form], rules=[rule])
        r = [x for x in rows if x[1] == n][0]
        # the true strips must be among the exact fits
        so, bo = S.layout(n, ct)
        pos = sorted(cribs)
        sols, _ = S.exact(S.fit_index(tm, form, ct, cribs), pos, so, bo, rule)
        true_in = any(all(picks[j] in s for j, s in cur.items()) for _, cur in sols)
        same = agree(r[7], pt) if r[7] else 0
        ok = true_in and same >= READ_OK
        name = "themes, %s, %s, %s" % ("W-restart" if n is None else "period %d" % n, rule, S.fname(form))
        if must:
            total += 1
            found += ok
            lines.append("%s: %s (true strips among the exact fits: %s; %d/97 letters read back)"
                         % (name, "FOUND" if ok else "MISSED", true_in, same))
        else:
            lines.append("gauge %s: true strips among the exact fits: %s; %d/97 letters read back; found text scores "
                         "%.3f, true text %.3f" % (name, true_in, same, r[6] or 0, big.score(pt)))
    # B: consecutive words as strips
    seqs = S.word_sequences()
    name, seq = seqs[0]
    for n, rule, form, mix in ((13, "one-d", ("enc", "AZ"), 0), (9, "block-d", ("dec", "KR"), 1), (None, "d0", ("enc", "KR"), 2)):
        pt = english97(rng)
        L = 97 if n is None else n
        t = rng.randrange(len(seq) - L)
        ct = S.encrypt(pt, [S.word_alphabet(w, mix) for w in seq[t:t + L]], form, n, rule, rng.randrange(1, 26),
                       [rng.randrange(26) for _ in range(97)])
        cribs = {i: pt[i] for i in CRIBS}
        _, g, passes = S.ordered_strips(ct, cribs, seqs, [n] if n else [], w_form=n is None)
        ok = any(S.read_ordered(big, ct, cribs, h, rng)[1] == pt for h in passes)
        total += 1
        found += ok
        lines.append("consecutive words, %s, %s, %s: %s (%d exact passes)"
                     % ("W-restart" if n is None else "period %d" % n, rule, S.fname(form), "FOUND" if ok else "MISSED", len(passes)))
    # C: the clock facets
    cl = S.clock_sequences()
    cname, seq = cl[rng.randrange(len(cl))]
    pt = english97(rng)
    ct = S.encrypt(pt, [S.word_alphabet(w, 0) for w in seq], ("enc", "AZ"), 24, "one-d", 5)
    cribs = {i: pt[i] for i in CRIBS}
    _, g, passes = S.ordered_strips(ct, cribs, cl, [24], w_form=False, slide=False)
    ok = any(S.read_ordered(big, ct, cribs, h, rng)[1] == pt for h in passes)
    total += 1
    found += ok
    lines.append("clock facets as 24 strips (%s): %s" % (cname, "FOUND" if ok else "MISSED"))
    # D: dictionary strips
    dm = [m for _, m in dictionary]
    for n, form in ((8, ("enc", "AZ")), (12, ("dec", "AZ"))):
        pt = english97(rng)
        picks = [rng.randrange(2, len(dictionary)) for _ in range(n)]
        ct = S.encrypt(pt, [dm[a] for a in picks], form, n)
        cribs = {i: pt[i] for i in CRIBS}
        rows, _ = S.dict_part(ct, cribs, dictionary, big, rng, ns=[n], forms=[form])
        r = [x for x in rows if x[1] == n][0]
        same = agree(r[5], pt) if r[5] else 0
        if n == 8:
            total += 1
            found += same >= READ_OK
        lines.append("%sdictionary strips, period %d, d0, %s: %s (%d/97 letters; 10^%.1f strip sets fit)"
                     % ("" if n == 8 else "gauge ", n, S.fname(form), "FOUND" if same >= READ_OK else "MISSED" if n == 8 else "-", same, r[2] or 0))
    return found, total, lines


def lname(n):
    return "W" if n is None else str(n)


def summary(res):
    """Numbers to compare K4 with the controls."""
    th = [r for r in res["theme"] if r[3]]
    lo = [r for r in th if r[1] and r[1] <= S.BLOCK_NMAX]
    hi = [r for r in th if r[1] and r[1] > S.BLOCK_NMAX]
    w = [r for r in th if r[1] is None]
    dd = [r for r in res["dict"] if r[4] is not None]
    return {"theme_cells": len(th), "lo_cells": len(lo), "lo_best": max([r[6] for r in lo], default=None),
            "hi_cells": len(hi), "hi_best": max([r[6] for r in hi], default=None),
            "w_cells": len(w), "w_best": max([r[6] for r in w], default=None),
            "dict_cells_d0": sum(1 for r in res["dict"] if r[2] is not None),
            "dict_reads": len(dd), "dict_best": max([r[4] for r in dd], default=None),
            "seq": res["seq"][1], "seq_pass": res["seq"][3], "clock": res["clock"][1], "clock_pass": res["clock"][3]}


def fmt(x):
    return "none" if x is None else "%.3f" % x


if __name__ == "__main__":
    t0 = time.time()
    theme = S.theme_alphabets()
    dictionary = dictionary_alphabets(mixed=False)
    seqs, clock = S.word_sequences(), S.clock_sequences()
    big = Quadgrams(BIG)
    print("theme alphabets %d, dictionary alphabets %d, word texts %d, clock arrangements %d"
          % (len(theme), len(dictionary), len(seqs), len(clock)))

    # the proof for the textbook strip device
    dead = []
    for n in list(range(2, 27)) + [None]:
        so, bo = S.layout(n, K4)
        dead.append((lname(n), [S.true_strip_dead(K4, CRIBS, so, bo, r) for r in ("one-d", "block-d")]))
    print("textbook strip C = S[S.index(P)+d] (d = 0 is the identity): dead by S->S at clue position 32 for one d: %s; "
          "for d per block: dead at %d of %d layouts, not decided at: %s"
          % (all(d[0] for _, d in dead), sum(d[1] for _, d in dead), len(dead), [n for n, d in dead if not d[1]]))

    with Experiment("unrelated keyword strips, one per place (period 2-26 and W-restart), d = 0 / one d / d per block",
                    puzzle="k4", notes="theme %d + dictionary %d alphabets, 4 forms; consecutive K1-K3/Morse words and "
                    "clock facets as strips; exact on 24 clue letters, read by coordinate ascent" % (len(theme), len(dictionary)),
                    cribs_forced=True) as ex:
        found, total, lines = planted(theme, dictionary, big)
        for ln in lines:
            print("planted:", ln)
        print("planted: %d/%d found (%.0f s)" % (found, total, time.time() - t0))

        tasks = [[("K4", K4, CRIBS, 0)]] + [[("shuffled %d" % s, shuffled_control(s), CRIBS, s)] for s in range(1, N_CTRL + 1)]
        results = {}
        with Pool(min(len(tasks), 21), initializer=S.init, initargs=(theme, dictionary, seqs, clock, BIG)) as pool:
            for out in pool.imap_unordered(S.run_text, tasks):
                results[out[0]["label"]] = out[0]
                print("   done %s (%.0f s)" % (out[0]["label"], time.time() - t0), flush=True)
        k4 = results["K4"]
        ex.count(sum(r["tests"] for r in results.values()))

        print("\nK4, part A (theme strips): cells (form, layout, rule) with an exact fit of all 24 clue letters:")
        for r in sorted((r for r in k4["theme"] if r[3]), key=lambda r: -r[6]):
            print("   %s n=%s %s: %d offset settings, 10^%.1f strip sets, read %.3f cov %.2f %s | %s"
                  % (S.fname(r[0]), lname(r[1]), r[2], r[3], r[4], r[6], word_coverage(r[7]), r[7], r[8][:150]))
            ex.add(r[7], english_big=round(r[6], 3), setting="%s n=%s %s %s" % (S.fname(r[0]), lname(r[1]), r[2], r[8]))
        print("K4, part D (dictionary strips, d = 0): log10 strip sets by layout (enc/AZ | enc/KR | dec/AZ | dec/KR), '-' = none")
        for n in S.periods() + [None]:
            cells = [r for r in k4["dict"] if r[1] == n]
            print("   n=%s d0: %s   one-d: %s" % (lname(n), " | ".join("-" if r[2] is None else "%.1f" % r[2] for r in cells),
                                                " | ".join("-" if r[3] is None else "%.1f" % r[3] for r in cells)))
        for r in sorted((r for r in k4["dict"] if r[4] is not None), key=lambda r: -r[4])[:8]:
            print("   dictionary read %s n=%s: %.3f cov %.2f %s | %s" % (S.fname(r[0]), lname(r[1]), r[4], word_coverage(r[5]), r[5], r[6][:150]))
            ex.add(r[5], english_big=round(r[4], 3), setting="dictionary d0 %s n=%s %s" % (S.fname(r[0]), lname(r[1]), r[6]))
        for part in ("seq", "clock"):
            t, g, reads, npass = k4[part]
            print("K4, part %s: %d tests, %d exact passes; most clue pairs fitting (d=0, one d, d per block): %s"
                  % ("B (consecutive words)" if part == "seq" else "C (clock facets)", t, npass, g))
            for h, (sc, pt) in reads:
                print("   pass %s: %.3f %s" % (h, sc, pt))
                ex.add(pt, english_big=round(sc, 3), setting=str(h))

        print("\nsummary (cells with an exact fit / best reading; lo = period 2-%d, hi = above, w = W-restart)" % S.BLOCK_NMAX)
        keys = None
        for label in ["K4"] + ["shuffled %d" % s for s in range(1, N_CTRL + 1)]:
            sm = summary(results[label])
            keys = keys or list(sm)
            print("   %-12s %s" % (label, "  ".join("%s=%s" % (k, fmt(v) if isinstance(v, float) or v is None else v) for k, v in sm.items())))
        ks = summary(k4)
        for key in ("lo_best", "hi_best", "w_best", "dict_best"):
            cs = [summary(results["shuffled %d" % s])[key] for s in range(1, N_CTRL + 1)]
            have = sorted(c for c in cs if c is not None)
            beat = sum(1 for c in have if ks[key] is not None and c >= ks[key])
            print("   %s: K4 %s; controls with a reading %d/%d, best %s, median %s; controls at or above K4: %s"
                  % (key, fmt(ks[key]), len(have), N_CTRL, fmt(have[-1] if have else None),
                     fmt(have[len(have) // 2] if have else None), beat if ks[key] is not None else "n/a"))
        for key in ("theme_cells", "lo_cells", "hi_cells", "w_cells", "dict_cells_d0"):
            cs = sorted(summary(results["shuffled %d" % s])[key] for s in range(1, N_CTRL + 1))
            print("   %s: K4 %d; controls min %d median %d max %d" % (key, ks[key], cs[0], cs[len(cs) // 2], cs[-1]))
        for key in ("seq", "clock"):
            cs = [summary(results["shuffled %d" % s])[key] for s in range(1, N_CTRL + 1)]
            print("   %s gauges: K4 %s; controls max %s" % (key, ks[key], tuple(max(c[x] for c in cs) for x in range(3))))
        print("total exact tests: %d; %.0f s" % (ex.tried, time.time() - t0))
        if found != total:
            print("PLANTED TEST FAILED")
            sys.exit(1)
