"""Idea 176: periodic bifid on a 26-30 cell rectangle with a free grid.

The idea in plain words. Hide the alphabet in a small grid (2x13 up to 6x5; the 26 letters, perhaps with the
'?' that stands before K4 as a 27th symbol). Cut the message into blocks of L letters. In each block write
the row digit of every letter in one line and the column digits in a second line, then read the two lines as
one long line, two digits at a time, and turn each pair back into a letter. This is bifid with a period. A
carved letter can then take both digits from the rows of two other letters, so the "21 letters chained into
one row" proof that killed the coordinate slip (idea 162) does not apply. The old bifid negatives cover 5x5
and 6x6 only, and "infeasible" rather than decided.

The test. The grid is left completely free. Every known plain letter gives two statements "the row (or
column) of carved letter X is the row (or column) of plain letter Y". Row and column digits share one value
space (a column digit used as a row has to exist as a row). For block length L = 2..98 and every block start
(with and without the '?' as the first cell of the text), on eight shapes, the placing solver of ideas
139/162 decides exactly whether ANY grid fits the 24 clue letters. Every setting has all 48 digit checks,
so there are no settings with too few checks. Two shortcuts are reported apart: a shape-free one (two
letters forced into one cell: no grid of any shape or size) and a text-free one (too many carved letters
forced into the small corner of a long grid). Settings that fit a free grid are completed with every
dictionary keyword grid and read on the big quadgram model and word coverage.

Controls: shuffled K4s through the same solver. Planted: English on 6x5 / 5x6 keyword grids, and texts on a
3x9 keyword grid with '?' as the 27th cell at period 7 and 11, must pass the any-grid test, be found among
the dictionary grids and read back.
"""
import json
import os
import random
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from kryptos import K4, CRIBS  # noqa: E402
from kryptos import idea176_bifid as B  # noqa: E402
from kryptos.data import DATA_DIR  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import shuffled_control  # noqa: E402
from kryptos.round11 import dictionary_alphabets, english97, pmap  # noqa: E402
from kryptos.score import Quadgrams, word_coverage  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
PROCS = int(os.environ.get("IDEA176_PROCS", "4" if SMOKE else "8"))
NCTRL = int(os.environ.get("IDEA176_CONTROLS", "2" if SMOKE else "50"))
LMAX = int(os.environ.get("IDEA176_LMAX", "12" if SMOKE else "98"))
CRIBS1 = {i + 1: c for i, c in CRIBS.items()}          # clue positions when '?' is cell 0 of the text


def variants(ct):
    """(tag, text, clue letters, symbols): the 97 letters alone, and with '?' as the first cell."""
    return (("97", ct, CRIBS, B.AZ), ("?+97", "?" + ct, CRIBS1, B.SYM))


def scan(chunk):
    out = []
    for label, ct in chunk:
        for tag, text, cribs, sym in variants(ct):
            res = Counter()
            surv, least, fulls = [], None, []
            for L, o in B.settings(len(text), LMAX):
                eq, lim, full = B.conditions(text, cribs, L, o)
                fulls.append(full)
                pairs, ex, biggest = B.clash_info(eq)
                if least is None or pairs < least[0]:
                    least = (pairs, L, o, ex, biggest)
                for g in B.GRIDS:
                    if len(sym) > g[0] * g[1]:
                        continue
                    name = B.gname(g)
                    res[name, "settings"] += 1
                    if B.corner_symbols(text, g, L, o) > min(g) ** 2:
                        res[name, "dead text-free (corner)"] += 1
                    ok, info = B.feasible(eq, lim, g, sym)
                    if ok:
                        res[name, "alive"] += 1
                        surv.append((g, L, o, full))
                    elif ok is None:
                        res[name, "undecided"] += 1
                    else:
                        res[name, "dead: " + info] += 1
            out.append((label, tag, dict(res), surv, least, (min(fulls), max(fulls), len(eq))))
    return out


# ---------------------------------------------------------------- dictionary grids on survivors

_ALPHA = None
_BIG = None
_JOBS = None


def big():
    global _BIG
    if _BIG is None:
        _BIG = Quadgrams(DATA_DIR / "english" / "quadgrams_big.txt")
    return _BIG


def init_dict(jobs):
    global _JOBS
    _JOBS = {}
    for label, text, cribs, g, L, o in jobs:
        pairs, lims = B.compile_checks(text, cribs, g, L, o)
        _JOBS.setdefault((g, "?" in text), []).append((label, text, L, o, pairs, lims))
    big()


def dict_work(chunk):
    """Every keyword grid (4 fills x '?' absent / after / before the alphabet) against every surviving setting."""
    hits, n = [], 0
    q = big()
    for name, alpha in chunk:
        for (g, need_q), jobs in _JOBS.items():
            low = min(g)
            for extra in B.EXTRA:
                if need_q and not extra:
                    continue
                for fill in B.FILLS:
                    cells = B.keyword_grid(alpha, g, fill, extra)
                    if cells is None:
                        continue
                    P = B.flat_positions(cells, g[1])
                    for label, text, L, o, pairs, lims in jobs:
                        n += 1
                        if B.grid_fits(P, pairs, lims, low):
                            pt = B.decrypt(text, cells, g, L, o)
                            body = pt[-97:]
                            hits.append((label, q.score(body.replace("#", "X").replace("?", "X")), body,
                                         "%s L=%d start=%d key %s %s %s" % (B.gname(g), L, o, name, fill, extra)))
    return hits, n


def dictionary_stage(jobs, alphabets):
    hits, n = [], 0
    if not jobs:
        return hits, n
    for h, k in pmap(dict_work, alphabets, init_dict, (jobs,), chunk=400, procs=PROCS):
        hits += h
        n += k
    return hits, n


# ---------------------------------------------------------------- planted answers

def message(rng):
    pt = list(english97(rng))
    for i, ch in CRIBS.items():
        pt[i] = ch
    return "".join(pt)


def doctor(pt, cells, grid, L, o, rng):
    """Change the letters that cannot be enciphered (their digit is read on the other axis and does not exist
    there) into letters that can. Returns (text, number of letters changed)."""
    R, C = grid
    low = min(R, C)
    pos = {ch: divmod(k, C) for k, ch in enumerate(cells) if ch != "."}
    pt = list(pt)
    changed = set()
    for pair in B.feeders(len(pt), L, o):
        for ax in (0, 1):
            i, pax = pair[ax]
            if pax != ax and pos[pt[i]][pax] >= low:
                pt[i] = rng.choice([ch for ch in B.AZ if pos[ch][pax] < low])
                changed.add(i)
    return "".join(pt), len(changed)


# (grid, L, start, fill, '?' in grid, '?' as first cell of the text, natural English with K4's clue words)
PLANTS = [((6, 5), 9, 0, "rows", "", False, True),
          ((5, 6), 10, 3, "cols", "", False, True),
          ((6, 5), 97, 0, "rows", "", False, True),
          ((3, 9), 7, 0, "rows", "?last", False, False),
          ((3, 9), 11, 0, "rows", "?last", False, False),
          ((9, 3), 13, 5, "cols", "?first", True, False),
          ((4, 7), 8, 2, "cols.first", "?last", False, False)]


def plant(rng, alphabets, spec, tries=20000):
    g, L, o, fill, extra, lead, natural = spec
    pool = [a for a in alphabets[1:5000] if len(a[0]) >= 6]
    for _ in range(tries):
        name, alpha = rng.choice(pool)
        cells = B.keyword_grid(alpha, g, fill, extra)
        if natural:
            pt, changed = message(rng), 0
        else:
            pt, changed = doctor(("?" if lead else "") + english97(rng), cells, g, L, o, rng)
        ct = B.encrypt(pt, cells, g, L, o)
        if ct:
            cribs = {i + lead: pt[i + lead] for i in CRIBS}
            return name, cells, pt, ct, cribs, changed
    raise RuntimeError("no encipherable message for %r" % (spec,))


def planted(rng, alphabets, specs=PLANTS):
    rows, ok = [], 0
    for n, spec in enumerate(specs):
        g, L, o, fill, extra, lead, natural = spec
        name, cells, pt, ct, cribs, changed = plant(rng, alphabets, spec)
        sym = B.SYM if "?" in ct else B.AZ
        alive = [(L2, o2) for L2, o2 in B.settings(len(ct), LMAX if SMOKE else 40)
                 if B.decide(ct, cribs, g, L2, o2, sym)[0]]
        if (L, o) not in alive and B.decide(ct, cribs, g, L, o, sym)[0]:
            alive.append((L, o))
        jobs = [("plant%d" % n, ct, cribs, g, L2, o2) for L2, o2 in alive]
        hits, _ = dictionary_stage(jobs, alphabets)
        body = pt[-97:]
        found = any(h[2] == body for h in hits)
        good = (L, o) in alive and found
        ok += good
        rows.append({"grid": B.gname(g), "L": L, "start": o, "fill": fill, "extra": extra, "key": name,
                     "question_mark_first": lead, "natural_english": natural, "letters_changed": changed,
                     "settings_alive_free_grid": len(alive), "true_setting_alive": (L, o) in alive,
                     "dictionary_hits": len(hits), "read_back_97": found})
    return ok, len(specs), rows


def soundness(rng, n):
    """Random grids, random settings: the true setting must never be judged infeasible. Returns
    (judged feasible, undecided within the search budget, wrongly judged infeasible, total)."""
    good = und = tot = 0
    while tot < n:
        g = rng.choice([(3, 9), (9, 3), (4, 7), (7, 4), (5, 6), (6, 5)])
        L = rng.randrange(2, 31)
        o = rng.randrange(L)
        sym = B.SYM if g[0] * g[1] > 26 and rng.random() < 0.7 else B.AZ
        cells = B.random_grid(g, rng, sym)
        try:
            pt, _ = doctor(english97(rng), cells, g, L, o, rng)
        except IndexError:
            continue
        ct = B.encrypt(pt, cells, g, L, o)
        if not ct:
            continue
        tot += 1
        ok, place, _ = B.decide(ct, {i: pt[i] for i in CRIBS}, g, L, o, B.SYM if "?" in ct else B.AZ)
        assert B.decrypt(ct, cells, g, L, o) == pt
        good += ok is True
        und += ok is None
    return good, und, tot - good - und, tot


def encipherable(rng, n):
    """How often can a natural 97-letter English text be enciphered at all (random grid, period 7)?"""
    out = {}
    for g in B.GRIDS:
        for sym, tag in ((B.AZ, ""), (B.SYM, "+?")):
            if len(sym) > g[0] * g[1]:
                continue
            k = sum(B.encrypt(english97(rng), B.random_grid(g, rng, sym), g, 7, 0) is not None for _ in range(n))
            out[B.gname(g) + tag] = round(100.0 * k / n, 2)
    return out


if __name__ == "__main__":
    t0 = time.time()
    rng = random.Random(176)
    texts = [("K4", K4)] + [("shuffled #%d" % (s + 1), shuffled_control(17600 + s)) for s in range(NCTRL)]
    nset = sum(len(B.settings(n, LMAX)) * k for n, k in ((97, 8), (98, 6)))
    with Experiment("periodic bifid on a free 26-30 cell rectangle (row digits then column digits per block, one "
                    "shared value space): exact any-grid test, then dictionary grids", puzzle="k4",
                    cribs_forced=True,
                    notes="grids 2x13 13x2 3x9 9x3 4x7 7x4 5x6 6x5; block length 2..%d, every block start, with "
                          "and without '?' as first cell (%d settings per text); K4 + %d shuffled"
                          % (LMAX, nset, NCTRL)) as ex:
        # 1. can English be enciphered this way at all?
        table = encipherable(rng, 100 if SMOKE else 2000)
        print("natural English 97-letter texts that can be enciphered at all (random grid, period 7), %:")
        print("   " + json.dumps(table))
        # 2. solver soundness and planted answers
        sg, su, sbad, st = soundness(rng, 30 if SMOKE else 300)
        print("soundness: of %d random-grid encryptions at the true setting, %d judged feasible, %d undecided "
              "(search budget), %d wrongly judged infeasible" % (st, sg, su, sbad))
        alphabets = dictionary_alphabets()
        print("%d dictionary alphabets (%.1f min)" % (len(alphabets), (time.time() - t0) / 60))
        ok, tot, prow = planted(rng, alphabets)
        for r in prow:
            print("   planted:", json.dumps(r))
        print("planted: %d/%d pass the any-grid test, are found among the dictionary grids and read back (%.1f min)"
              % (ok, tot, (time.time() - t0) / 60))
        # 3. the scan
        results, survivors, least, checks = {}, {}, {}, {}
        for part in pmap(scan, texts, None, (), chunk=1, procs=PROCS):
            for label, tag, res, surv, lst, chk in part:
                results[label, tag] = res
                survivors[label, tag] = surv
                least[label, tag] = lst
                checks[label, tag] = chk
        ex.count(nset * len(texts))
        summary = {}
        for tag in ("97", "?+97"):
            k4 = results["K4", tag]
            cats = sorted({c for (_, t), r in results.items() if t == tag for (_, c) in r})
            row = {}
            for g in B.GRIDS:
                name = B.gname(g)
                if (name, "settings") not in k4:
                    continue
                row[name] = {c: k4.get((name, c), 0) for c in cats}
                ctl = sorted(results[l, tag].get((name, "alive"), 0) for l, _ in texts[1:])
                row[name]["controls_alive_min_median_max"] = [ctl[0], ctl[len(ctl) // 2], ctl[-1]] if ctl else None
            und = sum(results[l, tag].get((B.gname(g), "undecided"), 0) for l, _ in texts[1:] for g in B.GRIDS)
            cl = sorted(least[l, tag][0] for l, _ in texts[1:])
            summary[tag] = {"K4": row, "K4_alive": sum(v["alive"] if "alive" in v else 0 for v in row.values()),
                            "K4_survivors": [(B.gname(g), L, o, f) for g, L, o, f in survivors["K4", tag]][:40],
                            "K4_fewest_clashing_pairs": least["K4", tag],
                            "K4_checks_fullcells_min_max_digits": checks["K4", tag],
                            "controls_fewest_clashing_pairs_min_median_max": [cl[0], cl[len(cl) // 2], cl[-1]] if cl else None,
                            "controls_with_any_alive": sum(bool(survivors[l, tag]) for l, _ in texts[1:]),
                            "controls_undecided": und}
            print("scan %s: %s" % (tag, json.dumps(summary[tag])))
        # 4. dictionary grids on whatever survived (K4 and the first 5 controls)
        jobs = []
        for label, ct in texts[:6]:
            for tag, text, cribs, sym in variants(ct):
                jobs += [(label, text, cribs, g, L, o) for g, L, o, _ in survivors[label, tag]]
        hits, ntest = dictionary_stage(jobs, alphabets)
        ex.count(ntest)
        dsum = {}
        for label in sorted({j[0] for j in jobs}):
            mine = sorted((h for h in hits if h[0] == label), key=lambda h: -h[1])
            top = mine[0] if mine else None
            dsum[label] = {"surviving_settings": sum(j[0] == label for j in jobs), "dictionary_grids": len(mine),
                           "best_big_model": round(top[1], 2) if top else None, "best_text": top[2] if top else None,
                           "best_word_cover": round(word_coverage(top[2].replace("#", "")), 2) if top else None,
                           "best_setting": top[3] if top else None}
            if top and label == "K4":
                ex.add(top[2], setting=top[3])
            print("dictionary stage %s: %s" % (label, json.dumps(dsum[label])))
        if not jobs:
            print("dictionary stage: nothing survived the any-grid test, so there is nothing to fill or read")
        alive = summary["97"]["K4_alive"] + summary["?+97"]["K4_alive"]
        verdict = ("K4: %d of %d settings fit any grid (97 letters: %d, with '?' first: %d); planted %d/%d; "
                   "soundness: %d feasible, %d undecided, %d wrongly infeasible of %d"
                   % (alive, nset, summary["97"]["K4_alive"], summary["?+97"]["K4_alive"], ok, tot, sg, su, sbad, st))
        print("RESULT " + json.dumps({"encipherable_percent": table, "summary": summary, "dictionary": dsum,
                                      "planted": "%d/%d" % (ok, tot), "soundness": {"feasible": sg, "undecided": su, "wrongly_infeasible": sbad, "total": st},
                                      "settings_per_text": nset, "alphabets": len(alphabets), "texts": len(texts),
                                      "minutes": round((time.time() - t0) / 60, 1)}))
        print("VERDICT:", verdict)
        ex.notes += "; " + verdict
    if ok != tot or sbad:
        sys.exit("planted answers not all recovered, or a true encryption judged infeasible")
