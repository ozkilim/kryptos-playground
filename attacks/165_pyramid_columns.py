"""Idea 165: the message written as a pyramid, one key letter per upright column.

Sanborn (Nov 2025) said his 1986 trip to Egypt figures in the solution. Every worksheet tested so far had
lines of equal length. Write the 97 letters as a triangle instead (lines of 1, 3, 5, ... letters, centred)
and write a key word along the base: each letter is enciphered with the key letter at the foot of its
upright column. The letter below a given letter is then a growing distance away, so the key never repeats
with a fixed period, yet the whole thing is easy by hand on graph paper.

Layouts (kryptos/idea165_pyramid.py): line lengths grow by 1, 2, 4 or 6; first line 1-8 letters; apex up or
down; text started in the first cell (last line short) or pushed so the last line is full; the '?' before K4
counted as a cell or not. Seven ways to give a letter its key class: centred column (exact, or rounded down
or up when the lines differ in parity), left-aligned column, right-aligned column, and the two slants of an
aligned triangle. In a centred pyramid the cells parallel to the left side are exactly the left-aligned
columns and those parallel to the right side the right-aligned columns, so "key by slanted side" is inside
this list. 705 distinct layouts.

Key rules:  (a) key = K[column]              (b) key = K[column] + A[line]  (a free letter per line)

Tests:
 1. No alphabet at all, rule (a): two clue letters in one column must have the same plain letter exactly
    when they have the same cipher letter. Also "lines alone" (key = A[line]): dead wherever N,O -> Q,Q
    (letters 26,27) share a line.
 2. Exact, on A-Z, KRYPTOS and every dictionary keyword alphabet in the five tableau layouts, Vigenere and
    Beaufort (variant Beaufort gives the same test as Vigenere): only layouts with 8+ forced-equal checks.
 3. Survivors: fill the open key letters by climbing on the big English model, read the text.
Controls: the identical run on 20 shuffled K4s. Planted: English in a step-2 centred pyramid keyed by a
19-letter phrase along the base on the KRYPTOS tableau (and two more), recovered from the clue letters.

  python attacks/165_pyramid_columns.py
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
from kryptos import idea165_pyramid as P  # noqa: E402
from kryptos.data import DATA_DIR  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import keyword_alphabet, shuffled_control  # noqa: E402
from kryptos.round11 import dictionary_alphabets, english97, pmap, streams  # noqa: E402
from kryptos.score import Quadgrams, word_coverage  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
PROCS = int(os.environ.get("IDEA165_PROCS", "4" if SMOKE else "8"))
NCTRL = int(os.environ.get("IDEA165_CONTROLS", "3" if SMOKE else "20"))
NFREE = int(os.environ.get("IDEA165_FREE_CONTROLS", "50" if SMOKE else "1000"))
POS = P.POS
_BIG = None


def big():
    global _BIG
    if _BIG is None:
        _BIG = Quadgrams(DATA_DIR / "english" / "quadgrams_big.txt")
    return _BIG


# ---------------------------------------------------------------- exact scan

_IX = None
_TEXTS = None


def init_scan(texts):
    global _IX, _TEXTS
    _IX = P.Index(P.all_layouts())
    _TEXTS = [(label, [ct[i] for i in POS]) for label, ct in texts]


def scan(chunk):
    pl = [CRIBS[i] for i in POS]
    passes, held = [], Counter()
    for name, m in chunk:
        for label, cl in _TEXTS:
            for lay, form, k, _, _ in streams(m, pl, cl):
                out, h = _IX.test(k)
                for rule, n, checks in out:
                    passes.append((label, rule, n, name, m, lay, form, checks))
                for (rule, c), v in h.items():
                    held[label, rule, c] += v
    return passes, held


def run_scan(texts, alphabets):
    passes, held = [], Counter()
    for p, h in pmap(scan, alphabets, init_scan, (texts,), chunk=400, procs=PROCS):
        passes += p
        held.update(h)
    return passes, held


def read(ct, lay, rule, m, layname, form, rng):
    pa, ca = P.tableau(layname, m)
    sc, text, K, A = P.complete(ct, lay, rule, pa, ca, form, big().score, rng)
    return big().score(text), text, K, A


# ---------------------------------------------------------------- planted answers

def message(rng):
    pt = list(english97(rng))
    for i, ch in CRIBS.items():
        pt[i] = ch
    return "".join(pt)


def find(layouts, spec):
    """The layout with this description (or the earlier one with the very same lines and classes)."""
    want = P.Layout(spec[0], spec[1], spec[2] == "apex up", spec[3], spec[4] == "?", spec[5]).sig
    for n, lay in enumerate(layouts):
        if lay.sig == want:
            return n
    raise KeyError(spec)


PLANTS = (
    ("a", (2, 1, "apex up", "start", "no ?", "centre"), "KRYPTOS", "M/M", "vig", "TUTANKHAMUNSTOMBKEY", None),
    ("b", (1, 1, "apex up", "start", "no ?", "centre-floor"), "PYRAMID", "M/AZ", "beau", "VALLEYOFTHEKINGS", "HOWARDCARTERSLAMP"),
    ("a", (2, 3, "apex down", "end", "no ?", "right"), "SHADOW", "AZ/M", "vig", "WONDERFULTHINGSYES", None),
)


def planted(rng, layouts, alphabets, plants=PLANTS, decoys=3000):
    ix = P.Index(layouts)
    pl = [CRIBS[i] for i in POS]
    ok, rows = 0, []
    for rule, spec, word, layname, form, colkey, linekey in plants:
        n = find(layouts, spec)
        lay = layouts[n]
        m = keyword_alphabet(word)
        pa, ca = P.tableau(layname, m)
        cols, lines = sorted(set(lay.col)), sorted(set(lay.line))
        K = {c: pa.index(colkey[t % len(colkey)]) for t, c in enumerate(cols)}
        A = {r: pa.index(linekey[t % len(linekey)]) for t, r in enumerate(lines)} if linekey else None
        pt = message(rng)
        ct = P.encrypt(pt, lay, K, A, pa, ca, form)
        assert P.decrypt(ct, lay, K, A if A else {r: 0 for r in lines}, pa, ca, form) == pt
        cl = [ct[i] for i in POS]
        hits = []
        for name, mm in [(word, m)] + [a for a in alphabets[:decoys] if a[1] != m]:
            for ln, fm, k, _, _ in streams(mm, pl, cl):
                out, _ = ix.test(k)
                hits += [(r, x, name, mm, ln, fm, c) for r, x, c in out]
        true = [h for h in hits if h[0] == rule and h[1] == n and h[3] == m and h[4] == layname and h[5] == form]
        best = None
        for r, x, name, mm, ln, fm, c in hits[:40]:
            sc, text, _, _ = read(ct, layouts[x], r, mm, ln, fm, rng)
            if best is None or sc > best[0]:
                best = (sc, text, r, layouts[x].name(), name, ln, fm)
        right = sum(a == b for a, b in zip(best[1], pt)) if best else 0
        pat = ""
        if rule == "a":
            fk = P.forced_key(ct, lay, pa, ca, form)
            pat = P.key_pattern(lay, fk, pa)
        good = bool(true) and right >= 80
        ok += good
        rows.append({"rule": rule, "layout": lay.name(), "tableau": "%s %s %s" % (word, layname, form),
                     "checks": true[0][6] if true else None, "true_setting_found": bool(true),
                     "settings_passing": len(hits), "other_alphabets_passing": len({h[2] for h in hits} - {word}),
                     "forced_base_letters": pat, "letters_right": right, "best_big_model": round(best[0], 2) if best else None,
                     "best_text": best[1] if best else None, "truth_big_model": round(big().score(pt), 2)})
    return ok, len(plants), rows


# ---------------------------------------------------------------- the census and the no-alphabet test

def census(layouts, texts):
    ix = P.Index(layouts)
    qq = sum(lay.line[25] == lay.line[26] for lay in layouts)
    lines_dead = sum(P.no_alphabet(lay, K4, P.line_groups(lay))[0] > 0 for lay in layouts)
    free = {}
    for label, ct in texts:
        rows = [P.no_alphabet(lay, ct) for lay in layouts]
        strong = [r for lay, r in zip(layouts, rows) if lay.checks_a() >= P.MIN_CHECKS]
        free[label] = (sum(r[0] == 0 for r in rows), sum(r[0] == 0 and r[1] > 0 for r in rows),
                       sum(r[0] == 0 for r in strong), max([r[1] for r in rows if r[0] == 0] or [0]))
    return {"layouts": len(layouts), "rule_a_layouts_8plus_checks": ix.na, "rule_b_layouts_8plus_checks": ix.nb,
            "rule_a_checks_max": max(lay.checks_a() for lay in layouts),
            "rule_b_checks_max": max(lay.checks_b() for lay in layouts),
            "layouts_with_NO_of_NORTH_on_one_line": qq, "lines_alone_dead_for_any_alphabet": lines_dead}, free


if __name__ == "__main__":
    t0 = time.time()
    rng = random.Random(165)
    layouts = P.all_layouts()
    texts = [("K4", K4)] + [("shuffled #%d" % (s + 1), shuffled_control(16500 + s)) for s in range(NCTRL)]
    with Experiment("pyramid worksheet: key letter per upright column (and plus a letter per line) on triangular "
                    "layouts; no-alphabet test, then exact on dictionary keyword tableaux", puzzle="k4",
                    cribs_forced=True,
                    notes="steps 1,2,4,6; first line 1-8; apex up/down; fill start/end; ? counted or not; 7 key "
                          "classes; %d layouts; K4 + %d shuffled" % (len(layouts), NCTRL)) as ex:
        # 1. census and the test with no alphabet
        ftexts = texts[:1] + [("free #%d" % s, shuffled_control(26500 + s)) for s in range(NFREE)]
        cen, free = census(layouts, ftexts)
        print("census:", json.dumps(cen))
        k = free["K4"]
        ctl = [v for l, v in free.items() if l != "K4"]
        fsum = {}
        for t, nm in enumerate(("layouts_with_no_clash", "no_clash_and_an_agreeing_pair", "no_clash_among_8plus_check_layouts",
                                "most_agreeing_pairs_in_a_clean_layout")):
            cs = sorted(v[t] for v in ctl)
            fsum[nm] = {"K4": k[t], "controls_min_median_max": [cs[0], cs[len(cs) // 2], cs[-1]],
                        "controls_at_or_above_K4": sum(c >= k[t] for c in cs), "controls": len(cs)}
        print("no-alphabet test, rule (a):", json.dumps(fsum))
        ex.count(len(layouts) * len(ftexts))
        # 2. planted
        alphabets = dictionary_alphabets()
        print("%d dictionary alphabets (%.1f min)" % (len(alphabets), (time.time() - t0) / 60))
        ok, tot, prow = planted(rng, layouts, alphabets, decoys=300 if SMOKE else 3000)
        for r in prow:
            print("   planted:", json.dumps(r))
        print("planted %d/%d (%.1f min)" % (ok, tot, (time.time() - t0) / 60))
        # 3. exact scan
        ix = P.Index(layouts)
        passes, held = run_scan(texts, alphabets)
        nstream = sum(10 if m != P.AZ else 8 for _, m in alphabets)
        tested = nstream * (ix.na + ix.nb)
        ex.count(tested * len(texts))
        print("scan done: %d key streams x (%d + %d) layouts x %d texts (%.1f min)"
              % (nstream, ix.na, ix.nb, len(texts), (time.time() - t0) / 60))
        ctd = dict(texts)
        summ = {}
        for label, _ in texts:
            mine = [p for p in passes if p[0] == label]
            hmax = {r: max([c for (l, rr, c), v in held.items() if l == label and rr == r] or [0]) for r in "ab"}
            h5 = {r: sum(v for (l, rr, c), v in held.items() if l == label and rr == r and c >= 5) for r in "ab"}
            best = None
            for p in mine[:200]:
                _, rule, n, name, m, layname, form, checks = p
                sc, text, K, A = read(ctd[label], layouts[n], rule, m, layname, form, rng)
                if best is None or sc > best[0]:
                    best = (sc, text, rule, layouts[n].name(), name, layname, form, checks)
                if label == "K4":
                    ex.add(text, rule=rule, layout=layouts[n].name(), alphabet=name, tableau=layname, form=form)
            summ[label] = {"pass_a": sum(p[1] == "a" for p in mine), "pass_b": sum(p[1] == "b" for p in mine),
                           "most_checks_held_by_a_failure": hmax, "failures_holding_5plus": h5,
                           "best_big_model": round(best[0], 2) if best else None,
                           "best_word_cover": round(word_coverage(best[1]), 2) if best else None,
                           "best_text": best[1] if best else None, "best_setting": list(best[2:]) if best else None}
            print("%s: %s" % (label, json.dumps(summ[label])))
        cp = [summ[l]["pass_a"] + summ[l]["pass_b"] for l, _ in texts[1:]]
        kp = summ["K4"]["pass_a"] + summ["K4"]["pass_b"]
        verdict = ("K4: %d settings pass of %d (8+ checks each); controls %d shuffled K4s: %s passes, %d with any; "
                   "no-alphabet rule (a): K4 clean in %d of %d layouts (controls median %d); planted %d/%d"
                   % (kp, tested, len(cp), sorted(cp), sum(c > 0 for c in cp), k[0], len(layouts),
                      fsum["layouts_with_no_clash"]["controls_min_median_max"][1], ok, tot))
        print("RESULT " + json.dumps({"census": cen, "no_alphabet": fsum, "planted": prow, "scan": summ,
                                      "tested_per_text": tested, "alphabets": len(alphabets),
                                      "minutes": round((time.time() - t0) / 60, 1)}))
        print("VERDICT:", verdict)
        ex.notes += "; " + verdict
    if ok != tot:
        sys.exit("planted answers not all recovered")
