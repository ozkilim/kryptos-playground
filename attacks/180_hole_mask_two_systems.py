#!/usr/bin/env python3
"""Idea 180: light through the holes. A property you can SEE on the carved letter picks one of two systems.

Sanborn said the lower half uses "two separate systems" and that he added "visual systems".  The letters are
cut through copper, and letters with an enclosed island (A B D O P Q R) are visibly different stencil letters.
So perhaps every K4 letter tells the reader by its shape which of two ciphers made it: no key is needed for
the choice.

What is tested.  A mask gives each of the 97 places class 0 or 1:
  * from the K4 letter itself, from the tableau-panel letter at the same carved row and column (plain and
    mirrored, column shifts -3..3), from the letter 1-4 rows up in the carved column, or from the nearest K3
    letter above;
  * by one of three visible properties: closed loop (ABDOPQR), straight strokes only (AEFHIKLMNTVWXYZ),
    reads the same from behind (AHIMOTUVWXY).  60 different masks.
Each class is a keyword-tableau cipher (Vigenere or Beaufort form; variant Beaufort is the Vigenere test with
the key negated) with a repeating key of length 1-10, the key counted (a) over all 97 letters or (b) only over
the letters of its own class.  A class "fits" when all its clue letters that share a key slot force the same
key letter; each extra agreeing letter is one spare check.

Three tiers, because the number of chance fits grows with the freedom given to the two systems:
  A. both classes on the A-Z / KRYPTOS tableaux (4 layouts x 2 forms), free of each other: bar 8 spare checks;
  B. both classes on the same dictionary keyword alphabet (any of its 5 layouts, either form);
  C. each class on its own dictionary keyword alphabet.
For B and C the bar is "above every control", since 8 checks is reached by chance there.
Controls: 100 shuffled K4s (tier A in full; tiers B and C each on a different twentieth of the alphabets, and
K4 is reported per twentieth too), and 100 random masks with the class sizes of the loop mask on K4 itself.
The best settings are decoded in full (free key slots chosen for the best English) and scored with quadgrams
and word coverage.  Planted messages built the idea's way must be found and read back.
"""
import json
import os
import random
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from kryptos import K4  # noqa: E402
from kryptos import idea180_holes as H  # noqa: E402
from kryptos.ciphers.substitution import AZ  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import keyword_alphabet, shuffled_control  # noqa: E402
from kryptos.round11 import dictionary_alphabets, english97, pmap, streams  # noqa: E402
from kryptos.score import quadgram_score, word_coverage  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
PROCS = int(os.environ.get("IDEA180_PROCS", "4" if SMOKE else "8"))
NCTRL = int(os.environ.get("IDEA180_CONTROLS", "4" if SMOKE else "100"))
NS = int(os.environ.get("IDEA180_SLICES", "2" if SMOKE else "20"))
NRAND = 10 if SMOKE else 100
BREC = 9                      # tier B totals kept in the lists


def text_of(tid):
    return K4 if tid == 0 else shuffled_control(18000 + tid)


_COMP = {}


def comp_for(tid, min_checks=2, text=None):
    """(mask list, number of real masks, parts, labels, buckets, clue cipher letters) for one text."""
    key = (tid, min_checks)
    if key not in _COMP or text is not None:
        t = text or text_of(tid)
        ml = H.masks(t)
        nreal = len(ml)
        if tid == 0 and text is None:
            ml = ml + H.random_masks(ml[0][1], NRAND, random.Random(180))
        c = (ml, nreal) + H.compile_masks(ml, min_checks) + ("".join(t[i] for i in H.POS),)
        if text is not None:
            return c
        _COMP[key] = c
    return _COMP[key]


def scan(comp, alphs):
    """One text against a list of alphabets. Returns (streams, gbest, bbest, brecs, histS, histB).

    gbest[mask, class] = best single-class fit (checks, alphabet, layout, form, counting, period);
    bbest[mask] = best 'both classes on one alphabet' (total, fit0, fit1); hist*: real masks only."""
    ml, nreal, parts, labels, buckets, cl = comp
    gbest, bbest, brecs, hist_s, hist_b, n = {}, {}, [], Counter(), Counter(), 0
    for name, m in alphs:
        best = {}
        for lay, form, k, _, _ in streams(m, H.PL, cl):
            n += 1
            for pid in H.hits(k, buckets):
                checks = parts[pid][0]
                for mi, cls, counting, p in labels[pid]:
                    if mi < nreal:
                        hist_s[checks] += 1
                    rec = (checks, name, lay, form, counting, p)
                    if rec > best.get((mi, cls), (0,)):
                        best[mi, cls] = rec
        for (mi, cls), rec in best.items():
            if rec > gbest.get((mi, cls), (0,)):
                gbest[mi, cls] = rec
            if cls == 0 and (mi, 1) in best:
                tot = rec[0] + best[mi, 1][0]
                r = (tot, mi, rec, best[mi, 1])
                if mi < nreal:
                    hist_b[tot] += 1
                if r > bbest.get(mi, (0,)):
                    bbest[mi] = r
                if tot >= BREC and mi < nreal:
                    brecs.append(r)
    return n, gbest, bbest, brecs, hist_s, hist_b


def merge(a, b):
    if a is None:
        return b
    for key, rec in b[1].items():
        if rec > a[1].get(key, (0,)):
            a[1][key] = rec
    for key, rec in b[2].items():
        if rec > a[2].get(key, (0,)):
            a[2][key] = rec
    a[3].extend(b[3])
    a[4].update(b[4])
    a[5].update(b[5])
    return (a[0] + b[0],) + a[1:]


def stats(agg, nreal, only=None):
    """Best single class, best tier B total, best tier C total (class 0 best + class 1 best) and their records."""
    _, gbest, bbest = agg[:3]
    ms = range(nreal) if only is None else only
    single = max((gbest[mi, c] + (mi, c) for mi in ms for c in (0, 1) if (mi, c) in gbest), default=None)
    b = max((bbest[mi] for mi in ms if mi in bbest), default=None)
    c = max(((gbest[mi, 0][0] + gbest[mi, 1][0], mi, gbest[mi, 0], gbest[mi, 1])
             for mi in ms if (mi, 0) in gbest and (mi, 1) in gbest), default=None)
    return single, b, c


def read_record(text, comp, rec, amap):
    """Decode a (total, mask, fit0, fit1) record in full. Returns (plaintext, quadgram score, coverage, free)."""
    ml = comp[0]
    _, mi, f0, f1 = rec
    systems = [H.System(amap[f[1]], f[2], f[3], f[4], f[5]) for f in (f0, f1)]
    if not H.learn_keys(text, ml[mi][1], systems):
        return None
    pt, free = H.decode(text, ml[mi][1], systems)
    return pt, quadgram_score(pt), word_coverage(pt), free


def show(comp, rec):
    ml = comp[0]
    _, mi, f0, f1 = rec
    return {"total checks": rec[0], "mask": ml[mi][0],
            "class 0": "%s %s %s, key %d counted over %s, %d checks" % (f0[1], f0[2], f0[3], f0[5], f0[4], f0[0]),
            "class 1": "%s %s %s, key %d counted over %s, %d checks" % (f1[1], f1[2], f1[3], f1[5], f1[4], f1[0])}


# ---------------------------------------------------------------- pool work

_ALPHS = None


def init(alphs):
    global _ALPHS
    _ALPHS = alphs


def work(chunk):
    out = []
    for tid, sl, lo, hi in chunk:
        out.append((tid, sl, scan(comp_for(tid), _ALPHS[sl::NS][lo:hi])))
    return out


def tier_a(tid):
    """Both classes on the A-Z / KRYPTOS tableaux, free of each other, 1 check or more per class."""
    comp = comp_for(tid, 1)
    return comp, scan(comp, [("(A-Z)", AZ)])


# ---------------------------------------------------------------- planted messages

def message(rng):
    pt = list(english97(rng))
    for i, ch in H.CRIBS.items():
        pt[i] = ch
    return "".join(pt)


def plant(rng, spec, sample, amap):
    """spec: (label, tier, classifier, source or None for the K4 letter itself, sys0, sys1) with
    sys = (word, layout, form, counting, period). Returns a result row; 'found' is the whole test."""
    label, tier, cname, sname, s0, s1 = spec
    systems = [H.System(AZ if s[0] == "(A-Z)" else keyword_alphabet(s[0]), *s[1:]) for s in (s0, s1)]
    cset = H.CLASSIFIERS[cname]
    tries = 0
    while True:
        tries += 1
        pt = message(rng)
        keys = [{r: rng.randrange(26) for r in range(s.p)} for s in systems]
        if sname is None:
            r = H.encrypt_self(pt, cset, systems, keys)
            if r is None:
                continue
            ct, bits = r
        else:
            bits = tuple(1 if ch in cset else 0 for ch in H.sources(K4)[sname])
            ct = H.encrypt_fixed(pt, bits, systems, keys)
            if dict(H.masks(ct)).get("%s: %s" % (cname, sname)) != bits:
                continue                    # the letters above are K4 letters and changed the mask: redraw
        n1 = sum(bits[i] for i in H.POS)
        if min(n1 - s1[4], 24 - n1 - s0[4]) >= (2 if tier != "C" else 6):
            break
    mc = 1 if tier == "A" else 2
    comp = comp_for(None, mc, text=ct)
    alphs = [("(A-Z)", AZ)] if tier == "A" else sample + [(s[0], keyword_alphabet(s[0])) for s in (s0, s1)]
    am = dict(amap)
    am.update(alphs)
    agg = scan(comp, alphs)
    single, b, c = stats(agg, comp[1])
    top = b if tier == "B" else c
    got = read_record(ct, comp, top, am) if top else None
    same = sum(x == y for x, y in zip(got[0], pt)) if got else 0
    row = {"plant": label, "tier": tier, "draws": tries, "clue letters per class": [24 - n1, n1],
           "top": show(comp, top) if top else None, "letters read back": same,
           "quadgram": round(got[1], 2) if got else None,
           "found": bool(got and same >= 90 and comp[0][top[1]][1] == bits)}
    return row


PLANTS = [
    ("loop of the cipher letter, A-Z Beaufort key 1 / KRYPTOS Vigenere key 4, own counting", "A", "loop", None,
     ("(A-Z)", "KR/KR", "vig", "own", 4), ("(A-Z)", "AZ/AZ", "beau", "own", 1)),
    ("loop of the tableau cell behind, one keyword alphabet, keys 5 (all) and 2 (own)", "B", "loop",
     "tableau cell, same row and column +0", ("PALIMPSEST", "M/M", "vig", "all", 5),
     ("PALIMPSEST", "M/AZ", "beau", "own", 2)),
    ("straight strokes of the cipher letter, two keyword alphabets, keys 3 and 2, own counting", "C", "straight",
     None, ("SHADOW", "M/M", "vig", "own", 2), ("ABSCISSA", "M/M", "beau", "own", 3)),
    ("mirror letters of the nearest K3 letter above, two keyword alphabets, keys 4 and 3 over all letters", "C",
     "mirror", "nearest K3 letter above", ("BERLIN", "M/M", "beau", "all", 4), ("CLOCK", "AZ/M", "vig", "all", 3)),
]


def writable(rng, n):
    """How often can English be written at all when the mask is the loop of the resulting cipher letter?"""
    out = {}
    for counting in ("all", "own"):
        ok = 0
        for _ in range(n):
            systems = [H.System(keyword_alphabet("KRYPTOS"), "M/M", "vig", counting, 5),
                       H.System(AZ, "AZ/AZ", "beau", counting, 4)]
            keys = [{r: rng.randrange(26) for r in range(s.p)} for s in systems]
            ok += H.encrypt_self(message(rng), H.CLASSIFIERS["loop"], systems, keys) is not None
        out[counting] = "%d/%d" % (ok, n)
    return out


def tot(rec):
    return rec[0] if rec else 0


def mmm(v):
    return [min(v), sorted(v)[len(v) // 2], max(v)] if v else []


def dist(values):
    return dict(sorted(Counter(values).items()))


if __name__ == "__main__":
    t0 = time.time()
    rng = random.Random(180)
    alphs = dictionary_alphabets()
    amap = dict(alphs)
    nset = 60 * 2 * 2 * H.PMAX
    with Experiment("hole mask: a visible property of the carved letter (closed loop, straight strokes, mirror "
                    "letter; K4 letter, tableau cell behind, letter above) picks one of two repeating-key systems",
                    puzzle="k4", cribs_forced=True,
                    notes="60 masks x 2 classes x key 1-10 x counted over all / own letters; A-Z, KRYPTOS and %d "
                          "dictionary keyword alphabets x 5 layouts x Vig/Beau; K4 + %d shuffled + %d random masks"
                          % (len(alphs), NCTRL, NRAND)) as ex:
        out = {"alphabets": len(alphs), "masks on K4": [(n, sum(b), sum(b[i] for i in H.POS))
                                                      for n, b in H.masks(K4)]}
        # 0. can such a message be written at all?
        out["writable"] = writable(rng, 20 if SMOKE else 300)
        print("English messages that can be written with the loop-of-the-cipher-letter mask:", out["writable"])
        # 1. planted answers
        sample = random.Random(1).sample(alphs, 500 if SMOKE else 3000)
        rows = [plant(rng, spec, sample, amap) for spec in PLANTS]
        for r in rows:
            print("   planted:", json.dumps(r))
        out["planted"] = rows
        out["planted found"] = "%d/%d" % (sum(r["found"] for r in rows), len(rows))
        print("planted: %s (%.1f min)" % (out["planted found"], (time.time() - t0) / 60))
        assert all(r["found"] for r in rows), "planted answer missed"

        # 2. tier A: every text in full
        ta = {}
        for tid in range(NCTRL + 1):
            comp, agg = tier_a(tid)
            ta[tid] = (comp, agg, stats(agg, comp[1]))
        comp0a, agg0a, st0a = ta[0]
        k4a = st0a[2]
        out["tier A"] = {
            "K4 best total": tot(k4a), "K4 best": show(comp0a, k4a) if k4a else None,
            "K4 masks with total >= 8": sum(1 for mi in range(comp0a[1]) if (mi, 0) in agg0a[1] and (mi, 1) in agg0a[1]
                                            and agg0a[1][mi, 0][0] + agg0a[1][mi, 1][0] >= 8),
            "K4 best single class": tot(st0a[0]),
            "shuffled best total": dist(tot(ta[t][2][2]) for t in range(1, NCTRL + 1)),
            "shuffled best single class": dist(tot(ta[t][2][0]) for t in range(1, NCTRL + 1)),
            "K4 loop mask total": tot(stats(agg0a, 0, only=[0])[2]),
            "random masks total": dist(tot(stats(agg0a, 0, only=[mi])[2])
                                       for mi in range(comp0a[1], len(comp0a[0]))),
        }
        r = read_record(K4, comp0a, k4a, amap) if k4a else None
        out["tier A"]["K4 reading"] = [r[0], round(r[1], 3), round(r[2], 3), r[3]] if r else "keys clash"
        if r:
            ex.add(r[0], tier="A", **show(comp0a, k4a))
        rd = []
        for t in range(1, NCTRL + 1):
            rr = read_record(text_of(t), ta[t][0], ta[t][2][2], amap) if ta[t][2][2] else None
            if rr:
                rd.append(round(rr[1], 2))
        out["tier A"]["shuffled readings (quadgram)"] = mmm(rd)
        print("tier A:", json.dumps(out["tier A"]))
        ex.count(8 * nset * (NCTRL + 1))

        # 3. tiers B and C: K4 on everything, each shuffle on one twentieth
        per = [len(alphs[s::NS]) for s in range(NS)]
        step = 400 if SMOKE else 3000
        items = [(0, s, lo, lo + step) for s in range(NS) for lo in range(0, per[s], step)]
        items += [(t, t % NS, lo, lo + step) for t in range(1, NCTRL + 1) for lo in range(0, per[t % NS], step)]
        runs = {}
        done = 0
        for part in pmap(work, items, init, (alphs,), chunk=1, procs=PROCS):
            for tid, sl, agg in part:
                runs[tid, sl] = merge(runs.get((tid, sl)), agg)
            done += 1
            if done % 50 == 0:
                print("   %d/%d chunks (%.1f min)" % (done, len(items), (time.time() - t0) / 60), flush=True)
        comp0 = comp_for(0)
        nreal = comp0[1]
        whole = None
        for s in range(NS):
            a = runs[0, s]
            whole = merge(whole, (a[0], dict(a[1]), dict(a[2]), list(a[3]), Counter(a[4]), Counter(a[5])))
        ex.count(whole[0] * nset)
        k4_slices = [stats(runs[0, s], nreal) for s in range(NS)]
        ctl = {t: stats(runs[t, t % NS], comp_for(t)[1]) for t in range(1, NCTRL + 1)}
        ws, wb, wc = stats(whole, nreal)

        def reading(text, comp, rec):
            r = read_record(text, comp, rec, amap) if rec else None
            return r

        out["single class"] = {
            "K4 whole": tot(ws),
            "K4 whole best": "%s class %d: %s" % (comp0[0][ws[6]][0], ws[7], list(ws[:6])) if ws else None,
            "K4 per twentieth": dist(tot(s[0]) for s in k4_slices),
            "shuffled per twentieth": dist(tot(c[0]) for c in ctl.values()),
            "K4 fits by checks (whole)": dict(sorted(whole[4].items())),
            "shuffled fits by checks (sum of %d twentieths)" % NCTRL:
                dict(sorted(sum((runs[t, t % NS][4] for t in ctl), Counter()).items())),
        }
        out["tier B"] = {
            "K4 whole": tot(wb), "K4 whole best": show(comp0, wb) if wb else None,
            "K4 per twentieth": dist(tot(s[1]) for s in k4_slices),
            "shuffled per twentieth": dist(tot(c[1]) for c in ctl.values()),
            "K4 alphabet x mask by total (whole)": dict(sorted(whole[5].items())[-8:]),
            "shuffled by total (sum of %d twentieths)" % NCTRL:
                dict(sorted(sum((runs[t, t % NS][5] for t in ctl), Counter()).items())[-8:]),
        }
        out["tier C"] = {
            "K4 whole": tot(wc), "K4 whole best": show(comp0, wc) if wc else None,
            "K4 per twentieth": dist(tot(s[2]) for s in k4_slices),
            "shuffled per twentieth": dist(tot(c[2]) for c in ctl.values()),
        }
        # random masks against the real loop mask on K4 (whole list)
        rm = [stats(whole, 0, only=[mi]) for mi in range(nreal, len(comp0[0]))]
        lm = stats(whole, 0, only=[0])
        out["random masks"] = {
            "K4 loop mask": {"single": tot(lm[0]), "B": tot(lm[1]), "C": tot(lm[2])},
            "random single": dist(tot(r[0]) for r in rm),
            "random B": dist(tot(r[1]) for r in rm),
            "random C": dist(tot(r[2]) for r in rm),
        }
        # readings: K4's best settings in full; the same (best B and best C of the run) for every control
        reads = []
        cands = sorted(whole[3], reverse=True)[:8] + [wb, wc] + [s[1] for s in k4_slices] + [s[2] for s in k4_slices]
        seen = set()
        for rec in cands:
            if rec is None or rec in seen:
                continue
            seen.add(rec)
            r = reading(K4, comp0, rec)
            if r:
                reads.append((r[1], r[2], r[0], r[3], show(comp0, rec)))
                ex.add(r[0], **show(comp0, rec))
        reads.sort(key=lambda x: -x[0])
        out["K4 readings"] = {"decoded": len(reads),
                              "best": [{"quadgram": round(q, 3), "coverage": round(w, 3), "text": t,
                                        "free key slots": f, "setting": s} for q, w, t, f, s in reads[:5]]}
        cr, cw = [], []
        for t, (s_, b_, c_) in ctl.items():
            best = None
            for rec in (b_, c_):
                r = reading(text_of(t), comp_for(t), rec)
                if r and (best is None or r[1] > best[1]):
                    best = r
            if best:
                cr.append(round(best[1], 2))
                cw.append(round(best[2], 2))
        k4_slice_reads = []
        for s in k4_slices:
            best = None
            for rec in s[1:]:
                r = reading(K4, comp0, rec)
                if r and (best is None or r[1] > best[1]):
                    best = r
            if best:
                k4_slice_reads.append(round(best[1], 2))
        out["readability"] = {
            "K4 best quadgram": round(reads[0][0], 3) if reads else None,
            "K4 best coverage": round(max(r[1] for r in reads), 3) if reads else None,
            "K4 per twentieth (quadgram, min/median/max)":
                mmm(k4_slice_reads),
            "shuffled (quadgram, min/median/max)": mmm(cr),
            "shuffled coverage max": max(cw, default=None),
            "shuffled at or above K4's best twentieth":
                sum(1 for x in cr if x >= max(k4_slice_reads, default=-99)),
        }
        for key in ("single class", "tier B", "tier C", "random masks", "K4 readings", "readability"):
            print(key + ":", json.dumps(out[key]))
        out["tested K4 settings"] = whole[0] * nset + 8 * nset
        out["minutes"] = round((time.time() - t0) / 60, 1)
        dest = Path(SMOKE or "results") / "idea180_summary.json"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(out, indent=1))
        print("wrote", dest, "(%.1f min)" % out["minutes"])
