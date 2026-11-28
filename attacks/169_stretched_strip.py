#!/usr/bin/env python3
"""Idea 169: a stretched alphabet strip.  The cipher scale is the plain scale seen at another size.

The clue: plain N,O give Q,Q at letters 26-27 and plain S,T give S,S at 33-34: twice, two NEIGHBOURING plain
letters land on one cipher letter.  That is what a slide rule does when one alphabet strip is drawn at a different
size from the other (an enlarged or projected copy): several plain letters face one cipher letter, and the reader
settles which one by reading.

Model.  x = place of the plain letter in the plain alphabet, C = letter at place round(a * x + k[i]) of the cipher
alphabet, on a strip that wraps (ring of 26) or reflects at its end (two ways: end letter repeated or not).
  scale a   0.30 .. 3.00 in steps of 0.01, plus 24/26, 12/26, 26/31, 21/26, 2/3, 1/2
  rounding  down, up, nearest: with a real-valued key these are one family (the key moves by a half); a
            whole-number key under each rule is flagged separately
  key k[i]  repeating with length 1-26 (real offsets; a key word is the whole-number case), constant per carved
            row, progressive k0 + d*i (d whole for every alphabet pair, d in steps of 1/q for the A-Z / KRYPTOS pairs)
  alphabets A-Z, KRYPTOS and 38 theme keyword alphabets, on both sides (1,600 pairs)

Test (exact, no search).  For every key cell, intersect the sets of keys allowed by each clue letter in the cell
(bit masks of key intervals).  Then every OTHER letter of the text must still be reachable: when the strip is
shrunk, one key setting only reaches a band of about 26a cipher letters, so all cipher letters that share a key
cell must sit in one band; when it is stretched, some cipher letters face no plain letter at all.
Survivors are read with a Viterbi pass over the big quadgram model, limited to the plain letters each cipher
letter can stand for; then word coverage.

Controls: the identical run on shuffled K4s.  Planted: English at a = 0.5 and a = 24/26 with the 7-letter key
KRYPTOS on the KRYPTOS alphabet (and four more shapes) must be found and read back with at least 85 of 97 right.
"""
import json
import os
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from kryptos import K4  # noqa: E402
from kryptos import idea169_scale as S  # noqa: E402
from kryptos.data import DATA_DIR  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import shuffled_control  # noqa: E402
from kryptos.round11 import english97, pmap  # noqa: E402
from kryptos.score import Quadgrams, word_coverage  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
PROCS = int(os.environ.get("IDEA169_PROCS", "4" if SMOKE else "8"))
NCTRL = int(os.environ.get("IDEA169_CONTROLS", "3" if SMOKE else "20"))
ALPHABETS = S.ALPHABETS[:6] if SMOKE else S.ALPHABETS
SCALES = S.scales(15 if SMOKE else 1)
READ_CAP = 300            # readings per text per scale/strip; anything above is counted, not read.  Survivors with
#                           fewer than 3 clue overlaps are read only on the A-Z / KRYPTOS pairs, counted otherwise.
KR = dict(S.ALPHABETS)["KRYPTOS"]
AZ = S.AZ

_TEXTS = None
_BIG = None


def init(texts):
    global _TEXTS, _BIG
    _TEXTS = [(label, S.Text(ct, cribs, ALPHABETS)) for label, ct, cribs in texts]
    _BIG = Quadgrams(DATA_DIR / "english" / "quadgrams_big.txt")


def settings_per_text(B):
    n = len(ALPHABETS) ** 2 * (len(S.LAYOUTS) + B.M - 1)
    core = sum(1 for nm, _ in ALPHABETS if nm in S.CORE) ** 2
    return n + core * (B.N // 2 - B.M)


def work(chunk):
    rows, counts, tested = [], Counter(), 0
    for si, wrap in chunk:
        lab, p, q = SCALES[si]
        B = S.Build(p, q, wrap)
        tested += settings_per_text(B) * len(_TEXTS)
        for label, T in _TEXTS:
            nread = 0
            for kind, par, pn, cn, excess, whole, pm in S.scan(B, T, ALPHABETS):
                counts[(label, kind, "decided" if excess >= 4 else "weak")] += 1
                if (excess < 3 and not (pn in S.CORE and cn in S.CORE)) or nread >= READ_CAP:
                    counts[(label, "unread", "")] += 1
                    continue
                nread += 1
                sets = S.allowed(B, T, pn, cn, pm, ALPHABETS)
                sc, tx = S.read(sets, _BIG.logp, _BIG.floor)
                rows.append((label, lab, wrap, kind, par / (2.0 * q) if kind == "progressive" else par, pn, cn,
                             excess, ",".join(whole), round(sc, 3), tx, round(sum(map(len, sets)) / 97.0, 2)))
    return rows, counts, tested


PLANTS = [  # scale, strip, plain alphabet, cipher alphabet, key shape
    ((50, 100), "wrap", "KRYPTOS", "KRYPTOS", ("word", "KRYPTOS")),
    ((12, 13), "wrap", "KRYPTOS", "KRYPTOS", ("word", "KRYPTOS")),
    ((75, 100), "fold50", "AZ", "KRYPTOS", ("real", 5)),
    ((80, 100), "fold52", "KRYPTOS", "AZ", ("rows", 0)),
    ((60, 100), "wrap", "AZ", "AZ", ("prog", 37)),
    ((180, 100), "wrap", "KRYPTOS", "AZ", ("real", 4)),
]


def plant(rng, spec):
    (p, q), wrap, pn, cn, (shape, arg) = spec
    al = dict(S.ALPHABETS)
    pa, ca = al[pn], al[cn]
    M, w = S.WRAPS[wrap], 2 * q
    pt = english97(rng)
    if shape == "word":
        key = S.whole_key([ca.index(c) for c in arg], q)
        want = ("period", len(arg))
    elif shape == "real":
        cells = [rng.randrange(M * w) for _ in range(arg)]
        key = [cells[i % arg] for i in range(97)]
        want = ("period", arg)
    elif shape == "rows":
        cells = [rng.randrange(M * w) for _ in range(4)]
        key = [cells[r] for r in S.ROWS]
        want = ("rows", 0)
    else:
        k0, d = rng.randrange(M * w), 2 * arg          # d = arg / q letters per step
        key = [k0 + d * i for i in range(97)]
        want = ("progressive", d)
    return pt, S.encrypt(pt, p, q, wrap, pa, ca, key), want


def planted(rng, big):
    ok, out = 0, []
    for spec in PLANTS:
        (p, q), wrap, pn, cn, _ = spec
        pt, ct, want = plant(rng, spec)
        T = S.Text(ct, {i: pt[i] for i in S.POS}, S.ALPHABETS[:6])
        B = S.Build(p, q, wrap)
        found, right, n, better = False, 0, 0, 0
        scores = []
        for kind, par, a, b, excess, whole, pm in S.scan(B, T, S.ALPHABETS[:6]):
            n += 1
            sc, tx = S.read(S.allowed(B, T, a, b, pm, S.ALPHABETS[:6]), big.logp, big.floor)
            hit = (kind, par, a, b) == want + (pn, cn)
            scores.append((sc, hit))
            if hit:
                found, right, text, mine = True, sum(x == y for x, y in zip(tx, pt)), tx, sc
        good = found and right >= 85
        ok += good
        out.append({"scale": "%d/%d" % (p, q), "strip": wrap, "alphabets": pn + "/" + cn, "key": list(spec[4]),
                    "found": found, "right_of_97": right, "survivors": n,
                    "others_scoring_higher": sum(1 for s, h in scores if not h and found and s > mine),
                    "read": text if found else None})
    return ok, len(PLANTS), out


if __name__ == "__main__":
    t0 = time.time()
    rng = random.Random(169)
    texts = [("K4", K4, None)] + [("shuffled #%d" % (s + 1), shuffled_control(16900 + s), None) for s in range(NCTRL)]
    jobs = [(si, w) for si in range(len(SCALES)) for w in S.WRAPS]
    with Experiment("stretched alphabet strip C = round(a*x(P) + k[i]): exact key-interval test on the clue letters "
                    "and on reachability of every letter, then a restricted Viterbi read", puzzle="k4",
                    cribs_forced=True,
                    notes="%d scales x 3 strip ends x %d alphabet pairs x (periods 1-26, carved rows, progressive); "
                          "K4 + %d shuffled" % (len(SCALES), len(ALPHABETS) ** 2, NCTRL)) as ex:
        big = Quadgrams(DATA_DIR / "english" / "quadgrams_big.txt")
        ok, tot, prow = planted(rng, big)
        for r in prow:
            print("   planted:", json.dumps(r))
        print("planted: %d/%d found and read back with 85+ of 97 right (%.1f min)" % (ok, tot, (time.time() - t0) / 60))
        rows, counts, tested = defaultdict(list), Counter(), 0
        for r, c, n in pmap(work, jobs, init, (texts,), chunk=3, procs=PROCS):
            for row in r:
                rows[row[0]].append(row)
            counts.update(c)
            tested += n
        ex.count(tested)
        summary = {}
        for label, _, _ in texts:
            rs = rows[label]
            dec = [r for r in rs if r[7] >= 4]
            top = max(dec, key=lambda r: r[9]) if dec else None
            topw = max(rs, key=lambda r: r[9]) if rs else None
            summary[label] = {
                "survivors": sum(v for (l, k, c), v in counts.items() if l == label and k != "unread"),
                "decided": sum(v for (l, k, c), v in counts.items() if l == label and c == "decided"),
                "by_kind": {k + " " + c: v for (l, k, c), v in sorted(counts.items()) if l == label and k != "unread"},
                "unread": counts.get((label, "unread", ""), 0),
                "best_decided": top[9] if top else None,
                "best_decided_cover": round(word_coverage(top[10]), 2) if top else None,
                "best_decided_row": top[1:] if top else None,
                "best_any": topw[9] if topw else None,
                "best_any_row": topw[1:] if topw else None}
            print(label, json.dumps(summary[label]))
        k4 = summary["K4"]
        ctl = [summary[l] for l, _, _ in texts[1:]]
        for r in sorted(rows["K4"], key=lambda r: -r[9])[:15]:
            print("   K4 read:", r[1:])
        cdec = sorted(c["decided"] for c in ctl)
        cbest = sorted(c["best_decided"] for c in ctl if c["best_decided"] is not None)
        cany = sorted(c["best_any"] for c in ctl if c["best_any"] is not None)
        verdict = ("K4: %d survivors with 4+ clue overlaps (controls %d..%d, median %d), %d weak (controls %d..%d); "
                   "K4 best decided reading %s (controls best %s, %d of %d controls at or above K4), best of any %s "
                   "(controls max %s); planted %d/%d"
                   % (k4["decided"], cdec[0], cdec[-1], cdec[len(cdec) // 2], k4["survivors"] - k4["decided"],
                      min(c["survivors"] - c["decided"] for c in ctl), max(c["survivors"] - c["decided"] for c in ctl),
                      k4["best_decided"], cbest[-1] if cbest else None,
                      sum(1 for b in cbest if k4["best_decided"] is not None and b >= k4["best_decided"]), len(ctl),
                      k4["best_any"], cany[-1] if cany else None, ok, tot))
        print("RESULT " + json.dumps({"summary": summary, "planted": prow, "tested": tested, "texts": len(texts),
                                      "per_text": tested // len(texts),
                                      "minutes": round((time.time() - t0) / 60, 1)}))
        print("VERDICT:", verdict)
        ex.notes += "; " + verdict
    if ok != tot:
        sys.exit("planted answers not all recovered")
