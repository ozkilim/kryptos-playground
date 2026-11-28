#!/usr/bin/env python3
"""Idea 164: a key drawn as a picture: rings, square frames and mirror patterns round one cell.

In plain words. Write the message in a grid on graph paper. Put the point of a pair of compasses on one
cell and draw rings round it; give every ring one key letter. Each letter of the message is then enciphered
with the key letter of the ring it lies in. Instead of rings one can draw diamonds, square frames, or use a
mirror pattern (a cell and its mirror image share a key letter). The key then depends only on WHERE a cell
lies in a symmetric drawing, not on a word running along the lines, and distance and mirror symmetry are not
linear in row and column, so the earlier formula mining did not cover them.

What is tested (kryptos/idea164_rings.py has the geometry):

  worksheets  widths 4-49, with and without the '?' as a cell, and the carved 4+31+31+31 layout
  centres     every cell, cell corner and edge mid-point inside the grid or one row / column outside it
  patterns    rings by Euclid distance (rounded, and rounded down), diamonds, square frames, distance from
              the nearest edge; each also with a key word of 3-12 letters repeated outward (ring mod L);
              left-right mirror, top-bottom mirror, point symmetry, both mirrors, quarter turns, full square
              symmetry, distance from a vertical or horizontal line

  Test 1 (any tableau at all): two clue cells in the same class with the same plain letter must show the
         same cipher letter, and the other way round.
  Test 2 (known tableau: A-Z, KRYPTOS, every dictionary keyword alphabet, five layouts, Vigenere and
         Beaufort): the key letters the clues force must be equal inside every class. A 'check' is one
         forced equality. A-Z / KRYPTOS / theme alphabets are counted at every number of checks, the whole
         dictionary at 9 or more.
  Test L (ring key linear in the ring number, key = a * ring + b): tested directly on every ring setting
         and every tableau by an exact hash join; 22 checks whatever the rings are.
  Test 3 (settings that pass test 2 with 9+ checks): ring key linear in the ring number, or a dictionary
         word spelled outward one letter per ring; then the full (or partial) decryption is scored on the
         big English model and on word coverage.

Controls: the identical run on 20 shuffled K4s. Planted answers: 97-letter English with the clue words in
place, (1) rings round an off-centre cell at width 14 with a key word repeated outward on KRYPTOS,
(2) square frames at width 31 (carved layout), (3) a diamond key linear in the ring number on a dictionary
tableau, (4) a point-symmetric random key at width 19. The script fails unless all four are found.
"""
import json
import random
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from kryptos import CRIBS, K4  # noqa: E402
from kryptos import idea164_rings as R  # noqa: E402
from kryptos import wordkeys  # noqa: E402
from kryptos.ciphers.substitution import AZ, KRYPTOS_ALPHABET as KR  # noqa: E402
from kryptos.data import DATA_DIR  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import keyword_alphabet, shuffled_control  # noqa: E402
from kryptos.round11 import SMOKE, dictionary_alphabets, english97, pmap, vocabulary  # noqa: E402
from kryptos.score import Quadgrams, word_coverage  # noqa: E402

NCTRL = 3 if SMOKE else 20
PROCS = 4 if SMOKE else 28
MINCHK = 9
_BIG = None

# filled before the pools start (workers get them by fork)
PARTS = []        # [(partition bytes, mask, classes, settings count)]
IDX_ALL = {}      # low two pair bits -> [(mask, classes, pid)], every partition with 2+ checks
IDX_HI = {}       # the same, 9+ checks only
IDX_ONE = {}      # one pair bit -> [pid], partitions with exactly 1 check
G = {}            # linear ring key signature -> (ring base, a)
CL = []           # clue cipher letters of every text
NTHEME = 0


def big():
    global _BIG
    if _BIG is None:
        _BIG = Quadgrams(DATA_DIR / "english" / "quadgrams_big.txt")
    return _BIG


def message(rng):
    pt = list(english97(rng))
    for i, ch in CRIBS.items():
        pt[i] = ch
    return "".join(pt)


def planted_texts(rng):
    """[(label, ciphertext, plaintext, what must be found)]"""
    out = []
    # 1. compass rings round an off-centre cell at width 14, key word repeated outward, KRYPTOS tableau
    st = (14, 0, 4, 18, "E", 9)
    word = "LODESTONE"
    pt = message(rng)
    key = [KR.index(word[v]) for v in R.labels(st, R.ALL)]
    out.append(("planted rings w14", R.encrypt(pt, key, KR, KR, "vig"), pt,
                {"kind": "word", "setting": st, "word": word, "lay": "KR/KR", "form": "vig"}))
    # 2. square frames at width 31 (carved layout), key word repeated outward, KRYPTOS tableau, Beaufort
    st = (31, 27, 3, 41, "C", 7)
    word = "COMPASS"
    pt = message(rng)
    key = [KR.index(word[v]) for v in R.labels(st, R.ALL)]
    out.append(("planted frames w31", R.encrypt(pt, key, KR, KR, "beau"), pt,
                {"kind": "word", "setting": st, "word": word, "lay": "KR/KR", "form": "beau"}))
    # 3. diamonds, key linear in the ring number, dictionary tableau
    st = (21, 1, 2, 10, "M", 0)
    m = keyword_alphabet("PALIMPSEST")
    pt = message(rng)
    key = [(3 * v + 7) % 26 for v in R.labels(st, R.ALL)]
    out.append(("planted linear diamonds w21", R.encrypt(pt, key, m, AZ, "vig"), pt,
                {"kind": "linear", "setting": st, "alpha": "PALIMPSEST", "lay": "M/AZ", "form": "vig"}))
    # 4. point symmetry at width 19: the two clue blocks are mirror images of each other
    st = (19, 0, 4, 18, "pt", 0)
    pt = message(rng)
    lab = R.labels(st, R.ALL)
    kk = {}
    key = [kk.setdefault(v, rng.randrange(26)) for v in lab]
    out.append(("planted point symmetry w19", R.encrypt(pt, key, KR, KR, "vig"), pt,
                {"kind": "partial", "setting": st, "lay": "KR/KR", "form": "vig"}))
    return out


# ------------------------------------------------------------------ geometry
def geo_init():
    pass


def geo_work(chunk):
    return [R.geometry(lay) for lay in chunk]


def geo_find_init(want, want_base):
    global _WANT, _WANTB
    _WANT, _WANTB = want, want_base


def geo_find_work(chunk):
    out = []
    for lay in chunk:
        out.append(R.geometry(lay, _WANT, _WANTB))
    return out


def build_geometry(lays):
    parts, bases, n = {}, {}, 0
    for res in pmap(geo_work, lays, geo_init, (), chunk=2, procs=PROCS):
        for p, b, k in res:
            n += k
            for q, c in p.items():
                parts[q] = parts.get(q, 0) + c
            for q, c in b.items():
                bases[q] = bases.get(q, 0) + c
    for pid, (p, c) in enumerate(sorted(parts.items())):
        mask, nc = R.full_mask(p)
        PARTS.append((p, mask, nc, c))
        if nc == 24:
            continue
        b1, b2 = R.low_two(mask)
        if b2 is None:
            IDX_ONE.setdefault(b1, []).append(pid)
            continue
        key = b1 * R.NPAIR + b2
        IDX_ALL.setdefault(key, []).append((mask, nc, pid))
        if 24 - nc >= MINCHK:
            IDX_HI.setdefault(key, []).append((mask, nc, pid))
    zero = bytes(23)
    for b in sorted(bases):
        for a in range(1, 26):
            sig = bytes([(a * v) % 26 for v in b])
            if sig != zero:
                G.setdefault(sig, (b, a))
    return n, len(bases)


# ------------------------------------------------------------------ the tableau scan
def scan_init():
    pass


def scan_work(chunk):
    """chunk: [(alphabet index, name, alphabet)]. Returns (passes, histogram, linear hits, streams)."""
    passes, hist, lin, ns = [], Counter(), [], 0
    pair, npair, maxnc = R.PAIR, R.NPAIR, 24 - MINCHK
    for aidx, name, m in chunk:
        theme = aidx < NTHEME
        idx = IDX_ALL if theme else IDX_HI
        for lay, A, B in R.tableau_layouts(m):
            ia = {c: i for i, c in enumerate(A)}
            ib = {c: i for i, c in enumerate(B)}
            a = [ia[c] for c in R.PL]
            for t, cl in enumerate(CL):
                b = [ib[c] for c in cl]
                for form in ("vig", "beau"):
                    ns += 1
                    if form == "vig":
                        k = [(y - x) % 26 for x, y in zip(a, b)]
                    else:
                        k = [(y + x) % 26 for x, y in zip(a, b)]
                    k0 = k[0]
                    hit = G.get(bytes([(v - k0) % 26 for v in k[1:]]))
                    if hit:
                        lin.append((t, aidx, lay, form, hit))
                    d = {}
                    for i, v in enumerate(k):
                        d.setdefault(v, []).append(i)
                    D = len(d)
                    if D > maxnc and not theme:
                        continue
                    bits = []
                    for g in d.values():
                        if len(g) > 1:
                            for x in range(len(g)):
                                rx = pair[g[x]]
                                for y in range(x + 1, len(g)):
                                    bits.append(rx[g[y]])
                    bits.sort()
                    E = 0
                    for x in bits:
                        E |= 1 << x
                    nE = ~E
                    if theme:
                        for x in bits:
                            hist[(t, 1)] += len(IDX_ONE.get(x, ()))
                    for i in range(len(bits)):
                        bi = bits[i] * npair
                        for j in range(i + 1, len(bits)):
                            lst = idx.get(bi + bits[j])
                            if lst:
                                for mask, nc, pid in lst:
                                    if nc >= D and not mask & nE:
                                        chk = 24 - nc
                                        if theme:
                                            hist[(t, chk)] += 1
                                        if chk >= MINCHK:
                                            passes.append((t, aidx, lay, form, pid, chk))
    return passes, hist, lin, ns


# ------------------------------------------------------------------ main
def tableau(alphabets, aidx, lay):
    m = alphabets[aidx][1]
    for name, A, B in R.tableau_layouts(m):
        if name == lay:
            return A, B, m
    raise KeyError(lay)


def read(pt):
    return round(big().score(pt), 2), round(word_coverage(pt), 2)


if __name__ == "__main__":
    t0 = time.time()
    rng = random.Random(164)
    plants = planted_texts(rng)
    texts = [("K4", K4)] + [("shuffled #%d" % (s + 1), shuffled_control(16400 + s)) for s in range(NCTRL)]
    texts += [(p[0], p[1]) for p in plants]
    nk = 1 + NCTRL
    CL.extend([[ct[i] for i in R.POS] for _, ct in texts])
    lays = R.layouts(bool(SMOKE))
    with Experiment("key drawn as a picture: rings, diamonds, frames and mirror patterns round one point of the "
                    "worksheet (any tableau, dictionary tableaux, linear ring keys, key words spelled outward)",
                    puzzle="k4", cribs_forced=True,
                    notes="%d worksheet layouts; K4 + %d shuffled + %d planted" % (len(lays), NCTRL, len(plants))) as ex:
        nset, nbase = build_geometry(lays)
        print("geometry: %d layouts, %d settings, %d distinct splits of the 24 clue cells, %d ring vectors, "
              "%d linear signatures (%.1f min)" % (len(lays), nset, len(PARTS), nbase, len(G), (time.time() - t0) / 60))
        by_checks = Counter(24 - nc for _, _, nc, _ in PARTS)
        print("splits by number of checks:", json.dumps(dict(sorted(by_checks.items()))))

        # ---- test 1: any tableau
        t1 = {}
        for label, ct in texts:
            x = R.test1_mask(ct)
            c = Counter(24 - nc for _, mask, nc, _ in PARTS if not mask & x)
            t1[label] = c
        ex.count(nset * len(texts))

        def t1sum(c, lo):
            return sum(v for k, v in c.items() if k >= lo)
        t1k = t1["K4"]
        t1c9 = [t1sum(t1[l], MINCHK) for l, _ in texts[1:nk]]
        t1c12 = [t1sum(t1[l], 12) for l, _ in texts[1:nk]]
        t1max = [max([k for k, v in t1[l].items() if v] or [0]) for l, _ in texts[1:nk]]
        test1 = {"splits_9plus": sum(v for k, v in by_checks.items() if k >= MINCHK),
                 "K4_pass_9plus": t1sum(t1k, MINCHK), "K4_pass_12plus": t1sum(t1k, 12),
                 "K4_most_checks_passed": max([k for k, v in t1k.items() if v] or [0]),
                 "controls_pass_9plus_min_median_max": [min(t1c9), sorted(t1c9)[len(t1c9) // 2], max(t1c9)],
                 "controls_pass_12plus_min_median_max": [min(t1c12), sorted(t1c12)[len(t1c12) // 2], max(t1c12)],
                 "controls_most_checks_min_max": [min(t1max), max(t1max)],
                 "controls_at_or_above_K4_9plus": sum(c >= t1sum(t1k, MINCHK) for c in t1c9),
                 "planted_pass": [bool(t1[p[0]][24 - R.full_mask(R.canon(R.labels(p[3]["setting"])))[1]]) for p in plants]}
        print("TEST 1 (any tableau): %s (%.1f min)" % (json.dumps(test1), (time.time() - t0) / 60))

        # ---- tests 2 and L: known tableaux
        alphabets = dictionary_alphabets()
        theme = set(wordkeys.theme_words()) | {"(A-Z)", "KRYPTOS"}
        alphabets = [a for a in alphabets if a[0] in theme] + [a for a in alphabets if a[0] not in theme]
        NTHEME = sum(a[0] in theme for a in alphabets)
        globals()["NTHEME"] = NTHEME
        items = [(i, n, m) for i, (n, m) in enumerate(alphabets)]
        print("%d alphabets, the first %d (A-Z, KRYPTOS, theme words) at every number of checks" % (len(alphabets), NTHEME))
        passes, hist, lin, nstreams = [], Counter(), [], 0
        for p, h, l, ns in pmap(scan_work, items[NTHEME:] + items[:NTHEME], scan_init, (), chunk=400, procs=PROCS):
            passes += p
            hist.update(h)
            lin += l
            nstreams += ns
        per_text = nstreams // len(texts)
        ex.count(nset * nstreams)
        print("scan done: %d key streams per text (%.1f min)" % (per_text, (time.time() - t0) / 60))

        labels_ = [t[0] for t in texts]
        p2 = {l: [x for x in passes if x[0] == i] for i, l in enumerate(labels_)}
        l2 = {l: [x for x in lin if x[0] == i] for i, l in enumerate(labels_)}
        c2 = [len(p2[l]) for l in labels_[1:nk]]
        cmax = [max([x[5] for x in p2[l]] or [0]) for l in labels_[1:nk]]
        theme_hist = {l: {c: hist.get((i, c), 0) for c in range(1, 22)} for i, l in enumerate(labels_)}
        th_k4 = {c: v for c, v in theme_hist["K4"].items() if v}
        th_ct = {c: round(sum(theme_hist[l][c] for l in labels_[1:nk]) / NCTRL, 1) for c in range(1, 22)
                 if any(theme_hist[l][c] for l in labels_[1:nk])}
        test2 = {"K4_pass_9plus": len(p2["K4"]), "K4_by_checks": dict(sorted(Counter(x[5] for x in p2["K4"]).items())),
                 "controls_pass_9plus_min_median_max": [min(c2), sorted(c2)[len(c2) // 2], max(c2)],
                 "controls_mean": round(sum(c2) / len(c2), 2), "controls_most_checks_max": max(cmax),
                 "controls_at_or_above_K4": sum(c >= len(p2["K4"]) for c in c2),
                 "theme_alphabets_K4_passes_by_checks": th_k4, "theme_alphabets_controls_mean_by_checks": th_ct}
        print("TEST 2 (known tableaux): %s" % json.dumps(test2))
        testl = {"K4_linear_hits": len(l2["K4"]), "controls_linear_hits": [len(l2[l]) for l in labels_[1:nk]]}
        print("TEST L (linear ring key, direct): %s" % json.dumps(testl))

        # ---- test 3: settings behind the passes, key words, linear keys, decryptions
        want = {PARTS[x[4]][0] for x in passes}
        wantb = {x[4][0] for x in lin}
        by_part, by_base = {}, {}
        if want or wantb:
            for res in pmap(geo_find_work, lays, geo_find_init, (want, wantb), chunk=2, procs=PROCS):
                for found, foundb in res:
                    for p, st in found:
                        by_part.setdefault(p, []).append(st)
                    for b, st in foundb:
                        by_base.setdefault(b, []).append(st)
        words_by_len = {}
        for w in dict.fromkeys(vocabulary()):
            if 3 <= len(w) <= 22:
                words_by_len.setdefault(len(w), []).append(w)
        ctd = dict(texts)
        reads = {l: [] for l in labels_}       # (big score, cover, text, how)
        partial = {l: [] for l in labels_}     # (letters known, text, how)
        nread = 0
        for t, aidx, lay, form, pid, chk in passes:
            label = labels_[t]
            A, B, m = tableau(alphabets, aidx, lay)
            kclue = R.forced_key(ctd[label], A, B, form)
            for st in by_part[PARTS[pid][0]]:
                key, f, lab = R.class_key(st, kclue)
                how = "%s %s %s %s checks=%d" % (alphabets[aidx][0], lay, form, st, chk)
                ptx = R.decrypt(ctd[label], key, A, B, form)
                partial[label].append((97 - ptx.count("."), ptx, how))
                if st[4] in R.RING:
                    if "." not in ptx:
                        reads[label].append(read(ptx) + (ptx, how + " every ring forced"))
                    if not st[5]:
                        for a, b in R.linear_fit(f):
                            full = R.decrypt(ctd[label], [(a * v + b) % 26 for v in lab], A, B, form)
                            reads[label].append(read(full) + (full, how + " linear a=%d b=%d" % (a, b)))
                    for w, cname, fk in R.word_fits(st, f, lab, words_by_len, m):
                        full = R.decrypt(ctd[label], fk, A, B, form)
                        reads[label].append(read(full) + (full, how + " word %s on %s" % (w, cname)))
                        nread += 1
        for t, aidx, lay, form, (b, a) in lin:
            label = labels_[t]
            A, B, m = tableau(alphabets, aidx, lay)
            kclue = R.forced_key(ctd[label], A, B, form)
            for st in by_base.get(b, ()):
                lab = R.labels(st, R.ALL)
                d0 = lab[R.POS[0]]
                full = R.decrypt(ctd[label], [(a * (v - d0) + kclue[0]) % 26 for v in lab], A, B, form)
                reads[label].append(read(full) + (full, "%s %s %s %s linear a=%d" % (alphabets[aidx][0], lay, form, st, a)))
        for label in labels_[:nk]:
            for sc, cov, ptx, how in reads[label]:
                if label == "K4":
                    ex.add(ptx, how=how)
        test3 = {}
        for label in labels_:
            best = max(reads[label], default=None)
            bp = max(partial[label], default=None)
            test3[label] = {"full_readings": len(reads[label]),
                            "best_big_model": best[0] if best else None, "best_cover": best[1] if best else None,
                            "best_text": best[2] if best else None, "best_how": best[3] if best else None,
                            "partial_readings": len(partial[label]), "most_letters_forced": bp[0] if bp else None,
                            "most_forced_text": bp[1] if bp else None, "most_forced_how": bp[2] if bp else None}
        print("TEST 3 K4: %s" % json.dumps(test3["K4"]))
        for sc in sorted(partial["K4"], reverse=True)[:12]:
            print("   K4 partial:", sc)
        cb = [test3[l]["best_big_model"] for l in labels_[1:nk] if test3[l]["best_big_model"] is not None]
        print("TEST 3 controls: full readings %s, best big-model scores %s" %
              ([test3[l]["full_readings"] for l in labels_[1:nk]], sorted(cb, reverse=True)[:5]))

        # ---- planted answers
        ok, prow = 0, []
        for (label, ct, pt, spec), t1ok in zip(plants, test1["planted_pass"]):
            want_st = spec["setting"]
            if spec["kind"] == "linear":
                good = any(full == pt and how.split(" linear")[0].endswith(str(want_st)) and spec["alpha"] in how
                           for _, _, full, how in reads[label])
            elif spec["kind"] == "word":
                good = any(full == pt and str(want_st) in how and ("word %s " % spec["word"]) in how
                           for _, _, full, how in reads[label])
            else:
                good = any(str(want_st) in how and n >= 26 and all(a == b for a, b in zip(ptx, pt) if a != ".")
                           for n, ptx, how in partial[label])
            good = good and t1ok
            ok += good
            best = max(reads[label], default=None)
            prow.append((label, spec["kind"], "test 1 %s" % t1ok, "test 2 passes %d" % len(p2[label]),
                         "linear hits %d" % len(l2[label]), "found and read back" if good else "NOT FOUND",
                         best[0] if best else None))
            print("   planted:", prow[-1])
        print("planted: %d/%d (%.1f min)" % (ok, len(plants), (time.time() - t0) / 60))

        verdict = ("test 2: K4 %d passes at %d+ checks (controls min/median/max %s); linear ring keys: K4 %d hits; "
                   "full readings K4 %d; planted %d/%d"
                   % (len(p2["K4"]), MINCHK, test2["controls_pass_9plus_min_median_max"], len(l2["K4"]),
                      len(reads["K4"]), ok, len(plants)))
        print("RESULT " + json.dumps({"layouts": len(lays), "settings": nset, "splits": len(PARTS),
                                      "alphabets": len(alphabets), "streams_per_text": per_text,
                                      "tested": nset * nstreams + nset * len(texts),
                                      "test1": test1, "test2": test2, "testL": testl,
                                      "test3": {l: test3[l] for l in labels_[:nk]},
                                      "planted": "%d/%d" % (ok, len(plants)),
                                      "minutes": round((time.time() - t0) / 60, 1)}))
        print("VERDICT:", verdict)
        ex.notes += "; " + verdict
    if ok != len(plants):
        sys.exit("planted answers not all recovered")
