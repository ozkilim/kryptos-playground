#!/usr/bin/env python3
"""Idea 167: "as simple as ABC" - a sorted key that only ever moves forward.

PALIMPSEST and ABSCISSA anagram to "P.S. It is as simple as ABC". The simplest long key of all is
the alphabet stretched under the message (AAAABBBBCCCC..., each letter a few times, any rhythm), or
the letters of some text put into ABC order. Either way the key never goes back. So under the 24
known letters the key must be in non-decreasing order, whatever the text and whatever the rhythm:
an exact test that chance passes about once in 10^20.

What is tested
  1. Known tableaux: A-Z, KRYPTOS, every dictionary keyword alphabet with its two transposition-mixed
     forms, and the idea 89 non-keyword orders; five layouts; Vigenere, Beaufort, variant Beaufort.
     The 24 forced key values are read as ranks in seven ways (the value itself = key letters in the
     order of the key alphabet; or the key letter taken in A-Z / KRYPTOS / the tableau alphabet and
     ranked in another of the three), going up and going down. Counted: descents over all 23
     neighbour pairs (0 = sorted, 1 = one wrap past Z), inside the two clue blocks only (the key may
     restart between them) and inside the carved rows only (the key restarts at each row: BER|LINCLOCK),
     and the longest run without a descent inside a block.
  2. Hidden alphabet: a constraint search decides whether ANY alphabet makes the key sorted
     (both letters in the hidden alphabet, or one side hidden and the other A-Z / KRYPTOS;
     Vigenere and Beaufort; up and down; 0 or 1 wrap; all / blocks / rows).
  3. Settings that pass are read: the key between the clues is boxed in by known letters, and a
     Viterbi over the big quadgram model picks where the key steps (it can only stay or advance).

Controls: the same on shuffled K4s (50 for the scan, 20 for the hidden alphabet).
Planted: English enciphered with A x4, B x4, ... on a dictionary tableau; with the sorted letters of the
K1-K3 plaintext as key; with a key that wraps past Z; with a key that restarts at each carved row.
All must pass and read back. Three hidden-alphabet plants must be found feasible.
"""
import os
import random
import sys
import time
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from kryptos import K4  # noqa: E402
from kryptos import idea167_sorted as S  # noqa: E402
from kryptos.data import load, letters  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import keyword_alphabet, shuffled_control  # noqa: E402
from kryptos.round11 import dictionary_alphabets, pmap  # noqa: E402
from kryptos.score import quadgram_score, word_coverage  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
N_CTRL = 4 if SMOKE else 50
N_HID = 3 if SMOKE else 20
HID_CAP = 300 if SMOKE else 3000          # search nodes per hidden-alphabet search, shuffled K4s
HID_CAP_K4 = 3000 if SMOKE else 100000    # the same for K4 itself
PT = ("HEWALKEDSLOWLYFROMTHE" + "EASTNORTHEAST" + "CORNEROFTHESQUARETOWARDTHEOLD" + "BERLINCLOCK"
      + "WHERETHELETTERWASHIDDEN")
ENGLISH = -5.1          # big-model score per quadgram that real English reaches


def k13_sorted():
    return S.sorted_text_key(letters(load("k1")["plaintext"] + load("k2")["plaintext"] + load("k3")["plaintext"]))


def row_restart_ranks():
    out = []
    for i in range(97):
        r = max(s for s in S.ROW_STARTS if s <= i)
        out.append(((3, 2, 7, 5)[S.ROW_STARTS.index(r)] + (i - r) // 2) % 26)
    assert all(out[i] <= out[i + 1] or i + 1 in S.ROW_STARTS for i in range(96))
    return out


PLANTS = [  # (name, word, layout, form, rank reading, direction, key ranks, pass kind, reading mode, letters to read back)
    ("A x4, B x4, ...", "SHADOW", "M/M", "vig", "own order", "up",
     [ord(c) - 65 for c in S.stretched_key(97)], "all", "no wrap", 88),
    ("sorted letters of K1-K3 plaintext", "PALIMPSEST", "AZ/M", "beau", "M letter in AZ order", "up",
     [ord(c) - 65 for c in k13_sorted()], "all", "no wrap", 80),
    ("T x3, U x3, ... wraps past Z", "LODESTONE", "M/KR", "var", "AZ letter in KR order", "down",
     [(19 + i // 3) % 26 for i in range(97)], "wrap", "one wrap", 70),
    ("restarts at each carved row", "COMPASS", "M/AZ", "vig", "own order", "up",
     row_restart_ranks(), "rows", "rows", 70),
]


def passes(keep, kind):
    if kind == "all":
        return [h for h in keep if h[0] == 0]
    if kind == "wrap":
        return [h for h in keep if h[0] <= 1]
    if kind == "blocks":
        return [h for h in keep if h[1] == 0]
    return [h for h in keep if h[2] == 0]


def run_plant(spec, alphabets):
    name, word, lay, form, mn, d, ranks, kind, mode, need = spec
    m = keyword_alphabet(word)
    ct = S.encipher(PT, m, lay, form, mn, d, ranks)
    S.init([("plant", ct)])
    _, keeps = S.work(alphabets + [(word, m)])
    ps = passes(keeps[0], kind)
    hit = [h for h in ps if h[5] == m and h[6:10] == (lay, form, mn, d)]
    if not hit:
        return False, "%s: NOT found (%d passes)" % (name, len(ps))
    r = S.read(ct, m, lay, form, mn, d, mode)
    same = sum(a == b for a, b in zip(r[1], PT)) if r else 0
    return same >= need, ("%s (%s %s %s, %s, %s): found, %d passing settings in %d alphabets, read back %d/97 (%.2f): %s"
                          % (name, word, lay, form, mn, d, len(ps), len(alphabets) + 1, same, r[0] if r else 0, r[1] if r else "-"))


def hidden_plants():
    """Three messages with a random hidden alphabet and a sorted key: the search must say feasible."""
    out = []
    specs = [("same", "vig", "up", 0, "all", "M/M", [ord(c) - 65 for c in S.stretched_key(97)]),
             ("same", "beau", "down", 1, "all", "M/M", [(19 + i // 3) % 26 for i in range(97)]),
             ("ctX/AZ", "vig", "up", 0, "rows", "AZ/M", row_restart_ranks())]
    for n, (lay, form, d, w, sc, klay, ranks) in enumerate(specs):
        rng = random.Random(1671 + n)
        m = list(S.AZ)
        rng.shuffle(m)
        ct = S.encipher(PT, "".join(m), klay, form, "own order", d, ranks)
        cl = [ct[i] for i in S.POS]
        ok, sol, e = S.hidden_decide(cl, lay, form, d, w, sc, cap=20000)
        good = bool(ok) and S.hidden_check(sol, cl, lay, form, d, w, sc)
        out.append((good, "hidden %s %s %s wraps %d scope %s: %s" % (lay, form, d, w, sc, "feasible, solution checked" if good else "NOT found (%s)" % ok)))
    return out


def tri(z):
    z = sorted(z)
    return z[0], z[len(z) // 2], z[-1]


if __name__ == "__main__":
    t0 = time.time()
    dic = dictionary_alphabets(mixed=True)
    from kryptos import idea89_orders as o
    new = o.new_alphabets()[0]
    if SMOKE:
        new = new[:3000]
    alphabets = dic + new
    print("alphabets: %d dictionary (with mixed forms) + %d non-keyword orders = %d" % (len(dic), len(new), len(alphabets)))
    texts = [("K4", K4)] + [("shuffled %d" % s, shuffled_control(s)) for s in range(1, N_CTRL + 1)]

    with Experiment("sorted key that only moves forward (as simple as ABC): descents of the forced key on every tableau",
                    puzzle="k4", notes="%d alphabets x 5 layouts x vig/beau/variant x 7 rank readings x up/down; all / blocks / rows; "
                    "hidden alphabet by constraint search; %d shuffled controls" % (len(alphabets), N_CTRL), cribs_forced=True) as ex:
        ok = 0
        for spec in PLANTS:
            good, line = run_plant(spec, alphabets[:800])
            ok += good
            print("planted:", line)
        hp = hidden_plants()
        for good, line in hp:
            ok += good
            print("planted:", line)
        total = len(PLANTS) + len(hp)
        print("planted: %d/%d (%.0f s)" % (ok, total, time.time() - t0), flush=True)

        # ---------------------------------------------------------------- part 1: known tableaux
        H = [[[0] * 24, [0] * 23, [0] * 22, [0] * 14] for _ in texts]
        keeps = [[] for _ in texts]
        done = 0
        for hs, kp in pmap(S.work, alphabets, S.init, (texts,), chunk=300):
            for ti in range(len(texts)):
                for a, b in zip(H[ti], hs[ti]):
                    for i, c in enumerate(b):
                        a[i] += c
                keeps[ti].extend(kp[ti])
            done += 1
            if done % 400 == 0:
                print("   %d chunks (%.0f s)" % (done, time.time() - t0), flush=True)
        nset = sum(H[0][0])
        ex.count(nset)

        def low(h):
            return min(i for i, c in enumerate(h) if c)

        def high(h):
            return max(i for i, c in enumerate(h) if c)
        print("\nsettings per text: %d (alphabet x layout x form x rank reading x direction)" % nset)
        for si, (scope, npairs) in enumerate((("all 23 pairs", 23), ("inside the blocks (22 pairs)", 22), ("inside the carved rows (21 pairs)", 21))):
            k4, ct = H[0][si], [h[si] for h in H[1:]]
            print("%s:" % scope)
            print("   K4: sorted (0 descents) %d, one wrap (1 descent) %d, fewest descents %d (%d settings); hist 0..6 %s"
                  % (k4[0], k4[1], low(k4), k4[low(k4)], k4[:7]))
            lows = [low(h) for h in ct]
            print("   controls (%d): sorted %d in total, one wrap %d in total; fewest descents %s; controls at or below K4: %d"
                  % (len(ct), sum(h[0] for h in ct), sum(h[1] for h in ct), {x: lows.count(x) for x in sorted(set(lows))},
                     sum(1 for x in lows if x <= low(k4))))
            for cut in (3, 4, 5):
                z = [sum(h[:cut + 1]) for h in ct]
                print("   settings with <= %d descents: K4 %d; controls min %d median %d max %d; controls at or above K4: %d"
                      % ((cut, sum(k4[:cut + 1])) + tri(z) + (sum(1 for x in z if x >= sum(k4[:cut + 1])),)))
        k4, ct = H[0][3], [h[3] for h in H[1:]]
        highs = [high(h) for h in ct]
        print("longest run without a descent inside a block (13 = the whole of EASTNORTHEAST):")
        print("   K4: longest %d (%d settings); hist 8..13 %s" % (high(k4), k4[high(k4)], k4[8:14]))
        print("   controls: longest %s; controls at or above K4: %d" % ({x: highs.count(x) for x in sorted(set(highs))}, sum(1 for x in highs if x >= high(k4))))
        for cut in (9, 10, 11):
            z = [sum(h[cut:]) for h in ct]
            print("   settings with a run >= %d: K4 %d; controls min %d median %d max %d; controls at or above K4: %d"
                  % ((cut, sum(k4[cut:])) + tri(z) + (sum(1 for x in z if x >= sum(k4[cut:])),)))
        print("K4 nearest misses (descents all / blocks / rows, longest run):")
        for h in sorted(keeps[0], key=lambda h: (h[0], -h[3]))[:8]:
            print("   %d / %d / %d, run %d: %s %s %s, %s, %s" % (h[0], h[1], h[2], h[3], h[4], h[6], h[7], h[8], h[9]))
        for h in sorted(keeps[0], key=lambda h: -h[3])[:4]:
            print("   %d / %d / %d, run %d: %s %s %s, %s, %s" % (h[0], h[1], h[2], h[3], h[4], h[6], h[7], h[8], h[9]))

        # ---------------------------------------------------------------- part 3: read whatever passes on K4
        best_read = None
        for h in keeps[0]:
            modes = (["no wrap"] if h[0] == 0 else []) + (["one wrap"] if h[0] <= 1 else []) + (["rows"] if h[2] == 0 else [])
            for mode in modes:
                r = S.read(K4, h[5], h[6], h[7], h[8], h[9], mode)
                if r:
                    print("K4 PASS %s %s %s, %s, %s, %s: big %.2f qg %.3f cov %.2f %s"
                          % (h[4], h[6], h[7], h[8], h[9], mode, r[0], quadgram_score(r[1]), word_coverage(r[1]), r[1]))
                    ex.add(r[1], setting="%s %s %s %s %s %s" % (h[4], h[6], h[7], h[8], h[9], mode))
                    if best_read is None or r[0] > best_read[0]:
                        best_read = r
        npass = sum(1 for h in keeps[0] if h[0] <= 1 or h[1] == 0 or h[2] == 0)
        cpass = [sum(1 for h in kp if h[0] <= 1 or h[1] == 0 or h[2] == 0) for kp in keeps[1:]]
        print("\nK4 settings that pass any form (sorted, one wrap, sorted inside blocks, sorted inside rows): %d; controls: %d in total over %d shuffled K4s"
              % (npass, sum(cpass), len(cpass)))
        if best_read:
            print("best K4 reading: %.2f per quadgram (English is above %.1f)" % (best_read[0], ENGLISH))

        # ---------------------------------------------------------------- part 2: hidden alphabet
        print("\nhidden alphabet: can ANY alphabet make the key sorted? (Y feasible, n impossible, ? search cap hit: %d nodes for K4, %d for shuffled K4s)" % (HID_CAP_K4, HID_CAP), flush=True)
        htexts = texts[:N_HID + 1]
        jobs = []
        for label, ct_ in htexts:
            jobs += S.hidden_jobs(label, [ct_[i] for i in S.POS], HID_CAP_K4 if label == "K4" else HID_CAP)
        res = {}
        with Pool() as pool:
            for label, case, okk, sol in pool.imap_unordered(S.hidden_job, jobs, chunksize=2):
                cur = res.get((label, case), (False, None))
                if cur[0] is True:
                    continue
                if okk:
                    res[(label, case)] = (True, sol)
                elif okk is None or cur[0] is None:
                    res[(label, case)] = (None, None)
                else:
                    res[(label, case)] = (False, None)
        ex.count(len(jobs))
        sym = {True: "Y", False: "n", None: "?"}
        tot = {"Y": 0, "n": 0, "?": 0}
        k4y, k4_only, examples = 0, [], []
        print("   %-8s %-5s %-5s %-5s %-7s K4   controls Y/n/?" % ("layout", "form", "dir", "wraps", "scope"))
        for case in S.hidden_cases():
            k = sym[res[("K4", case)][0]]
            cs = [sym[res[(label, case)][0]] for label, _ in htexts[1:]]
            for c in cs:
                tot[c] += 1
            k4y += k == "Y"
            if k == "Y" and cs.count("Y") == 0:
                k4_only.append(case)
            if k == "Y":
                examples.append((case, S.complete_alphabet(res[("K4", case)][1])))
            print("   %-8s %-5s %-5s %-5d %-7s %s    %d/%d/%d" % (case + (k, cs.count("Y"), cs.count("n"), cs.count("?"))))
        ncase = len(S.hidden_cases())
        kc = [sym[res[("K4", c)][0]] for c in S.hidden_cases()]
        print("hidden alphabet, K4: feasible %d, impossible %d, undecided %d of %d cases" % (kc.count("Y"), kc.count("n"), kc.count("?"), ncase))
        print("hidden alphabet, controls: feasible %.1f, impossible %.1f, undecided %.1f per shuffled K4 (of %d cases)"
              % (tot["Y"] / N_HID, tot["n"] / N_HID, tot["?"] / N_HID, ncase))
        per = [sum(1 for c in S.hidden_cases() if res[(label, c)][0]) for label, _ in htexts[1:]]
        print("   feasible cases per control: min %d median %d max %d; controls with at least as many as K4: %d of %d"
              % (tri(per) + (sum(1 for x in per if x >= k4y), N_HID)))
        print("   cases feasible for K4 and for no control: %s" % (k4_only or "none"))
        for case, alpha in examples[:6]:
            print("   K4 example %s: %s (free letters filled in A-Z order)" % (" ".join(map(str, case)), alpha))
        print("total: %d settings + %d hidden searches; %.0f s" % (nset, len(jobs), time.time() - t0))
        if ok != total:
            print("PLANTED TEST FAILED")
            sys.exit(1)
