#!/usr/bin/env python3
"""Idea 177: Morse dots and dashes added or cut.

The idea in plain words. Kryptos has Morse slabs at the entrance. Tap a plain letter in Morse, add or drop a dot
or a dash, and write down the letter you now have: E (.) becomes F (..-.), R (.-.) becomes P (.--.), O (---)
becomes Q (--.-). Several of the 24 known plain/cipher pairs of K4 look like that, so maybe every K4 letter is
its plain letter with the Morse changed.

What is tested, all fixed before any p-value was computed: International Morse and three relations
(kryptos/idea177_morse.py): SUB (one code is a subsequence of the other), ED1 (edit distance at most 1),
SYM (ED1 after reading the plain code backwards and/or swapping dots and dashes).

Part A  Count the clue pairs that satisfy each relation and compare with 100,000 controls of four kinds: cipher
        letters shuffled over all 24 clue places, shuffled inside each clue block, taken from 24 random places
        of K4, and (from idea 159) paired at random with the same alphabet-distance profile. The p of the best
        of the three counts is corrected for having three. Gate: corrected p < 0.01 under the first two.
        Calibration: the same counts on the K1, K2 and K3 plain/cipher pairs, where the method is known and is
        not Morse; and on every run of 24 consecutive K1/K2 pairs.
Part B  The exact test: the model says EVERY letter is related, so one clue pair that is not related contradicts
        it. Count the clue pairs each relation fails on.
Part C  For the record whatever the gate says: every cipher letter gets its set of related letters, the clue
        letters are forced, and a quadgram Viterbi picks the best English reading of all 97. The same on 200
        shuffled K4s.
Planted English 97-letter texts enciphered by random Morse edits of each kind. Part A must fire on every one
        (24 of 24 clue pairs, p < 0.01). The Viterbi reading is compared letter by letter with the truth; it
        must beat the same reading scored against an unrelated text.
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
from kryptos import idea177_morse as M  # noqa: E402
from kryptos import idea159_shapes as S  # noqa: E402
from kryptos.data import letters, load  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import shuffled_control  # noqa: E402
from kryptos.score import quadgram_score, word_coverage  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
NPERM = int(os.environ.get("IDEA177_PERMS", "3000" if SMOKE else "100000"))
NCTRL = int(os.environ.get("IDEA177_CONTROLS", "6" if SMOKE else "200"))
NPLANT = int(os.environ.get("IDEA177_PLANTS", "2" if SMOKE else "10"))
PROCS = int(os.environ.get("IDEA177_PROCS", "4" if SMOKE else "8"))
GATE = 0.01


def read_job(job):
    tag, ct, cribs, truth = job
    out = {"tag": tag}
    for r in M.RELS:
        sc, txt = M.read(ct, cribs, r)
        out[r] = (round(sc, 4), txt)
        if truth:
            out[r + "_right"] = sum(a == b for a, b in zip(txt, truth))
    return out


def part_a(rng, out):
    pairs = M.pairs_of(K4)
    obs = M.stats(pairs)
    print("clue pairs (plain>cipher):", " ".join(p + ">" + c for p, c in pairs))
    for r, n in zip(M.RELS, obs):
        print("  %s: %2d of 24   related: %s" % (r, n, " ".join(p + c for p, c in pairs if p + c in M.OK[r])))
    print("  share of all 650 unequal letter pairs that are related: "
          + ", ".join("%s %.3f" % (r, (len(M.OK[r]) - 26) / 650) for r in M.RELS))
    nulls = [("across (cipher letters shuffled over the 24 clue places)", M.null_across),
             ("within (shuffled inside each clue block)", M.null_within),
             ("k4 places (cipher letters of 24 random K4 places)", M.null_k4_places),
             ("matched (random pairing with the same alphabet-distance profile, idea 159)", S.null_matched)]
    res = {}
    for name, fn in nulls:
        sample = [M.stats(x) for x in fn(pairs, rng, NPERM)]
        ps, corr, means = M.p_values(obs, sample)
        res[name.split()[0]] = {"p": [round(x, 5) for x in ps], "corrected": round(corr, 5),
                                "means": [round(x, 2) for x in means]}
        print("  control %-78s expected %s  p %s  corrected p %.5f"
              % (name, " / ".join("%.2f" % x for x in means), " / ".join("%.5f" % x for x in ps), corr))
    gate = res["across"]["corrected"] < GATE and res["within"]["corrected"] < GATE
    print("  gate (corrected p < %.2f under both 'across' and 'within'): %s" % (GATE, "PASSED" if gate else "not passed"))
    out["A"] = {"obs": obs, "nulls": res, "gate": gate}

    print("\n-- calibration on K1-K3 (known methods, none of them Morse) --")
    cal = {}
    windows = []
    for k in ("k1", "k2", "k3"):
        d = load(k)
        pt, ct = letters(d.get("plaintext_corrected") or d["plaintext"]), letters(d.get("ciphertext_corrected") or d["ciphertext"])
        if len(pt) != len(ct):
            pt, ct = letters(d["plaintext"]), letters(d["ciphertext"])
        n = min(len(pt), len(ct))
        kp = list(zip(pt[:n], ct[:n]))
        o = M.stats(kp)
        sample = [M.stats(x) for x in M.null_across(kp, rng, 300 if SMOKE else 3000)]
        ps, corr, means = M.p_values(o, sample)
        cal[k] = {"n": n, "share": [round(x / n, 3) for x in o], "expected": [round(x / n, 3) for x in means],
                  "p": [round(x, 4) for x in ps]}
        print("  %s: %3d pairs, share related %s; expected under random pairing %s; p %s"
              % (k, n, " / ".join("%.3f" % (x / n) for x in o), " / ".join("%.3f" % (x / n) for x in means),
                 " / ".join("%.4f" % x for x in ps)))
        if k != "k3":
            windows += [M.stats(kp[i:i + 24]) for i in range(n - 23)]
    w = [sum(1 for s in windows if s[j] >= obs[j]) for j in range(3)]
    print("  runs of 24 consecutive K1/K2 pairs (%d runs) with a count at least K4's: %s"
          % (len(windows), " / ".join("%d" % x for x in w)))
    print("  K4's 24 pairs as shares: %s" % " / ".join("%.3f" % (x / 24) for x in obs))
    cal["windows"] = {"n": len(windows), "at_least_k4": w}
    out["calibration"] = cal
    return obs, gate


def main():
    rng = random.Random(177)
    out, t0 = {}, time.time()
    with Experiment("177 Morse edit: clue pairs related as Morse strings (subsequence, one edit, mirror/swap)",
                    notes="International Morse, 3 relations; clue-pair counts vs 4 controls; exact test (all 24 "
                          "must be related); quadgram Viterbi over related-letter sets with clues forced",
                    cribs_forced=True) as ex:
        print("== Part A: clue-pair counts ==")
        obs, gate = part_a(rng, out)

        print("\n== Part B: exact test (every letter must be related) ==")
        pairs = M.pairs_of(K4)
        out["B"] = {}
        for r in M.RELS:
            bad = [p + ">" + c for p, c in pairs if p + c not in M.OK[r]]
            out["B"][r] = len(bad)
            print("  %s: %d of 24 clue pairs contradict the rule: %s" % (r, len(bad), " ".join(bad)))
        ds = [M.edit(M.MORSE[p], M.MORSE[c]) for p, c in pairs]
        mx = max(ds)
        cover = sum(1 for a in M.AZ for b in M.AZ if a != b and M.edit(M.MORSE[a], M.MORSE[b]) <= mx) / 650
        print("  edit distances of the 24 pairs: %s; a rule loose enough for all of them (distance <= %d) relates "
              "%.0f%% of all letter pairs" % (sorted(ds), mx, 100 * cover))
        out["B"]["max_edit"], out["B"]["cover_at_max"] = mx, round(cover, 3)
        ex.count(3 * 24)

        print("\n== Part C: Viterbi reading of all 97 letters (run for the record; gate %s) =="
              % ("passed" if gate else "not passed"))
        jobs = [("K4", K4, CRIBS, None)]
        jobs += [("shuffle %d" % s, shuffled_control(s), CRIBS, None) for s in range(1, NCTRL + 1)]
        plants = []
        for r in M.RELS:
            for s in range(NPLANT):
                pt, ct, cr = M.plant(s, r)
                plants.append((r, s, pt, ct, cr))
                jobs.append(("plant %s %d" % (r, s), ct, cr, pt))
                other = M.plant(s + 1000, r)[0]
                jobs.append(("chance %s %d" % (r, s), ct, cr, other))
        with Pool(PROCS) as pool:
            res = pool.map(read_job, jobs, chunksize=1)
        k4, ctrl, rest = res[0], res[1:NCTRL + 1], {x["tag"]: x for x in res[NCTRL + 1:]}
        out["C"] = {}
        for r in M.RELS:
            sc, txt = k4[r]
            cs = sorted(c[r][0] for c in ctrl)
            ge = sum(1 for x in cs if x >= sc)
            ex.add(txt, relation=r, english_big=sc)
            ex.count(1 + NCTRL)
            clue = "EASTNORTHEAST" in txt and "BERLINCLOCK" in txt
            print("  %s K4 big %.3f small %.3f words %.2f (clue words present: %s, forced)\n      %s"
                  % (r, sc, quadgram_score(txt), word_coverage(txt), clue, txt))
            print("      %d shuffled K4s: min %.3f median %.3f max %.3f; %d of %d score at least as well as K4"
                  % (NCTRL, cs[0], cs[len(cs) // 2], cs[-1], ge, NCTRL))
            out["C"][r] = {"k4": sc, "text": txt, "words": round(word_coverage(txt), 3),
                           "ctrl_min": cs[0], "ctrl_median": cs[len(cs) // 2], "ctrl_max": cs[-1], "ctrl_ge": ge}

        print("\n== planted ==")
        ok_stat = ok_read = 0
        out["planted"] = {}
        for r in M.RELS:
            j = M.RELS.index(r)
            right, chance, fired, truth_sc, got_sc = [], [], 0, [], []
            for (rr, s, pt, ct, cr) in plants:
                if rr != r:
                    continue
                pp = M.pairs_of(ct, cr)
                o = M.stats(pp)
                sample = [M.stats(x) for x in M.null_across(pp, rng, 1000 if SMOKE else 5000)]
                ps, corr, _ = M.p_values(o, sample)
                fired += o[j] == 24 and corr < GATE
                a, b = rest["plant %s %d" % (r, s)], rest["chance %s %d" % (r, s)]
                right.append(a[r + "_right"])
                chance.append(b[r + "_right"])
                truth_sc.append(S.big().score(pt))
                got_sc.append(a[r][0])
                if s == 0:
                    print("  %s example\n      truth %s\n      read  %s" % (r, pt, a[r][1]))
            n = len(right)
            m, c = sum(right) / n, sum(chance) / n
            good = m > c + 10
            ok_stat += fired
            ok_read += good
            print("  %s: statistic fired on %d of %d plants; Viterbi letters right: mean %.1f of 97 (min %d, max %d; "
                  "24 are given), against an unrelated text %.1f; mean big score truth %.3f, reading %.3f  -> %s"
                  % (r, fired, n, m, min(right), max(right), c, sum(truth_sc) / n, sum(got_sc) / n,
                     "reads above chance" if good else "NOT above chance"))
            out["planted"][r] = {"fired": fired, "n": n, "right_mean": round(m, 1), "chance_mean": round(c, 1),
                                 "min": min(right), "max": max(right)}
        total = len(plants)
        passed = ok_stat == total and ok_read == 3
        print("planted: statistic %d/%d, readings above chance for %d/3 relations -> %s"
              % (ok_stat, total, ok_read, "PASS" if passed else "FAIL"))
        out["planted"]["pass"] = passed
        out["seconds"] = round(time.time() - t0, 1)
        if not SMOKE:
            Path("/tmp/idea_177.json").write_text(json.dumps(out, indent=1))
        if not passed:
            sys.exit("planted test failed")


if __name__ == "__main__":
    main()
