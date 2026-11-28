"""Idea 179: a moving total. Each cipher letter is the sum of the last few plain letters (window smear).

The idea in plain words
-----------------------
Number the letters by their place in an alphabet. Slide a short window along the plaintext and write down,
for every place, the total of the letters in the window (mod 26), perhaps with each window slot multiplied
by a fixed small number first:

    C[i] = a_0*P[i] + a_1*P[i-1] + ... + a_w*P[i-w] + e   (mod 26)

The plain moving total is all a_j = 1. This blends letters instead of shifting them, so it flattens English
and needs no key beyond the window. Nothing earlier solved for free coefficients over several PLAIN letters.

What is tested
--------------
A. The pure moving total (all coefficients 1) on A-Z and KRYPTOS, windows of 2-6 letters: the constant e that
   each clue equation asks for must be the same everywhere; the best agreement is reported.
B. Free coefficients, exact. The 24 clue letters give linear equations in (a_0..a_w, e). One window of six
   letters (w = 5) at each of its six offsets from the cipher letter contains every narrower window, so w = 5
   covers w = 1..5 and windows that look forward or sit around the letter. Solved exactly mod 2 and mod 13;
   every solution mod 26 is then carried through the text by back-substitution outward from the clues (no
   26^w start windows are needed), and must reproduce every clue letter it reaches.
   - direction CP: cipher = total of plain letters (the idea); 14 equations, 7 unknowns, plus the 11 letters
     of the second clue block re-derived from the first by substitution.
   - direction PC: plain = total of cipher letters (decryption is the smear); 24 equations, 7 unknowns.
   - 2-D windows on a worksheet of width 7, 14, 21, 31 (taps: the letter, its neighbour, and the three
     letters in the row above; and the mirror image). PC: every width. CP: width 7 only, because for wider
     sheets no window lies inside a clue block (0-1 equations) and those are undecided here.
   Letters numbered on A-Z, KRYPTOS and every dictionary keyword alphabet and its two mixed forms; plain and
   cipher on the same alphabet, or one of them on A-Z. Numbering from 0 or 1 only changes e.
C. The mixed form with a hidden numbering: C[i] = C[i-1] + x(P[i]) - x(P[i-w]), x an unknown table of 26
   numbers, cipher letters numbered on each dictionary alphabet, w = 1..4. Exact by weighted union-find; a
   survivor must also give different letters different numbers.
Controls: 50 shuffled K4s through the same code (all of A and C; B on A-Z, KRYPTOS and every 20th alphabet).
Planted: English 97-letter texts smeared each way; the solver must return coefficients and text.
"""
import json
import os
import random
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kryptos import CRIBS, K4  # noqa: E402
from kryptos import idea179_smear as S  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import KRYPTOS_ALPHABET, shuffled_control  # noqa: E402
from kryptos.round11 import dictionary_alphabets, english97, pmap  # noqa: E402
from kryptos.score import quadgram_score, word_coverage  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
NCTRL = int(os.environ.get("IDEA179_CONTROLS", "5" if SMOKE else "50"))
STRIDE = int(os.environ.get("IDEA179_STRIDE", "20"))
PROCS = int(os.environ.get("IDEA179_PROCS", "4" if SMOKE else "10"))
AZ = S.AZ
STRUCTS = S.structures()
POS = sorted(CRIBS)
_G = {}


def known(pt):
    return {i: pt[i] for i in POS}


# ---------------------------------------------------------------- part A

def pure_total(ct, kp):
    """Best agreement of the pure moving total: (agreeing equations, equations, setting)."""
    best = (0, 1, "")
    for an, alpha in (("A-Z", AZ), ("KRYPTOS", KRYPTOS_ALPHABET)):
        x = S.numbering(alpha)
        for m in range(2, 7):
            for s in range(m):
                es = []
                for i in range(S.N):
                    pos = [i + s - j for j in range(m)]
                    if all(p in kp for p in pos):
                        es.append((x[ord(ct[i]) - 65] - sum(x[ord(kp[p]) - 65] for p in pos)) % 26)
                top = Counter(es).most_common(1)[0][1]
                if top / len(es) > best[0] / best[1]:
                    best = (top, len(es), "%s window %d offset %d" % (an, m, s))
    return best


# ---------------------------------------------------------------- part B / C worker

def _init(jobs):
    _G["jobs"] = [(label, ct, kp, stride, S.prepare(ct, kp, STRUCTS),
                   [(w, S.hidden_edges(ct, kp, w)) for w in range(1, 5)]) for label, ct, kp, stride in jobs]
    _G["azn"] = S.numbering(AZ)
    _G["azp"] = [v & 1 for v in _G["azn"]]


def _work(chunk):
    azn, azp = _G["azn"], _G["azp"]
    res = {}
    for label, ct, kp, stride, prep, hid in _G["jobs"]:
        r = res[label] = {"sys": 0, "m2": 0, "m2_cp1d": 0, "st1": 0, "st1_by": Counter(), "surv": [],
                          "hid": Counter(), "hid_surv": [], "hid_n": 0}
        for idx, name, alpha in chunk:
            if idx >= 2 and idx % stride:
                continue
            an = S.numbering(alpha)
            ap = [v & 1 for v in an]
            pairs = [("same", an, ap, an, ap, alpha, alpha)]
            if alpha != AZ:
                pairs.append(("plain A-Z", azn, azp, an, ap, AZ, alpha))
                pairs.append(("cipher A-Z", an, ap, azn, azp, alpha, AZ))
            for tag, pn, pp, cn, cp, pa, ca in pairs:
                for si, dirn, n, eqs in prep:
                    if len(eqs) <= n + 1:
                        continue
                    r["sys"] += 1
                    xp, yp, x, y = (pp, cp, pn, cn) if dirn == "CP" else (cp, pp, cn, pn)
                    if not S.ok_mod2(eqs, xp, yp, n):
                        continue
                    r["m2"] += 1
                    if dirn == "CP" and n == 6:
                        r["m2_cp1d"] += 1
                    if not S.ok_mod13(eqs, x, y):
                        continue
                    r["st1"] += 1
                    sname, _, lags = STRUCTS[si]
                    r["st1_by"][sname[:5]] += 1
                    for sol in S.complete(ct, kp, dirn, lags, pa, ca):
                        sol.update(alphabet=name, numbering=tag, struct=sname)
                        r["surv"].append(sol)
            # part C: hidden plain numbering, cipher letters on this alphabet
            for w, edges in hid:
                r["hid_n"] += 1
                f = S.hidden_fit(ct, edges, an)
                if f:
                    r["hid"][(w, f)] += 1
                    if f == 2 and len(r["hid_surv"]) < 50:
                        r["hid_surv"].append((w, name))
    return res


def scan(jobs, alphabets, procs=PROCS, chunk=400):
    """jobs: [(label, ct, known plain, stride)]. Returns {label: totals}."""
    items = [(i, n, a) for i, (n, a) in enumerate(alphabets)]
    tot = {}
    for res in pmap(_work, items, _init, (jobs,), chunk=chunk, procs=procs):
        for label, r in res.items():
            t = tot.setdefault(label, {"sys": 0, "m2": 0, "m2_cp1d": 0, "st1": 0, "st1_by": Counter(), "surv": [],
                                       "hid": Counter(), "hid_surv": [], "hid_n": 0})
            for k, v in r.items():
                if isinstance(v, int):
                    t[k] += v
                elif isinstance(v, Counter):
                    t[k].update(v)
                else:
                    t[k].extend(v)
    return tot


def describe(sol):
    return "%s | %s | %s | coef %s e %d | %s, %d letters" % (sol["struct"], sol["alphabet"], sol["numbering"],
                                                           sol["coef"], sol["e"], sol["status"], sol["reached"])


# ---------------------------------------------------------------- planted answers

def plants(rng, alphabets):
    """[(label, ciphertext, plaintext, what must be found)]"""
    units = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]
    pick = [a for a in alphabets[2:] if a[1] != AZ]
    out = []

    def co(n, ones=False):
        if ones:
            return [1] * n
        return [rng.choice(units)] + [rng.randrange(26) for _ in range(n - 2)] + [rng.choice(units)]

    # 1: the idea as stated, w = 3, free coefficients, keyword alphabet on both sides
    name, alpha = rng.choice(pick)
    pt, c = english97(rng), co(4)
    out.append(("CP w=3 on %s" % name, S.encrypt_cp(pt, (0, 1, 2, 3), c, rng.randrange(26), alpha, alpha), pt,
                ("CP", name, "same")))
    # 2: the plain moving total of 3 letters on A-Z
    pt = english97(rng)
    out.append(("CP pure total of 3 on A-Z", S.encrypt_cp(pt, (0, 1, 2), [1, 1, 1], 0, AZ, AZ), pt,
                ("CP", "(A-Z)", "same")))
    # 3: w = 5 window centred on the letter, plain letters on KRYPTOS, cipher on A-Z
    pt, c = english97(rng), co(6)
    out.append(("CP w=5 centred, plain KRYPTOS / cipher A-Z",
                S.encrypt_cp(pt, (-2, -1, 0, 1, 2, 3), c, rng.randrange(26), KRYPTOS_ALPHABET, AZ), pt,
                ("CP", "KRYPTOS", "cipher A-Z")))
    # 4: 2-D window, width 7
    name, alpha = rng.choice(pick)
    pt, c = english97(rng), co(5)
    out.append(("CP 2-D width 7 on %s" % name, S.encrypt_cp(pt, (0, 1, 6, 7, 8), c, rng.randrange(26), alpha, alpha),
                pt, ("CP", name, "same")))
    # 5: decryption is the smear (PC), w = 4
    name, alpha = rng.choice(pick)
    pt, c = english97(rng), co(5)
    out.append(("PC w=4 on %s" % name, S.encrypt_pc(pt, (0, 1, 2, 3, 4), c, rng.randrange(26), alpha, alpha), pt,
                ("PC", name, "same")))
    # 6: PC 2-D width 21
    pt, c = english97(rng), co(5)
    out.append(("PC 2-D width 21 on KRYPTOS", S.encrypt_pc(pt, (0, 1, 20, 21, 22), c, rng.randrange(26),
                                                           KRYPTOS_ALPHABET, KRYPTOS_ALPHABET), pt,
                ("PC", "KRYPTOS", "same")))
    # 7: hidden numbering, running total of 3
    name, alpha = rng.choice(pick)
    pt, xp = english97(rng), list(range(26))
    rng.shuffle(xp)
    out.append(("hidden numbering w=3, cipher on %s" % name, S.encrypt_hidden(pt, 3, xp, alpha), pt,
                ("HID", name, 3)))
    return out


def run_plants(rng, alphabets, procs=PROCS):
    sub = alphabets[:2] + alphabets[2:400]
    got, lines = 0, []
    for label, ct, pt, (kind, name, tag) in plants(rng, alphabets):
        alist = sub + [a for a in alphabets if a[0] == name and a not in sub]
        r = scan([(label, ct, known(pt), 1)], alist, procs=procs, chunk=100)[label]
        if kind == "HID":
            ok = any(w == tag and n == name for w, n in r["hid_surv"])
            lines.append("  %-48s %s (hidden survivors: %d)" % (label, "FOUND" if ok else "MISSED", len(r["hid_surv"])))
        else:
            hits = [s for s in r["surv"] if s["alphabet"] == name and s["numbering"] == tag]
            best = max((sum(a == b for a, b in zip(s["text"], pt)) for s in hits), default=0)
            ok = best >= 70      # a width-21 window cannot reach the first 21 letters
            lines.append("  %-48s %s (%d of 97 letters read back; %d solutions kept in all)"
                         % (label, "FOUND" if ok else "MISSED", best, len(r["surv"])))
        got += ok
    return got, len(lines), lines


# ---------------------------------------------------------------- main

def main():
    rng = random.Random(179)
    t0, out = time.time(), {}
    with Experiment("179 window smear: cipher letter = weighted total of the last few plain letters",
                    notes="free coefficients w<=5 at 6 offsets, both directions, 2-D width 7/14/21/31, dictionary "
                          "alphabets and mixed forms; exact mod 2 and mod 13 then back-substitution; hidden "
                          "numbering running total w<=4", cribs_forced=True) as ex:
        alphabets = dictionary_alphabets(mixed=True)
        print("alphabets: %d; structures: %d" % (len(alphabets), len(STRUCTS)))
        prep = S.prepare(K4, CRIBS, STRUCTS)
        for (name, dirn, lags), (_, _, n, eqs) in zip(STRUCTS, prep):
            print("  %-34s %2d equations, %d unknowns%s" % (name, len(eqs), n + 1,
                                                          "" if len(eqs) > n + 1 else "  (undecided)"))
        und = [w for w in (14, 21, 31)]
        print("  2D CP width %s: no window inside a clue block, not decided by the clue letters" % und)

        print("\n== Part A: the pure moving total (all coefficients 1) ==")
        a4 = pure_total(K4, CRIBS)
        ac = [pure_total(shuffled_control(s), CRIBS) for s in range(1, NCTRL + 1)]
        print("  K4: best %d of %d equations agree on one constant (%s)" % a4)
        print("  %d shuffled K4s: best agreement %s" % (NCTRL, sorted(c[0] for c in ac)))
        out["A"] = {"k4": a4, "controls": sorted(c[0] for c in ac)}

        print("\n== Planted answers ==")
        got, n, lines = run_plants(rng, alphabets)
        print("\n".join(lines))
        print("planted: %d/%d" % (got, n))
        out["planted"] = "%d/%d" % (got, n)
        if got != n:
            sys.exit("planted test failed")

        print("\n== Parts B and C: K4 on every alphabet, %d shuffled K4s on every %dth ==" % (NCTRL, STRIDE))
        jobs = [("K4", K4, dict(CRIBS), 1)]
        jobs += [("shuffle %d" % s, shuffled_control(s), dict(CRIBS), STRIDE) for s in range(1, NCTRL + 1)]
        # K4 on the control subset too, for a like-for-like comparison
        jobs.append(("K4 subset", K4, dict(CRIBS), STRIDE))
        tot = scan(jobs, alphabets)
        k = tot["K4"]
        ex.count(k["sys"] + k["hid_n"])
        print("K4: %d systems; consistent mod 2: %d (1-D CP: %d); also mod 13 (stage 1): %d %s"
              % (k["sys"], k["m2"], k["m2_cp1d"], k["st1"], dict(k["st1_by"])))
        full = [s for s in k["surv"] if s.get("status") == "read"]
        part = [s for s in k["surv"] if s.get("status") != "read"]
        print("K4 solutions that survive back-substitution: %d read, %d partial/undecided" % (len(full), len(part)))
        for s in full[:20]:
            sc, cov = quadgram_score(s["text"].replace("?", "X")), word_coverage(s["text"].replace("?", "X"))
            print("  ", describe(s), "| quadgram %.3f coverage %.2f |" % (sc, cov), s["text"])
            ex.add(s["text"].replace("?", "X"), setting=describe(s))
        for s in part[:20]:
            print("   partial:", describe(s) if "coef" in s else s)
        ks = tot["K4 subset"]
        ctl = [tot["shuffle %d" % s] for s in range(1, NCTRL + 1)]
        print("Like for like (subset of alphabets): K4 systems %d, mod-2 %d, 1-D CP mod-2 %d, stage 1 %d, survivors %d"
              % (ks["sys"], ks["m2"], ks["m2_cp1d"], ks["st1"], len(ks["surv"])))
        print("  shuffled: mod-2 %s" % sorted(c["m2"] for c in ctl))
        print("  shuffled: 1-D CP mod-2 %s" % sorted(c["m2_cp1d"] for c in ctl))
        print("  shuffled: stage 1 %s" % sorted(c["st1"] for c in ctl))
        print("  shuffled: survivors after back-substitution %s (read: %s)"
              % (sorted(len(c["surv"]) for c in ctl),
                 sorted(sum(1 for s in c["surv"] if s.get("status") == "read") for c in ctl)))

        print("\n== Part C: hidden numbering, C[i] = C[i-1] + x(P[i]) - x(P[i-w]) ==")
        for w in range(1, 5):
            edges = S.hidden_edges(K4, CRIBS, w)
            print("  w=%d: %d equations, %d independent checks; K4 consistent %d of %d alphabets, with distinct "
                  "numbers %d; subset K4 %d; shuffled (subset) distinct-number survivors %s"
                  % (w, len(edges), S.hidden_checks(edges), k["hid"][(w, 1)] + k["hid"][(w, 2)], len(alphabets),
                     k["hid"][(w, 2)], ks["hid"][(w, 2)], sorted(c["hid"][(w, 2)] for c in ctl)))
        print("  K4 hidden survivors (first 10):", k["hid_surv"][:10])

        out.update({
            "alphabets": len(alphabets), "k4_systems": k["sys"], "k4_mod2": k["m2"], "k4_mod2_cp1d": k["m2_cp1d"],
            "k4_stage1": k["st1"], "k4_stage1_by": dict(k["st1_by"]), "k4_read": len(full), "k4_partial": len(part),
            "k4_hidden": {"%d/%d" % kk: v for kk, v in k["hid"].items()}, "k4_hidden_tests": k["hid_n"],
            "subset": {"sys": ks["sys"], "m2": ks["m2"], "m2_cp1d": ks["m2_cp1d"], "st1": ks["st1"],
                       "surv": len(ks["surv"]), "hid": {"%d/%d" % kk: v for kk, v in ks["hid"].items()}},
            "controls": {"m2": sorted(c["m2"] for c in ctl), "m2_cp1d": sorted(c["m2_cp1d"] for c in ctl),
                         "st1": sorted(c["st1"] for c in ctl), "surv": sorted(len(c["surv"]) for c in ctl),
                         "hid": {str(w): sorted(c["hid"][(w, 2)] for c in ctl) for w in range(1, 5)}},
            "seconds": round(time.time() - t0, 1)})
        if not SMOKE:
            Path("/tmp/idea_179.json").write_text(json.dumps(out, indent=1, default=str))
        print("seconds: %.0f" % (time.time() - t0))


if __name__ == "__main__":
    main()
