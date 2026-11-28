"""Idea 182: the key restarts at every word.

A person who codes a message word by word may start the key again at each word: the first letter of
every word gets key letter 1, the second gets key letter 2, and so on. On top of that every word may
move the whole key on by an amount d (nothing, a fixed step times the word number as in Ragbaby, or
any amount). Sanborn's clue behind it: R becomes P twice in K4, both times as the THIRD letter of
its word (NORTHEAST, BERLIN).

Model:  number(C) = +-number(P) + k[place in word] + d[word]   (mod 26)
with letters numbered on A-Z, KRYPTOS or any dictionary keyword alphabet (both sides, or one side
A-Z), Vigenere / variant (the same thing when k is free) and Beaufort. k is free (one value per place),
d is free per word. d = s * word number and d = 0 are special cases, so a pass of the free-d test is
needed for them too; passes are then sorted into the narrower forms.

Word breaks inside the clues: EAST|NORTHEAST or EAST|NORTH|EAST, BERLIN|CLOCK or BERLINCLOCK, and EAST
either starting its word or standing 1-3 letters into a longer word (16 splits).

The exact test: the 24 clue letters give 24 equations for at most 11 + 4 unknowns, which leaves 11-14
"four-corner" checks per split (two words, two places: the four values must close). Chance of a full
pass is 26^-11 or less per setting. We count failed checks for every setting on K4 and on 50 shuffled
K4s. Any full pass is read in full with a word-break Viterbi (dictionary words with word-frequency
scores; free shift per word, or the step rule).

Also the any-tableau gate for d = 0: if every place in the word has its own alphabet of ANY kind, the
same plain letter at the same place must give the same cipher letter (T at place 4 of EAST and of
NORTHEAST: V against R).

Planted test: four 97-letter English messages built this way (step rule and free d, both forms, three
layouts, different word splits) must be found, k recovered, and the step-rule ones read back.
"""
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from kryptos import K4  # noqa: E402
from kryptos import idea182_words as W  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import shuffled_control  # noqa: E402
from kryptos.round11 import dictionary_alphabets, pmap  # noqa: E402
from kryptos.score import quadgram_score, word_coverage  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
N_CTRL = 5 if SMOKE else 50
HEAD = "HE WALKED SLOWLY FROM THE".split()
MID = "CORNER OF THE SQUARE TOWARD THE OLD".split()
TAIL = "WHERE THE LETTER WAS HIDDEN".split()
PLANTS = [  # (word, layout, form, d rule, EAST..., BERLIN...)
    ("SHADOW", "M/M", "vig", "step", ["EAST", "NORTHEAST"], ["BERLIN", "CLOCK"]),
    ("PALIMPSEST", "AZ/M", "beau", "step", ["EAST", "NORTH", "EAST"], ["BERLINCLOCK"]),
    ("LODESTONE", "M/M", "beau", "free", ["EAST", "NORTHEAST"], ["BERLINCLOCK"]),
    ("COMPASS", "M/AZ", "vig", "free", ["EAST", "NORTH", "EAST"], ["BERLIN", "CLOCK"]),
]


def make_plant(spec, seed):
    from kryptos.round9 import keyword_alphabet
    word, lay, form, rule, b1, b2 = spec
    rng = random.Random(seed)
    words = HEAD + b1 + MID + b2 + TAIL
    m = keyword_alphabet(word)
    k = [rng.randrange(26) for _ in range(11)]
    if rule == "step":
        s = rng.choice([1, 3, 5, 7, 9, 11, 2, 4])
        dv = [(s * (i + 1)) % 26 for i in range(len(words))]
    else:
        dv = [rng.randrange(26) for _ in words]
    ct = W.encipher(words, m, lay, form, k, dv)
    assert len(ct) == 97
    name = "/".join(b1) + " / " + "".join(x + "|" for x in b2).rstrip("|")
    si = [n for n, _ in W.SEGS].index("|".join(b1) + " / " + "|".join(b2))
    return dict(ct=ct, pt="".join(words), m=m, word=word, lay=lay, form=form, rule=rule, k=k, dv=dv, si=si,
                first=len(HEAD), name=name)


def run_plant(p, alphabets):
    """Scan the planted text over the alphabets; return (found, k ok, letters read back, line)."""
    W.init([("plant", p["ct"])])
    hist, keep = W.work(alphabets)[0]
    passes = [h for h in keep if h[0] == 0]
    hit = [h for h in passes if h[2] == p["m"] and h[3] == p["lay"] and h[4] == p["form"] and h[5] == p["si"]]
    if not hit:
        return False, False, 0, "%s: NOT found (%d passes)" % (p["word"], len(passes))
    v = W.values(p["m"], [p["ct"][i] for i in W.POS], p["lay"], p["form"])
    k, d = W.solve(v, p["si"])
    g = p["dv"][p["first"]]   # the gauge: d of the EAST word folded into k
    kok = all(k[j] == (p["k"][j] + g) % 26 for j in k)
    sc, text, words = W.read(p["ct"], p["m"], p["lay"], p["form"], p["si"], k, d, rule=p["rule"])
    same = sum(1 for a, b in zip(text, p["pt"]) if a == b)
    return True, kok, same, ("%s %s %s d-%s: found, %d full passes in %d alphabets, k %s, read back %d/97: %s"
                             % (p["word"], p["lay"], p["form"], p["rule"], len(passes), len(alphabets),
                                "recovered" if kok else "WRONG", same, " ".join(words)))


def planted(alphabets):
    sub = alphabets[:1500]
    ok, lines = 0, []
    for n, spec in enumerate(PLANTS):
        p = make_plant(spec, 182 + n)
        pool = sub + [(p["word"], p["m"])]
        found, kok, same, line = run_plant(p, pool)
        good = found and kok and (same >= 90 if p["rule"] == "step" else same >= 24)
        ok += good
        lines.append(line)
    return ok, len(PLANTS), lines


if __name__ == "__main__":
    t0 = time.time()
    alphabets = dictionary_alphabets(mixed=False)
    print("alphabets %d, word splits %d, checks per split %s" % (len(alphabets), len(W.SEGS), [len(c) for c in W.CHECKS]))
    texts = [("K4", K4)] + [("shuffled %d" % s, shuffled_control(s)) for s in range(1, N_CTRL + 1)]

    print("\nany-tableau gate for d = 0 (each place its own alphabet of any kind): splits with a conflict")
    for label, ct in texts[:1]:
        for si, (name, seg) in enumerate(W.SEGS):
            bad = W.gate_d0(ct, seg)
            print("   %-52s %s" % (name, "dead: " + ", ".join("place %d %s->%s" % b for b in bad) if bad else "not decided"))
    g = [sum(1 for _, seg in W.SEGS if W.gate_d0(ct, seg)) for _, ct in texts]
    print("   K4: %d of %d splits dead; shuffled: min %d median %d max %d" % (g[0], len(W.SEGS), min(g[1:]), sorted(g[1:])[len(g) // 2 - 1], max(g[1:])))

    with Experiment("key restarts at every word: k[place in word] + d[word], free k and d, keyword alphabets",
                    puzzle="k4", notes="%d alphabets x 3 layouts x vig/beau x 16 word splits; exact four-corner checks on "
                    "the 24 clue letters; %d shuffled controls" % (len(alphabets), N_CTRL), cribs_forced=True) as ex:
        found, total, lines = planted(alphabets)
        for ln in lines:
            print("planted:", ln)
        print("planted: %d/%d (%.0f s)" % (found, total, time.time() - t0), flush=True)

        hists = [[0] * 16 for _ in texts]
        keeps = [[] for _ in texts]
        done = 0
        for out in pmap(W.work, alphabets, W.init, (texts,), chunk=400):
            for ti, (h, kp) in enumerate(out):
                for f, c in enumerate(h):
                    hists[ti][f] += c
                keeps[ti].extend(kp)
            done += 1
            if done % 200 == 0:
                print("   %d chunks (%.0f s)" % (done, time.time() - t0), flush=True)
        ex.count(sum(sum(h) for h in hists))

        def low(h):
            return min(f for f, c in enumerate(h) if c)
        print("\nfailed four-corner checks (0 = the clue letters fit exactly), settings per count:")
        for ti, (label, _) in enumerate(texts):
            if ti < 6:
                print("   %-12s tests %d  fewest failed %d  hist 0..8: %s" % (label, sum(hists[ti]), low(hists[ti]), hists[ti][:9]))
        lows = [low(h) for h in hists[1:]]
        print("K4: full passes %d, fewest failed checks %d (%d settings); with <=%d failed: %d"
              % (hists[0][0], low(hists[0]), hists[0][low(hists[0])], W.KEEP, sum(hists[0][:W.KEEP + 1])))
        print("controls (%d): full passes total %d; fewest failed: %s; controls at or below K4's fewest: %d; with <=%d failed: min %d median %d max %d"
              % (N_CTRL, sum(h[0] for h in hists[1:]), {x: lows.count(x) for x in sorted(set(lows))},
                 sum(1 for x in lows if x <= low(hists[0])), W.KEEP,
                 *(lambda z: (z[0], z[len(z) // 2], z[-1]))(sorted(sum(h[:W.KEEP + 1]) for h in hists[1:]))))
        for cut in (4, 5, 6):
            z = sorted(sum(h[:cut + 1]) for h in hists[1:])
            print("   settings with <=%d failed: K4 %d; controls min %d median %d max %d; controls at or above K4: %d"
                  % (cut, sum(hists[0][:cut + 1]), z[0], z[len(z) // 2], z[-1], sum(1 for x in z if x >= sum(hists[0][:cut + 1]))))
        print("K4 nearest misses:")
        for f, name, m, lay, form, si in sorted(keeps[0])[:12]:
            print("   %d failed of %d: %s %s %s, %s" % (f, len(W.CHECKS[si]), name, lay, form, W.SEGS[si][0]))
        for f, name, m, lay, form, si in sorted(keeps[0]):
            if f:
                break
            v = W.values(m, [K4[i] for i in W.POS], lay, form)
            k, d = W.solve(v, si)
            sub = W.subforms(si, d)
            for rule in ["free"] + (["step"] if sub["d=s*n"] else []):
                sc, text, words = W.read(K4, m, lay, form, si, k, d, rule=rule)
                print("K4 FULL PASS %s %s %s %s k=%s d=%s %s rule %s: %.2f qg %.3f cov %.2f %s"
                      % (name, lay, form, W.SEGS[si][0], k, d, sub, rule, sc, quadgram_score(text.replace("?", "X")),
                         word_coverage(text), " ".join(words)))
                ex.add(text.replace("?", "X"), setting="%s %s %s %s rule %s" % (name, lay, form, W.SEGS[si][0], rule))
        print("total exact tests: %d; %.0f s" % (ex.tried, time.time() - t0))
        if found != total:
            print("PLANTED TEST FAILED")
            sys.exit(1)
