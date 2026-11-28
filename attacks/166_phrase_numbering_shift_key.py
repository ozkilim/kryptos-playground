"""Idea 166: a remembered phrase, numbered in alphabetical order, used as the shift key.

Scheidt (2011, via Bean) likened K4 to the ciphers given to agents: simple, remembered, run years later
with the right key words. The usual agent trick for turning a remembered line into a long number key is to
number its letters in alphabetical order (first A is 1, the next A is 2, ...). Earlier ideas used such
numbers only to order columns or to mix alphabets. Here the numbers themselves, mod 26, are the shifts.
A phrase of L letters gives the numbers 1..L in some order: flat, no repeats, like K4's letter counts.

What is tested (helpers in kryptos/idea166_ranks.py):

1. Known texts. Every phrase of L = 27..97 letters from: the K1-K3 plaintext (as carved, and K2 with the
   corrected ending), the K1-K3 ciphertext, the Morse text, the carved tableau, the two alphabet rings (all
   start letters), and the 350 recited lists of idea 158 with the World Clock city ring (phrases that start
   at a word). Numbered 12 ways: whole phrase, each line of 7 / 14 / 21 / 31, or each word; equal letters
   left to right or right to left. Key repeated if L < 97, starting at K4's first letter. Numbering "from 0
   or 1" is covered by allowing ANY added constant. Vigenere, Beaufort and variant on A-Z and KRYPTOS in
   all 4 layouts: every key with 20+ of the 24 clue letters is found (exact, by a split of the clue letters
   into 5 pieces); the best count over everything is also measured on the K1-K3 plaintext phrases.
2. The same keys on every dictionary keyword tableau (5 layouts, 3 forms): exact 24 of 24 by a hash join.
   (Core texts in all 12 numberings; the lists in the two whole-phrase numberings.)
3. No text at all, every dictionary tableau:
   a. K4's own plaintext as the phrase. Equal clue letters with no unknown letter between them (E-E, A-A,
      S-S, T-T-T, L-L, C-C: 7 pairs) must then have key numbers exactly one apart. Exact, 7 equations.
   b. ANY phrase of length L: where the key repeats inside the clues (L = 30..52) the forced key values must
      be equal, and no value may come more often than one pass of 1..L allows. Decisive for L = 34..48
      (5 to 11 equal pairs), weak elsewhere.

Hits are decrypted and read on the big model and by word coverage. Controls: the same on 20 shuffled K4s.
Planted answers must be found first.

  python attacks/166_phrase_numbering_shift_key.py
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
from kryptos import idea166_ranks as R  # noqa: E402
from kryptos.ciphers import AZ  # noqa: E402
from kryptos.data import DATA_DIR  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import shuffled_control  # noqa: E402
from kryptos.round11 import dictionary_alphabets, english97, pmap, streams  # noqa: E402
from kryptos.score import Quadgrams, word_coverage  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
PROCS = int(os.environ.get("IDEA166_PROCS", "4" if SMOKE else "10"))
NCTRL = int(os.environ.get("IDEA166_CONTROLS", "3" if SMOKE else "20"))
NEAR = 20                       # every key with this many clue letters is found
STRONG = [n for n, p in R.COINC.items() if len(p) >= 5]

TEXTS = []                      # shared with the workers (fork)
CTS = []                        # [(label, ciphertext)]
STREAMS = []                    # per ciphertext: [(layout, form, key values)]
EXACT = {}                      # 23 differences -> [(ct number, stream number)]
PIECE = []                      # per piece: slice of differences -> [(ct number, stream number)]
JOIN = set()
FULLVAR = (0, 1, 10, 11)


def set_targets(cts):
    global CTS, STREAMS, EXACT, PIECE
    CTS = list(cts)
    STREAMS = [R.plain_streams(R.clue_letters(ct)) for _, ct in CTS]
    EXACT, PIECE = {}, [dict() for _ in R.PIECES]
    for ti, ss in enumerate(STREAMS):
        for si, (lay, form, k) in enumerate(ss):
            d = R.stream_diffs(k)
            EXACT.setdefault(d, []).append((ti, si))
            for p, (a, b) in enumerate(R.PIECES):
                PIECE[p].setdefault(d[a:b], []).append((ti, si))


def noop():
    pass


# ---------------------------------------------------------------- part 1: A-Z and KRYPTOS tableaux
def scan_work(tasks):
    n, near, best = 0, [], {}
    for tid, starts in tasks:
        T = TEXTS[tid]
        for s in starts:
            for ln in T.lengths(s):
                ix = R.IDX[ln]
                for var, kv in T.keys(s, ln):
                    n += 1
                    d = R.diffs(kv, ln)
                    cand = set(EXACT.get(d, ()))
                    for p, (a, b) in enumerate(R.PIECES):
                        hit = PIECE[p].get(d[a:b])
                        if hit:
                            cand.update(hit)
                    v = None
                    if cand:
                        v = [kv[j] % 26 for j in ix]
                        for ti, si in cand:
                            m, c = R.match_count(STREAMS[ti][si][2], v)
                            if m >= NEAR:
                                near.append((m, ti, si, tid, s, ln, var, c))
                    if T.full and var in FULLVAR:
                        v = v or [kv[j] % 26 for j in ix]
                        for ti, ss in enumerate(STREAMS):
                            for si, (_, _, k) in enumerate(ss):
                                dd = [(x - y) % 26 for x, y in zip(k, v)]
                                m = max(map(dd.count, set(dd)))
                                if m > best.get(ti, (0,))[0]:
                                    best[ti] = (m, si, tid, s, ln, var)
    return n, near, best


def scan(text_ids, procs=PROCS):
    tasks = []
    for tid in text_ids:
        st = TEXTS[tid].starts
        step = 6 if TEXTS[tid].full else 40
        tasks += [(tid, st[a:a + step]) for a in range(0, len(st), step)]
    n, near, best = 0, [], {}
    for a, b, c in pmap(scan_work, tasks, noop, (), chunk=4, procs=procs):
        n += a
        near += b
        for ti, rec in c.items():
            if rec[0] > best.get(ti, (0,))[0]:
                best[ti] = rec
    return n, near, best


# ---------------------------------------------------------------- parts 2 and 3: dictionary tableaux
def join_keys(text_ids, wanted=None):
    """The difference strings of every phrase key in the join; with `wanted`, where the wanted ones are."""
    out, found = set(), []
    for tid in text_ids:
        T = TEXTS[tid]
        variants = None if T.core else (0, 1)
        for s in T.starts:
            for ln in T.lengths(s):
                for var, kv in T.keys(s, ln, variants):
                    d = R.diffs(kv, ln)
                    if wanted is None:
                        out.add(d)
                    elif d in wanted:
                        found.append((d, tid, s, ln, var))
    return found if wanted is not None else out


def dict_work(chunk):
    nct = len(CTS)
    cls = [R.clue_letters(ct) for _, ct in CTS]
    hits, selfhits, strong = [], [], []
    t1 = [Counter() for _ in range(nct)]
    t2 = [Counter() for _ in range(nct)]
    nstreams = 0
    for name, m in chunk:
        for ti in range(nct):
            for lay, form, k, _, _ in streams(m, R.PL, cls[ti]):
                nstreams += 1
                d = R.stream_diffs(k)
                if d in JOIN:
                    hits.append((ti, name, m, lay, form, d))
                if form == "vig":
                    dn = d.translate(R.NEG)
                    if dn in JOIN:
                        hits.append((ti, name, m, lay, "var", dn))
                f = R.self_numbering(k)
                t1[ti][f] += 1
                if f == 7:
                    selfhits.append((ti, name, m, lay, form))
                c = t2[ti]
                early, late = R.perm_lengths(k)
                c[53] += late
                for n in early:
                    c[n] += 1
                    if 34 <= n <= 48:
                        strong.append((ti, name, m, lay, form, n))
    return nstreams, hits, selfhits, strong, t1, t2


def dict_run(alphabets, procs=PROCS):
    nct = len(CTS)
    n, hits, selfhits, strong = 0, [], [], []
    t1 = [Counter() for _ in range(nct)]
    t2 = [Counter() for _ in range(nct)]
    for a, h, sh, st, x1, x2 in pmap(dict_work, alphabets, noop, (), chunk=400, procs=procs):
        n += a
        hits += h
        selfhits += sh
        strong += st
        for ti in range(nct):
            t1[ti].update(x1[ti])
            t2[ti].update(x2[ti])
    return n, hits, selfhits, strong, t1, t2


# ---------------------------------------------------------------- reading
_BIG = None


def big():
    global _BIG
    if _BIG is None:
        _BIG = Quadgrams(DATA_DIR / "english" / "quadgrams_big.txt")
    return _BIG


def read(ct, tid, s, ln, var, lay, form, m=None):
    """Decrypt with the phrase key; the constant is the one most clue letters want."""
    kv = dict(TEXTS[tid].keys(s, ln, (var,)))[var]
    forced = [x for l2, f2, x, _, _ in streams(m or AZ, R.PL, R.clue_letters(ct)) if l2 == lay and f2 ==
              ("vig" if form == "var" else form)][0]
    if form == "var":
        forced = [(-x) % 26 for x in forced]
    cnt, const = R.match_count(forced, [kv[j] % 26 for j in R.IDX[ln]])
    pt = R.crypt(ct, kv, const, lay, form, m)
    return cnt, const, pt


def describe(tid, s, ln, var):
    T = TEXTS[tid]
    return "%s, start %d, %d letters (%s...), %s" % (T.name, s, ln, T.text[s:s + 12], R.VARIANTS[var])


# ---------------------------------------------------------------- planted answers
def message(rng):
    pt = list(english97(rng))
    for i, ch in CRIBS.items():
        pt[i] = ch
    return "".join(pt)


def text_id(name):
    return [i for i, T in enumerate(TEXTS) if T.name == name][0]


def planted_plain(rng):
    """Known phrases on the A-Z / KRYPTOS tableaux, found by the part-1 scan."""
    specs = [("K1-K3 plaintext as carved", 63 + 370 + 40, 60, 0, "KR/KR", "vig", 1),
             ("Morse text", 8, 53, 11, "AZ/AZ", "beau", 0),
             ("K1-K3 ciphertext", 200, 97, 1, "AZ/KR", "var", 1),
             ("carved tableau, row by row", 312, 80, 5, "KR/AZ", "vig", 0)]
    lname = [T.name for T in TEXTS if not T.core][len(TEXTS) // 3]
    specs.append((lname, TEXTS[text_id(lname)].starts[3], 71, 10, "KR/KR", "beau", 1))
    made = []
    for name, s, ln, var, lay, form, const in specs:
        tid = text_id(name)
        kv = dict(TEXTS[tid].keys(s, ln, (var,)))[var]
        pt = message(rng)
        made.append((tid, s, ln, var, lay, form, pt, R.crypt(pt, kv, const, lay, form, decrypt=False)))
    set_targets([("planted %d" % i, x[-1]) for i, x in enumerate(made)])
    n, near, _ = scan(sorted({x[0] for x in made}))
    ok, rows = 0, []
    for i, (tid, s, ln, var, lay, form, pt, ct) in enumerate(made):
        got = [h for h in near if h[1] == i and h[0] == 24 and h[3:7] == (tid, s, ln, var)
               and STREAMS[i][h[2]][:2] == (lay, form)]
        back = read(ct, tid, s, ln, var, lay, form)[2] == pt if got else False
        ok += bool(got) and back
        rows.append("%s on %s %s: %s, read back %s" % (describe(tid, s, ln, var), lay, form,
                                                        "found at 24/24" if got else "NOT found", back))
    return ok, len(made), rows


def planted_dict(rng, alphabets):
    """Known phrases on dictionary tableaux (hash join), K4-plaintext self numbering, and a random
    numbering of 42 (text-free test). Uses the global JOIN of the real run."""
    pool = alphabets[5:3000]
    lists = [i for i, T in enumerate(TEXTS) if not T.core]
    specs = [(text_id("K2 plaintext, corrected ending"), 100, 97, 3, "M/M", "vig"),
             (text_id("K1-K3 plaintext as carved"), 500, 44, 10, "M/AZ", "var"),
             (lists[len(lists) // 2], TEXTS[lists[len(lists) // 2]].starts[2], 66, 1, "KR/M", "beau")]
    made = []
    for tid, s, ln, var, lay, form in specs:
        name, m = rng.choice(pool)
        kv = dict(TEXTS[tid].keys(s, ln, (var,)))[var]
        pt = message(rng)
        made.append(("join", name, m, lay, form, pt, R.crypt(pt, kv, 1, lay, form, m, decrypt=False), (tid, s, ln, var)))
    name, m = rng.choice(pool)                               # K4's own plaintext numbered
    pt = message(rng)
    made.append(("self", name, m, "M/M", "beau", pt, R.crypt(pt, R.ranks(pt), 1, "M/M", "beau", m, decrypt=False), None))
    name, m = rng.choice(pool)                               # any phrase of 42: a random numbering
    pt, kv = message(rng), list(range(42))
    rng.shuffle(kv)
    made.append(("any42", name, m, "AZ/M", "vig", pt, R.crypt(pt, kv, 0, "AZ/M", "vig", m, decrypt=False), None))
    set_targets([("planted %d" % i, x[6]) for i, x in enumerate(made)])
    sub = [(n, a) for n, a in pool[:400] if n not in {x[1] for x in made}] + [(x[1], x[2]) for x in made]
    _, hits, selfhits, strong, _, _ = dict_run(sub, procs=2)
    where = {x[0]: x[1:] for x in join_keys(sorted({x[7][0] for x in made if x[7]}), {h[5] for h in hits})}
    ok, rows = 0, []
    for i, (kind, name, m, lay, form, pt, ct, spec) in enumerate(made):
        if kind == "join":
            got = [h for h in hits if h[0] == i and h[1:5] == (name, m, lay, form) and where.get(h[5]) == spec]
            good = bool(got) and read(ct, *spec, lay, form, m)[2] == pt
            rows.append("%s on tableau %s %s %s: %s" % (describe(*spec), name, lay, form,
                                                         "found, 97/97 read back" if good else "NOT found"))
        elif kind == "self":
            good = (i, name, m, lay, form) in selfhits
            rows.append("own plaintext numbered, tableau %s %s %s: %s" % (name, lay, form, "7 of 7 pairs" if good else "NOT found"))
        else:
            good = (i, name, m, lay, form, 42) in strong
            rows.append("random numbering of 42, tableau %s %s %s: %s" % (name, lay, form,
                                                                         "survives at length 42" if good else "NOT found"))
        ok += good
    return ok, len(made), rows


def spread(vals):
    vals = sorted(vals)
    return "%s-%s (median %s)" % (vals[0], vals[-1], vals[len(vals) // 2])


if __name__ == "__main__":
    t0 = time.time()
    rng = random.Random(166)
    TEXTS = R.core_texts() + R.list_texts(bool(SMOKE))
    if SMOKE:
        for T in TEXTS:
            if T.core:
                T.starts = T.starts[::4] if not T.full else T.starts[460:520]
    ids = list(range(len(TEXTS)))
    nwin = sum(len(T.lengths(s)) for T in TEXTS for s in T.starts)
    real = [("K4", K4)] + [("shuffled #%d" % (i + 1), shuffled_control(16600 + i)) for i in range(NCTRL)]
    print("%d key texts (%d core, %d lists), %d phrases of 27-97 letters" % (len(TEXTS), sum(T.core for T in TEXTS),
                                                                             sum(not T.core for T in TEXTS), nwin))
    with Experiment("phrase numbered in alphabetical order as the shift key (known texts on A-Z/KRYPTOS and "
                    "dictionary tableaux; text-free tests for K4's own plaintext and for any phrase)",
                    puzzle="k4", cribs_forced=True,
                    notes="%d phrases x 12 numberings; Vigenere/Beaufort/variant; any added constant; K4 + %d shuffled"
                          % (nwin, NCTRL)) as ex:
        out = {}
        # planted, part 1
        ok1, tot1, rows = planted_plain(rng)
        for r in rows:
            print("   planted:", r)
        print("planted on A-Z/KRYPTOS: %d/%d (%.1f min)" % (ok1, tot1, (time.time() - t0) / 60))

        # part 1 on K4 and the controls
        set_targets(real)
        nkeys, near, best = scan(ids)
        tested = nkeys * 12 * len(real)
        print("part 1: %d phrase keys x 12 streams x %d texts (%.1f min)" % (nkeys, len(real), (time.time() - t0) / 60))
        near_by = Counter(h[1] for h in near)
        exact_by = Counter(h[1] for h in near if h[0] == 24)
        out["part1"] = {"keys": nkeys,
                        "k4_keys_with_20plus": near_by[0], "k4_exact": exact_by[0],
                        "controls_keys_with_20plus": [near_by[i] for i in range(1, len(real))],
                        "controls_exact": [exact_by[i] for i in range(1, len(real))],
                        "k4_best_on_k1k3_plaintext": best[0][0],
                        "controls_best_on_k1k3_plaintext": [best[i][0] for i in range(1, len(real))]}
        m, si, tid, s, ln, var = best[0]
        lay, form, _ = STREAMS[0][si]
        cnt, const, pt = read(K4, tid, s, ln, var, lay, form)
        sc, wc = big().score(pt), word_coverage(pt)
        print("K4: keys with %d+ of 24: %d (exact %d). Controls: %s with %d+, %s exact" % (
            NEAR, near_by[0], exact_by[0], spread([near_by[i] for i in range(1, len(real))]), NEAR,
            spread([exact_by[i] for i in range(1, len(real))])))
        print("K4 best on K1-K3 plaintext phrases: %d of 24 [%s, %s %s, constant %d]" % (m, describe(tid, s, ln, var), lay, form, const))
        print("   %s  big %.2f  words %.2f" % (pt, sc, wc))
        print("   controls best: %s" % spread([best[i][0] for i in range(1, len(real))]))
        out["part1"]["k4_best_setting"] = [describe(tid, s, ln, var), lay, form, const, pt, round(sc, 3), round(wc, 3)]
        ex.add(pt, part=1, key=describe(tid, s, ln, var), layout=lay, form=form, clue_letters=cnt)
        for h in sorted(near, reverse=True):
            if h[1] == 0:
                cnt, const, pt = read(K4, h[3], h[4], h[5], h[6], *STREAMS[0][h[2]][:2])
                print("   K4 %d/24: %s %s | %s | big %.2f words %.2f" % (h[0], describe(*h[3:7]), STREAMS[0][h[2]][:2],
                                                                      pt, big().score(pt), word_coverage(pt)))
                ex.add(pt, part=1, key=describe(*h[3:7]), clue_letters=cnt)

        # the text-free test on the 12 plain streams
        out["part3b_plain"] = {}
        for ti, (label, _) in enumerate(real[:1]):
            for lay, form, k in STREAMS[ti]:
                if form != "var":
                    ls, late = R.perm_lengths(k)
                    out["part3b_plain"]["%s %s" % (lay, form)] = {"lengths_30_52": [n for n in ls if 30 <= n <= 52],
                                                                 "lengths_27_29": [n for n in ls if n < 30],
                                                                 "lengths_53_97": late}
        print("K4 on A-Z/KRYPTOS, phrase lengths some numbering could fit:", json.dumps(out["part3b_plain"]))

        # parts 2 and 3
        alphabets = dictionary_alphabets()
        JOIN = join_keys(ids)
        print("%d dictionary alphabets, %d different phrase keys in the join (%.1f min)" % (len(alphabets), len(JOIN), (time.time() - t0) / 60))
        ok2, tot2, rows = planted_dict(rng, alphabets)
        for r in rows:
            print("   planted:", r)
        print("planted on dictionary tableaux and text-free: %d/%d (%.1f min)" % (ok2, tot2, (time.time() - t0) / 60))

        set_targets(real)
        nstreams, hits, selfhits, strong, t1, t2 = dict_run(alphabets)
        tested += nstreams // 2 * 3 * len(JOIN) + nstreams * (1 + 71)
        ex.count(tested)
        nc = range(1, len(real))
        hit_by = Counter(h[0] for h in hits)
        self_by = Counter(h[0] for h in selfhits)
        strong_by = Counter(h[0] for h in strong)
        print("parts 2-3: %d forced key streams (%d per text) (%.1f min)" % (nstreams, nstreams // len(real), (time.time() - t0) / 60))
        print("part 2, phrase keys at 24/24 on a dictionary tableau: K4 %d, controls %s" % (hit_by[0], spread([hit_by[i] for i in nc])))
        where = {x[0]: x[1:] for x in join_keys(ids, {h[5] for h in hits})} if hits else {}
        for ti, name, m, lay, form, d in hits:
            cnt, const, pt = read(real[ti][1], *where[d], lay, form, m)
            print("   %s: %s on %s %s %s | %s | big %.2f words %.2f" % (real[ti][0], describe(*where[d]), name, lay, form, pt,
                                                                     big().score(pt), word_coverage(pt)))
            if ti == 0:
                ex.add(pt, part=2, key=describe(*where[d]), tableau=name, layout=lay, form=form)
        print("part 3a, own plaintext numbered (7 of 7 pairs one apart): K4 %d, controls %s" % (self_by[0], spread([self_by[i] for i in nc])))
        print("   K4 pairs fitting, by count: %s; most on any control: %s" % (dict(sorted(t1[0].items())), spread([max(t1[i]) for i in nc])))
        for h in selfhits:
            print("   %s: %s %s %s" % (real[h[0]][0], h[1], h[3], h[4]))

        def tally(ti, lo, hi):
            return sum(c for n, c in t2[ti].items() if lo <= n <= hi)
        print("part 3b, any phrase of length L (tableau, layout, form, L) combinations that survive:")
        out["part3b"] = {}
        for nm, lo, hi in (("L 27-29 (weak)", 27, 29), ("L 30-33 (1-4 equal pairs)", 30, 33), ("L 34-48 (5-11 equal pairs)", 34, 48),
                           ("L 49-52 (1-4 equal pairs)", 49, 52), ("L 53-97 (weak)", 53, 97)):
            k4n, cs = tally(0, lo, hi), [tally(i, lo, hi) for i in nc]
            out["part3b"][nm] = {"k4": k4n, "controls": cs, "possible": nstreams // len(real) * (hi - lo + 1)}
            print("   %-28s K4 %d of %d; controls %s" % (nm, k4n, nstreams // len(real) * (hi - lo + 1), spread(cs)))
        for h in strong:
            print("   %s: %s %s %s L=%d" % (real[h[0]][0], h[1], h[3], h[4], h[5]))
        out["part2"] = {"join_keys": len(JOIN), "streams_per_text": nstreams // len(real), "k4_hits": hit_by[0],
                        "controls_hits": [hit_by[i] for i in nc]}
        out["part3a"] = {"k4_hits": self_by[0], "controls_hits": [self_by[i] for i in nc],
                         "k4_pairs_hist": dict(sorted(t1[0].items())), "controls_most_pairs": [max(t1[i]) for i in nc]}
        out["part3b_strong"] = {"k4": strong_by[0], "controls": [strong_by[i] for i in nc],
                                "k4_list": [list(h[1:2] + h[3:]) for h in strong if h[0] == 0][:50]}
        out["planted"] = "%d/%d" % (ok1 + ok2, tot1 + tot2)
        out["tested"] = tested
        print("RESULT", json.dumps(out))
        print("planted total %d/%d; %.1f min" % (ok1 + ok2, tot1 + tot2, (time.time() - t0) / 60))
        assert ok1 == tot1 and ok2 == tot2, "a planted answer was not found"
