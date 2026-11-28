"""Idea 175: letters as raised dots. Is the cipher letter the plain letter's Braille cell with dots masked,
added or slid?

K1 speaks of "subtle shading and the absence of light", the copper is pierced, and Sanborn calls his method
visual. In Braille each letter is a cell of up to six dots (2 wide, 3 high). Covering a dot, adding a dot or
sliding the cell turns one letter into another by eye, and none of that is a shift on any alphabet.
A->K (place 32) is "add dot 3"; N->Q is "add dot 2".

The 26 cells are typed in kryptos/idea175_braille.py and checked by Braille's own structure
(K-T = A-J plus dot 3; U V X Y Z = A-E plus dots 3 and 6; W = J plus dot 6).

Part A (census, fixed in advance). Number of clue pairs within one dot change, and the mean dot distance
of the 24 pairs, against 10,000 shuffled K4s. K1 and K2 plain/cipher pairs as calibration (they are known
Vigenere, so they show what "nothing to do with Braille" looks like).
Also counted: pairs where the plain cell lies inside the cipher cell (adding dots could work) or the other
way round, with a second control that deals the same 24 cipher letters again over the 24 clue places.

Part B (exact, on the 24 clue pairs). A rule turns a plain cell and a key into a cipher cell:
  xor    flip the dots of a mask          add    add the dots of a mask       cover  cover the dots of a mask
  move   one of 28 whole-cell moves: any reordering of the three rows, with or without swapping the two
         columns (mirror), with or without inverting every dot, plus four slides where dots fall off
  g>xor  one fixed move g for the whole text, then a mask (23 moves)
Each in two forms: "strict" (a result that is no letter is impossible) and "leave" (a result that is no
letter means the plain letter is carved unchanged). The key follows a schedule: period 1-48 by place (this
covers every repeating key word and every carved column width), or blocks of width 2-40 at any offset
(carved rows are width 31), plain or cycling with 2-6 keys. A schedule FITS if all 24 clue pairs agree;
"checks" = 24 minus the number of key classes the clues touch. Fits with 6 or more checks are counted.
Also: number of different xor masks on the 24 pairs (the "at most 4 values" test); how many pairs any move
explains; how many pairs allow add / cover at all; mask stream = Braille cells of a running key text
(sculpture texts, every offset, both directions); dictionary words (5+ letters) lying inside a clue block.

Part C (reading). Every fit is completed to the best English (keys the clues leave open are chosen by
coordinate ascent; where several plain letters give one cipher letter a beam on the big quadgram model
picks) and scored: big-model quadgrams, word coverage, places with no letter. Without clues: xor/leave and
move/leave at periods 1-8 by ascent, xor/strict at periods 1-26 (the masks that keep every letter of a
class a letter are few). First the chance that a free mask stream gives 97 letters is computed.

Controls: shuffled K4s through the identical code. Planted: four English texts enciphered the idea's way
(a period-5 mask word in 'leave' form; a period-5 strict mask on a text chosen so every cell stays a
letter; a period-4 schedule of moves; a period-3 cover mask where the reader must pick) must be found.

  python3 attacks/175_braille_dots.py
"""
import os
import random
import sys
import time
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kryptos import CRIBS, K4  # noqa: E402
from kryptos import idea175_braille as B  # noqa: E402
from kryptos.data import WORDS, letters, load  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import shuffled_control  # noqa: E402
from kryptos.round11 import english97  # noqa: E402
from kryptos.score import word_coverage  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
NCTRL = int(os.environ.get("IDEA175_CONTROLS", "4" if SMOKE else "40"))
NCENSUS = 1000 if SMOKE else 10000
PROCS = int(os.environ.get("IDEA175_PROCS", "4" if SMOKE else "12"))
PLACES = sorted(CRIBS)
MINCHECK = 6
G = {}
AT_TEXT = letters("THE AGENT HID THE MAP IN A CABIN NEAR THE LAKE AND SENT A CODED NOTE TO HIS CHIEF THAT SAME "
                  "NIGHT THEN HE RODE NORTH ALONE TO BERLIN AND HID IN A LOFT")[:97]


def setup():
    if G:
        return G
    B.check_structure()
    G["base"] = B.base_rules()
    G["comp"] = [] if SMOKE == "test" else B.composite_rules()
    G["scheds"] = B.schedules(smoke=bool(SMOKE))
    G["model"] = B.Model()
    idx = {}
    with open(WORDS) as f:
        for w in {x.strip().upper() for x in f}:
            if w.isalpha() and 5 <= len(w) <= 13:
                idx.setdefault((len(w), w[0]), []).append(w)
    G["words"] = idx
    lay = __import__("json").load(open(Path(WORDS).parent / "sculpture_layout.json"))
    kt = {"K1 plain": load("k1")["plaintext"], "K2 plain": load("k2")["plaintext"],
          "K3 plain": load("k3")["plaintext"], "K1-K3 plain": "".join(load(k)["plaintext"] for k in ("k1", "k2", "k3")),
          "cipher panel without K4": letters("".join(lay["cipher_panel"]))[:-97], "tableau panel": "".join(lay["tableau_panel"])}
    G["keytexts"] = {}
    for n, t in kt.items():
        t = letters(t)
        G["keytexts"][n] = t
        G["keytexts"][n + " reversed"] = t[::-1]
    return G


def census(ct, cribs):
    d = [B.dist(p, ct[i]) for i, p in cribs.items()]
    sub = sum(1 for i, p in cribs.items() if B.CELL[p] & B.CELL[ct[i]] == B.CELL[p])
    sup = sum(1 for i, p in cribs.items() if B.CELL[p] & B.CELL[ct[i]] == B.CELL[ct[i]])
    same = sum(1 for i, p in cribs.items() if p == ct[i])
    return sum(1 for x in d if x <= 1), sum(d) / len(d), sub, sup, sub + sup - same


def key_text_tests(ct, cribs):
    """Running key from the sculpture texts, and dictionary words inside the two clue blocks."""
    g = setup()
    out = {"rk_best": 0, "rk_full": [], "words": 0, "longest": 0, "word_list": []}
    for r in g["base"]:
        if r.name.startswith("move"):
            continue
        ok = {i: frozenset(L for L in B.AZ if B.CELL[L] in r.allowed[p + ct[i]]) for i, p in cribs.items()}
        pl = sorted(cribs)
        for name, t in g["keytexts"].items():
            for o in range(-pl[0], len(t) - pl[-1]):
                m = sum(1 for i in pl if t[o + i] in ok[i])
                if m > out["rk_best"]:
                    out["rk_best"] = m
                if m == len(pl):
                    out["rk_full"].append((r.name, name, o))
        runs, cur = [], [pl[0]]
        for i in pl[1:]:
            if i == cur[-1] + 1:
                cur.append(i)
            else:
                runs.append(cur)
                cur = [i]
        runs.append(cur)
        for run in runs:
            for a in range(len(run)):
                for L in range(5, len(run) - a + 1):
                    sets = [ok[run[a + j]] for j in range(L)]
                    for f in sets[0]:
                        for w in g["words"].get((L, f), ()):
                            if all(w[j] in sets[j] for j in range(1, L)):
                                out["words"] += 1
                                if L >= out["longest"]:
                                    out["longest"] = L
                                    out["word_list"].append((r.name, run[a], w))
    out["word_list"] = sorted(out["word_list"], key=lambda x: -len(x[2]))[:6]
    return out


def one_text(job):
    label, ct, cribs, free = job
    t0 = time.time()
    g = setup()
    model = g["model"]
    rng = random.Random(label)
    res = {"label": label, "ct": ct}
    res["near"], res["mean"] = census(ct, cribs)[:2]
    xr = g["base"][0]
    masks = [B.CELL[p] ^ B.CELL[ct[i]] for i, p in sorted(cribs.items())]
    res["distinct"] = len(set(masks))
    res["mask_letters"] = "".join(B.LETTER.get(m, ".") for m in masks)
    res["add_ok"] = sum(1 for i, p in cribs.items() if g["base"][1].allowed[p + ct[i]])
    res["cover_ok"] = sum(1 for i, p in cribs.items() if g["base"][2].allowed[p + ct[i]])
    res["move_ok"] = sum(1 for i, p in cribs.items() if g["base"][3].allowed[p + ct[i]])
    res["move_ok_leave"] = sum(1 for i, p in cribs.items() if g["base"][7].allowed[p + ct[i]])
    # do the places where adding dots could work form a pattern? (no key class mixes the two kinds)
    flag = {i: bool(g["base"][1].allowed[p + ct[i]]) for i, p in cribs.items()}
    res["add_places"] = "".join("+" if flag[i] else "-" for i in sorted(flag))
    res["add_pattern"] = sum(1 for p in range(2, 13) if all(
        len({flag[i] for i in flag if i % p == c}) <= 1 for c in range(p)))
    # Part B: exact fits
    fits, tested, maxchk = [], 0, 0
    for ri, r in enumerate(g["base"] + g["comp"]):
        for sn, cls in g["scheds"]:
            tested += 1
            got, chk = B.fit(r, ct, cribs, cls)
            if got is None:
                continue
            if chk >= MINCHECK or (ri < 8 and sn.startswith("period") and chk >= 1):
                fits.append((chk, ri, sn, cls, got))
    res["tested"] = tested
    res["strong"] = sum(1 for f in fits if f[0] >= MINCHECK)
    res["maxchk"] = max([f[0] for f in fits] or [0])
    # Part C: read every fit
    fits.sort(key=lambda f: -f[0])
    first = [f for f in fits if f[1] < 8 and f[2].startswith("period")][:30]
    chosen = first + [f for f in fits if f not in first][:30]
    reads = []
    for chk, ri, sn, cls, got in chosen:
        r = (g["base"] + g["comp"])[ri]
        obj, t, f, cur = B.complete(r, ct, cls, got, model)
        reads.append((obj, t, f, chk, r.name, sn, [r.keynames[cur[c]] for c in sorted(cur)][:30]))
    reads.sort(reverse=True)
    res["reads"] = reads
    res["nfits"] = len(fits)
    res["best_strong"] = max([x[0] for x in reads if x[3] >= MINCHECK] or [-99])
    res.update(key_text_tests(ct, cribs))
    # clue-free
    if free:
        best = (-99, "", 0, "", "")
        for r in (g["base"][4], g["base"][7]):
            for p in range(1, 9):
                cls = [i % p for i in range(len(ct))]
                for s in range(3):
                    start = {c: 0 for c in range(p)} if s == 0 else None
                    obj, t, f, cur = B.complete(r, ct, cls, None, model, rng=rng, start=start)
                    if obj > best[0]:
                        best = (obj, t, f, r.name, "period %d keys %s" % (p, [r.keynames[cur[c]] for c in range(p)]))
        res["free"] = best
        sbest, nontriv = (-99, "", 0, "", ""), 0
        for p in range(1, 27):
            cls = [i % p for i in range(len(ct))]
            val = {c: {m for m in range(64) if all(xr.dec[m][ct[i]] for i in range(c, len(ct), p))}
                   for c in range(p)}
            n = 1
            for c in val:
                n *= len(val[c])
            if n > 1:
                nontriv += 1
                obj, t, f, cur = B.complete(xr, ct, cls, val, model)
                if any(cur.values()) and obj > sbest[0]:
                    sbest = (obj, t, f, xr.name, "period %d masks %s" % (p, [xr.keynames[cur[c]] for c in range(p)]))
        res["sfree"], res["sfree_periods"] = sbest, nontriv
    res["secs"] = time.time() - t0
    return res


def plants():
    g = setup()
    rules = {r.name: r for r in g["base"]}
    out = []

    def add(name, rname, pt, keys, period):
        r = rules[rname]
        ct = r.encrypt(pt, [keys[i % period] for i in range(len(pt))])
        cribs = {i: pt[i] for i in PLACES}
        out.append({"name": name, "rule": rname, "period": period, "pt": pt, "ct": ct, "cribs": cribs,
                    "changed": sum(a != b for a, b in zip(pt, ct))})
    rng = random.Random(175)
    add("mask word KLICK, leave", "xor/leave", english97(rng), [B.CELL[c] for c in "KLICK"], 5)
    add("strict mask on an A-T text", "xor/strict", AT_TEXT, [4, 0, 4, 4, 0], 5)
    mv = [B.MOVE_NAMES.index(n) for n in ("mirror", "flip", "down", "same")]
    add("moves mirror/flip/down/same", "move/leave", english97(rng), mv, 4)
    add("cover dots 3 / 6 / 2, reader picks", "cover/leave", english97(rng), [B.bits(3), B.bits(6), B.bits(2)], 3)
    return out


def plant_check(pl, res):
    """Found = the true rule and period are among the fits and the reading matches the planted text."""
    hit = 0
    for obj, t, f, chk, rn, sn, keys in res["reads"]:
        if rn == pl["rule"] and sn == "period %d" % pl["period"]:
            hit = max(hit, sum(a == b for a, b in zip(t, pl["pt"])))
    fr = res.get("free")
    frm = sum(a == b for a, b in zip(fr[1], pl["pt"])) if fr else 0
    return hit, frm


def dist_line(vals, k4, hi=True):
    s = sorted(vals)
    beat = sum(1 for v in vals if (v >= k4 if hi else v <= k4))
    return "controls min %.3f median %.3f max %.3f; %d of %d controls %s K4" % (
        s[0], s[len(s) // 2], s[-1], beat, len(s), "reach" if hi else "are at or below")


def main():
    t0 = time.time()
    g = setup()
    rng = random.Random(175)
    with Experiment("175 Braille cells: dots masked, added, covered or the cell moved, by a schedule",
                    notes="exact on 24 clue pairs + reading; controls=%d" % NCTRL, cribs_forced=True) as exp:
        # ---- Part A
        print("== Part A: census of the 24 clue pairs in Braille")
        near, mean, sub, sup, comp = census(K4, CRIBS)
        cn = [census(shuffled_control(s + 1000), CRIBS) for s in range(NCENSUS)]
        p1 = sum(1 for x in cn if x[0] >= near) / NCENSUS
        p2 = sum(1 for x in cn if x[1] <= mean) / NCENSUS
        for j, v, txt in ((2, sub, "plain dots all inside the cipher cell (adding dots could work)"),
                          (3, sup, "cipher dots all inside the plain cell (covering dots could work)"),
                          (4, comp, "one cell inside the other, either way")):
            print("K4: %d of 24 pairs with %s; shuffles average %.2f, p=%.4f that a shuffle has as many"
                  % (v, txt, sum(x[j] for x in cn) / NCENSUS, sum(1 for x in cn if x[j] >= v) / NCENSUS))
        print("K4: %d of 24 pairs within one dot change (p=%.4f that a shuffled K4 has as many), mean dot "
              "distance %.3f (p=%.4f that a shuffle is as low); shuffles average %.2f pairs and %.3f"
              % (near, p1, mean, p2, sum(x[0] for x in cn) / NCENSUS, sum(x[1] for x in cn) / NCENSUS))
        cl = [K4[i] for i in PLACES]
        rp = []
        for _ in range(NCENSUS):
            rng.shuffle(cl)
            fake = list(K4)
            for i, c in zip(PLACES, cl):
                fake[i] = c
            rp.append(census(fake, CRIBS))
        print("second control, the same 24 cipher letters dealt again over the 24 clue places: p(within one dot) "
              "%.4f, p(mean distance) %.4f, p(add-able) %.4f, p(cover-able) %.4f, p(either) %.4f"
              % (sum(1 for x in rp if x[0] >= near) / NCENSUS, sum(1 for x in rp if x[1] <= mean) / NCENSUS,
                 sum(1 for x in rp if x[2] >= sub) / NCENSUS, sum(1 for x in rp if x[3] >= sup) / NCENSUS,
                 sum(1 for x in rp if x[4] >= comp) / NCENSUS))
        for k in ("k1", "k2"):
            d = load(k)
            pr = [(p, c) for p, c in zip(d["plaintext"], d["ciphertext"]) if p.isalpha() and c.isalpha()]
            ds = [B.dist(p, c) for p, c in pr]
            cs = [c for _, c in pr]
            lo = 0
            for _ in range(1000):
                rng.shuffle(cs)
                lo += sum(B.dist(p, c) for (p, _), c in zip(pr, cs)) / len(pr) <= sum(ds) / len(ds)
            print("%s (Vigenere, calibration): %d pairs, %.1f%% within one dot, mean distance %.3f (p=%.3f)"
                  % (k.upper(), len(pr), 100 * sum(x <= 1 for x in ds) / len(ds), sum(ds) / len(ds), lo / 1000))
        print("chance that a free random mask keeps one letter a letter: 26/64; all 97: %.1e" % ((26 / 64) ** 97))
        # ---- Parts B and C
        pls = plants()
        jobs = [("K4", K4, dict(CRIBS), True)]
        jobs += [("shuffle %d" % s, shuffled_control(s), dict(CRIBS), True) for s in range(1, NCTRL + 1)]
        jobs += [("plant %d" % i, p["ct"], p["cribs"], True) for i, p in enumerate(pls)]
        with Pool(PROCS) as pool:
            rows = pool.map(one_text, jobs, chunksize=1)
        k4, ctrl, pr = rows[0], rows[1:NCTRL + 1], rows[NCTRL + 1:]
        exp.count(k4["tested"])
        print("\n== Part B: exact fits on the clue pairs (%d rule x schedule settings per text)" % k4["tested"])
        print("K4 xor masks as letters (. = no letter): %s ; %d different masks (controls %d..%d)"
              % (k4["mask_letters"], k4["distinct"], min(c["distinct"] for c in ctrl), max(c["distinct"] for c in ctrl)))
        for key, txt in (("add_ok", "pairs where adding dots can work (plain dots inside cipher dots)"),
                         ("cover_ok", "pairs where covering dots can work"),
                         ("move_ok", "pairs explained by any of the 28 moves, strict"),
                         ("move_ok_leave", "pairs explained by any move, leave form"),
                         ("add_pattern", "periods 2-12 where the add-able places follow the period"),
                         ("strong", "fits with %d+ checks" % MINCHECK), ("maxchk", "most checks on any fit"),
                         ("nfits", "fits kept for reading (incl. weak period fits)"),
                         ("rk_best", "running key: most clue places matched (of 24)"),
                         ("words", "dictionary words (5+) inside a clue block"), ("longest", "longest such word")):
            print("  %-62s K4 %3d | %s" % (txt, k4[key], dist_line([c[key] for c in ctrl], k4[key])))
        print("  K4 clue places where adding dots could work (+): %s" % k4["add_places"])
        print("  slowest text %.0fs" % max(r["secs"] for r in rows))
        print("  K4 running-key full matches: %s ; K4 longest words: %s" % (k4["rk_full"], k4["word_list"]))
        print("\n== Part C: reading")
        for obj, t, f, chk, rn, sn, keys in k4["reads"][:5]:
            print("  K4 fit %s %s checks %d: score %.3f words %.2f no-letter %d %s" % (rn, sn, chk, obj, word_coverage(t), f, t))
            exp.add(t.replace("?", "X"), rule=rn, schedule=sn, checks=chk, keys=keys)
        cb = [c["reads"][0][0] if c["reads"] else -99 for c in ctrl]
        print("  best reading of any fit: K4 %.3f | %s" % (k4["reads"][0][0] if k4["reads"] else -99,
                                                          dist_line(cb, k4["reads"][0][0] if k4["reads"] else -99)))
        for key, txt in (("free", "no clues, xor/leave and move/leave, period 1-8"),
                         ("sfree", "no clues, xor/strict, period 1-26, some mask not empty")):
            obj, t, f, rn, st = k4[key]
            print("  %s: K4 %.3f | %s" % (txt, obj, dist_line([c[key][0] for c in ctrl], obj)))
            print("     K4: %s %s words %.2f clue words there: %s\n     %s" % (
                rn, st, word_coverage(t) if t else 0, all(t[i] == CRIBS[i] for i in CRIBS) if t else False, t))
            if t:
                exp.add(t.replace("?", "X"), rule=rn, setting=st, part="no clues")
        print("  xor/strict periods (of 26) where any non-empty mask keeps every letter: K4 %d | %s"
              % (k4["sfree_periods"], dist_line([c["sfree_periods"] for c in ctrl], k4["sfree_periods"])))
        print("  English reference: planted plaintexts score %s"
              % ", ".join("%.3f" % g["model"].score(p["pt"]) for p in pls))
        print("\n== Planted")
        found = 0
        for p, r in zip(pls, pr):
            hit, frm = plant_check(p, r)
            ok = hit >= 92
            found += ok
            print("  %-38s %d letters changed; fit+read %d/97 %s; no-clue search read %d/97"
                  % (p["name"], p["changed"], hit, "FOUND" if ok else "MISSED", frm))
        print("planted found: %d/%d" % (found, len(pls)))
        print("time %.0fs" % (time.time() - t0))
        if found < len(pls):
            sys.exit("planted answer missed")


if __name__ == "__main__":
    main()
