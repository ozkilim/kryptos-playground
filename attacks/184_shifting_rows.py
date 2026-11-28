"""Idea 184: "shifting matrices" taken literally: one letter grid whose rows are re-stacked every few letters.

The idea in plain words. Scheidt taught Sanborn "shifting matrices". In the old Phillips hand cipher one letter
grid is a one-letter code: find the plain letter, write the letter one step diagonally down-right. After every
block of letters one ROW of the grid is moved down a place, so the code changes from block to block. Here the
grid is hidden (any arrangement of the 26 letters on 25-30 cells, spare cells hold the ? and blanks), the step
is any fixed king move with wrap, and the rows (or, on the transposed shape, the columns) are re-stacked after
every b = 1..8 letters by one of these schedules: Phillips (top row walks down, then the next one, 2H-2 squares),
"sink" (the same carried on until the stack is upside down), "bubble" (the same for ever), "walk" (block t swaps
heights t and t+1), "rotate" (the stack turns), and "swap" (two fixed rows change places every block), from every
starting square and every block start.

This is a test of a whole class. Moving rows never changes a letter's column, so each of the 24 known letters
gives   row[C] = sigma(row[P]),  column[C] = column[P] + dc   with sigma known from the schedule. An exact
placing solver (kryptos/idea184_grid.py) decides for every setting whether ANY grid fits.

There is also a one-line hand argument, which the solver confirms: a king move with wrap never returns to its
own cell, however the rows and columns are stacked, so no letter can ever stand for itself. In K4 letter 33
(S of EAST) is S and letter 74 (K of CLOCK) is K. So no member of the class, with any grid and ANY re-stacking
schedule at all, can produce K4.

Controls: shuffled K4s through the same solver. Planted: English texts with the clue words in place, enciphered
with a random grid and schedule; the solver must accept the true setting. Keyword grids (KRYPTOS, PALIMPSEST,
ABSCISSA, theme words; by rows or columns) are run directly and judged by how many of the 24 clue letters they
reproduce.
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
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import keyword_alphabet, shuffled_control  # noqa: E402
from kryptos.round11 import PROCS, english97  # noqa: E402
from kryptos.score import word_coverage  # noqa: E402
from kryptos import idea184_grid as G  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
NCTRL = int(os.environ.get("IDEA184_CONTROLS", "4" if SMOKE else "50"))
NKCTRL = 2 if SMOKE else 10
SHAPES = [(2, 13), (3, 9), (5, 6), (6, 5)] if SMOKE else G.SHAPES_MAIN + G.SHAPES_EXTRA
KSHAPES = [(3, 9), (5, 6)] if SMOKE else G.SHAPES_MAIN
WORDS = ["", "KRYPTOS", "PALIMPSEST", "ABSCISSA", "BERLIN", "CLOCK", "BERLINCLOCK", "SHADOW", "SANBORN", "SCHEIDT",
         "MATRIX", "EASTNORTHEAST", "WELTZEITUHR", "LANGLEY", "EGYPT", "ILLUSION"]
if SMOKE:
    WORDS = WORDS[:3]
B1, B2 = "EASTNORTHEAST", "BERLINCLOCK"
_TAB = {}


def _init(heights):
    for H in heights:
        _TAB[H] = G.signatures(H)


def _scan(task):
    label, ct = task
    return label, G.scan_text(ct, SHAPES, _TAB)


def clue_text(rng):
    t = list(english97(rng))
    for i, ch in CRIBS.items():
        t[i] = ch
    return "".join(t)


def plant(rng, H, W, sched):
    """An English message with the clue words in place, enciphered with a random grid and schedule."""
    while True:
        alpha = list(G.AZ) + ["?"] * (H * W - 26)
        rng.shuffle(alpha)
        grid = [alpha[r * W:(r + 1) * W] for r in range(H)]
        st = dict(G.schedules(H))[sched]
        b = rng.randint(1, G.BMAX)
        setting = (sched, rng.randrange(len(st)), b, rng.randrange(b), rng.choice([1, -1]), rng.choice(G.dcs(W)))
        pt = clue_text(rng)
        ct = G.crypt(pt, grid, setting)
        if "?" not in ct:
            return pt, ct, grid, setting


def planted_accepts(pt, ct, grid, setting):
    """The true setting must pass the any-grid test, and the true grid must decipher the message."""
    H, W = len(grid), len(grid[0])
    name, ph, b, off, dr, dc = setting
    st = dict(G.schedules(H))[name]
    sig = tuple(G.sigma(st[G.state_index(i, b, off, ph, len(st))], dr) for i in G.CPOS)
    in_scan = sig in (_TAB.get(H) or G.signatures(H))
    place = G.feasible(H, W, G.structure(G.clue_pairs(ct), W, dc), sig, want=True)
    return bool(place) and in_scan and G.crypt(ct, grid, setting, decrypt=True) == pt


def _keyword(task):
    """Best number of clue letters (of 24) any setting reproduces with a keyword-filled grid."""
    label, ct, word, bycol = task
    pairs = G.clue_pairs(ct)
    best = (-1, None)
    n = 0
    for H, W in KSHAPES:
        grid = G.make_grid(keyword_alphabet(word), H, W, bycol)
        where = {grid[r][c]: (r, c) for r in range(H) for c in range(W)}
        rp = [where[p][0] for p, _ in pairs]
        rc = [where[c][0] for _, c in pairs]
        for dc in G.dcs(W):
            idx = [i for i, (p, c) in enumerate(pairs) if (where[p][1] + dc) % W == where[c][1]]
            n += sum(e[0] for e in _TAB[H].values())
            if len(idx) <= best[0]:
                continue
            for s, (cnt, first) in _TAB[H].items():
                m = 0
                for i in idx:
                    if s[i][rp[i]] == rc[i]:
                        m += 1
                if m > best[0]:
                    best = (m, (H, W, bycol, word) + first + (dc,))
    return label, best, n


if __name__ == "__main__":
    t0 = time.time()
    rng = random.Random(184)
    heights = sorted(set(h for h, _ in SHAPES + KSHAPES))
    texts = [("K4", K4)] + [("shuffled #%d" % (s + 1), shuffled_control(18400 + s)) for s in range(NCTRL)]
    with Experiment("one hidden letter grid, fixed king-move step, rows (or columns) re-stacked every b letters "
                    "(Phillips style): exact any-grid test", puzzle="k4", cribs_forced=True,
                    notes="%d shapes; 8 steps; b 1-%d; every block start; Phillips / sink / bubble / walk / rotate / "
                          "every two-row swap, every phase; K4 + %d shuffled" % (len(SHAPES), G.BMAX, NCTRL)) as ex:
        # 0. the hand argument
        fixed = [(i + 1, CRIBS[i]) for i in G.CPOS if K4[i] == CRIBS[i]]
        print("clue letters that stand for themselves in K4 (letter number, letter):", fixed)
        nfix = sum(any(c[i] == CRIBS[i] for i in G.CPOS) for _, c in texts[1:])
        print("shuffled K4s with such a letter: %d of %d" % (nfix, NCTRL))
        _init(heights)
        for H in heights:
            print("   %2d rows: %d settings (dr = +-1), %d different at the clue letters"
                  % (H, sum(e[0] for e in _TAB[H].values()), len(_TAB[H])))
        # 1. planted members
        plan = [(2, 13, "swap0-1"), (13, 2, "phillips"), (3, 9, "sink"), (9, 3, "bubble"), (4, 7, "walk"),
                (5, 5, "phillips")]
        if SMOKE:
            plan = [(2, 13, "swap0-1"), (3, 9, "sink"), (6, 5, "phillips")]
        planted, okp = [], 0
        for H, W, sched in plan:
            if (H, W) == (5, 5):  # 25 cells: a message without J
                while True:
                    pt = clue_text(rng)
                    if "J" not in pt:
                        break
                al = [c for c in G.AZ if c != "J"]
                rng.shuffle(al)
                grid = [al[r * 5:(r + 1) * 5] for r in range(5)]
                setting = ("phillips", rng.randrange(8), 5, rng.randrange(5), 1, 1)
                ct = G.crypt(pt, grid, setting)
            else:
                pt, ct, grid, setting = plant(rng, H, W, sched)
            ok = planted_accepts(pt, ct, grid, setting)
            okp += ok
            planted.append(("planted %dx%d %s" % (H, W, setting), ct))
            print("   planted %dx%d %s: true setting accepted and read back: %s" % (H, W, setting, ok))
        print("planted: %d/%d accepted (%.1f min)" % (okp, len(plan), (time.time() - t0) / 60))
        # 2. the scan: K4, shuffled K4s, and the planted messages (how sharp is the test?)
        res = {}
        with Pool(PROCS, initializer=_init, initargs=(heights,)) as pool:
            for label, r in pool.imap_unordered(_scan, texts + planted):
                res[label] = r
                tot = [sum(v[k] for v in r.values()) for k in range(3)]
                if label == "K4" or label.startswith("planted"):
                    print("%s: %d of %d settings fit some grid (%d undecided)" % (label, tot[1], tot[0], tot[2]))
                    for sh, v in r.items():
                        if v[1]:
                            print("      %s: %d survive, e.g. %s" % (sh, v[1], v[3][:1]))
        nset = sum(v[0] for v in res["K4"].values())
        ex.count(nset * len(res))
        k4s = sum(v[1] for v in res["K4"].values())
        k4u = sum(v[2] for v in res["K4"].values())
        cs = sorted(sum(v[1] for v in res[l].values()) for l, _ in texts[1:])
        cu = sum(sum(v[2] for v in res[l].values()) for l, _ in texts[1:])
        cpos = sum(1 for x in cs if x > 0)
        print("K4: %d of %d settings survive (%d undecided)" % (k4s, nset, k4u))
        print("controls: %d of %d shuffled K4s have a surviving setting; survivors min %d median %d max %d; "
              "%d undecided settings in all" % (cpos, NCTRL, cs[0], cs[len(cs) // 2], cs[-1], cu))
        byshape = {sh: sum(1 for l, _ in texts[1:] if res[l][sh][1]) for sh in res["K4"]}
        print("controls with a survivor, by shape:", json.dumps(byshape))
        psurv = {l: sum(v[1] for v in res[l].values()) for l, _ in planted}
        print("(%.1f min)" % ((time.time() - t0) / 60))
        # 3. keyword grids, run directly: how many of the 24 clue letters come out right?
        tasks = [(l, c, w, bc) for l, c in texts[:1 + NKCTRL] for w in WORDS for bc in (False, True)]
        kb, kn = {}, 0
        with Pool(PROCS, initializer=_init, initargs=(heights,)) as pool:
            for label, best, n in pool.imap_unordered(_keyword, tasks, chunksize=2):
                if label == "K4":
                    kn += n
                if best[0] > kb.get(label, (-1, None))[0]:
                    kb[label] = best
        ex.count(kn * (1 + NKCTRL))
        m, st = kb["K4"]
        H, W, bycol, word = st[:4]
        grid = G.make_grid(keyword_alphabet(word), H, W, bycol)
        dec = "".join(G.crypt(ch, grid, (st[4], st[5] + (i + st[7]) // st[6], 1, 0, st[8], st[9]), decrypt=True)
                      for i, ch in enumerate(K4))
        kc = sorted(kb[l][0] for l, _ in texts[1:1 + NKCTRL])
        print("keyword grids (%d words x rows/columns x %d shapes, %d settings): K4 best %d of 24 clue letters: %s"
              % (len(WORDS), len(KSHAPES), kn, m, st))
        print("   decryption: %s  (word coverage %.2f)" % (dec, word_coverage(dec.replace("?", "X"))))
        ex.add(dec.replace("?", "X"), setting=str(st), clue_letters=m)
        print("   shuffled K4s best clue letters:", kc)
        summary = {"settings": nset, "k4_survivors": k4s, "k4_undecided": k4u, "fixed_letters": fixed,
                   "controls": NCTRL, "controls_with_fixed_letter": nfix, "controls_with_survivor": cpos,
                   "control_survivors_min_med_max": [cs[0], cs[len(cs) // 2], cs[-1]], "control_undecided": cu,
                   "controls_by_shape": byshape, "planted": "%d/%d" % (okp, len(plan)), "planted_survivors": psurv,
                   "keyword_settings": kn, "keyword_k4_best": m, "keyword_k4_setting": str(st),
                   "keyword_k4_decryption": dec, "keyword_controls_best": kc,
                   "minutes": round((time.time() - t0) / 60, 1)}
        print("SUMMARY " + json.dumps(summary))
        assert okp == len(plan), "planted members rejected"
        assert all(v > 0 for v in psurv.values()), "a planted message has no surviving setting in the scan"
