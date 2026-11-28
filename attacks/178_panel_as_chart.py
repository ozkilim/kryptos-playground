"""Idea 178: the cipher panel itself is the chart.

In plain words. On the copper, the tableau's row letters A-Z stand at the same heights as rows 1-26 of the
cipher panel. So the K1-K3 ciphertext can be used as a ready-made chart with 26 labelled rows that is NOT a
shifted alphabet. To encipher by hand: go to the row named by the plain letter, count along to a column that
depends on the place in the message, and copy the letter carved there.

What is tested (exactly, on the 24 clue letters: panel[row(P_i)][c(i)] must equal C_i):
  * chart: the cipher panel with K4 in it, the cipher panel K1-K3 only, and the K1-K3 plaintext written in the
    carved cells; rows left- or right-aligned;
  * row labels: A-Z or KRYPTOS order, top-down or bottom-up, shifted -2..+2 rows against the tableau;
  * column for place i: the K4 letter's own carved column, that column mirrored, (a*i+b) mod w for
    w = 29..33, a = 1..5, every b (and mirrored), or the header column of a repeating key-word letter
    (every dictionary word of 3-10 letters, plus an upper bound over ALL keys of period 1-10);
  * the reverse role: the plain letter picks the COLUMN (header ABCD..., same label variants) and the place
    picks the row (own carved row, mirrored, base+(a*i+b) mod h for h = 24..28, or a key-word letter's row).
Bar: 10 of 24 clue letters. The best settings of every ciphertext are decoded in full (down the column for
the cipher letter, the row label is the plain letter, ambiguities settled by quadgrams, clue letters forced
where the chart allows them) and scored with quadgrams and word coverage. Also counted: at how many of the 97
places the chart can produce the K4 letter at all (a true setting needs 97).
Controls: 50 shuffled K4s through the identical run (the shuffled text also sits in the K4 cells of the
panel). Planted: English enciphered with five different settings must be found at 24/24 and read back (75+ of 97 letters: reading
back is ambiguous, about two plain letters fit each place, and only quadgrams choose between them).
"""
import random
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from kryptos import K4, CRIBS  # noqa: E402
from kryptos import idea178_panel_chart as H  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import shuffled_control  # noqa: E402
from kryptos.round11 import SMOKE, pmap  # noqa: E402
from kryptos.score import ioc, word_coverage  # noqa: E402

TOP = 8 if SMOKE else 30
# (role, panel, align, labelling, schedule desc | ("word", key map name, word))
PLANTS = [
    ("forward", H.PANELS[1], "left", ("A-Z", "down", 0), ("(a*i+b) mod w", 2, 5, 31)),
    ("forward", H.PANELS[2], "left", ("KRYPTOS", "down", -1), ("word", ("header shift", 1), "SHADOW")),
    ("forward", H.PANELS[0], "left", ("A-Z", "down", 0), ("own carved column",)),
    ("reverse", H.PANELS[1], "left", ("A-Z", "left-to-right", 0), ("base+(a*i+b) mod h", 1, 7, 24, 0)),
    ("reverse", H.PANELS[2], "right", ("KRYPTOS", "right-to-left", -1),
     ("word", ("row label", "A-Z", "down", 0), "ILLUSION")),
]
PLANT_WORDS = [p[4][2] for p in PLANTS if p[4][0] == "word"]
_S = {}


def plant_lines(spec):
    role, pn, al, lab, sch = spec
    if sch[0] == "word":
        kmap = H.key_maps(role)[sch[1]]
        return [kmap[sch[2][i % len(sch[2])]][0] for i in range(97)]
    return dict(H.schedules(role, al, bool(SMOKE)))[sch]


def plant(rng, spec):
    """Encipher a 97-letter English window the planted way. Returns (ct, cribs, pt)."""
    role, pn, al, lab, sch = spec
    lines = plant_lines(spec)
    labs = H.row_labellings() if role == "forward" else H.col_labellings()

    def maker(ct):
        return role, H.grids(ct)[(pn, al)], labs[lab]
    for _ in range(400):
        o = rng.randrange(len(H.TEXT) - 97)
        pt = H.TEXT[o:o + 97]
        ct = H.encipher(maker, lines, pt)
        if ct:
            return ct, {i: pt[i] for i in CRIBS}, pt
    raise RuntimeError("could not plant %r" % (spec,))


def init():
    H.qg()
    _S["trie"] = H.tries(H.load_words(bool(SMOKE), PLANT_WORDS))


def work(jobs):
    return [(tag, H.scan(ct, cribs, bool(SMOKE), TOP, _S["trie"])) for tag, ct, cribs in jobs]


def check_plant(spec, pt, r):
    role, pn, al, lab, sch = spec
    R = r[role]
    cdesc = (pn, al) + lab
    if sch[0] == "word":
        hit = [x for x in R["wreads"] if x[2] == 24 and x[5] == cdesc and x[6] == (sch[1], sch[2])]
    else:
        hit = [x for x in R["reads"] if x[2] == 24 and x[5] == cdesc and x[6] == sch]
    if not hit:
        return False, "NOT FOUND"
    same = sum(a == b for a, b in zip(hit[0][4], pt))
    return same >= 75, "found at 24/24, read back %d/97 (quadgrams %.2f)" % (same, hit[0][0])


def study(rng, n):
    """Can the chart be used on ordinary English, and how ambiguous is reading it back? Forward role,
    tableau labels as carved, K1-K3 cipher panel, column (i+b) mod w."""
    G = H.grids(K4)[(H.PANELS[1], "left")]
    rowof = H.row_labellings((0,))[("A-Z", "down", 0)]
    ch = H.fwd_chart(G, rowof, ())
    out = []
    for w in (29, 30, 31):
        ok, ics, amb, exact = 0, [], [], []
        for _ in range(n):
            o = rng.randrange(len(H.TEXT) - 97)
            pt = H.TEXT[o:o + 97]
            lines = [(i + o) % w for i in range(97)]
            ct = H.encipher(lambda c: ("forward", G, rowof), lines, pt)
            if not ct:
                continue
            ok += 1
            ics.append(ioc(ct))
            amb.append(sum(len(ch.cands(lines[i], ct[i])) for i in range(97)) / 97)
            text = H.decode(ch, lines, ct)[0]
            exact.append(sum(a == b for a, b in zip(text, pt)))
        out.append((w, ok, n, sum(ics) / max(1, ok), sum(amb) / max(1, ok), sum(exact) / max(1, ok)))
    return out


def show(tag, x):
    q, cov, h, f, text, cdesc, desc = x
    print("     %d/24  places possible %d/97  quadgrams %.2f  words %.2f  %s\n        [%s | %s]"
          % (h, f, q, cov, text, "; ".join(map(str, cdesc)), "; ".join(map(str, desc))))


if __name__ == "__main__":
    with Experiment("the cipher panel as a 26-row chart (plain letter = row label, place = column; and the reverse)",
                    puzzle="k4", notes="3 panels x 2 alignments x 20 labellings; own/mirrored/affine column and "
                    "row schedules; dictionary key words 3-10 and all-key bound for periods 1-10; exact on the clue "
                    "letters, best settings read in full", cribs_forced=True) as ex:
        rng = random.Random(178)
        planted = [(spec,) + plant(rng, spec) for spec in PLANTS]
        seeds = (1, 2) if SMOKE else range(1, 51)
        jobs = [("K4", K4, CRIBS)] + [("shuffled %d" % sd, shuffled_control(sd), CRIBS) for sd in seeds]
        jobs += [("plant %d" % k, p[1], p[2]) for k, p in enumerate(planted)]
        got = {}
        for part in pmap(work, jobs, init, (), chunk=1):
            for tag, r in part:
                got[tag] = r
        res = got["K4"]
        ctrl = [got["shuffled %d" % sd] for sd in seeds]
        tested = 0
        sig = False
        for role in ("forward", "reverse"):
            R = res[role]
            C = [c[role] for c in ctrl]
            tested += R["n"] + R["nw"]
            mean = sum(h * n for h, n in R["hist"].items()) / R["n"]
            print("=== %s role: %d place-driven settings, %d key-word searches (chart x header x period)"
                  % (role, R["n"], R["nw"]))
            print("  K4 place-driven: best %d/24 (mean %.2f), settings at %d+: %d; settings where all 97 places are "
                  "possible: %d (most places possible in any setting: %d)"
                  % (R["best"], mean, H.BAR, R["over"], R["full"], R["maxfeas"]))
            cb = sorted(c["best"] for c in C)
            print("  controls place-driven: best %s; at or above K4: %d of %d; settings at %d+: %d-%d; all-97-possible "
                  "settings: %d-%d; most places possible: %d-%d"
                  % (dict(sorted(Counter(cb).items())), sum(x >= R["best"] for x in cb), len(cb), H.BAR,
                     min(c["over"] for c in C), max(c["over"] for c in C), min(c["full"] for c in C),
                     max(c["full"] for c in C), min(c["maxfeas"] for c in C), max(c["maxfeas"] for c in C)))
            print("  K4 top place-driven settings read in full:")
            for x in sorted(R["reads"], key=lambda x: (-x[2], -x[0]))[:5]:
                show("K4", x)
            kq = max(x[0] for x in R["reads"])
            cq = sorted(max(x[0] for x in c["reads"]) for c in C)
            kc = max(x[1] for x in R["reads"])
            cc = sorted(max(x[1] for x in c["reads"]) for c in C)
            print("  best quadgram score among the top %d readings: K4 %.2f, controls %.2f to %.2f (median %.2f), "
                  "%d of %d at or above K4; best word coverage: K4 %.2f, controls %.2f to %.2f"
                  % (TOP, kq, cq[0], cq[-1], cq[len(cq) // 2], sum(x >= kq for x in cq), len(cq), kc, cc[0], cc[-1]))
            wb = R["wbest"]
            cw = sorted(c["wbest"][0] for c in C)
            print("  key words: K4 best dictionary word %d/24 (%s), words at %d+: %d; controls best %s, at or above "
                  "K4: %d of %d, words at %d+: %d-%d"
                  % (wb[0], ", ".join(sorted({x[1] for x in wb[1]})[:8]), H.BAR, wb[2],
                     dict(sorted(Counter(cw).items())), sum(x >= wb[0] for x in cw), len(cw), H.BAR,
                     min(c["wbest"][2] for c in C), max(c["wbest"][2] for c in C)))
            print("  any-key upper bound by period (K4; controls min-max): "
                  + ", ".join("p%d: %d (%d-%d)" % (p, R["free"][p], min(c["free"][p] for c in C),
                                                   max(c["free"][p] for c in C)) for p in range(1, 11)))
            for x in R["wreads"][:3]:
                show("K4", x)
            if R["wreads"]:
                kwq = max(x[0] for x in R["wreads"])
                cwq = sorted(max(x[0] for x in c["wreads"]) for c in C if c["wreads"])
                print("  best quadgram score among key-word readings: K4 %.2f, controls %.2f to %.2f" % (kwq, cwq[0], cwq[-1]))
            else:
                kwq, cwq = -99, [-99]
            best_all = max(R["best"], wb[0])
            sig = sig or best_all == 24 or R["best"] > cb[-1] + 2 or wb[0] > cw[-1] + 2 or \
                (kq > -4.6 and kq > cq[-1]) or (kwq > -4.6 and kwq > cwq[-1])
            for x in R["reads"][:3] + R["wreads"][:2]:
                ex.add(x[4], role=role, hits=x[2], chart=str(x[5]), schedule=str(x[6]))
        ex.count(tested)

        ok = 0
        for k, (spec, ct, cribs, pt) in enumerate(planted):
            good, text = check_plant(spec, pt, got["plant %d" % k])
            ok += good
            print("planted %s: %s" % (" | ".join(map(str, spec)), text))
            print("     message: %s\n     cipher:  %s (IC %.4f)" % (pt, ct, ioc(ct)))
        print("planted recovered: %d/%d" % (ok, len(PLANTS)))

        print("can it be used? forward role, K1-K3 cipher panel, tableau labels, column (i+b) mod w, %d English "
              "messages (K4's IC is %.4f)" % (20 if SMOKE else 200, ioc(K4)))
        for w, n_ok, n, mic, amb, exact in study(rng, 20 if SMOKE else 200):
            print("   w=%d: %d of %d can be written (every needed cell is carved); cipher IC mean %.4f; plain "
                  "letters per place when reading back %.2f; read back without the key to the ambiguity: %.1f/97"
                  % (w, n_ok, n, mic, amb, exact))
        print("tested:", tested)
        print("VERDICT:", "K4 stands out - READ THE LINES ABOVE BEFORE CLAIMING ANYTHING" if sig else
              "no signal (24 of 24 needed; planted %d/%d)" % (ok, len(PLANTS)))
