"""Idea 173: reading on through the chart. The key only moves when the letter you need lies
behind your finger.

A person working from a printed alphabet strip keeps a finger on it and reads forward. When the
next letter of the message is already behind the finger they drop to the next line, and the key
moves on one step. So the key is a function of the number of "descents" so far: no period, flat
text, easy to remember. Inside a clue word the steps are known once the strip is chosen
(EASTNORTHEAST on A-Z steps at A, N, H, E, A), so between two steps the key must stand still.

What is run, exact on the 24 clue letters:

  1. Known alphabets. Tableau = A-Z, KRYPTOS and every dictionary keyword alphabet with its two
     transposition-mixed forms, five layouts, Vigenere / Beaufort (variant is the same test).
     Finger strip = A-Z, KRYPTOS or the tableau alphabet; read forwards or backwards; 26 cells or
     the 30-cell carved row (first four letters twice); a repeated letter steps or does not; the
     finger follows the plain letters or the cipher letters; the step acts on the same letter or
     on the next one. The test is the one every key rule shares: the key is the same for clue
     letters with no step between them (9 to 16 equalities). Fits with 8+ equalities are then
     tried as a progressive key (row n, step 1..25, covers "row labels read down the tableau")
     and as a key word of 1..13 letters advanced one letter per step, and read in full, left to
     right, keeping the most English readings (the steps depend only on letters already read).
  2. One hidden alphabet (six layouts of idea 92), strips A-Z and KRYPTOS, progressive key with
     step 1..25; plain-driven with a free count between the blocks, cipher-driven with the known
     count. The letters must land on different places.

Controls: the identical run on 20 shuffled K4s. Planted: a progressive descent key and a 7-letter
word advanced on descents on dictionary keyword tableaux, a cipher-driven key on the 30-cell
KRYPTOS row, and two hidden-alphabet texts. All must be found and (known alphabets) read back.
"""
import json
import multiprocessing
import os
import random
import sys
import time
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kryptos import K4, CRIBS  # noqa: E402
from kryptos import idea173_descent as D  # noqa: E402
from kryptos.ciphers.substitution import AZ, KRYPTOS_ALPHABET as KR  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import shuffled_control  # noqa: E402
from kryptos.round11 import dictionary_alphabets, english97  # noqa: E402
from kryptos.score import word_coverage  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
PROCS = int(os.environ.get("IDEA173_PROCS", "6" if SMOKE else "32"))
NCTRL = int(os.environ.get("IDEA173_CONTROLS", "3" if SMOKE else "20"))


def planted(rng, alphabets):
    """[(name, plaintext, ciphertext, what, check)] built the idea's way, clue words in place."""
    def text():
        t = list(english97(rng))
        for i, ch in CRIBS.items():
            t[i] = ch
        return "".join(t)
    own = [a for a in alphabets if a[1] not in (AZ, KR)]
    out = []
    name, m = own[min(len(own) - 1, 2500)]
    pt = text()
    out.append(("plant A", pt, D.encrypt(pt, m, m, "vig", AZ, (0, 0, 1), "P", 0, ("prog", 1), 5),
                "progressive (step 1) on plain descents in A-Z order, Vigenere on %s" % name, "known"))
    name, m = own[min(len(own) - 1, 4100)]
    word = tuple(m.index(c) for c in "LANTERN")
    pt = text()
    out.append(("plant B", pt, D.encrypt(pt, m, m, "beau", m, (0, 0, 1), "P", 0, ("word", 7, word), 2),
                "word LANTERN advanced on plain descents in the tableau's own order, Beaufort on %s" % name,
                "known"))
    pt = text()
    out.append(("plant C", pt, D.encrypt(pt, KR, KR, "vig", KR, (0, 4, 1), "C", 1, ("prog", 3), 11),
                "progressive (step 3) on cipher descents along the 30-cell KRYPTOS row, on KRYPTOS", "known"))
    x = list(AZ)
    rng.shuffle(x)
    x = "".join(x)
    pt = text()
    out.append(("plant D", pt, D.encrypt(pt, x, x, "vig", AZ, (0, 0, 1), "P", 0, ("prog", 1), 9),
                "progressive (step 1) on plain descents in A-Z order, random hidden alphabet", "hiddenP"))
    pt = text()
    out.append(("plant E", pt, D.encrypt(pt, x, x, "vig", KR, (0, 0, 1), "C", 1, ("prog", 2), 4),
                "progressive (step 2) on cipher descents in KRYPTOS order, random hidden alphabet", "hiddenC"))
    return out


def main():
    t0 = time.time()
    rng = random.Random(173)
    ctx = multiprocessing.get_context("fork")
    alphabets = dictionary_alphabets(mixed=True)
    plants = planted(rng, alphabets)
    texts = ([("K4", K4)] + [("shuffled #%d" % (s + 1), shuffled_control(17300 + s)) for s in range(NCTRL)]
             + [(p[0], p[2]) for p in plants])
    ctof = dict(texts)
    print("%d alphabets, %d texts (%.1f min)" % (len(alphabets), len(texts), (time.time() - t0) / 60), flush=True)
    with Experiment("key stepped at descents of the message (finger on an alphabet strip)",
                    puzzle="k4", cribs_forced=True,
                    notes="%d alphabets x 5 layouts x V/B x strips A-Z/KRYPTOS/tableau (fwd/back, 26/30 cells, "
                          "ties, plain/cipher driven, lag 0/1); progressive + word 1..13; hidden alphabet "
                          "progressive; K4 + %d shuffled" % (len(alphabets), NCTRL)) as ex:
        # 1. known alphabets
        D.init(texts)
        fits = {name: [] for name, _ in texts}
        hist = {name: Counter() for name, _ in texts}
        tested_known = 0
        chunks = [alphabets[i:i + 400] for i in range(0, len(alphabets), 400)]
        with ctx.Pool(PROCS) as pool:
            for f, h, n in pool.imap_unordered(D.scan_work, chunks):
                tested_known += n
                for rec in f:
                    fits[rec[0]].append(rec)
                for name, hh in h.items():
                    hist[name].update(hh)
        print("known alphabets scanned (%.1f min)" % ((time.time() - t0) / 60), flush=True)

        reads = {name: [] for name, _ in texts}       # full readings
        ruled = Counter()
        for name, _ in texts:
            for _, aname, m, lay, form, mk in fits[name][:300]:
                for rec in D.read_fit(ctof[name], m, lay, form, mk):
                    if rec["rules"]:
                        ruled[name] += 1
                    for sc, text, rule, h in rec["reads"]:
                        reads[name].append({"alphabet": aname, "layout": lay, "form": form, "order": rec["order"],
                                            "strip": rec["strip"], "source": rec["source"], "lag": rec["lag"],
                                            "rule": rule, "start": h, "big": sc, "text": text,
                                            "words": round(word_coverage(text), 3)})
        print("fits read (%.1f min)" % ((time.time() - t0) / 60), flush=True)

        # 2. one hidden alphabet
        hidden = {name: [] for name, _ in texts}
        tested_hidden = 0
        jobs = [(name, ct, lay) for name, ct in texts for lay in D.LAYOUT_HIDDEN]
        with ctx.Pool(PROCS) as pool:
            for hits, n in pool.imap_unordered(D.hidden_work, jobs):
                tested_hidden += n
                for name, lay, label, c, placed in hits:
                    text = D.hidden_read(lay, ctof[name], label, c, placed)
                    hidden[name].append({"layout": lay, "label": label, "placed": len(placed), "text": text,
                                         "read": (97 - text.count("?")) if text else None})
        tested_hidden //= len(texts)
        print("hidden alphabet done (%.1f min)" % ((time.time() - t0) / 60), flush=True)

        # planted answers
        ok = 0
        for name, pt, _, what, kind in plants:
            if kind == "known":
                good = any(r["text"] == pt for r in reads[name])   # among the 40 best readings per setting
            elif kind == "hiddenP":
                good = any(h["layout"] == "V" and h["label"][:5] == ("AZ", (0, 0, 1), "P", 0, 1)
                           for h in hidden[name])
            else:
                good = any(h["layout"] == "V" and h["text"] and h["read"] >= 50 and
                           all(a in ("?", b) for a, b in zip(h["text"], pt)) for h in hidden[name])
            ok += good
            print("   %s (%s): %s; known fits %d, hidden fits %d"
                  % (name, what, "FOUND" if good else "MISSED", len(fits[name]), len(hidden[name])))
        print("planted: %d/%d" % (ok, len(plants)))
        assert ok == len(plants), "a planted answer was missed"

        # K4 against the controls
        def row(name):
            h = hist[name]
            return {"fits": len(fits[name]), "with_rule": ruled[name], "reads": len(reads[name]),
                    "best_big": max([r["big"] for r in reads[name]], default=None),
                    "best_words": max([r["words"] for r in reads[name]], default=None),
                    "fit_any_checks": sum(v for (n, bad), v in h.items() if not bad),
                    "fit_by_checks": {str(n): v for (n, bad), v in sorted(h.items()) if not bad},
                    "one_off_10plus": sum(v for (n, bad), v in h.items() if bad and n >= 10),
                    "one_off_8plus": sum(v for (n, bad), v in h.items() if bad and n >= 8),
                    "hidden": len(hidden[name]),
                    "hidden_by_layout": dict(Counter(h["layout"] for h in hidden[name])),
                    "hidden_cipher_driven": sum(1 for h in hidden[name] if h["label"][2] == "C")}
        k4 = row("K4")
        ctl = [row(name) for name, _ in texts if name.startswith("shuffled")]
        for r in sorted(reads["K4"], key=lambda r: -r["big"])[:10]:
            print("   K4 reading: %s" % json.dumps(r))
            ex.add(r["text"], **{k: str(v) for k, v in r.items() if k != "text"})
        for h in hidden["K4"][:12]:
            print("   K4 hidden fit: %s" % json.dumps(h))
        ex.tried += tested_known + tested_hidden
        summary = {"alphabets": len(alphabets), "tested_known": tested_known, "tested_hidden": tested_hidden,
                   "tested": tested_known + tested_hidden, "K4": k4,
                   "controls": {"n": len(ctl),
                                "fits": sorted(r["fits"] for r in ctl),
                                "fit_any_checks": sorted(r["fit_any_checks"] for r in ctl),
                                "one_off_10plus": sorted(r["one_off_10plus"] for r in ctl),
                                "one_off_8plus": sorted(r["one_off_8plus"] for r in ctl),
                                "best_big": [r["best_big"] for r in ctl if r["best_big"] is not None],
                                "hidden": sorted(r["hidden"] for r in ctl),
                                "hidden_cipher_driven": sorted(r["hidden_cipher_driven"] for r in ctl)},
                   "planted": "%d/%d" % (ok, len(plants)), "minutes": round((time.time() - t0) / 60, 1)}
        print("SUMMARY " + json.dumps(summary))


if __name__ == "__main__":
    main()
