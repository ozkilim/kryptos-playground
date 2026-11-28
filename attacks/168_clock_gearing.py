"""Idea 168: a 24-hour ring inside a 26-letter ring. The hand moves one hour per letter and the key
is the letter it has reached.

The clue: Sanborn said to "delve into that particular clock"; the Berlin World Clock has 24 facets and
an hour ring of 24 turning against them. Put a dial of n marks (24 hours, 12 hours, 60 minutes, ...)
inside the 26-letter alphabet ring. Each tick of the hand is 26/n of a letter, so if the hand moves m
ticks for every letter of the message the key is

    k_i = round, floor or ceil of (phase + i * 26*m/n)

a ramp whose step is not a whole number: a progressive key that hiccups at regular places. Two paper
discs do it. Whole-number progressive keys are dead; this fractional kind was not tested before.

What is run, always exact on the 24 clue letters:

  1. one hand, every n from 5 to 120 (which includes 12, 24, 60, 28, 30, 31, 97, 98), every speed
     m = 1..n-1, every phase in steps of 1/(2n) (which covers round, floor and ceil at every 1/n phase);
     two hands added (hour hand + a minute hand 12 or 60 times as fast, each with its own phase) for
     the same n;
     tableau = A-Z, KRYPTOS, and every dictionary keyword alphabet with its two transposition-mixed
     forms; Vigenere, Beaufort, variant; any added constant; any key word of period 1..8 on top.
     Done as a hash join: a key stream and an alphabet meet if they agree on the 24 clue letters.
  2. the same key streams with ONE HIDDEN alphabet (any order of the 26 letters), six layouts of
     idea 92 (hidden on both sides Vigenere / Beaufort, hidden on the plain or cipher side against A-Z
     or KRYPTOS), no key word: the clue letters give exact loop equations and the letters must land on
     different places.
  3. reverse gearing: the plain letter (number x in the alphabet) is read off as cell x*n/26 of an
     n-cell ring (floor, round or ceil), the ring is turned m cells per letter plus a start c0, and the
     cell is read back as a letter (floor, round or ceil). Every n 5..120, m 0..n-1, c0; on A-Z, KRYPTOS
     (these two with every 1/52 phase on the letter side) and the first 100 theme / mixed alphabets.

Anything that fits K4 is decrypted in full and scored. Controls: the identical run on 20 shuffled K4s.
Planted: n = 24, m = 5 with a 3-letter word on a dictionary tableau; n = 60 two hands on KRYPTOS
(Beaufort); n = 31 on a random hidden alphabet; reverse gearing n = 40 on KRYPTOS. All must be found.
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
from kryptos import idea168_clock as C  # noqa: E402
from kryptos.ciphers.substitution import AZ, KRYPTOS_ALPHABET  # noqa: E402
from kryptos.data import DATA_DIR  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import shuffled_control  # noqa: E402
from kryptos.round11 import dictionary_alphabets, english97  # noqa: E402
from kryptos.score import Quadgrams, word_coverage  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
PROCS = int(os.environ.get("IDEA168_PROCS", "6" if SMOKE else "32"))
NCTRL = int(os.environ.get("IDEA168_CONTROLS", "3" if SMOKE else "20"))
NMAX = 40 if SMOKE else 120
NS = sorted(set(range(5, NMAX + 1)) | set(C.NAMED))
TWO = (12, 24, 60) if SMOKE else tuple(NS)
NGEAR = 10 if SMOKE else 100
_BIG = None


def big(text):
    global _BIG
    if _BIG is None:
        _BIG = Quadgrams(DATA_DIR / "english" / "quadgrams_big.txt")
    return _BIG.score(text) / max(1, len(text) - 3)


def planted_texts(rng, alphabets):
    """[(name, plaintext, ciphertext, what)] built the idea's way; clue words at their places."""
    def text():
        t = list(english97(rng))
        for i, ch in CRIBS.items():
            t[i] = ch
        return "".join(t)
    out = []
    name, alph = alphabets[min(len(alphabets) - 1, 2500)]
    pt = text()
    out.append(("plant A", pt, C.known_encrypt(pt, alph, "V", ("1", 24, 5, 7), "SUN"),
                "n=24 m=5 phase 7/48, word SUN, Vigenere on %s" % name))
    pt = text()
    out.append(("plant B", pt, C.known_encrypt(pt, KRYPTOS_ALPHABET, "B", ("2", 60, 7, 13, 12, 41)),
                "n=60 two hands (m=7, ratio 12), Beaufort on KRYPTOS"))
    pt = text()
    x = list(AZ)
    rng.shuffle(x)
    out.append(("plant C", pt, C.hidden_encrypt(pt, "".join(x), ("1", 31, 4, 9)),
                "n=31 m=4 on a random hidden alphabet"))
    pt = text()
    out.append(("plant D", pt, C.gear_encrypt(pt, KRYPTOS_ALPHABET, 40, 0, 40, 7, 11),
                "reverse gearing n=40 m=7 c0=11 on KRYPTOS"))
    return out


def main():
    t0 = time.time()
    rng = random.Random(168)
    ctx = multiprocessing.get_context("fork")
    alphabets = dictionary_alphabets(mixed=True)
    plants = planted_texts(rng, alphabets)
    texts = ([("K4", K4)] + [("shuffled #%d" % (s + 1), shuffled_control(16800 + s)) for s in range(NCTRL)]
             + [(p[0], p[2]) for p in plants])
    ctof = dict(texts)
    truth = {p[0]: p[1] for p in plants}
    streams, nset = C.build_streams(NS, TWO)
    print("%d dictionary alphabets; %d clock settings -> %d different key streams on the clue letters (%.1f min)"
          % (len(alphabets), nset, len(streams), (time.time() - t0) / 60), flush=True)
    with Experiment("clock dial of n marks geared against the 26-letter ring (fractional-step progressive key)",
                    puzzle="k4", cribs_forced=True,
                    notes="n 5..%d + named, m 1..n-1, phases 1/2n; two hands n in %s; %d alphabets x V/B/variant x "
                          "word period 1..8; hidden alphabet 6 layouts; reverse gearing; K4 + %d shuffled"
                          % (NMAX, "same" if not SMOKE else list(TWO), len(alphabets), NCTRL)) as ex:
        found = {name: {"known": [], "hidden": [], "gear": []} for name, _ in texts}

        # 1. known alphabets
        C.G["sigs"] = C.build_sigs(streams)
        C.G["cts"] = [(name, [ct[i] for i in C.POS]) for name, ct in texts]
        print("signatures built (%.1f min)" % ((time.time() - t0) / 60), flush=True)
        chunks = [alphabets[i:i + 1000] for i in range(0, len(alphabets), 1000)]
        with ctx.Pool(PROCS) as pool:
            for hits in pool.imap_unordered(C.known_work, chunks):
                for cname, aname, alph, t, p, v in hits:
                    label = streams[v]
                    text = C.known_decrypt(ctof[cname], alph, t, p, label)
                    found[cname]["known"].append({"alphabet": aname, "type": t, "period": p, "label": label,
                                                  "text": text, "big": round(big(text), 3),
                                                  "words": round(word_coverage(text), 3)})
        C.G["sigs"] = None
        n_known = len(streams) * len(alphabets) * len(C.TYPES) * len(C.PERIODS)
        print("known alphabets done (%.1f min)" % ((time.time() - t0) / 60), flush=True)

        # 2. one hidden alphabet
        C.G["vecs"] = list(streams)
        jobs = [(name, ct, lay) for name, ct in texts for lay in C.LAYOUTS]
        with ctx.Pool(PROCS) as pool:
            for hits in pool.imap_unordered(C.hidden_work, jobs):
                for cname, lay, v, c, placed in hits:
                    label = streams[v]
                    text = C.hidden_read(lay, ctof[cname], label, c, placed)
                    found[cname]["hidden"].append({"layout": lay, "label": label, "placed": len(placed),
                                                   "read": 97 - text.count("?"), "text": text})
        n_hidden = len(streams) * len(C.LAYOUTS)
        print("hidden alphabet done (%.1f min)" % ((time.time() - t0) / 60), flush=True)

        # 3. reverse gearing
        jobs = []
        for name, ct in texts:
            cl = [ct[i] for i in C.POS]
            for aname, alph in alphabets[:NGEAR]:
                jobs.append((name, cl, aname, alph, False, NS))
            for aname, alph in (("(A-Z)", AZ), ("KRYPTOS", KRYPTOS_ALPHABET)):
                for n in NS:
                    jobs.append((name, cl, aname + " all phases", alph, True, [n]))
        n_gear = 0
        with ctx.Pool(PROCS) as pool:
            for hits, tested in pool.imap_unordered(C.gear_work, jobs, chunksize=4):
                n_gear += tested
                for cname, aname, alph, n, a, b, m, c0 in hits:
                    cands = C.gear_read(ctof[cname], alph, n, a, b, m, c0)
                    found[cname]["gear"].append({"alphabet": aname, "n": n, "a": a, "b": b, "m": m, "c0": c0,
                                                 "cands": cands, "text": C.gear_text(cands)})
        n_gear //= len(texts)
        print("reverse gearing done (%.1f min)" % ((time.time() - t0) / 60), flush=True)

        # planted answers
        ok = 0
        for name, pt, _, what in plants:
            f = found[name]
            if name in ("plant A", "plant B"):
                good = any(h["text"] == pt for h in f["known"])
            elif name == "plant C":
                good = any(h["layout"] == "V" and h["read"] >= 50 and
                           all(a in ("?", b) for a, b in zip(h["text"], pt)) for h in f["hidden"])
            else:
                good = any(all(b in c for c, b in zip(h["cands"], pt)) for h in f["gear"])
            ok += good
            print("   %s (%s): %s; fits known %d hidden %d gear %d"
                  % (name, what, "FOUND and read back" if good else "MISSED",
                     len(f["known"]), len(f["hidden"]), len(f["gear"])))
        print("planted: %d/%d" % (ok, len(plants)))
        assert ok == len(plants), "a planted answer was missed"

        # K4 and controls
        def row(name):
            f = found[name]
            return {"known": len(f["known"]), "hidden": len(f["hidden"]), "gear": len(f["gear"]),
                    "best_big": max([h["big"] for h in f["known"]], default=None),
                    "hidden_by_layout": dict(Counter(h["layout"] for h in f["hidden"])),
                    "hidden_most_read": max([h["read"] for h in f["hidden"]], default=None)}
        k4 = row("K4")
        ctl = [row(name) for name, _ in texts if name.startswith("shuffled")]
        for kind in ("known", "hidden", "gear"):
            for h in found["K4"][kind]:
                print("   K4 fit (%s): %s" % (kind, json.dumps({k: v for k, v in h.items() if k != "cands"})))
                if "?" not in h["text"]:
                    ex.add(h["text"], kind=kind, **{k: str(v) for k, v in h.items() if k not in ("text", "cands")})
        for name, _ in texts:
            if name.startswith("shuffled"):
                for h in found[name]["hidden"][:3]:
                    print("   %s hidden fit: %s %s read %d: %s" % (name, h["layout"], h["label"], h["read"], h["text"]))
        tested = n_known + n_hidden + n_gear
        ex.tried += tested
        summary = {"alphabets": len(alphabets), "clock_settings": nset, "distinct_streams": len(streams),
                   "tested_known": n_known, "tested_hidden": n_hidden, "tested_gear": n_gear, "tested": tested,
                   "K4": k4,
                   "controls": {"n": len(ctl),
                                "known_fits": sorted(r["known"] for r in ctl),
                                "hidden_fits": sorted(r["hidden"] for r in ctl),
                                "gear_fits": sorted(r["gear"] for r in ctl),
                                "hidden_by_layout": dict(sum((Counter(r["hidden_by_layout"]) for r in ctl), Counter())),
                                "hidden_most_read": max([r["hidden_most_read"] or 0 for r in ctl], default=0)},
                   "planted": "%d/%d" % (ok, len(plants)), "minutes": round((time.time() - t0) / 60, 1)}
        print("SUMMARY " + json.dumps(summary))


if __name__ == "__main__":
    main()
