"""Idea 171: the message is keyed by its own translation.

Write the German (or Russian, French, ...) version of the message under the English and use it as the key:
nothing to remember, flat output. If so, the key letters under EASTNORTHEAST must hold the translated
compass words (OSTNORDOST, NORDOST, SEVEROVOSTOK, ESTNORDEST, ...) and the key letters under BERLINCLOCK the
translated clock words (BERLINER, WELTZEITUHR, BERLINSKIECHASY, HORLOGE, ...), a few places to either side,
because a translation drifts against the English. That can be decided without a German language model.

Part A, known tableaux. For A-Z, KRYPTOS and every dictionary keyword alphabet (plus its two
transposition-mixed forms), in five layouts, as Vigenere / Beaufort / variant, with the key letter read on
the keyword alphabet, on A-Z or on KRYPTOS: compute the 13 + 11 forced key letters and find the longest
piece of a translated phrase inside each block (any shift: a phrase may hang over a block edge). A hit is
5+ letters in BOTH blocks in the same language, or 8+ in one block. 7 languages.

Part B, one hidden alphabet. Lay a translated phrase under each clue at every shift (5+ letters inside
each block) and ask whether ONE hidden alphabet with 26 distinct places satisfies all the equations:
  a  numeric key (key letter valued on A-Z or KRYPTOS, any added constant): C-P=k, P-C=k, C+P=k
  b  true Quagmire III (key letter found on the hidden alphabet): X[C]=X[P]+X[K], X[P]-X[K], X[K]-X[P]
A pair of placements is REJECTED when no such alphabet exists (exact search; attack 93's linear algebra
when the search runs out). With at most 24 equations for 26 places this part can only reject, never read.

Controls: 20 shuffled K4s through the identical procedure. Planted: English 97-letter texts keyed by a
German rendering (OSTNORDOST / BERLINERUHR under the clues, drifted) on two keyword tableaux and on two
hidden alphabets; the fragment test must flag them.

  python attacks/171_translation_key.py
"""
import json
import multiprocessing as mp
import os
import random
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kryptos import K4, CRIBS  # noqa: E402
from kryptos import idea171_translation as T  # noqa: E402
from kryptos.ciphers import AZ  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import shuffled_control  # noqa: E402
from kryptos.round11 import dictionary_alphabets, english97  # noqa: E402

SMOKE = os.environ.get("KRYPTOS_SMOKE")
PROCS = int(os.environ.get("IDEA171_PROCS", "6" if SMOKE else "30"))
NCTRL = int(os.environ.get("IDEA171_CONTROLS", "3" if SMOKE else "20"))
HIDDEN_LANGS = ("german",) if SMOKE else ("german", "russian", "french")
HIDDEN_MODELS = (0, 6) if SMOKE else tuple(range(len(T.MODELS)))
COV = 16                # coverage (key letters laid) from which a surviving pair is counted as "wide"


def plain(rng):
    t = list(english97(rng))
    for i, ch in CRIBS.items():
        t[i] = ch
    return "".join(t)


def summarise(o):
    """One text of part A -> numbers."""
    streams, hist, hits = o
    both = [h for h in hits if h[2] >= T.MINLEN and h[3] >= T.MINLEN]
    long_ = [h for h in hits if max(h[2], h[3]) >= T.LONG]
    return {"streams": streams, "single5": sum(hist.values()),
            "single_max": max(hist) if hist else 0, "both": len(both), "long": len(long_),
            "best_total": max((h[0] for h in both), default=0)}


def main():
    t0 = time.time()
    rng = random.Random(171)
    alphabets = dictionary_alphabets(mixed=True)
    texts = [("K4", K4)] + [("shuffle%d" % s, shuffled_control(s)) for s in range(NCTRL)]

    # planted, part A: two keyword tableaux
    planted_a = []
    for lay, form, kal in (("M/M", "vig", None), ("AZ/M", "beau", AZ)):
        name, m = alphabets[rng.randrange(2, len(alphabets))]
        pt = plain(rng)
        key, d1, d2 = T.german_key(rng)
        planted_a.append({"alphabet": name, "m": m, "layout": lay, "form": form, "drift": (d1, d2), "key": key,
                          "ct": T.encrypt_known(pt, key, m, lay, form, kal)})
    # planted, part B: two hidden alphabets
    planted_b = []
    for mi in (6, 0):
        al = list(AZ)
        rng.shuffle(al)
        pt = plain(rng)
        key, d1, d2 = T.german_key(rng)
        planted_b.append({"model": mi, "alphabet": "".join(al), "pt": pt, "key": key, "drift": (d1, d2),
                          "ct": T.encrypt_hidden(pt, key, "".join(al), T.MODELS[mi], e=rng.randrange(26))})

    ctx = mp.get_context("fork")
    with Experiment("message keyed by its own translation (German/Russian/French/... fragments under the clues)",
                    puzzle="k4", cribs_forced=True,
                    notes="%d alphabets x 5 layouts x V/B/variant x 3 key readings, 7 languages; hidden alphabet: "
                          "%s x %d models; K4 + %d shuffled" % (len(alphabets), ",".join(HIDDEN_LANGS),
                                                                len(HIDDEN_MODELS), NCTRL)) as ex:
        # ---------------- part A
        all_texts = texts + [("plantedA%d" % i, p["ct"]) for i, p in enumerate(planted_a)]
        cts = [[ct[i] for i in T.POS] for _, ct in all_texts]
        acc = [[0, {}, []] for _ in cts]
        chunks = [alphabets[i:i + 400] for i in range(0, len(alphabets), 400)]
        with ctx.Pool(PROCS, initializer=T.known_init, initargs=(cts,)) as pool:
            for n, out in enumerate(pool.imap_unordered(T.known_work, chunks)):
                for a, o in zip(acc, out):
                    a[0] += o[0]
                    for k, v in o[1].items():
                        a[1][k] = a[1].get(k, 0) + v
                    a[2].extend(o[2])
                if n % 200 == 0:
                    print("  part A chunk %d/%d (%.1f min)" % (n, len(chunks), (time.time() - t0) / 60), flush=True)
        part_a = {name: summarise(a) for (name, _), a in zip(all_texts, acc)}
        ex.count(sum(a[0] for a in acc[:len(texts)]))
        print("\nPART A (known tableaux): %d alphabets, %d key streams per text" % (len(alphabets), acc[0][0]))
        print("  text        one block 5+   longest   5+5 hits   8+ hits   best 5+5 total")
        for name, _ in all_texts:
            s = part_a[name]
            print("  %-10s %12d %9d %10d %9d %12d" % (name, s["single5"], s["single_max"], s["both"], s["long"],
                                                     s["best_total"]))
        k4_hits = sorted(acc[0][2], reverse=True)[:15]
        for h in k4_hits:
            print("   K4 hit: %s %d+%d %s/%s  alphabet %s %s %s %s  key %s|%s"
                  % (h[1], h[2], h[3], h[4], h[5], h[6], h[8], h[9], h[10], h[11][:13], h[11][13:]))
        ok_a = []
        for i, p in enumerate(planted_a):
            hits = [h for h in acc[len(texts) + i][2] if h[7] == p["m"] and h[1] == "german"
                    and h[2] >= T.MINLEN and h[3] >= T.MINLEN]
            best = max(hits, default=None)
            rank = sorted((h[0] for h in acc[len(texts) + i][2]), reverse=True)
            ok_a.append(bool(best) and best[0] == rank[0])
            print("  planted A%d (%s, %s %s, drift %s): %s" % (i, p["alphabet"], p["layout"], p["form"], p["drift"],
                  ("flagged, %d+%d %s/%s, the best hit of %d" % (best[2], best[3], best[4], best[5], len(rank)))
                  if best else "MISSED"), flush=True)

        # ---------------- part B
        htexts = [(name, ct, dict(CRIBS)) for name, ct in texts]
        htexts += [("plantedB%d" % i, p["ct"], p["pt"]) for i, p in enumerate(planted_b)]
        tasks = [(ti, lang, mi) for ti in range(len(texts)) for lang in HIDDEN_LANGS for mi in HIDDEN_MODELS]
        tasks += [(len(texts) + i, "german", p["model"]) for i, p in enumerate(planted_b)]
        part_b = {name: {"pairs": 0, "sat": 0, "undecided": 0, "wide": 0, "max_cov": 0, "best": []}
                  for name, _, _ in htexts}
        by_model = {}
        with ctx.Pool(PROCS, initializer=T.hidden_init, initargs=(htexts,)) as pool:
            for n, (ti, lang, mi, pairs, surv, und, best) in enumerate(pool.imap_unordered(T.hidden_task, tasks)):
                d = part_b[htexts[ti][0]]
                d["pairs"] += pairs
                d["sat"] += sum(surv.values())
                d["undecided"] += sum(und.values())
                wide = sum(v for k, v in list(surv.items()) + list(und.items()) if k >= COV)
                d["wide"] += wide
                d["max_cov"] = max([d["max_cov"]] + list(surv) + list(und))
                d["best"] = sorted(d["best"] + [(c, lang, T.MODELS[mi][0], a, b) for c, a, b in best],
                                   reverse=True)[:8]
                by_model.setdefault((lang, mi), {})[htexts[ti][0]] = wide
                if n % 50 == 0:
                    print("  part B task %d/%d (%.1f min)" % (n, len(tasks), (time.time() - t0) / 60), flush=True)
        ex.count(sum(part_b[name]["pairs"] for name, _ in texts))
        print("\nPART B (one hidden alphabet): pairs of placements not rejected")
        print("  text        pairs      fit   undecided   not rejected at %d+ letters   widest" % COV)
        for name, _, _ in htexts:
            d = part_b[name]
            print("  %-10s %8d %8d %9d %12d %20d" % (name, d["pairs"], d["sat"], d["undecided"], d["wide"],
                                                    d["max_cov"]))
        for b in part_b["K4"]["best"]:
            print("   K4 widest fit: %s" % (b,))
        print("  per language and model, not rejected at %d+ letters: K4 / control mean / control max" % COV)
        outside = 0
        for (lang, mi), d in sorted(by_model.items()):
            c = [d.get(name, 0) for name, _ in texts[1:]]
            if not c:
                continue
            k = d.get("K4", 0)
            outside += k > max(c)
            print("   %-8s %-18s %6d / %8.1f / %6d%s" % (lang, T.MODELS[mi][0], k, sum(c) / len(c), max(c),
                                                        "   <- above every control" if k > max(c) else ""))
        ok_b = []
        for i, p in enumerate(planted_b):
            model = T.MODELS[p["model"]]
            d1, d2 = p["drift"]
            cover = [j for j in T.B1 if 21 + d1 <= j < 31 + d1] + [j for j in T.B2 if 63 + d2 <= j < 74 + d2]
            eqs = [T.equation(model, p["pt"][j], p["ct"][j], p["key"][j]) for j in cover]
            st = T.decide(eqs, model[1] == "a" and model[2] != "beau")
            ok_b.append(st != "unsat")
            d = part_b["plantedB%d" % i]
            print("  planted B%d (%s, drift %s): true placement %s (%d letters); %d of %d pairs not rejected"
                  % (i, model[0], p["drift"], "kept (%s)" % st if st != "unsat" else "REJECTED", len(cover),
                     d["sat"] + d["undecided"], d["pairs"]), flush=True)

        ctrl = [part_a[name] for name, _ in texts[1:]]
        cb = [part_b[name] for name, _ in texts[1:]]
        summary = {
            "alphabets": len(alphabets), "streams_per_text": acc[0][0], "partA_K4": part_a["K4"],
            "partA_controls": {k: [c[k] for c in ctrl] for k in ("single5", "single_max", "both", "long",
                                                                  "best_total")},
            "partB_K4": {k: v for k, v in part_b["K4"].items() if k != "best"},
            "partB_controls": {k: [c[k] for c in cb] for k in ("sat", "undecided", "wide", "max_cov")},
            "partB_models_K4_above_all_controls": outside, "partB_models": len(by_model),
            "planted_A": ok_a, "planted_B": ok_b, "minutes": round((time.time() - t0) / 60, 1),
        }
        print("SUMMARY " + json.dumps(summary))
        if not (all(ok_a) and all(ok_b)):
            print("PLANTED TEST FAILED")
            sys.exit(1)


if __name__ == "__main__":
    main()
