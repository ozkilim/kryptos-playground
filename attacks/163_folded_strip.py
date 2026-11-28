#!/usr/bin/env python3
"""Idea 163: fold the strip in half: letters that face each other share one key letter.

In plain words. Write the 97 letters on a paper strip and fold it in the middle. Letter 24 now lies on
letter 74, 25 on 73, ... 34 on 64: the last eleven letters of EASTNORTHEAST lie exactly on BERLINCLOCK
(34 + 64 = 98 = 97 + 1). Two things a person could do with the folded strip:

  Form A (pierced fold)  one key letter is used for both letters of a facing pair; the key is otherwise
                         free (it never repeats in the usual sense). Both layers may use the same form
                         (VV, BB) or opposite forms (VB, BV: Vigenere on one layer, Beaufort on the other;
                         VN: Vigenere and variant Beaufort).
  Form B                 the key letter IS the facing letter: the facing plain letter (P) or the facing
                         cipher letter (C); for both layers at once ('both', what the idea states: 22
                         equations with no unknown at s = 98; note that this cannot be deciphered by the
                         receiver) or one layer only keyed by the other ('lo', 'hi').

Folds: every single fold (facing places add to s, all s; the idea asks for 86-110) and accordion folds
with panels of 14-49 letters at every phase (form A: key equal where j = +-i mod 2w; form B: the key is
the mirror letter in the next or the previous crease).

Tests (kryptos/idea163_fold.py has the geometry):
  Test 1 (known tableau, exact, no key needed): the key letters the clue letters force must be equal on
         facing clue places (A) or equal to the facing letter (B). A-Z, KRYPTOS and every dictionary
         keyword alphabet (plain and transposition-mixed) in five layouts. A 'check' is one forced equality.
         A-Z / KRYPTOS / theme alphabets are counted at every number of checks, the dictionary at 6+.
  Test 2 (ONE hidden alphabet for plain, cipher and key): the equalities are linear in the letters' places;
         every fold with 8+ checks is decided exactly by idea 143's solver (impossible, or possible with a
         witness alphabet of 26 distinct places that is re-checked through the cipher).
  Read-out: form B with the cipher letter as key decrypts with no key at all; form A fixes only the letters
         that share a class with a clue letter. Both are printed for every pass and scored on the big model.

Controls: the identical run on shuffled K4s (50 on A-Z / KRYPTOS / theme alphabets, 20 on the dictionary
and for the hidden alphabet). Planted answers (English with the clue words in place; the script fails
unless all are found): (1) palindromic 49-letter key on a dictionary tableau, s = 98; (2) accordion,
opposite forms on the two layers, KRYPTOS tableau; (3) the text keyed by its own facing half (plain
letter, both layers, Beaufort) on a dictionary tableau; (4) lower layer keyed by the upper cipher letters,
read back; (5) palindromic key on a random hidden alphabet; (6) facing cipher letter on a random hidden
alphabet with a constant.

  python attacks/163_folded_strip.py              (--prefilter for the clue card)
"""
import json
import random
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from kryptos import CRIBS, K4  # noqa: E402
from kryptos import idea163_fold as F  # noqa: E402
from kryptos import idea143_chains as H  # noqa: E402
from kryptos import wordkeys  # noqa: E402
from kryptos.ciphers.substitution import AZ, KRYPTOS_ALPHABET as KR  # noqa: E402
from kryptos.data import DATA_DIR  # noqa: E402
from kryptos.harness import Experiment  # noqa: E402
from kryptos.round9 import keyword_alphabet, shuffled_control  # noqa: E402
from kryptos.round11 import SMOKE, dictionary_alphabets, english97, pmap  # noqa: E402
from kryptos.score import Quadgrams, word_coverage  # noqa: E402

NCTRL = 6 if SMOKE else 50          # shuffled K4s on A-Z / KRYPTOS / theme alphabets
NDICT = 3 if SMOKE else 20          # of these, how many also run on the whole dictionary and the hidden test
PROCS = 4 if SMOKE else 28
MINCHK = 6                          # dictionary alphabets: passes kept from this many checks
MINHID = 8                          # hidden alphabet: folds with at least this many checks
XT = (("P", 0), ("P", 1), ("C", 0), ("C", 1))     # form B key: (kind, 0 = plain-side / 1 = cipher-side alphabet)

SET_A, SET_B = [], []               # deduplicated constraint sets with the folds behind them
IA_ALL, IA_HI, IB_ALL, IB_HI = {}, {}, {}, {}
FIRST_ALL, FIRST_HI = [], []
TEXTS = []                          # (label, ciphertext)
DICT_T = set()
NTHEME = 0
_BIG = None


def big():
    global _BIG
    if _BIG is None:
        _BIG = Quadgrams(DATA_DIR / "english" / "quadgrams_big.txt")
    return _BIG


def message(rng):
    pt = list(english97(rng))
    for i, ch in CRIBS.items():
        pt[i] = ch
    return "".join(pt)


def prefilter_encrypt(pt, rng):
    """Form A at s = 98: a random palindromic key on the KRYPTOS tableau."""
    st = ("fold", 96)
    return F.a_encrypt(pt, st, "VV", KR, KR, F.random_classkey(st, rng))


def best_accordion(mode, w):
    return max((("acc", w, c) for c in range(2 * w)), key=lambda st: F.groups_mask(F.a_groups(st, mode))[2])


def planted(rng):
    """[(label, ciphertext, plaintext, spec)]"""
    out = []
    st = ("fold", 96)
    m = keyword_alphabet("PALIMPSEST")
    pt = message(rng)
    out.append(("planted 1: palindromic key, s=98, PALIMPSEST", F.a_encrypt(pt, st, "VV", m, m, F.random_classkey(st, rng)),
                pt, {"t": "A", "st": st, "mode": "VV", "alpha": "PALIMPSEST", "lay": "M/M"}))
    st2 = best_accordion("VB", 21)
    pt = message(rng)
    out.append(("planted 2: accordion %d/%d, Vigenere over Beaufort, KRYPTOS" % st2[1:],
                F.a_encrypt(pt, st2, "VB", KR, KR, F.random_classkey(st2, rng)),
                pt, {"t": "A", "st": st2, "mode": "VB", "alpha": "(A-Z)", "lay": "KR/KR"}))
    m = keyword_alphabet("BERLIN")
    pt = message(rng)
    out.append(("planted 3: own facing half as key, s=98, Beaufort, BERLIN",
                F.b_encrypt_plain(pt, st, "both", "beau", m, m, AZ, rng),
                pt, {"t": "B", "st": st, "way": "both", "form": "beau", "kind": "P", "side": 0, "alpha": "BERLIN",
                     "lay": "M/AZ"}))
    m = keyword_alphabet("SHADOW")
    st4 = ("fold", 97)
    pt = message(rng)
    out.append(("planted 4: lower layer keyed by upper cipher, s=99, SHADOW",
                F.b_encrypt_cipher(pt, st4, "lo", "vig", m, m, m, rng),
                pt, {"t": "B", "st": st4, "way": "lo", "form": "vig", "kind": "C", "side": 0, "alpha": "SHADOW",
                     "lay": "M/M"}))
    return out


def planted_hidden(rng):
    out = []
    st = ("fold", 96)
    al = "".join(rng.sample(AZ, 26))
    pt = message(rng)
    out.append(("planted 5: palindromic key, hidden alphabet", F.a_encrypt(pt, st, "VV", al, al, F.random_classkey(st, rng)),
                pt, ("A", st, "VV")))
    al = "".join(rng.sample(AZ, 26))
    pt = message(rng)
    out.append(("planted 6: facing cipher letter, hidden alphabet + constant",
                F.b_encrypt_cipher(pt, st, "hi", "vig", al, al, al[5:] + al[:5], rng), pt, ("B", st, "hi", "vig", "C")))
    return out


# ------------------------------------------------------------------ the folds and their indexes
def build(sts):
    a, b = {}, {}
    for st in sts:
        for mode in F.MODES:
            g = tuple(F.a_groups(st, mode))
            if g:
                a.setdefault(g, []).append((st, mode))
        for way in F.ways(st):
            for form in F.FORMS:
                for kind in ("P", "C"):
                    c = tuple(F.b_constraints(st, way, form, kind))
                    if c:
                        b.setdefault((kind, c), []).append((st, way, form))
    for g, names in sorted(a.items()):
        mask, low, n = F.groups_mask(g)
        sid = len(SET_A)
        SET_A.append((g, n, names))
        IA_ALL.setdefault(low, []).append((mask, n, sid))
        if n >= MINCHK:
            IA_HI.setdefault(low, []).append((mask, n, sid))
    fa, fh = set(), set()
    for (kind, c), names in sorted(b.items()):
        sid = len(SET_B)
        SET_B.append((kind, c, names))
        for xt, (kd, side) in enumerate(XT):
            if kd != kind:
                continue
            key = (xt * 72 + c[0][0]) * 97 + c[0][1]
            IB_ALL.setdefault(key, []).append((c, len(c), sid))
            fa.add((xt, c[0][0]))
            if len(c) >= MINCHK:
                IB_HI.setdefault(key, []).append((c, len(c), sid))
                fh.add((xt, c[0][0]))
    FIRST_ALL.extend(sorted(fa))
    FIRST_HI.extend(sorted(fh))


def scan_init():
    pass


def scan_work(chunk):
    """chunk: [(alphabet index, name, alphabet)] -> (passes, histogram, units)."""
    passes, hist, units = [], Counter(), 0
    clue = F.POS
    for aidx, _, m in chunk:
        theme = aidx < NTHEME
        ia_idx, ib_idx, first = (IA_ALL, IB_ALL, FIRST_ALL) if theme else (IA_HI, IB_HI, FIRST_HI)
        for lay, A, B in F.layouts(m):
            ia = {c: i for i, c in enumerate(A)}
            ib = {c: i for i, c in enumerate(B)}
            same = A == B
            pa = [ia[c] for c in F.PL]
            for t, (_, ct) in enumerate(TEXTS):
                if not theme and t not in DICT_T:
                    continue
                units += 1
                kv = [(ib[ct[i]] - x) % 26 for i, x in zip(clue, pa)]
                K = kv + [(ib[ct[i]] + x) % 26 for i, x in zip(clue, pa)] + [(-v) % 26 for v in kv]
                # ---- form A
                d = {}
                for i, v in enumerate(K):
                    d.setdefault(v, []).append(i)
                bits, E = [], 0
                for g in d.values():
                    n = len(g)
                    if n > 1:
                        for x in range(n - 1):
                            gx = g[x] * 72
                            for y in range(x + 1, n):
                                bits.append(gx + g[y])
                for bit in bits:
                    E |= 1 << bit
                nE = ~E
                for bit in bits:
                    lst = ia_idx.get(bit)
                    if lst:
                        for mask, n, sid in lst:
                            if not mask & nE:
                                if theme:
                                    hist[(t, "A", n)] += 1
                                if n >= MINCHK:
                                    passes.append((t, aidx, lay, "A", sid, n, 0))
                # ---- form B
                X, BV = [None] * 4, [None] * 4
                for xt, (kind, side) in enumerate(XT):
                    if side and same:
                        continue
                    ix = ib if side else ia
                    if kind == "C":
                        x = [ix[c] for c in ct]
                        pos = range(97)
                    else:
                        x = [-1] * 97
                        for i, c in CRIBS.items():
                            x[i] = ix[c]
                        pos = clue
                    bv = [[] for _ in range(26)]
                    for j in pos:
                        bv[x[j]].append(j)
                    X[xt], BV[xt] = x, bv
                for xt, ka in first:
                    bv = BV[xt]
                    if bv is None:
                        continue
                    base = (xt * 72 + ka) * 97
                    for j in bv[K[ka]]:
                        lst = ib_idx.get(base + j)
                        if lst:
                            x = X[xt]
                            for cons, n, sid in lst:
                                for k, j2 in cons:
                                    if K[k] != x[j2]:
                                        break
                                else:
                                    if theme:
                                        hist[(t, "B", n)] += 1
                                    if n >= MINCHK:
                                        passes.append((t, aidx, lay, "B", sid, n, xt))
    return passes, hist, units


# ------------------------------------------------------------------ hidden alphabet
def hidden_items(sts):
    """Deduplicated folds with MINHID+ checks: [('A', st, mode) | ('B', st, way, form, kind)]."""
    out, seen = [], set()
    for st in sts:
        for mode in F.MODES:
            g = tuple(F.a_groups(st, mode))
            if F.groups_mask(g)[2] >= MINHID and ("A", g) not in seen:
                seen.add(("A", g))
                out.append(("A", st, mode))
        for way in F.ways(st):
            for form in F.FORMS:
                for kind in ("P", "C"):
                    c = tuple(F.b_constraints(st, way, form, kind))
                    if len(c) >= MINHID and (kind, c) not in seen:
                        seen.add((kind, c))
                        out.append(("B", st, way, form, kind))
    return out


def hidden_one(ct, it):
    if it[0] == "A":
        rows = F.hidden_rows_a(ct, it[1], it[2])
    else:
        rows = F.hidden_rows_b(ct, it[1], it[2], it[3], it[4])
    status, detail = H.decide(rows, tries=6, try_nodes=20000, proof_nodes=300000)
    if status == "ok":
        if it[0] == "A":
            assert F.hidden_a_ok(ct, it[1], it[2], detail), it
        else:
            assert F.hidden_shift_ok(ct, it[1], it[2], it[3], it[4], detail), it
    return status, (detail if status == "ok" else "")


def hid_init(items):
    global _HID
    _HID = items


def hid_work(chunk):
    return [(t, n, hidden_one(TEXTS_H[t][1], _HID[n])) for t, n in chunk]


TEXTS_H = []


def letters_only(s):
    return s.replace(".", "")


def describe(names, limit=3):
    out = []
    for nm in names[:limit]:
        out.append("%s [%s]" % (F.name(nm[0]), " ".join(str(x) for x in nm[1:])))
    return "; ".join(out) + (" (+%d more)" % (len(names) - limit) if len(names) > limit else "")


def idea_range(names):
    """Is one of the folds behind a pass a single fold with s = 86..110?"""
    return any(nm[0][0] == "fold" and 84 <= nm[0][1] <= 108 for nm in names)


def main():
    global NTHEME
    t0 = time.time()
    rng = random.Random(163)
    plants = planted(rng)
    hplants = planted_hidden(rng)
    TEXTS.append(("K4", K4))
    TEXTS.extend(("shuffled #%d" % (s + 1), shuffled_control(16300 + s)) for s in range(NCTRL))
    npl0 = len(TEXTS)
    TEXTS.extend((p[0], p[1]) for p in plants)
    DICT_T.update(range(1 + NDICT))
    DICT_T.update(range(npl0, len(TEXTS)))
    sts = F.settings(bool(SMOKE))
    build(sts)
    nA = Counter(n for _, n, _ in SET_A)
    nB = Counter(len(c) for _, c, _ in SET_B)
    print("folds: %d (single %d, accordion %d); form A distinct constraint sets %d, form B %d" %
          (len(sts), sum(s[0] == "fold" for s in sts), sum(s[0] == "acc" for s in sts), len(SET_A), len(SET_B)))
    print("form A sets by checks:", json.dumps(dict(sorted(nA.items()))))
    print("form B sets by checks:", json.dumps(dict(sorted(nB.items()))))
    for s in (96, 97):
        print("   s=%d: form A checks %d, form B (plain, both) %d, (cipher, both) %d" % (
            s + 2, F.groups_mask(F.a_groups(("fold", s), "VV"))[2],
            len(F.b_constraints(("fold", s), "both", "vig", "P")), len(F.b_constraints(("fold", s), "both", "vig", "C"))))

    with Experiment("folded strip: facing letters share a key letter (form A), or the facing plain / cipher letter is "
                    "the key (form B); single folds at every s, accordions of 14-49; known tableaux and one hidden "
                    "alphabet", puzzle="k4", cribs_forced=True,
                    notes="K4 + %d shuffled (%d on the dictionary) + %d planted" % (NCTRL, NDICT, len(plants) + 2)) as ex:
        # ---------------- test 1: known tableaux
        alphabets = dictionary_alphabets(mixed=True)
        theme = set(wordkeys.theme_words()) | {"(A-Z)", "KRYPTOS"}
        alphabets = [a for a in alphabets if a[0] in theme] + [a for a in alphabets if a[0] not in theme]
        NTHEME = sum(a[0] in theme for a in alphabets)
        items = [(i, n, m) for i, (n, m) in enumerate(alphabets)]
        print("%d alphabets, the first %d (A-Z, KRYPTOS, theme words) at every number of checks" % (len(alphabets), NTHEME))
        passes, hist, units = [], Counter(), 0
        for p, h, u in pmap(scan_work, items[NTHEME:] + items[:NTHEME], scan_init, (), chunk=400, procs=PROCS):
            passes += p
            hist.update(h)
            units += u
        tabs = sum(len(F.layouts(m)) for _, m in alphabets)
        per_tab = len(SET_A) + sum((2 if True else 1) for _ in SET_B)
        ex.count(units * per_tab)
        print("scan done: %d tableaux, %d (tableau, text) units, about %d fold tests per unit (%.1f min)" %
              (tabs, units, per_tab, (time.time() - t0) / 60))

        labels = [t[0] for t in TEXTS]
        ctd = dict(TEXTS)
        dict_ctrl = [labels[i] for i in range(1, 1 + NDICT)]
        all_ctrl = [labels[i] for i in range(1, 1 + NCTRL)]
        by = {l: [p for p in passes if p[0] == i] for i, l in enumerate(labels)}

        def cnt(label, form, lo, only_idea=False):
            n = 0
            for p in by[label]:
                if p[3] == form and p[5] >= lo:
                    names = SET_A[p[4]][2] if form == "A" else SET_B[p[4]][2]
                    if not only_idea or idea_range(names):
                        n += 1
            return n
        test1 = {}
        for form in "AB":
            row = {}
            for lo in (MINCHK, 7, 8, 10):
                c = sorted(cnt(l, form, lo) for l in dict_ctrl)
                row["%d+ checks" % lo] = {"K4": cnt("K4", form, lo), "controls_min_median_max": [c[0], c[len(c) // 2], c[-1]],
                                          "controls_mean": round(sum(c) / len(c), 2),
                                          "controls_at_or_above_K4": sum(x >= cnt("K4", form, lo) for x in c)}
            c = sorted(cnt(l, form, MINCHK, True) for l in dict_ctrl)
            row["single folds s=86..110, %d+ checks" % MINCHK] = {"K4": cnt("K4", form, MINCHK, True),
                                                                 "controls_min_median_max": [c[0], c[len(c) // 2], c[-1]]}
            row["K4_most_checks"] = max([p[5] for p in by["K4"] if p[3] == form] or [0])
            row["controls_most_checks"] = max([p[5] for l in dict_ctrl for p in by[l] if p[3] == form] or [0])
            th = {}
            for n in range(1, 25):
                k = hist.get((0, form, n), 0)
                cs = [hist.get((i, form, n), 0) for i in range(1, 1 + NCTRL)]
                if k or any(cs):
                    th[n] = {"K4": k, "controls_mean": round(sum(cs) / len(cs), 2), "controls_max": max(cs),
                             "controls_at_or_above_K4": sum(x >= k for x in cs)}
            row["theme_alphabets_by_checks"] = th
            test1[form] = row
            print("TEST 1 form %s: %s" % (form, json.dumps(row)))

        # ---------------- read-outs of every pass
        reads = {l: [] for l in labels}
        for label in ["K4"] + dict_ctrl + [p[0] for p in plants]:
            ct = ctd[label]
            for t, aidx, lay, form, sid, n, xt in by[label]:
                nm, m = alphabets[aidx]
                A, B = next((a, b) for l, a, b in F.layouts(m) if l == lay)
                if form == "A":
                    for st, mode in SET_A[sid][2]:
                        txt = F.a_forced(ct, st, mode, A, B)
                        reads[label].append((n, 97 - txt.count("."), txt, "A %s %s %s [%s]" % (nm, lay, F.name(st), mode), None))
                else:
                    kind, cons, names = SET_B[sid]
                    side = XT[xt][1]
                    for st, way, fm in names:
                        how = "B %s %s key=%s letter in %s alphabet, %s [%s %s]" % (
                            nm, lay, "plain" if kind == "P" else "cipher", "cipher-side" if side else "plain-side",
                            F.name(st), way, fm)
                        if kind == "C":
                            txt = F.b_decrypt(ct, st, way, fm, B if side else A, A, B)
                            lo = letters_only(txt)
                            sc = round(big().score(lo), 3) if len(lo) >= 20 else None
                            reads[label].append((n, len(lo), txt, how, sc))
                            if label == "K4" and len(lo) >= 20:
                                ex.add(lo, how=how)
                        else:
                            reads[label].append((n, 0, "", how, None))
        k4r = sorted(reads["K4"], key=lambda r: (-r[0], -r[1]))
        print("K4 passes with %d+ checks: %d read-outs" % (MINCHK, len(k4r)))
        for r in k4r[:25]:
            print("   checks=%d letters=%d %s  %s  big=%s cover=%s" % (
                r[0], r[1], r[2], r[3], r[4], round(word_coverage(letters_only(r[2])), 2) if r[1] >= 20 else None))
        scored = {l: sorted([r[4] for r in reads[l] if r[4] is not None], reverse=True) for l in ["K4"] + dict_ctrl}
        print("READ-OUT (form B cipher key, full decryptions): K4 %d, best %s; controls best %s" % (
            len(scored["K4"]), scored["K4"][:1], sorted([scored[l][0] for l in dict_ctrl if scored[l]], reverse=True)[:8]))
        mostA = {l: max([r[1] for r in reads[l] if r[3].startswith("A")] or [0]) for l in ["K4"] + dict_ctrl}
        print("READ-OUT (form A): most letters fixed by a pass: K4 %d; controls %s" % (
            mostA["K4"], sorted([mostA[l] for l in dict_ctrl], reverse=True)[:8]))

        # ---------------- planted answers (known tableaux)
        ok = 0
        for label, ct, pt, spec in plants:
            found, readok = False, False
            for t, aidx, lay, form, sid, n, xt in by[label]:
                if form != spec["t"] or alphabets[aidx][0] != spec["alpha"] or lay != spec["lay"]:
                    continue
                if form == "A" and (spec["st"], spec["mode"]) in SET_A[sid][2]:
                    found = True
                    txt = F.a_forced(ct, spec["st"], spec["mode"], *next((a, b) for l, a, b in F.layouts(alphabets[aidx][1]) if l == lay))
                    readok = all(c == "." or c == p for c, p in zip(txt, pt)) and txt.count(".") < 97 - 24
                    nfix = 97 - txt.count(".")
                if form == "B" and SET_B[sid][0] == spec["kind"] and XT[xt][1] == spec["side"] \
                        and (spec["st"], spec["way"], spec["form"]) in SET_B[sid][2]:
                    found = True
                    if spec["kind"] == "C":
                        m = alphabets[aidx][1]
                        A, B = next((a, b) for l, a, b in F.layouts(m) if l == lay)
                        txt = F.b_decrypt(ct, spec["st"], spec["way"], spec["form"], A, A, B)
                        readok = all(c == "." or c == p for c, p in zip(txt, pt)) and txt.count(".") < 60
                        nfix = 97 - txt.count(".")
                    else:
                        readok, nfix = True, 0
            ok += found and readok
            print("%s: %s (true setting among %d passes of this text; %s letters read back correctly)" % (
                label, "FOUND" if found and readok else "MISSED", len(by[label]), nfix if found else "-"))

        # ---------------- test 2: one hidden alphabet
        hitems = hidden_items(sts)
        hl = ["K4"] + dict_ctrl
        TEXTS_H.extend((l, ctd[l]) for l in hl)
        TEXTS_H.extend((p[0], p[1]) for p in hplants)
        jobs = [(t, n) for t in range(len(hl)) for n in range(len(hitems))]
        for off, p in enumerate(hplants):
            if p[3] not in hitems:
                hitems.append(p[3])
            jobs.append((len(hl) + off, hitems.index(p[3])))
        print("hidden alphabet: %d folds with %d+ checks (form A %d, form B %d), %d texts (%.1f min)" % (
            len(hitems), MINHID, sum(i[0] == "A" for i in hitems), sum(i[0] == "B" for i in hitems), len(hl),
            (time.time() - t0) / 60))
        random.Random(1).shuffle(jobs)
        res = {}
        for out in pmap(hid_work, jobs, hid_init, (hitems,), chunk=40, procs=PROCS):
            for t, n, r in out:
                res[(t, n)] = r
        ex.count(len(jobs))

        def hsum(t, form, single=False):
            c = Counter()
            for n, it in enumerate(hitems):
                if it[0] == form and (t, n) in res and (not single or (it[1][0] == "fold" and 84 <= it[1][1] <= 108)):
                    c[res[(t, n)][0]] += 1
            return c
        test2 = {}
        for form in "AB":
            for single in (False, True):
                k = hsum(0, form, single)
                cs = [hsum(t, form, single) for t in range(1, len(hl))]
                oks = sorted(c["ok"] for c in cs)
                test2["%s%s" % (form, " single folds s=86..110" if single else " all folds")] = {
                    "folds": sum(k.values()), "K4_possible": k["ok"], "K4_impossible": k["none"], "K4_undecided": k["undecided"],
                    "controls_possible_min_median_max": [oks[0], oks[len(oks) // 2], oks[-1]],
                    "controls_at_or_above_K4": sum(x >= k["ok"] for x in oks),
                    "controls_undecided_max": max(c["undecided"] for c in cs)}
        print("TEST 2 (hidden alphabet): %s" % json.dumps(test2))
        for n, it in enumerate(hitems):
            if it[1] in (("fold", 96), ("fold", 97)) and (0, n) in res:
                nck = F.groups_mask(F.a_groups(it[1], it[2]))[2] if it[0] == "A" else len(F.b_constraints(it[1], it[2], it[3], it[4]))
                cc = Counter(res[(t, n)][0] for t in range(1, len(hl)))
                print("   K4 s=%d %s: %s (%d checks; controls possible %d / impossible %d / undecided %d) %s" % (
                    it[1][1] + 2, " ".join(it[:1] + it[2:]), res[(0, n)][0], nck, cc["ok"], cc["none"], cc["undecided"],
                    res[(0, n)][1]))
        hok = 0
        for off, p in enumerate(hplants):
            r = res[(len(hl) + off, hitems.index(p[3]))]
            hok += r[0] == "ok"
            print("%s: %s" % (p[0], "FOUND possible, witness " + r[1] if r[0] == "ok" else "MISSED (" + r[0] + ")"))
        print("PLANTED: %d/%d" % (ok + hok, len(plants) + len(hplants)))
        print("total %.1f min" % ((time.time() - t0) / 60))
        if ok + hok != len(plants) + len(hplants):
            raise SystemExit("planted answers missed")


if __name__ == "__main__":
    if "--prefilter" in sys.argv:
        from kryptos.clues import prefilter
        prefilter("folded strip: palindromic key (facing letters share a key letter)", encrypt=prefilter_encrypt,
                  marks={"hand": ("pass", "a paper strip folded in half; one key letter per facing pair")})
        sys.exit(0)
    main()
