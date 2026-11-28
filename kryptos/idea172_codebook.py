"""Idea 172 helpers: the Berlin World Clock plates used as a code book (no arithmetic).

A setting is (plate set, plate mode, schedule, g, h):
  plate set  "89"  = the c.1989 lists where known, post-1997 lists for the unknown plates
             "97"  = the complete post-1997 lists
  plate mode "both" / "top" / "bottom"
  schedule   which of the 24 facets letter i is looked up on
  g, h       two fixed readings of a city name. The carved letter is g(city), the plain letter is h(city).
             g = an own letter of the city and h = another reading is the decoder role of the idea
             (carved letter picks the city); g and h swapped is the reverse role (plain letter picks the city).
"""
import json
import random
import unicodedata

from kryptos import CRIBS, K4
from kryptos.data import DATA_DIR, WORDS

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
POS = sorted(CRIBS)
SETS = ("89", "97")
MODES = ("both", "top", "bottom")
OWN = ("L1", "L2", "L3", "L4", "L5", "LAST")
READS = OWN + ("ABOVE", "BELOW", "NEXT", "PREV", "OPP")
PAIRS = [(g, h) for g in READS for h in READS if g != h]
# K4 on the carved sheet: rows of 31, K4 starts in column 27 (0-based) of its first row
ROW_W, ROW_OFF = 31, 27
G = {}


def clean(name):
    """City name as cut -> letters only (umlauts and accents dropped); '' for marks such as (+30')."""
    if name.startswith("(") or name.startswith("["):
        return ""
    name = name.split("+")[0]
    s = unicodedata.normalize("NFD", name.upper())
    return "".join(ch for ch in s if ch in AZ)


def load_plates():
    """{set: [facet 0..23 -> {"top": [names], "bottom": [names]}]}, plus which plates are verified 1989."""
    d = json.load(open(DATA_DIR / "weltzeituhr_1989.json", encoding="utf-8"))
    facets = sorted(d["facets"], key=lambda f: f["order_on_drum"])
    out = {"89": [], "97": []}
    verified = []
    for f in facets:
        p97 = {pl: [c for c in map(clean, f.get("cities_post_1997_" + pl) or []) if c] for pl in ("top", "bottom")}
        p89 = {}
        ver = {}
        for pl in ("top", "bottom"):
            lst = f.get("cities_1989_" + pl)
            if lst is None:
                p89[pl] = list(p97[pl])
            else:
                p89[pl] = [c for c in map(clean, lst) if c]
            ver[pl] = lst is not None and str(f.get("cities_1989_%s_status" % pl, "")).startswith("pre-1997 verified")
        out["89"].append(p89)
        out["97"].append(p97)
        verified.append(ver)
    return out, verified


PLATES, VERIFIED = load_plates()


def cities(pset, mode):
    """[facet -> list of (plate, line, name)] in reading order top plate then bottom plate."""
    res = []
    for f in PLATES[pset]:
        lst = []
        for pl in (("top", "bottom") if mode == "both" else (mode,)):
            lst += [(pl, k, n) for k, n in enumerate(f[pl])]
        res.append(lst)
    return res


def reading(cs, f, j, r):
    """Letter given by reading r of city j on facet f ('' if there is none)."""
    pl, line, name = cs[f][j]
    if r == "LAST":
        return name[-1]
    if r[0] == "L":
        k = int(r[1]) - 1
        return name[k] if k < len(name) else ""
    if r in ("ABOVE", "BELOW"):                       # neighbour on the same facet, list taken as a loop
        if len(cs[f]) < 2:
            return ""
        return cs[f][(j + (-1 if r == "ABOVE" else 1)) % len(cs[f])][2][0]
    f2 = (f + {"NEXT": 1, "PREV": -1, "OPP": 12}[r]) % 24   # same plate, same line on another facet
    for pl2, line2, name2 in cs[f2]:
        if pl2 == pl and line2 == line:
            return name2[0]
    return ""


def table(pset, mode, g, h, strict=False):
    """T[facet][carved letter 0..25] = bitmask of plain letters. strict: only the first city (top to
    bottom) whose g-reading is the carved letter counts."""
    cs = cities(pset, mode)
    T = [[0] * 26 for _ in range(24)]
    for f in range(24):
        seen = set()
        for j in range(len(cs[f])):
            a, b = reading(cs, f, j, g), reading(cs, f, j, h)
            if not a:
                continue
            if strict and a in seen:
                continue
            seen.add(a)
            if b:
                T[f][ord(a) - 65] |= 1 << (ord(b) - 65)
    return T


def schedules():
    """[(name, [facet for i in 0..96])]: f = a + b*i, and f = a + b*(column of letter i in its carved row)."""
    out = []
    for b in range(24):
        for a in range(24):
            out.append(("lin a=%d b=%d" % (a, b), [(a + b * i) % 24 for i in range(97)]))
    for b in range(1, 24):
        for a in range(24):
            out.append(("row a=%d b=%d" % (a, b), [(a + b * ((ROW_OFF + i) % ROW_W)) % 24 for i in range(97)]))
    return out


SCHEDS = schedules()
# walking schedules only: standing at one facet (b = 0) gives the same letter count for any shuffle of the text
WALK = [s for s in SCHEDS if not s[0].endswith(" b=0")]


def decode(ct, pset, mode, g, h, sched):
    """Strict hand decoding: '?' where the facet has no such city, else the plain letter."""
    T = table(pset, mode, g, h, strict=True)
    out = []
    for i, ch in enumerate(ct):
        m = T[sched[i]][ord(ch) - 65]
        out.append(AZ[m.bit_length() - 1] if m else "?")
    return "".join(out)


def allowed(pset, mode, g, h, sched):
    """Per position: {plain letter: carved letter} that the strict code can carry there."""
    T = table(pset, mode, g, h, strict=True)
    res = []
    for i in range(len(sched)):
        d = {}
        for c in range(26):
            m = T[sched[i]][c]
            if m:
                d.setdefault(AZ[m.bit_length() - 1], AZ[c])
        res.append(d)
    return res


_TRIE = None


def trie():
    global _TRIE
    if _TRIE is None:
        _TRIE = {}
        for w in open(WORDS, encoding="utf-8"):
            w = w.strip()
            if not (2 <= len(w) <= 12) or not w.isalpha() or not w.islower():
                continue
            node = _TRIE
            for ch in w.upper():
                node = node.setdefault(ch, {})
            node["$"] = True
    return _TRIE


def carry_text(allow, rng):
    """A string of dictionary words that fits the allowed letters at every position, or None."""
    n = len(allow)
    T = trie()
    ends = [None] * n                     # word ends reachable from i that lead to the end of the text
    ok = [False] * (n + 1)
    ok[n] = True
    for i in range(n - 1, -1, -1):
        found = []
        stack = [(i, T, "")]
        while stack:
            p, node, w = stack.pop()
            if "$" in node and ok[p]:
                found.append(w)
            if p < n:
                for ch in allow[p]:
                    if ch in node:
                        stack.append((p + 1, node[ch], w + ch))
        ends[i] = found
        ok[i] = bool(found)
    if not ok[0]:
        return None
    out, i = [], 0
    while i < n:
        long_ = [w for w in ends[i] if len(w) >= 4] or ends[i]
        w = rng.choice(sorted(long_))
        out.append(w)
        i += len(w)
    return "".join(out), " ".join(out)


def plant(pset, mode, g, h, kind, rng):
    """Find a schedule of the given kind that can carry a 97-letter word string; -> dict or None."""
    cand = [s for s in SCHEDS if s[0].startswith(kind) and "b=0" not in s[0]]
    rng.shuffle(cand)
    for name, sched in cand[:60]:
        al = allowed(pset, mode, g, h, sched)
        r = carry_text(al, rng)
        if r:
            pt, spaced = r
            ct = "".join(al[i][ch] for i, ch in enumerate(pt))
            assert decode(ct, pset, mode, g, h, sched) == pt
            return {"pt": pt, "spaced": spaced, "ct": ct, "setting": (pset, mode, g, h, name)}
    return None


# ---------------------------------------------------------------- pool workers

def init(texts, eng):
    G["texts"] = texts          # [(name, ct, clue plain letters at POS)]
    G["eng"] = eng


def feas_work(job):
    """Part 1: per text, best count of letters that are the g-reading of some city on their facet."""
    pset, mode, g = job
    cs = cities(pset, mode)
    have = [set(reading(cs, f, j, g) for j in range(len(cs[f]))) for f in range(24)]
    res = {}
    for name, ct, _ in G["texts"]:
        ok = [[ch in have[f] for f in range(24)] for ch in ct]
        best = (-1, "")
        for sname, sched in WALK:
            n = 0
            for i in range(97):
                if ok[i][sched[i]]:
                    n += 1
            if n > best[0]:
                best = (n, sname)
        res[name] = best
    return job, res, len(WALK)


def clue_work(job):
    """Part 2: per text, best number of clue letters right (generous: any city; strict: first city)."""
    pset, mode, g, h = job
    res = {}
    for strict in (False, True):
        T = table(pset, mode, g, h, strict)
        for name, ct, cl in G["texts"]:
            ok = [[(T[f][ord(ct[p]) - 65] >> (ord(cl[k]) - 65)) & 1 for f in range(24)] for k, p in enumerate(POS)]
            best = (-1, "")
            for sname, sched in SCHEDS:
                n = 0
                for k, p in enumerate(POS):
                    n += ok[k][sched[p]]
                if n > best[0]:
                    best = (n, sname)
            res[(name, strict)] = best
    return job, res, 2 * len(SCHEDS)


def carry_work(job):
    """How much of ordinary English the code can carry: per setting (plates, reading h, schedule) the
    share of letters of each sample that some city on the facet can give."""
    pset, mode, h = job
    cs = cities(pset, mode)
    have = [set(reading(cs, f, j, h) for j in range(len(cs[f]))) for f in range(24)]
    best_mean, best_one, full = (0.0, ""), 0, 0
    for sname, sched in WALK:
        tot = 0
        for t in G["eng"]:
            n = 0
            for i in range(97):
                if t[i] in have[sched[i]]:
                    n += 1
            tot += n
            best_one = max(best_one, n)
            full += n == 97
        m = tot / (97.0 * len(G["eng"]))
        if m > best_mean[0]:
            best_mean = (m, sname)
    return job, best_mean, best_one, full


def control_texts(n, base=17200):
    out = []
    for s in range(n):
        x = list(K4)
        random.Random(base + s).shuffle(x)
        out.append("".join(x))
    return out
