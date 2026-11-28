"""Idea 178 helpers: the carved cipher panel used as a 26-row chart.

Forward role: the plain letter names a carved ROW (the tableau's row letters A-Z stand at the heights of
cipher-panel rows 1-26), the place in the message gives a COLUMN, and the letter in that cell is the cipher
letter. Reverse role: the plain letter names a column (header ABCD... over the panel), the place gives a row.

Both roles are one problem here: a chart gives, for a "line" (column in the forward role, row in the reverse
role) and a cipher letter, the list of plain letters that could have produced it: inv[(line, cipher)].
A schedule is the line for each of the 97 places.
"""
import heapq
import json
from collections import Counter

from kryptos import K4
from kryptos import idea160_neighbour as H160
from kryptos.data import DATA_DIR, WORDS
from kryptos.score import Quadgrams, word_coverage

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KR = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
W, NR = 33, 28
BAR = 10
PANELS = ("cipher panel with K4", "cipher panel, K1-K3 only", "K1-K3 plaintext in the carved cells")
_LAY = json.load(open(DATA_DIR / "sculpture_layout.json"))["cipher_panel"]
_cut = _LAY[24].index("?") + 1
# carved cell (row, cell from the left, row length) of each K4 letter
K4_CELLS = [(24, c, len(_LAY[24])) for c in range(_cut, len(_LAY[24]))] + \
           [(r, c, len(_LAY[r])) for r in (25, 26, 27) for c in range(len(_LAY[r]))]
assert len(K4_CELLS) == 97

TEXT = ("THEOLDMAPSHOWEDANARROWROADLEADINGNORTHFROMTHEHARBOURTOWARDSTHEHILLSWHERETHESHEPHERDSKEPTTHEIRFLOCKS"
        "INSUMMERANDTHETRAVELLERSRESTEDATANINNBESIDETHERIVERBEFOREGOINGONTOTHECITYINTHEMORNINGTHERAINHADSTOPPED"
        "ANDTHESTREETSWERECROWDEDWITHPEOPLECARRYINGBASKETSOFBREADANDFRUITTOTHEMARKETNEARTHEOLDSTONEBRIDGEANDTHE"
        "CHILDRENRANALONGTHEWALLSHOUTINGTOEACHOTHERWHILETHEBELLSOFTHECHURCHRANGOUTOVERTHEROOFSANDTHEGARDENS"
        "NOONEREMEMBEREDWHOHADBUILTTHETOWERORWHYITSDOORSHADBEENSEALEDSOLONGAGOBUTTHESTORIESSAIDTHATALETTERLAY"
        "HIDDENINSIDEITWRITTENINASECRETHANDANDTHATONLYTHEPERSONWHOCOULDREADITWOULDLEARNWHERETHEGOLDHADBEENLEFT")


def grids(ct=K4):
    """{(panel, align): 28 rows of 33 cells}; '' = no letter there. The (control) ciphertext sits in the K4
    cells of the first panel, so K4 and the controls get the same test."""
    P = H160.panels(ct)
    src = {PANELS[0]: P["cipher panel, all 28 rows"], PANELS[1]: P["cipher panel, K1-K3 cells only"],
           PANELS[2]: P["K1-K3 plaintext in the carved cells"]}
    out = {}
    for name, rows in src.items():
        rows = list(rows) + [""] * (NR - len(rows))
        for al in ("left", "right"):
            g = []
            for r, row in enumerate(rows):
                cells = ["" if ch == "?" else ch for ch in row]
                full = len(_LAY[r])                       # the carved row length fixes the right edge
                pad = W - full if al == "right" else 0
                g.append([""] * pad + cells + [""] * (W - pad - len(cells)))
            out[(name, al)] = g
    return out


def row_labellings(offs=(-2, -1, 0, 1, 2)):
    """(order, direction, offset) -> {letter: panel row}. Offset 0 top-down A-Z = the tableau as carved."""
    out = {}
    for oname, order in (("A-Z", AZ), ("KRYPTOS", KR)):
        for d in ("down", "up"):
            for off in offs:
                out[(oname, d, off)] = {L: ((1 + k if d == "down" else 26 - k) + off) % NR
                                        for k, L in enumerate(order)}
    return out


def col_labellings(offs=(-2, -1, 0, 1, 2)):
    """(order, direction, offset) -> {letter: [columns]}: a 30-letter header (26 letters, first four repeated)."""
    out = {}
    for oname, order in (("A-Z", AZ), ("KRYPTOS", KR)):
        for d in ("left-to-right", "right-to-left"):
            for off in offs:
                m = {}
                for k, L in enumerate(order):
                    cs = [c + off for c in (k, k + 26) if c < 30 and 0 <= c + off < W]
                    m[L] = cs if d == "left-to-right" else [W - 1 - c for c in cs]
                out[(oname, d, off)] = m
    return out


class Chart:
    def __init__(self, role, desc, inv, nlines):
        self.role, self.desc, self.inv, self.nlines = role, desc, inv, nlines

    def cands(self, line, c):
        return self.inv.get((line, c), ())


def fwd_chart(G, rowof, desc):
    inv = {}
    for L in AZ:
        row = G[rowof[L]]
        for c in range(W):
            if row[c]:
                inv.setdefault((c, row[c]), []).append(L)
    return Chart("forward", desc, inv, W)


def rev_chart(G, colsof, desc):
    inv = {}
    for r in range(NR):
        row = G[r]
        for L in AZ:
            for c in colsof[L]:
                if row[c] and L not in inv.setdefault((r, row[c]), []):
                    inv[(r, row[c])].append(L)
    return Chart("reverse", desc, inv, NR)


def charts(ct, smoke=False):
    offs = (-1, 0) if smoke else (-2, -1, 0, 1, 2)
    gs = grids(ct)
    for (pn, al), G in gs.items():
        for lab, rowof in row_labellings(offs).items():
            yield fwd_chart(G, rowof, (pn, al) + lab)
        for lab, colsof in col_labellings(offs).items():
            yield rev_chart(G, colsof, (pn, al) + lab)


def schedules(role, align, smoke=False):
    """[(desc, 97 lines)] for the place-driven schedules."""
    out = []
    amax = 2 if smoke else 5
    if role == "forward":
        own = [c + (W - n if align == "right" else 0) for r, c, n in K4_CELLS]
        out.append((("own carved column",), own))
        out.append((("own column mirrored",), [W - 1 - c for c in own]))
        for w in range(29, 34):
            for a in range(1, amax + 1):
                for b in range(w):
                    cols = [(a * i + b) % w for i in range(97)]
                    out.append((("(a*i+b) mod w", a, b, w), cols))
                    out.append((("mirrored (a*i+b) mod w", a, b, w), [W - 1 - c for c in cols]))
    else:
        own = [r for r, c, n in K4_CELLS]
        out.append((("own carved row",), own))
        out.append((("own row mirrored",), [NR - 1 - r for r in own]))
        for h in range(24, 29):
            for base in range(0, NR - h + 1):
                for a in range(1, amax + 1):
                    for b in range(h):
                        out.append((("base+(a*i+b) mod h", a, b, h, base), [base + (a * i + b) % h for i in range(97)]))
    return out


def key_maps(role):
    """Key-word letter -> lines. Forward: the header column of the letter (header shifted 0-3 cells: as
    transcribed, over the label column, right-aligned). Reverse: the row labelled by the letter."""
    if role == "forward":
        return {("header shift", s): {L: [c + s for c in (k, k + 26) if c < 30] for k, L in enumerate(AZ)}
                for s in range(4)}
    return {("row label",) + lab: {L: [r] for L, r in m.items()} for lab, m in row_labellings((0,)).items()}


def load_words(smoke=False, extra=()):
    ws = sorted({w.strip().upper() for w in open(WORDS) if w.strip().isalpha() and 3 <= len(w.strip()) <= 10})
    if smoke:
        ws = ws[::25]
    return sorted(set(ws) | set(extra))


def tries(words):
    t = {}
    for w in words:
        node = t.setdefault(len(w), {})
        for ch in w:
            node = node.setdefault(ch, {})
    return t


def clue_sets(chart, ct, cribs):
    """For each clue place: the lines on which the chart turns the plain letter into the cipher letter."""
    out = {}
    for i, p in cribs.items():
        out[i] = frozenset(l for l in range(chart.nlines) if p in chart.cands(l, ct[i]))
    return out


def word_search(S, kmap, trie, p, state):
    """Dictionary words of length p as a repeating key. state = [best, ties, n_over_bar, over_bar_list]."""
    tab = [Counter() for _ in range(p)]
    for i, s in S.items():
        for L, lines in kmap.items():
            if any(l in s for l in lines):
                tab[i % p][L] += 1
    mx = [max(t.values()) if t else 0 for t in tab]
    rest = [sum(mx[d:]) for d in range(p + 1)]
    free = rest[0]
    found = []

    def dfs(node, d, acc, path):
        if d == p:
            found.append((acc, path))
            if acc > state[0]:
                state[0] = acc
            return
        t = tab[d]
        for L, ch in node.items():
            a = acc + t[L]
            if a + rest[d + 1] >= min(state[0], BAR):
                dfs(ch, d + 1, a, path + L)
    if trie and free >= min(state[0], BAR):
        dfs(trie, 0, 0, "")
    return free, found


_QG = None


def qg():
    global _QG
    if _QG is None:
        _QG = Quadgrams()
    return _QG


def decode(chart, lines, ct, cribs=None, width=100):
    """Read all 97 letters: candidates from the chart, ambiguities settled by a quadgram beam. A place where
    the chart cannot give the cipher letter at all is written '?' and every quadgram touching it gets the
    floor score. Returns (text, places without a letter, mean quadgram score)."""
    q = qg()
    get, fl = q.logp.get, q.floor
    beams, dead = [(0.0, "")], 0
    for i, c in enumerate(ct):
        cs = chart.cands(lines[i], c)
        if not cs:
            dead += 1
            cs = "?"
        if cribs and i in cribs and cribs[i] in cs:
            cs = cribs[i]
        new = []
        for s, t in beams:
            for L in cs:
                t2 = t + L
                new.append((s + (get(t2[-4:], fl) if len(t2) >= 4 else 0.0), t2))
        beams = heapq.nlargest(width, new)
    return beams[0][1], dead, beams[0][0] / (len(ct) - 3)


def encipher(chart_maker, lines, pt):
    """chart_maker(ct) -> (G, map). Forward: cell (row of the plain letter, column). Reverse: (row, first
    carved column of the plain letter). Returns None when a needed cell is not carved. Iterates when the
    panel holds the message itself."""
    ct = "A" * len(pt)
    for _ in range(30):
        role, G, m = chart_maker(ct)
        out = []
        for i, p in enumerate(pt):
            if role == "forward":
                ch = G[m[p]][lines[i]]
            else:
                ch = next((G[lines[i]][c] for c in m[p] if G[lines[i]][c]), "")
            if not ch:
                return None
            out.append(ch)
        new = "".join(out)
        if new == ct:
            return ct
        ct = new
    return None


def scan(ct, cribs, smoke=False, top=30, trie=None, words=True):
    """The whole test for one ciphertext. Returns a dict of plain data (picklable)."""
    res = {}
    sched = {(role, al): schedules(role, al, smoke) for role in ("forward", "reverse") for al in ("left", "right")}
    kms = {role: key_maps(role) for role in ("forward", "reverse")}
    cpos = sorted(cribs)
    for role in ("forward", "reverse"):
        res[role] = {"hist": Counter(), "top": [], "full": 0, "maxfeas": 0, "n": 0,
                     "free": {}, "wbest": [0, [], 0, []], "nw": 0}
    for ch in charts(ct, smoke):
        R = res[ch.role]
        S = clue_sets(ch, ct, cribs)
        Sl = [(i, S[i]) for i in cpos]
        inv = ch.inv
        heap = R["top"]
        for desc, lines in sched[(ch.role, ch.desc[1])]:
            h = 0
            for i, s in Sl:
                if lines[i] in s:
                    h += 1
            f = 0
            for i in range(97):
                if (lines[i], ct[i]) in inv:
                    f += 1
            R["hist"][h] += 1
            R["n"] += 1
            if f == 97:
                R["full"] += 1
            if f > R["maxfeas"]:
                R["maxfeas"] = f
            item = (h, f, ch.desc, desc)
            if len(heap) < top:
                heapq.heappush(heap, item)
            elif item > heap[0]:
                heapq.heapreplace(heap, item)
        if not words:
            continue
        st = R["wbest"]
        for kname, kmap in kms[ch.role].items():
            for p in range(1, 11):
                free, found = word_search(S, kmap, (trie or {}).get(p), p, st)
                R["free"][p] = max(R["free"].get(p, 0), free)
                R["nw"] += 1
                for acc, w in found:
                    if acc >= BAR:
                        st[2] += 1
                        st[3].append((acc, w, ch.desc, kname))
                    if acc >= st[0] - 0 and acc > 0:
                        st[1].append((acc, w, ch.desc, kname))
                st[1] = [x for x in st[1] if x[0] >= st[0]][:200]
    # readings of the best settings
    cache = {}

    def chart_for(role, cdesc):
        if not cache:
            for c in charts(ct, smoke):
                cache[(c.role, c.desc)] = c
        return cache[(role, cdesc)]
    for role in ("forward", "reverse"):
        R = res[role]
        R["top"] = sorted(R["top"], reverse=True)
        R["best"] = R["top"][0][0]
        R["over"] = sum(n for h, n in R["hist"].items() if h >= BAR)
        sd = {}
        reads = []
        for h, f, cdesc, desc in R["top"]:
            if cdesc[1] not in sd:
                sd[cdesc[1]] = dict(sched[(role, cdesc[1])])
            lines = sd[cdesc[1]][desc]
            text, dead, sc = decode(chart_for(role, cdesc), lines, ct, cribs)
            reads.append((sc, word_coverage(text.replace("?", "")), h, f, text, cdesc, desc))
        wreads = []
        st = R["wbest"]
        for acc, w, cdesc, kname in sorted(set(st[1] + st[3]), reverse=True)[:8]:
            kmap = kms[role][kname]
            # a key letter with two header columns: take the reading of the first column
            lines = [kmap[w[i % len(w)]][0] for i in range(97)]
            text, dead, sc = decode(chart_for(role, cdesc), lines, ct, cribs)
            wreads.append((sc, word_coverage(text.replace("?", "")), acc, 97 - dead, text, cdesc, (kname, w)))
        R["reads"], R["wreads"] = reads, wreads
        R["wbest"] = [st[0], st[1][:20], st[2], sorted(st[3], reverse=True)[:20]]
        R["hist"] = dict(R["hist"])
    return res
