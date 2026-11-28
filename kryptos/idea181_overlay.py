"""Idea 181: the solved text laid over its own cipher rows is the code chart.

Write the K1-K3 plaintext over the carved K1-K3 cipher rows. Every carved cell now holds a pair
(cipher letter, plain letter), and every carved column holds a short list of such pairs: a small
dictionary. K4 is carved under the same columns. To read a K4 letter: look for it higher up in its
column and read the other letter written on that cell.

A setting is

  direction  'c>p'  find the K4 letter among the CIPHER letters of the column, read the plain letter
             'p>c'  find the K4 letter among the PLAIN letters of the column, read the cipher letter
  rows       K1 (rows 0-1), K2 (rows 2-13), K1+K2 (rows 0-13), K3 (rows 14-24), all (rows 0-24)
  K3 as      'order'  the K3 plaintext written in reading order over the K3 cells
             'self'   each K3 cell decrypts to its own letter (K3 is a transposition), so the K3 rows
                      give the letter back unchanged
  column     the K4 cell counts its column from the Left or the Right edge of its row, the panel cell
             likewise (LL = left-aligned rows, RR = right-aligned rows, LR / RL = mirrored column),
             plus a shift of -3..+3 cells
  pick       single-valued: 'above' (nearest occurrence above), 'top' (first from the top), 'top2',
             'top3', 'above2', 'above3' (n-th occurrence), 'rowtop' / 'rowabove' (the K4 row number
             0..3 picks the occurrence);
             multi-valued: 'any' (every occurrence in the column), 'any+-1', 'any+-2' (also the
             neighbouring one or two columns each side)

For one ciphertext every setting gives: the clue letters produced (single) or contained (multi), and
how many of the 97 letters can be found at all. The second number is an exact test of its own: if the
message was written this way, EVERY K4 letter must occur in its column.
"""
import json

from . import K4, load
from .data import DATA_DIR

N = 97
AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
REGIONS = {"K1": (0, 2), "K2": (2, 14), "K1+K2": (0, 14), "K3": (14, 25), "all": (0, 25)}
SINGLE = ("above", "top", "top2", "top3", "above2", "above3", "rowtop", "rowabove")
MULTI = ("any", "any+-1", "any+-2")
PICKS = SINGLE + MULTI
ALIGN = ("LL", "RR", "LR", "RL")
SHIFTS = (0, 1, -1, 2, -2, 3, -3)

# ordinary English for the planted tests (not from the sculpture)
PROSE = ("".join(ch for ch in """
The road north of the river was closed for most of that winter and the people of the town learned
to do without it. They carried their bread and their letters over the old stone bridge instead and
nobody complained very much. When the snow came at last the children were sent home early from
school and the station master kept a fire going in the waiting room for anyone who had missed the
last train east. It was there that the stranger sat for three nights running with a small leather
case on his knees and a note in his pocket which said only that he should wait until the clock on
the wall had stopped and then ask the first person who came in for the time. On the third night
the clock stopped a little after ten and the door opened and a woman in a grey coat came in out of
the dark and shook the snow from her hat. He stood up and asked her the question he had been told
to ask and she looked at him for a long moment before she gave the answer that he was hoping to hear
""".upper() if "A" <= ch <= "Z"))


def layout():
    """(cipher rows, plain rows 'order', plain rows 'self') for panel rows 0-24, and the K4 cells."""
    lay = json.load(open(DATA_DIR / "sculpture_layout.json"))
    cp = lay["cipher_panel"]
    k1, k2, k3 = load("k1"), load("k2"), load("k3")
    ct = k1["ciphertext"] + k2["ciphertext"] + k3["ciphertext"] + "?"
    pt = k1["plaintext"] + k2["plaintext"] + k3["plaintext"] + "?"
    assert "".join(cp) == ct + K4 and len(pt) == len(ct)
    crow, prow, o = [], [], 0
    for row in cp[:25]:
        n = len(row) if len(crow) < 24 else row.index("?") + 1
        crow.append("".join(ch if ch.isalpha() else "?" for ch in ct[o:o + n]))
        prow.append("".join(ch if ch.isalpha() else "?" for ch in pt[o:o + n]))
        o += n
    assert o == len(ct)
    srow = prow[:14] + crow[14:]
    cells = []                                      # K4 cell i -> (K4 row 0..3, from left, from right)
    for k, r in enumerate(range(24, 28)):
        L = len(cp[r])
        for c in range(len(crow[24]) if r == 24 else 0, L):
            cells.append((k, c, L - 1 - c))
    assert len(cells) == N
    return crow, prow, srow, cells, [len(r) for r in cp[:25]]


_LAY = layout()
CROW, PROW, SROW, CELLS, ROWLEN = _LAY


def region_variants():
    out = []
    for name in REGIONS:
        for k3 in (("order", "self") if REGIONS[name][1] > 14 else ("order",)):
            out.append((name, k3))
    return out


def all_settings(smoke=False):
    out = []
    for d in ("c>p", "p>c"):
        for reg, k3 in region_variants():
            for al in ALIGN:
                for sh in (SHIFTS[:3] if smoke else SHIFTS):
                    for pick in PICKS:
                        out.append((d, reg, k3, al, sh, pick))
    return out


def name(s):
    d, reg, k3, al, sh, pick = s
    return "%s, rows %s%s, columns %s shift %+d, pick '%s'" % (
        "find in cipher read plain" if d == "c>p" else "find in plain read cipher", reg,
        "" if REGIONS[reg][1] <= 14 else " (K3 as %s)" % k3, al, sh, pick)


_COLS = {}


def columns(d, reg, k3, side):
    """{column index: [(search letter, read letter), ...] top to bottom}."""
    key = (d, reg, k3, side)
    if key not in _COLS:
        lo, hi = REGIONS[reg]
        plain = PROW if k3 == "order" else SROW
        cols = {}
        for r in range(lo, hi):
            L = ROWLEN[r]                           # the full carved row (row 24 includes OBKR)
            for c, (a, b) in enumerate(zip(CROW[r], plain[r])):
                if a == "?" or b == "?":
                    continue
                cols.setdefault(c if side == "L" else L - 1 - c, []).append((a, b) if d == "c>p" else (b, a))
        _COLS[key] = cols
    return _COLS[key]


_TAB = {}


def table(s):
    """tab[i] = {K4 letter: candidate letters} for K4 cell i (single-valued picks give one letter)."""
    if s in _TAB:
        return _TAB[s]
    d, reg, k3, al, sh, pick = s
    cols = columns(d, reg, k3, al[1])
    width = {"any+-1": 1, "any+-2": 2}.get(pick, 0)
    tab = []
    for k, cl, cr in CELLS:
        x = (cl if al[0] == "L" else cr) + sh
        occ = {}
        for w in range(-width, width + 1):
            for a, b in cols.get(x + w, ()):
                occ.setdefault(a, []).append(b)
        t = {}
        for a, lst in occ.items():
            if pick in MULTI:
                t[a] = "".join(sorted(set(lst)))
                continue
            j = {"above": -1, "top": 0, "top2": 1, "top3": 2, "above2": -2, "above3": -3,
                 "rowtop": k, "rowabove": -1 - k}[pick]
            if -len(lst) <= j < len(lst):
                t[a] = lst[j]
        tab.append(t)
    _TAB[s] = tab
    return tab


def stats(ct, cribs, s):
    """(clue letters produced or contained, letters of the 97 that can be found)."""
    tab = table(s)
    hit = sum(1 for i, p in cribs.items() if p in tab[i].get(ct[i], ""))
    return hit, sum(1 for i in range(N) if ct[i] in tab[i])


def read(ct, s):
    """Single-valued reading; '?' where the letter is not found."""
    tab = table(s)
    return "".join(tab[i].get(ct[i], "?")[:1] if len(tab[i].get(ct[i], "?")) == 1 else "?" for i in range(N))


def candidates(ct, s, cribs=None):
    """Per cell: the candidate letters ('' = not found). A clue letter that is contained is forced."""
    tab = table(s)
    out = [tab[i].get(ct[i], "") for i in range(N)]
    for i, p in (cribs or {}).items():
        if p in out[i]:
            out[i] = p
    return out


def beam(cands, grams, width=40):
    """Best English path through the candidate lists (a cell with none is free). Returns (score, text)."""
    get, fl = grams.logp.get, grams.floor
    B = [(0.0, "")]
    for c in cands:
        nxt = {}
        for sc, t in B:
            tail = t[-3:]
            for ch in (c or AZ):
                v = sc + (get(tail + ch, fl) if len(tail) == 3 else 0.0)
                key = (tail + ch)[-3:]
                if key not in nxt or v > nxt[key][0]:
                    nxt[key] = (v, t + ch)
        B = sorted(nxt.values(), reverse=True)[:width]
    sc, t = B[0]
    return sc / (N - 3), t


def encode(pt, s, rng):
    """Write pt the idea's way: at each cell take a cipher letter that the setting reads back as the
    plain letter (multi: a letter whose candidate list contains it). Returns (ct, cells that cannot be
    written); those cells get a random letter."""
    tab = table(s)
    ct, bad = [], []
    for i, p in enumerate(pt):
        opts = sorted(a for a, b in tab[i].items() if p in b)
        if opts:
            ct.append(rng.choice(opts))
        else:
            bad.append(i)
            ct.append(rng.choice(AZ))
    return "".join(ct), bad


def plant(s, rng, draws=400, full=False):
    """The English window (from PROSE) that the setting can write best. Returns (pt, ct, bad cells)."""
    best = None
    for _ in range(draws):
        o = rng.randrange(len(PROSE) - N)
        pt = PROSE[o:o + N]
        ct, bad = encode(pt, s, rng)
        if best is None or len(bad) < len(best[2]):
            best = (pt, ct, bad)
        if not bad:
            break
    return best


def writable(s, rng, trials=200):
    """Mean share of the 97 letters of ordinary English that the setting can write."""
    tot = 0
    for _ in range(trials):
        o = rng.randrange(len(PROSE) - N)
        tot += N - len(encode(PROSE[o:o + N], s, rng)[1])
    return tot / (trials * N)


WORDLIST = sorted({w for w in """THE AND THAT WAS FOR WITH HIS HER NOT BUT HAD ONE ALL WERE THEY SHE HIM OUT
THERE THEN WHEN SAID FROM HAVE THIS INTO TIME WHO NIGHT DOOR CLOCK SNOW TRAIN EAST NORTH ROAD RIVER TOWN STONE
NOTE WAIT ASK CAME DARK HAT COAT HEAR LONG LAST SENT HOME FIRE ROOM SAT THREE CASE ONLY WALL FIRST TEN STOOD
TOLD GAVE AT IN ON OF TO IT IS AS HE WE SO NO AN OR A I BE BY DO UP MY ME US IF AM GO OH OLD NEW SEE SAW
SET LET RUN RAN MAN MEN DAY WAY END EYE ARM AIR SEA SUN TEA TIN TON TEN NET NOT NOR ITS HIS HAS LIE LIT SIT
RED TIE TOE ONE OWN OUR ARE ART EAR EAT ATE AGE ICE INN SHIP SHOT SIDE SOME SOON STAR STAY STEP TALE TELL
TENT TEST THAN THEM THIN TIDE TONE TREE TRUE TURN UNIT USED WENT WEST WIDE WIND WISE WISH LINE LIST LOST
LESS LATE LEAD LEFT HAND HEAD HEAT HERE HIDE HILL HOLD HOLE HOUR IDEA INTO IRON NAME NEAR NEED NEST NINE NOSE
ONCE OPEN REST RISE ROSE RULE SAFE SAIL SALT SAND SEAT SEED SEEN SELL SEND""".split()})


def word_message(s, rng, tries=60):
    """97 letters of common words that the setting can write in full, or None."""
    tab = table(s)
    ok = [set(b for v in tab[i].values() for b in v) for i in range(N)]
    for _ in range(tries):
        pt = ""
        while len(pt) < N:
            ws = [w for w in WORDLIST if len(pt) + len(w) <= N
                  and all(ch in ok[len(pt) + j] for j, ch in enumerate(w))]
            if not ws:
                break
            long = [w for w in ws if len(w) >= 3]
            pt += rng.choice(long if long and rng.random() < 0.85 else ws)
        if len(pt) == N:
            return pt
    return None
