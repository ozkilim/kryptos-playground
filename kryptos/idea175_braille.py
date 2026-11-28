"""Idea 175 helpers: the 26 Braille letter cells, dot masks, whole-cell moves, schedules, decoding.

A cell is a 6-bit number: bit d-1 is dot d. Dots 1 2 3 run down the left column, 4 5 6 down the right.
"""
import math
from pathlib import Path

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_DOTS = {"A": "1", "B": "12", "C": "14", "D": "145", "E": "15", "F": "124", "G": "1245", "H": "125",
         "I": "24", "J": "245", "K": "13", "L": "123", "M": "134", "N": "1345", "O": "135", "P": "1234",
         "Q": "12345", "R": "1235", "S": "234", "T": "2345", "U": "136", "V": "1236", "W": "2456",
         "X": "1346", "Y": "13456", "Z": "1356"}


def bits(dots):
    return sum(1 << (int(d) - 1) for d in str(dots))


CELL = {c: bits(d) for c, d in _DOTS.items()}
LETTER = {v: c for c, v in CELL.items()}
POP = [bin(i).count("1") for i in range(64)]


def check_structure():
    """The table is checked by the way Braille was built, not by eye."""
    assert len(LETTER) == 26
    d3, d6 = bits(3), bits(6)
    for a, k in zip("ABCDEFGHIJ", "KLMNOPQRST"):
        assert CELL[k] == CELL[a] | d3 and not CELL[a] & d3
    for a, u in zip("ABCDE", "UVXYZ"):
        assert CELL[u] == CELL[a] | d3 | d6
    assert CELL["W"] == CELL["J"] | d6
    for a in "ABCDEFGHIJ":
        assert not CELL[a] & (d3 | d6)
    return True


def dist(a, b):
    return POP[CELL[a] ^ CELL[b]]


# ---- whole-cell moves ----------------------------------------------------------------------------
def _perm(mapping, drop=()):
    """mapping: dot -> dot. Dots in drop fall off the cell."""
    def f(x):
        y = 0
        for d in range(1, 7):
            if x >> (d - 1) & 1 and d not in drop:
                y |= 1 << (mapping[d] - 1)
        return y
    return f


def moves():
    """24 exact moves (any reordering of the three rows, with or without swapping the two columns, with or
    without inverting every dot) plus four slides where dots fall off the edge."""
    out = {}
    rows = {"": (0, 1, 2), "flip": (2, 1, 0), "down": (1, 2, 0), "up": (2, 0, 1), "swap12": (1, 0, 2),
            "swap23": (0, 2, 1)}
    for rn, rp in rows.items():
        for mir in (0, 1):
            for inv in (0, 1):
                mp = {}
                for d in range(1, 7):
                    col, row = (d - 1) // 3, (d - 1) % 3
                    mp[d] = (col ^ mir) * 3 + rp[row] + 1
                p = _perm(mp)
                name = "+".join(x for x in (rn, "mirror" if mir else "", "invert" if inv else "") if x) or "same"
                out[name] = (lambda x, p=p, inv=inv: p(x) ^ (63 if inv else 0))
    out["slide-down-off"] = _perm({1: 2, 2: 3, 3: 3, 4: 5, 5: 6, 6: 6}, drop=(3, 6))
    out["slide-up-off"] = _perm({1: 1, 2: 1, 3: 2, 4: 4, 5: 4, 6: 5}, drop=(1, 4))
    out["slide-right-off"] = _perm({1: 4, 2: 5, 3: 6, 4: 4, 5: 5, 6: 6}, drop=(4, 5, 6))
    out["slide-left-off"] = _perm({1: 1, 2: 2, 3: 3, 4: 1, 5: 2, 6: 3}, drop=(1, 2, 3))
    return out


MOVES = moves()
MOVE_NAMES = list(MOVES)


# ---- rules: a table enc[key][plain letter] -> cipher letter or None ---------------------------------
def _table(fn, keys, lenient):
    t = []
    for k in keys:
        row = {}
        for p in AZ:
            c = LETTER.get(fn(CELL[p], k))
            row[p] = c if c else (p if lenient else None)
        t.append(row)
    return t


class Rule:
    def __init__(self, name, fn, keys, keynames, lenient):
        self.name = name + ("/leave" if lenient else "/strict")
        self.keynames = keynames
        self.enc = _table(fn, keys, lenient)
        self.nk = len(keys)
        self.dec = []
        for row in self.enc:
            d = {c: "" for c in AZ}
            for p, c in row.items():
                if c:
                    d[c] += p
            self.dec.append(d)
        self.allowed = {}
        for p in AZ:
            for c in AZ:
                self.allowed[p + c] = frozenset(k for k in range(self.nk) if self.enc[k][p] == c)

    def encrypt(self, pt, keys):
        return "".join(self.enc[k][p] for p, k in zip(pt, keys))


def mask_name(m):
    return "".join(str(d) for d in range(1, 7) if m >> (d - 1) & 1) or "0"


def base_rules():
    r = []
    mk = [mask_name(m) for m in range(64)]
    for len_ in (False, True):
        r.append(Rule("xor", lambda x, k: x ^ k, range(64), mk, len_))
        r.append(Rule("add", lambda x, k: x | k, range(64), mk, len_))
        r.append(Rule("cover", lambda x, k: x & ~k, range(64), mk, len_))
        r.append(Rule("move", lambda x, k: MOVES[MOVE_NAMES[k]](x), range(len(MOVE_NAMES)), MOVE_NAMES, len_))
    return r


def composite_rules():
    """One fixed whole-cell move for the whole text, then a dot mask that follows the schedule."""
    r = []
    mk = [mask_name(m) for m in range(64)]
    for len_ in (False, True):
        for n in MOVE_NAMES[1:24]:
            g = MOVES[n]
            r.append(Rule("%s>xor" % n, lambda x, k, g=g: g(x) ^ k, range(64), mk, len_))
    return r


# ---- schedules: which key class each of the 97 places belongs to ------------------------------------
def schedules(n=97, smoke=False):
    out = [("period %d" % p, [i % p for i in range(n)]) for p in range(1, 49)]
    for w in range(2, 41, 3 if smoke else 1):
        for o in range(w):
            out.append(("block w=%d o=%d" % (w, o), [(i + o) // w for i in range(n)]))
            for q in range(2, 7):
                out.append(("block w=%d o=%d cycle %d" % (w, o, q), [((i + o) // w) % q for i in range(n)]))
    return out


def fit(rule, ct, cribs, cls):
    """Allowed keys per class if every clue pair can be explained, else None. Also the number of checks."""
    got = {}
    for i, p in cribs.items():
        a = rule.allowed[p + ct[i]]
        c = cls[i]
        a = got[c] & a if c in got else a
        if not a:
            return None, 0
        got[c] = a
    return got, len(cribs) - len(got)


# ---- English model and decoding ---------------------------------------------------------------------
class Model:
    def __init__(self):
        path = Path(__file__).resolve().parent.parent / "data" / "english" / "quadgrams_big.txt"
        counts = {}
        with open(path) as f:
            for line in f:
                if line.startswith("#") or not line.strip():
                    continue
                q, c = line.split()
                counts[q] = int(c)
        total = sum(counts.values())
        self.logp = {q: math.log10(c / total) for q, c in counts.items()}
        self.floor = math.log10(0.01 / total)

    def score(self, t):
        g, fl = self.logp.get, self.floor
        return sum(g(t[i:i + 4], fl) for i in range(len(t) - 3)) / max(1, len(t) - 3)


def decode(rule, ct, keys, model, width=6):
    """Read ct back. Returns (text, score, places with no letter). Where several plain letters give the same
    cipher letter the reader must pick: a small beam on the English model does the picking."""
    cands = [rule.dec[k][c] for c, k in zip(ct, keys)]
    fails = sum(1 for x in cands if not x)
    if all(len(x) <= 1 for x in cands):
        t = "".join(x or "?" for x in cands)
        return t, model.score(t), fails
    g, fl = model.logp.get, model.floor
    beam = [(0.0, "")]
    for x in cands:
        nxt = []
        for s, t in beam:
            for ch in (x or "?"):
                u = t + ch
                nxt.append((s + (g(u[-4:], fl) if len(u) >= 4 else 0.0), u))
        nxt.sort(reverse=True)
        beam = nxt[:width]
    t = beam[0][1]
    return t, model.score(t), fails


def complete(rule, ct, cls, allowed, model, rng=None, sweeps=3, start=None):
    """Choose one key per class (from allowed[class], or any key where the clues say nothing) to make the
    best English. Coordinate ascent; exact when every class has one allowed key."""
    classes = sorted(set(cls))
    opts = {c: sorted(allowed[c]) if allowed and c in allowed else list(range(rule.nk)) for c in classes}
    cur = dict(start) if start else {c: (rng.choice(o) if rng else o[0]) for c, o in opts.items()}

    def val(cur):
        t, s, f = decode(rule, ct, [cur[c] for c in cls], model)
        return s - 0.5 * f, t, f
    best = val(cur)
    for _ in range(sweeps):
        moved = False
        for c in classes:
            if len(opts[c]) < 2:
                continue
            keep = cur[c]
            for k in opts[c]:
                if k == keep:
                    continue
                cur[c] = k
                v = val(cur)
                if v[0] > best[0] + 1e-12:
                    best, keep, moved = v, k, True
            cur[c] = keep
        if not moved:
            break
    return best[0], best[1], best[2], cur
