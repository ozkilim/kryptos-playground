"""Idea 180: a mask the reader can SEE picks which of two systems each K4 letter used.

A "mask" gives every one of the 97 carved K4 places a class 0 or 1 from a visible property of a carved letter:
the K4 letter itself, the tableau-panel letter behind it, or the letter above it in the carved column.
Each class is then a keyword-tableau cipher of its own with a repeating key of length 1-10.  The key is counted
either over all 97 letters ("all") or only over the letters of its own class ("own").
"""
import json

from . import K4, CRIBS
from .ciphers.substitution import AZ, KRYPTOS_ALPHABET
from .data import DATA_DIR, load
from .round11 import B1, B2
from .score import quadgram_score

POS = B1 + B2                                   # the 24 clue places, in the order the key streams use
PL = "".join(CRIBS[i] for i in POS)
N = 97
PMAX = 10
CLASSIFIERS = {
    "loop": frozenset("ABDOPQR"),               # an enclosed island: the stencil letter needs a bridge
    "straight": frozenset("AEFHIKLMNTVWXYZ"),   # straight strokes only
    "mirror": frozenset("AHIMOTUVWXY"),         # reads the same from behind the copper
}
SHIFTS = (0, 1, 2, 3, -1, -2, -3)
_LAY = None


def _layout():
    global _LAY
    if _LAY is None:
        lay = json.load(open(DATA_DIR / "sculpture_layout.json"))
        cp, tp = lay["cipher_panel"], lay["tableau_panel"]
        k123 = load("k1")["ciphertext"] + load("k2")["ciphertext"] + load("k3")["ciphertext"] + "?"
        assert "".join(cp) == k123 + K4
        cells, o = [], 0
        for r, row in enumerate(cp):
            for c in range(len(row)):
                if o >= len(k123):
                    cells.append((r, c))
                o += 1
        assert len(cells) == N
        _LAY = (cp, tp, cells)
    return _LAY


def sources(text=K4):
    """{name: 97 characters}: the carved letter that is looked at for each K4 place ('?' = none)."""
    cp, tp, cells = _layout()
    where = {rc: i for i, rc in enumerate(cells)}
    out = {"K4 letter": text}

    def panel(r, c):
        if r < 0 or c < 0 or c >= len(cp[r]):
            return "?"
        return text[where[r, c]] if (r, c) in where else cp[r][c]

    def tab(r, c):
        return tp[r][c] if 0 <= c < len(tp[r]) else "?"

    for s in SHIFTS:
        out["tableau cell, same row and column %+d" % s] = "".join(tab(r, c + s) for r, c in cells)
        out["tableau cell, mirrored column %+d" % s] = "".join(tab(r, len(tp[r]) - 1 - c + s) for r, c in cells)
    for up in (1, 2, 3, 4):
        out["letter %d rows up" % up] = "".join(panel(r - up, c) for r, c in cells)
    near = []
    for r, c in cells:
        rr = r - 1
        while rr >= 0 and ((rr, c) in where or c >= len(cp[rr]) or not cp[rr][c].isalpha()):
            rr -= 1
        near.append(cp[rr][c] if rr >= 0 else "?")
    out["nearest K3 letter above"] = "".join(near)
    return out


def masks(text=K4, min_clue=3):
    """[(name, bits)]: bits[i] = 1 if the letter looked at for place i is in the class set.
    Masks that leave a class fewer than min_clue clue letters, and repeats, are dropped."""
    out, seen = [], set()
    for sname, letters_ in sources(text).items():
        for cname, cset in CLASSIFIERS.items():
            bits = tuple(1 if ch in cset else 0 for ch in letters_)
            n1 = sum(bits[i] for i in POS)
            if bits in seen or n1 < min_clue or 24 - n1 < min_clue:
                continue
            seen.add(bits)
            out.append(("%s: %s" % (cname, sname), bits))
    return out


def random_masks(bits, n, rng, min_clue=3):
    out = []
    while len(out) < n:
        b = list(bits)
        rng.shuffle(b)
        n1 = sum(b[i] for i in POS)
        if min_clue <= n1 <= 24 - min_clue:
            out.append(("random #%d" % (len(out) + 1), tuple(b)))
    return out


def ranks(bits):
    """Place i -> how many earlier places share its class."""
    cnt, out = [0, 0], []
    for b in bits:
        out.append(cnt[b])
        cnt[b] += 1
    return out


def compile_masks(mlist, min_checks=2, pmax=PMAX):
    """All (mask, class, counting, period) settings as sets of 'these clue letters share a key letter'.

    Returns (parts, labels, buckets): parts[pid] = (checks, pairs); labels[pid] = settings that give this
    partition; buckets[i*24+j] = [(pid, pairs)] with (i, j) one required pair, for a quick first filter."""
    index, parts, labels = {}, [], []
    for mi, (_, bits) in enumerate(mlist):
        rk = ranks(bits)
        for cls in (0, 1):
            mem = [j for j, i in enumerate(POS) if bits[i] == cls]
            for counting in ("all", "own"):
                for p in range(1, pmax + 1):
                    groups = {}
                    for j in mem:
                        i = POS[j]
                        groups.setdefault((i if counting == "all" else rk[i]) % p, []).append(j)
                    checks = len(mem) - len(groups)
                    if checks < min_checks:
                        continue
                    key = tuple(sorted(tuple(g) for g in groups.values() if len(g) > 1))
                    if key not in index:
                        index[key] = len(parts)
                        parts.append((checks, tuple((g[0], x) for g in key for x in g[1:])))
                        labels.append([])
                    labels[index[key]].append((mi, cls, counting, p))
    load_, buckets = {}, {}
    for pid in sorted(range(len(parts)), key=lambda q: len(parts[q][1])):
        pairs = parts[pid][1]
        i, j = min(pairs, key=lambda ij: load_.get(ij, 0))
        load_[i, j] = load_.get((i, j), 0) + 1
        buckets.setdefault(i * 24 + j, []).append((pid, pairs))
    return parts, labels, buckets


def hits(k, buckets):
    """Partition ids whose every group has one key value in the 24 forced key values k."""
    byv, out = {}, []
    for i, v in enumerate(k):
        byv.setdefault(v, []).append(i)
    for idx in byv.values():
        n = len(idx)
        if n > 1:
            for a in range(n - 1):
                base = idx[a] * 24
                for b in range(a + 1, n):
                    for pid, pairs in buckets.get(base + idx[b], ()):
                        for i, j in pairs:
                            if k[i] != k[j]:
                                break
                        else:
                            out.append(pid)
    return out


# ---------------------------------------------------------------- one system, encrypt / decrypt

def _alphas(m, lay):
    names = {"M": m, "AZ": AZ, "KR": KRYPTOS_ALPHABET}
    a, b = lay.split("/")
    return names[a], names[b]


class System:
    """One class's cipher: tableau layout, Vigenere or Beaufort form, key counting, period, key values."""

    def __init__(self, m, lay, form, counting, p, key=None):
        self.m, self.lay, self.form, self.counting, self.p = m, lay, form, counting, p
        self.ap, self.ac = _alphas(m, lay)
        self.ip = {c: i for i, c in enumerate(self.ap)}
        self.ic = {c: i for i, c in enumerate(self.ac)}
        self.key = dict(key or {})

    def kval(self, pch, cch):
        a, b = self.ip[pch], self.ic[cch]
        return (b - a) % 26 if self.form == "vig" else (b + a) % 26

    def enc(self, pch, k):
        a = self.ip[pch]
        return self.ac[(a + k) % 26 if self.form == "vig" else (k - a) % 26]

    def dec(self, cch, k):
        b = self.ic[cch]
        return self.ap[(b - k) % 26 if self.form == "vig" else (k - b) % 26]

    def name(self):
        return "%s %s key %d counted over %s letters" % (self.lay, self.form, self.p, self.counting)


def slots(bits, systems):
    """Place i -> (class, key slot) for the two systems."""
    rk = ranks(bits)
    return [(b, (i if systems[b].counting == "all" else rk[i]) % systems[b].p) for i, b in enumerate(bits)]


def learn_keys(text, bits, systems, cribs=CRIBS):
    """Fill the key slots the clue letters force. Returns False if two clue letters disagree."""
    sl = slots(bits, systems)
    for s in systems:
        s.key = {}
    for i, pch in cribs.items():
        c, r = sl[i]
        k = systems[c].kval(pch, text[i])
        if systems[c].key.setdefault(r, k) != k:
            return False
    return True


def decode(text, bits, systems, fill=True, rounds=3):
    """The 97 letters. Key slots the clue letters do not reach are chosen to make the best English."""
    sl = slots(bits, systems)
    free = sorted({(c, r) for c, r in sl if r not in systems[c].key})
    keys = [dict(systems[0].key), dict(systems[1].key)]
    for c, r in free:
        keys[c][r] = 0

    def read():
        return "".join(systems[c].dec(ch, keys[c][r]) for ch, (c, r) in zip(text, sl))
    if fill and free:
        best = quadgram_score(read())
        for _ in range(rounds):
            changed = False
            for c, r in free:
                keep = keys[c][r]
                for v in range(26):
                    keys[c][r] = v
                    sc = quadgram_score(read())
                    if sc > best:
                        best, keep, changed = sc, v, True
                keys[c][r] = keep
            if not changed:
                break
    return read(), len(free)


def encrypt_fixed(pt, bits, systems, keys):
    """Mask known in advance (tableau cell, letter above): plain encipherment."""
    sl = slots(bits, systems)
    return "".join(systems[c].enc(ch, keys[c][r]) for ch, (c, r) in zip(pt, sl))


def encrypt_self(pt, cset, systems, keys):
    """Mask = a property of the cipher letter itself. The encoder may only use system 1 where its cipher
    letter falls in the class set, and system 0 where it does not.  With keys counted over their own class
    the choice changes later key slots, so all reachable counts are followed.  Returns (ct, bits) or None.
    Also returns None when a place has no legal choice on any path (the message cannot be written)."""
    front = {0: None}                  # number of class-1 letters so far -> chain (prev chain, bit, letter)
    for i, ch in enumerate(pt):
        new = {}
        for n1, chain in front.items():
            for b in (0, 1):
                s = systems[b]
                cnt = i if s.counting == "all" else (n1 if b else i - n1)
                c = s.enc(ch, keys[b][cnt % s.p])
                if (c in cset) == bool(b) and (n1 + b) not in new:
                    new[n1 + b] = (chain, b, c)
        if not new:
            return None
        front = new
    chain = front[sorted(front)[len(front) // 2]]
    ct, bits = [], []
    while chain:
        chain, b, c = chain
        ct.append(c)
        bits.append(b)
    return "".join(reversed(ct)), tuple(reversed(bits))
