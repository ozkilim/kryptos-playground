"""Idea 166: a remembered phrase numbered in alphabetical order, the numbers used as the shifts.

The agent trick: write the phrase, give 1 to the first A (or the earliest letter in the alphabet), 2 to the
next, and so on; equal letters are numbered left to right (or right to left). A phrase of L letters gives the
numbers 1..L in some order. Here those numbers, mod 26, are the key of a Vigenere / Beaufort / variant
cipher, repeated if L < 97.

Everything is compared "up to an added constant" (numbering from 0, from 1, or from anything): a key is
stored as the 23 differences between the key values at neighbouring clue letters.
"""
from collections import Counter

from . import CRIBS
from .ciphers import AZ, KRYPTOS_ALPHABET
from .data import letters, load
from . import idea158_lists as L158
from .idea106_words import K1_WORDS, K2_WORDS, K3_WORDS, MORSE_WORDS
from .round11 import streams

POS = sorted(CRIBS)
PL = [CRIBS[i] for i in POS]
LENGTHS = list(range(27, 98))
LINES = (7, 14, 21, 31)
IDX = {n: [i % n for i in POS] for n in LENGTHS}
R23 = range(23)
NEG = bytes((26 - x) % 26 for x in range(256))
VARIANTS = (["whole phrase, ties left to right", "whole phrase, ties right to left"]
            + ["lines of %d, ties %s" % (n, t) for n in LINES for t in ("left to right", "right to left")]
            + ["each word, ties left to right", "each word, ties right to left"])
PIECES = ((0, 4), (5, 9), (10, 14), (15, 19), (20, 23))       # slices of the 23 differences
# equal plain letters with no unknown letter between them: their numbers differ by exactly one
EQ = ((0, 9), (1, 10), (2, 11), (3, 7), (7, 12), (16, 20), (19, 22))
COINC = {n: [(a, b) for a in range(24) for b in range(a + 1, 24) if POS[b] - POS[a] == n] for n in range(30, 53)}
FIRST = [(n, p[0][0], p[0][1]) for n, p in COINC.items()]


def ranks(w, rl=False):
    """Alphabetical numbering of w from 0; equal letters left to right (or right to left)."""
    n = len(w)
    order = sorted(range(n - 1, -1, -1) if rl else range(n), key=w.__getitem__)
    r = [0] * n
    for k, j in enumerate(order):
        r[j] = k
    return r


def line_ranks(w, n, rl=False):
    out = []
    for a in range(0, len(w), n):
        out += ranks(w[a:a + n], rl)
    return out


def word_ranks(words, rl=False):
    out = []
    for w in words:
        out += ranks(w, rl)
    return out


class Text:
    """A key text. starts: where a phrase may begin. words (optional) give the per-word numbering."""

    def __init__(self, name, text, words=None, ring=False, starts=None, core=False, full=False):
        self.name, self.core, self.full = name, core, full
        self.n = len(text)
        wr = [word_ranks(words, rl) for rl in (False, True)] if words else None
        if ring:
            reps = -(-(self.n + 97) // self.n)
            text = (text * reps)[:self.n + 96]
            if wr:
                wr = [(x * reps)[:self.n + 96] for x in wr]
        self.text, self.wr = text, wr
        self.starts = list(range(self.n)) if starts is None else starts
        self.starts = [s for s in self.starts if s + LENGTHS[0] <= len(text)]

    def lengths(self, s):
        m = len(self.text) - s
        return LENGTHS if m >= 97 else range(27, m + 1)

    def keys(self, s, n, variants=None):
        """(variant number, list of n key numbers) for the phrase text[s:s+n]."""
        w = self.text[s:s + n]
        for v in range(12):
            if variants is not None and v not in variants:
                continue
            if v < 2:
                yield v, ranks(w, v == 1)
            elif v < 10:
                yield v, line_ranks(w, LINES[(v - 2) // 2], v % 2 == 1)
            elif self.wr:
                yield v, self.wr[v - 10][s:s + n]


def tableau_rows():
    ka = KRYPTOS_ALPHABET * 3
    head = (AZ * 2)[:30]
    return [head] + [AZ[r] + ka[r:r + 30] for r in range(26)] + [head]


def core_texts():
    k123 = (K1_WORDS + " " + K2_WORDS + " ID BY ROWS " + K3_WORDS).split()
    k2c = (K2_WORDS + " X LAYER TWO").split()
    ct = "".join(letters(load(k)["ciphertext"]) for k in ("k1", "k2", "k3"))
    rows = tableau_rows()
    out = [Text("K1-K3 plaintext as carved", "".join(k123), k123, core=True, full=True),
           Text("K2 plaintext, corrected ending", "".join(k2c), k2c, core=True),
           Text("K1-K3 ciphertext", ct, core=True),
           Text("Morse text", MORSE_WORDS.replace(" ", ""), MORSE_WORDS.split(), core=True),
           Text("carved tableau, row by row", "".join(rows), rows, core=True),
           Text("KRYPTOS alphabet ring", KRYPTOS_ALPHABET, ring=True, core=True),
           Text("A-Z ring", AZ, ring=True, core=True)]
    return out


def list_texts(smoke=False):
    """The recited lists of idea 158 (and the World Clock city ring); a phrase starts at a word."""
    seen, out = set(), []
    for name, words, ring in L158.all_lists():
        for v in (0, 1):
            ws = []
            for w in words:
                u = L158.umlauts(w)
                ws.append(u[min(v, len(u) - 1)])
            text = "".join(ws)
            if text in seen or len(text) < 27:
                continue
            seen.add(text)
            starts, a = [], 0
            for w in ws:
                starts.append(a)
                a += len(w)
            out.append(Text(name + (" (umlauts dropped)" if v else ""), text, ws, ring=ring, starts=starts))
    return out[::9] if smoke else out


def diffs(kv, n):
    """The 23 differences of the key at the clue letters, for a key of n numbers repeated."""
    ix = IDX[n]
    v = [kv[j] for j in ix]
    return bytes([(v[t + 1] - v[t]) % 26 for t in R23])


def stream_diffs(k):
    return bytes([(k[t + 1] - k[t]) % 26 for t in R23])


def plain_streams(cl):
    """Forced key values on the A-Z and KRYPTOS tableaux: 4 layouts x Vigenere, Beaufort, variant."""
    out = []
    for lay, form, k, _, _ in streams(AZ, PL, cl):
        out.append((lay, form, k))
        if form == "vig":
            out.append((lay, "var", [(-x) % 26 for x in k]))
    return out


def match_count(k, v):
    """Most clue letters that fit with one added constant, and the constant."""
    d = [(a - b) % 26 for a, b in zip(k, v)]
    c, m = Counter(d).most_common(1)[0]
    return m, c


def clue_letters(ct):
    return [ct[i] for i in POS]


def alphabets_of(lay, m=None):
    a, b = lay.split("/")
    pick = {"AZ": AZ, "KR": KRYPTOS_ALPHABET, "M": m}
    return pick[a], pick[b]


def crypt(text, kv, const, lay, form, m=None, decrypt=True):
    """Vigenere C = P + k, variant C = P - k, Beaufort C = k - P (positions in the layout's alphabets)."""
    A, B = alphabets_of(lay, m)
    src, dst = (B, A) if decrypt else (A, B)
    isrc = {c: i for i, c in enumerate(src)}
    n, out = len(kv), []
    for i, ch in enumerate(text):
        k = (kv[i % n] + const) % 26
        x = isrc[ch]
        if form == "beau":
            y = k - x
        elif (form == "vig") == decrypt:
            y = x - k
        else:
            y = x + k
        out.append(dst[y % 26])
    return "".join(out)


def perm_ok(vals, n):
    """Can these key values (one per different key place) sit in one pass of a 0..n-1 numbering mod 26?"""
    q, r = divmod(n, 26)
    cnt = Counter(vals)
    top = [v for v, c in cnt.items() if c > q]
    if not top:
        return True
    if r == 0 or max(cnt.values()) > q + 1:
        return False
    top.sort()
    gap = max((top[(i + 1) % len(top)] - top[i]) % 26 or 26 for i in range(len(top)))
    return 26 - gap + 1 <= r


def _span(top):
    """Shortest run of neighbouring values (round the 26) that holds all of `top`."""
    if len(top) < 2:
        return len(top)
    top = sorted(top)
    gap = max((top[(i + 1) % len(top)] - top[i]) % 26 for i in range(len(top)))
    return 27 - gap


def perm_lengths(k):
    """Text-free test: the phrase lengths 27..97 for which the 24 forced key values could come from SOME
    numbering of that length (equal where the key repeats, no value more often than one pass allows).
    Returns (lengths in 27..52 that pass, how many of 53..97 pass)."""
    out = []
    cnt = Counter(k)
    mx = max(cnt.values())
    if mx <= 2:
        sp = _span([v for v, c in cnt.items() if c == 2])
        out = [n for n in (27, 28, 29) if sp <= n - 26]
    for n, a, b in FIRST:
        if k[a] == k[b]:
            pairs = COINC[n]
            if all(k[x] == k[y] for x, y in pairs):
                drop = {y for _, y in pairs}
                if perm_ok([k[t] for t in range(24) if t not in drop], n):
                    out.append(n)
    if mx <= 2:
        late = 45
    elif mx == 3:                                   # 53..77: the tripled values in a run of n - 52; 78..97 free
        late = 20 + max(0, 26 - _span([v for v, c in cnt.items() if c == 3]))
    elif mx == 4:                                   # 79..97: the values seen 4 times in a run of n - 78
        late = max(0, 20 - _span([v for v, c in cnt.items() if c == 4]))
    else:
        late = 0
    return out, late


def self_numbering(k):
    """K4's own plaintext numbered: equal clue letters with nothing unknown between them must have key
    numbers one apart. Returns how many of the 7 such pairs fit (best of +1 and -1)."""
    d = [(k[b] - k[a]) % 26 for a, b in EQ]
    return max(d.count(1), d.count(25))
