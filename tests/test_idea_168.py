"""Planted tests for idea 168: a clock dial of n marks geared against the 26-letter ring."""
import random
import _runner  # noqa: F401

from kryptos import CRIBS
from kryptos import idea168_clock as C
from kryptos.round9 import keyword_alphabet
from kryptos.round11 import english97

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KR = keyword_alphabet("KRYPTOS")


def _text(rng):
    t = list(english97(rng))
    for i, ch in CRIBS.items():
        t[i] = ch
    return "".join(t)


def test_floor_form_covers_round_and_ceil():
    import math
    for n, m, f in ((24, 5, 3), (60, 7, 11), (31, 4, 0)):
        for i in (0, 21, 33, 73, 96):
            x = f / n + i * 26 * m / n
            assert C.hand(n, m, 2 * f, [i])[0] == math.floor(x + 1e-9)
            assert C.hand(n, m, 2 * f + n, [i])[0] == math.floor(x + 0.5 + 1e-9)
            assert C.hand(n, m, 2 * f + 2 * n - 1, [i])[0] == math.ceil(x - 1e-9)


def test_planted_word_on_keyword_alphabet():
    rng = random.Random(1)
    alph = keyword_alphabet("LODESTONE")
    pt = _text(rng)
    ct = C.known_encrypt(pt, alph, "V", ("1", 24, 5, 7), "SUN")
    streams, _ = C.build_streams([12, 24], two=())
    C.G["sigs"] = C.build_sigs(streams)
    C.G["cts"] = [("x", [ct[i] for i in C.POS])]
    hits = C.known_work([("AZ", AZ), ("KRYPTOS", KR), ("LODESTONE", alph)])
    assert {h[1] for h in hits} == {"LODESTONE"}      # the variant fit is the same hand run backwards
    h = [h for h in hits if h[3] == "V"][0]
    assert h[4] == 3
    assert C.known_decrypt(ct, h[2], h[3], h[4], streams[h[5]]) == pt


def test_planted_two_hands_beaufort():
    rng = random.Random(2)
    pt = _text(rng)
    ct = C.known_encrypt(pt, KR, "B", ("2", 60, 7, 13, 12, 41))
    streams, _ = C.build_streams([24], two=(60,))
    C.G["sigs"] = C.build_sigs(streams, periods=(1, 2))
    C.G["cts"] = [("x", [ct[i] for i in C.POS])]
    hits = C.known_work([("AZ", AZ), ("KRYPTOS", KR)])
    assert any(h[1] == "KRYPTOS" and h[3] == "B" and h[4] == 1 and
               C.known_decrypt(ct, h[2], h[3], h[4], streams[h[5]]) == pt for h in hits)


def test_planted_hidden_alphabet():
    rng = random.Random(3)
    pt = _text(rng)
    x = list(AZ)
    rng.shuffle(x)
    ct = C.hidden_encrypt(pt, "".join(x), ("1", 31, 4, 9))
    streams, _ = C.build_streams([31], two=())
    pr = C.prep("V", ct)
    good = 0
    for v, label in streams.items():
        r = C.hidden_test(pr, v)
        if r:
            text = C.hidden_read("V", ct, label, r[0], r[1])
            good += text.count("?") < 47 and all(a in ("?", b) for a, b in zip(text, pt))
    assert good >= 1


def test_planted_reverse_gearing():
    rng = random.Random(4)
    pt = _text(rng)
    ct = C.gear_encrypt(pt, KR, 40, 0, 40, 7, 11)
    hits, _ = C.gear_work(("x", [ct[i] for i in C.POS], "KRYPTOS", KR, False, [39, 40]))
    assert ("x", "KRYPTOS", KR, 40, 0, 40, 7, 11) in hits
    cands = C.gear_read(ct, KR, 40, 0, 40, 7, 11)
    assert all(b in c for c, b in zip(cands, pt))


if __name__ == "__main__":
    _runner.run(globals())
