"""Planted test for idea 169: a stretched alphabet strip (C = round(a * x(P) + k[i]), neighbours merge)."""
import random
import _runner  # noqa: F401

from kryptos import K4
from kryptos import idea169_scale as S
from kryptos.round11 import english97
from kryptos.score import Quadgrams

ALPHAS = S.ALPHABETS[:4]
KR = dict(S.ALPHABETS)["KRYPTOS"]


def _recover(p, q, rng):
    pt = english97(rng)
    ct = S.encrypt(pt, p, q, "wrap", KR, KR, S.whole_key([KR.index(c) for c in "KRYPTOS"], q))
    T = S.Text(ct, {i: pt[i] for i in S.POS}, ALPHAS)
    B = S.Build(p, q, "wrap")
    qg = Quadgrams()
    for kind, par, pn, cn, excess, whole, pm in S.scan(B, T, ALPHAS):
        if (kind, par, pn, cn) == ("period", 7, "KRYPTOS", "KRYPTOS"):
            assert "nearest_up" in whole
            sc, tx = S.read(S.allowed(B, T, pn, cn, pm, ALPHAS), qg.logp, qg.floor)
            assert S.consistent(B, T, pn, cn, [i % 7 for i in range(97)], pt, ALPHAS)
            return sum(a == b for a, b in zip(tx, pt))
    return -1


def test_planted_half_scale():
    assert _recover(50, 100, random.Random(1)) >= 85


def test_planted_24_over_26():
    assert _recover(12, 13, random.Random(2)) >= 85


def test_masks_match_arithmetic():
    rng = random.Random(3)
    for p, q, wrap in ((37, 100, "wrap"), (2, 3, "fold50"), (215, 100, "fold52")):
        B = S.Build(p, q, wrap)
        for _ in range(300):
            x, u = rng.randrange(26), rng.randrange(B.N)
            y = S.fold((2 * p * x + u) // (2 * q), wrap)
            assert B.by_y[y][x] >> u & 1
            assert sum(B.by_y[yy][x] >> u & 1 for yy in range(26)) == 1


def test_k4_no_short_key():
    """K4 at a = 0.5 and 24/26: no repeating key of 1-13, on the first four alphabets."""
    T = S.Text(K4, None, ALPHAS)
    for p, q in ((50, 100), (12, 13)):
        B = S.Build(p, q, "wrap")
        assert not [s for s in S.scan(B, T, ALPHAS, do_prog=False) if s[0] == "period" and s[1] <= 13]


if __name__ == "__main__":
    _runner.run(globals())
