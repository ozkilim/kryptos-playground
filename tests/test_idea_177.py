"""Planted test for idea 177: Morse codes with marks added or cut (kryptos/idea177_morse.py)."""
import random
import _runner  # noqa: F401

from kryptos import CRIBS, K4
from kryptos import idea177_morse as M
from kryptos.score import Quadgrams


def test_relations():
    assert M.related("SUB", "E", "F") and M.related("ED1", "R", "P") and M.related("ED1", "O", "Q")
    assert M.related("SYM", "I", "T") and not M.related("ED1", "I", "T")
    assert not M.related("SUB", "H", "N")
    assert M.stats(M.pairs_of(K4, CRIBS)) == [16, 9, 11]


def test_planted_statistic_fires_and_k4_does_not():
    rng = random.Random(1)
    for r in M.RELS:
        pt, ct, cr = M.plant(3, r)
        pairs = M.pairs_of(ct, cr)
        obs = M.stats(pairs)
        assert obs[M.RELS.index(r)] == 24
        _, corr, _ = M.p_values(obs, [M.stats(x) for x in M.null_across(pairs, rng, 1500)])
        assert corr < 0.01, (r, corr)
    pairs = M.pairs_of(K4, CRIBS)
    _, corr, _ = M.p_values(M.stats(pairs), [M.stats(x) for x in M.null_across(pairs, rng, 1500)])
    assert corr > 0.05, corr


def test_planted_reading_beats_chance():
    model = Quadgrams()          # the small model keeps the test fast
    pt, ct, cr = M.plant(0, "ED1")
    sc, txt = M.read(ct, cr, "ED1", model)
    other = M.plant(1000, "ED1")[0]
    right, chance = sum(a == b for a, b in zip(txt, pt)), sum(a == b for a, b in zip(txt, other))
    assert all(txt[i] == cr[i] for i in cr)
    assert all(t in M.SET["ED1"][c] for t, c in zip(txt, ct))
    assert right >= 40 and right > chance + 20, (right, chance)


if __name__ == "__main__":
    _runner.run(globals())
