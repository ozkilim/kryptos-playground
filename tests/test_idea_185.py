"""Idea 185: two letter charts, the top one flipped or turned for each letter."""
import random
import _runner  # noqa: F401

from kryptos import CRIBS, K4
from kryptos import idea185_flip as F
from kryptos.round11 import english97
from kryptos.score import Quadgrams


def _text(rng):
    t = list(english97(rng))
    for i, ch in CRIBS.items():
        t[i] = ch
    return "".join(t)


def _plant(rng, H, W, L):
    grp = F.group(H, W)
    while True:
        pt = _text(rng)
        ch = F.plant_charts(rng, H, W, grp, pt)
        if ch:
            lst = [rng.randrange(len(grp)) for _ in range(L)]
            ct = F.encipher(pt, ch[0], ch[1], grp, [lst[i % L] for i in range(97)])
            if ct:
                return pt, ct, grp


def test_groups_and_orbits():
    assert len(F.group(2, 13)) == 4 and len(F.group(6, 6)) == 8
    assert sorted(len(o) for o in F.orbits(F.group(6, 6))) == [4, 4, 4, 8, 8, 8]
    assert max(len(o) for o in F.orbits(F.group(5, 6))) == 4


def test_planted_period3_is_accepted_and_charts_are_real():
    rng = random.Random(185)
    for H, W in [(2, 13), (4, 7), (6, 6)]:
        pt, ct, grp = _plant(rng, H, W, 3)
        pairs, cl = F.clue_pairs(ct), F.period_classes(3)
        n, ex, _ = F.flip_lists(pairs, cl, grp, cap=5)
        assert n > 0 and F.check(pairs, cl, ex, grp)
        sol = F.pack_free(pairs, grp)
        assert sol and F.free_flips(pairs, sol[0], sol[1], grp) is not None


def test_k4_needs_five_cipher_letters_in_one_orbit():
    comps = F.components(F.clue_pairs(K4))
    assert comps[0] == (["E", "I", "N", "O"], ["F", "G", "Q", "T", "Y"])
    for H, W in [(2, 13), (3, 9), (5, 6)]:
        assert F.pack_free(F.clue_pairs(K4), F.group(H, W)) is None
    assert F.pack_free(F.clue_pairs(K4), F.group(6, 6, square=False)) is None
    g = F.group(6, 6)
    assert F.pack_free(F.clue_pairs(K4), g) is not None
    for L in (1, 2, 3, 4, 5):
        assert F.flip_lists(F.clue_pairs(K4), F.period_classes(L), g, cap=1) == (0, None, True)


def test_keyword_charts_read_back():
    rng = random.Random(7)
    grp = F.group(2, 13)
    A = F.fill(F.AZ, 2, 13, "rows")
    B = F.fill("KRYPTOSABCDEFGHIJLMNQUVWXZ", 2, 13, "columns")
    pt = _text(rng)
    ct = F.encipher(pt, A, B, grp, [rng.randrange(4) for _ in pt])
    cand = F.candidates(A, B, grp)
    assert all(p in cand[c] for p, c in zip(pt, ct))
    q = Quadgrams()
    sc, txt = F.viterbi(ct, cand, q.logp, q.floor, forced=CRIBS)
    assert "EASTNORTHEAST" in txt and "BERLINCLOCK" in txt
    assert sum(a == b for a, b in zip(pt, txt)) >= 55 and sc >= q.score(pt) - 1e-9


if __name__ == "__main__":
    _runner.run(globals())
