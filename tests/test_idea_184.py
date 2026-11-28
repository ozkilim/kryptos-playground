"""Planted test for idea 184: one hidden letter grid whose rows are re-stacked every few letters."""
import random
import _runner  # noqa: F401

from kryptos import CRIBS, K4
from kryptos import idea184_grid as G
from kryptos.round11 import english97


def _plant(rng, H, W, sched):
    while True:
        al = list(G.AZ) + ["?"] * (H * W - 26)
        rng.shuffle(al)
        grid = [al[r * W:(r + 1) * W] for r in range(H)]
        st = dict(G.schedules(H))[sched]
        b = rng.randint(1, 8)
        setting = (sched, rng.randrange(len(st)), b, rng.randrange(b), rng.choice([1, -1]), rng.choice(G.dcs(W)))
        pt = list(english97(rng))
        for i, ch in CRIBS.items():
            pt[i] = ch
        pt = "".join(pt)
        ct = G.crypt(pt, grid, setting)
        if "?" not in ct:
            return pt, ct, grid, setting


def _sig(H, setting):
    name, ph, b, off, dr, dc = setting
    st = dict(G.schedules(H))[name]
    return tuple(G.sigma(st[G.state_index(i, b, off, ph, len(st))], dr) for i in G.CPOS)


def test_phillips_has_eight_squares():
    st = dict(G.schedules(5))["phillips"]
    assert len(st) == 8 and st[4] == (1, 2, 3, 4, 0) and st[7] == (2, 3, 4, 1, 0)


def test_planted_members_are_accepted_and_read_back():
    rng = random.Random(1840)
    for H, W, sched in [(2, 13, "swap0-1"), (3, 9, "sink"), (4, 7, "phillips"), (13, 2, "bubble")]:
        pt, ct, grid, setting = _plant(rng, H, W, sched)
        assert G.crypt(ct, grid, setting, decrypt=True) == pt
        sig = _sig(H, setting)
        place = G.feasible(H, W, G.structure(G.clue_pairs(ct), W, setting[5]), sig, want=True)
        assert place and len(set(place.values())) == len(place)
        # the placing found is a real grid: it reproduces the 24 clue pairs
        for i, (p, c) in zip(G.CPOS, G.clue_pairs(ct)):
            k = G.CPOS.index(i)
            assert place[c] == (sig[k][place[p][0]], (place[p][1] + setting[5]) % W)


def test_k4_cannot_be_made_because_s_is_s_and_k_is_k():
    assert [i for i in G.CPOS if K4[i] == CRIBS[i]] == [32, 73]
    pairs = G.clue_pairs(K4)
    for H, W in [(5, 6), (2, 13)]:
        st = dict(G.schedules(H))["phillips"]
        for ph in range(len(st)):
            sig = tuple(G.sigma(st[G.state_index(i, 5, 0, ph, len(st))], 1) for i in G.CPOS)
            for dc in G.dcs(W):
                assert not G.feasible(H, W, G.structure(pairs, W, dc), sig)


if __name__ == "__main__":
    _runner.run(globals())
