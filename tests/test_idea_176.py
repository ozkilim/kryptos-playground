"""Planted tests for idea 176: periodic bifid on a free rectangle (row digits, then column digits, per block)."""
import random
import _runner  # noqa: F401

from kryptos import CRIBS, K4
from kryptos import idea176_bifid as B
from kryptos.round9 import keyword_alphabet
from kryptos.round11 import english97


def _message(rng):
    pt = list(english97(rng))
    for i, ch in CRIBS.items():
        pt[i] = ch
    return "".join(pt)


def test_round_trip_and_feasible_6x5():
    """Natural English with K4's clue words on a 6x5 keyword grid: the true setting fits, the text reads back."""
    rng = random.Random(1)
    cells = B.keyword_grid(keyword_alphabet("PALIMPSEST"), (6, 5), "rows")
    for L, o in ((9, 0), (10, 3), (97, 0)):
        while True:
            pt = _message(rng)
            ct = B.encrypt(pt, cells, (6, 5), L, o)
            if ct:
                break
        assert B.decrypt(ct, cells, (6, 5), L, o) == pt
        ok, place, full = B.decide(ct, CRIBS, (6, 5), L, o)
        assert ok and full >= 10
        pairs, lims = B.compile_checks(ct, CRIBS, (6, 5), L, o)
        assert B.grid_fits(B.flat_positions(cells, 5), pairs, lims, 5)
        wrong = B.keyword_grid(keyword_alphabet("ABSCISSA"), (6, 5), "rows")
        assert not B.grid_fits(B.flat_positions(wrong, 5), pairs, lims, 5)
        # a wrong period does not fit any grid
        assert not B.decide(ct, CRIBS, (6, 5), L + 1 if L < 97 else 50, o)[0]


def test_planted_3x9_with_question_mark():
    """Period 7 and 11 on a 3x9 keyword grid with '?' as the 27th cell: found by the any-grid test, read back."""
    rng = random.Random(2)
    g = (3, 9)
    cells = B.keyword_grid(keyword_alphabet("KRYPTOS"), g, "rows", "?last")
    assert cells[26] == "?" and len(cells) == 27
    pos = {ch: divmod(k, 9) for k, ch in enumerate(cells)}
    for L in (7, 11):
        pt = list(english97(rng))
        # a column digit read as a row must be below 3: change the letters that cannot be enciphered
        for pair in B.feeders(97, L, 0):
            i, pax = pair[0]
            if pax == 1 and pos[pt[i]][1] >= 3:
                pt[i] = rng.choice([ch for ch in B.AZ if pos[ch][1] < 3])
        pt = "".join(pt)
        ct = B.encrypt(pt, cells, g, L, 0)
        assert ct and B.decrypt(ct, cells, g, L, 0) == pt
        cribs = {i: pt[i] for i in CRIBS}
        alive = [(L2, o) for L2, o in B.settings(97, 14) if B.decide(ct, cribs, g, L2, o, B.SYM)[0]]
        assert alive == [(L, 0)], alive
        pairs, lims = B.compile_checks(ct, cribs, g, L, 0)
        assert B.grid_fits(B.flat_positions(cells, 9), pairs, lims, 3)


def test_k4_clashes():
    """K4 at period 7: two letters are forced into one cell, so no grid of any shape exists."""
    eq, lim, full = B.conditions(K4, CRIBS, 7, 0)
    assert len(eq) == 48
    assert B.clash_info(eq)[0] > 0
    assert B.feasible(eq, lim, (6, 5)) == (False, "clash")
    assert B.corner_symbols(K4, (3, 9), 7, 0) > 9


if __name__ == "__main__":
    _runner.run(globals())
