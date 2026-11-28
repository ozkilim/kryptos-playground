"""Planted tests for idea 175: Braille cells with dots masked, covered or the cell moved by a schedule."""
import random
import _runner  # noqa: F401

from kryptos import CRIBS
from kryptos import idea175_braille as B
from kryptos.round11 import english97

PLACES = sorted(CRIBS)
RULES = {r.name: r for r in B.base_rules()}
MODEL = B.Model()


def _plant(rname, keys, seed, pt=None):
    r = RULES[rname]
    pt = pt or english97(random.Random(seed))
    ct = r.encrypt(pt, [keys[i % len(keys)] for i in range(97)])
    return r, pt, ct, {i: pt[i] for i in PLACES}


def test_cells_and_moves():
    assert B.check_structure()
    assert B.CELL["A"] | B.bits(3) == B.CELL["K"] and B.CELL["N"] | B.bits(2) == B.CELL["Q"]
    assert len(B.MOVES) == 28
    assert len({tuple(f(x) for x in range(64)) for f in B.MOVES.values()}) == 28
    assert B.LETTER[B.MOVES["mirror"](B.CELL["D"])] == "F"      # D and F are mirror images
    assert B.LETTER[B.MOVES["mirror"](B.CELL["E"])] == "I"


def test_mask_word_found_and_read():
    r, pt, ct, cribs = _plant("xor/leave", [B.CELL[c] for c in "KLICK"], 1)
    assert sum(a != b for a, b in zip(pt, ct)) > 30
    fits = []
    for p in range(1, 13):
        cls = [i % p for i in range(97)]
        got, chk = B.fit(r, ct, cribs, cls)
        if got is not None:
            fits.append(p)
            assert B.complete(r, ct, cls, got, MODEL)[1] == pt
    assert fits == [5, 10]
    wrong = dict(cribs)
    wrong[25] = "Q" if cribs[25] != "Q" else "Z"
    assert B.fit(r, ct, wrong, [i % 5 for i in range(97)])[0] is None


def test_strict_mask_and_moves():
    pt = ("THEAGENTHIDTHEMAPINACABINNEARTHELAKEANDSENTACODEDNOTETOHISCHIEFTHATSAMENIGHTTHENHERODENORTHALONETOBERLIN")[:97]
    r, pt, ct, cribs = _plant("xor/strict", [4, 0, 4, 4, 0], 0, pt)
    cls = [i % 5 for i in range(97)]
    got, chk = B.fit(r, ct, cribs, cls)
    assert chk == 19 and B.complete(r, ct, cls, got, MODEL)[1] == pt
    mv = [B.MOVE_NAMES.index(n) for n in ("mirror", "flip", "down", "same")]
    r, pt, ct, cribs = _plant("move/leave", mv, 2)
    cls = [i % 4 for i in range(97)]
    got, chk = B.fit(r, ct, cribs, cls)
    assert got is not None
    t = B.complete(r, ct, cls, got, MODEL)[1]
    assert sum(a == b for a, b in zip(t, pt)) >= 92


def test_no_clue_search_reads_mask_word():
    r, pt, ct, _ = _plant("xor/leave", [B.CELL[c] for c in "KLICK"], 3)
    t = B.complete(r, ct, [i % 5 for i in range(97)], None, MODEL, start={c: 0 for c in range(5)})[1]
    assert sum(a == b for a, b in zip(t, pt)) >= 92


if __name__ == "__main__":
    _runner.run(globals())
