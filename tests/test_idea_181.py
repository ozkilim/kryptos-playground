"""Idea 181: K1-K3 plaintext laid over its cipher rows as a column dictionary. A message written with a
single-valued rule (find the K4 letter in the cipher layer of its column, nearest above, read the plain
letter) must be read back in full and give 24/24 clue letters; a multi-valued plant must contain every
clue letter it could write; K4 itself must not pass, and cannot even find all its letters."""
import random

import _runner  # noqa: F401

from kryptos import CRIBS, K4
from kryptos import idea181_overlay as H

S1 = ("c>p", "K1+K2", "order", "LL", 0, "above")
S2 = ("c>p", "all", "order", "LL", 0, "any")


def test_layout_is_the_carved_panel():
    assert H.CROW[0].startswith("EMUFPHZLRF") and H.PROW[0].startswith("BETWEENSUB")
    assert H.PROW[14].startswith("SLOWLY") and H.SROW[14] == H.CROW[14] and H.CROW[24].endswith("DOHW?")
    assert H.CELLS[0] == (0, 27, 3) and H.CELLS[4] == (1, 0, 30) and len(H.CELLS) == 97
    # K4 cell 4 (U, first cell of the first full row): column 0 holds E over B in row 0
    assert H.table(("c>p", "K1", "order", "LL", 0, "top"))[4]["E"] == "B"
    assert H.table(("p>c", "K1", "order", "LL", 0, "top"))[4]["B"] == "E"


def test_single_valued_plant_is_read_back():
    rng = random.Random(181)
    pt = None
    while pt is None:
        pt = H.word_message(S1, rng)
    ct, bad = H.encode(pt, S1, rng)
    assert not bad and H.read(ct, S1) == pt
    cribs = {i: pt[i] for i in CRIBS}
    assert H.stats(ct, cribs, S1) == (24, 97)
    wrong = ("c>p", "K1+K2", "order", "RR", 1, "top")
    assert H.stats(ct, cribs, wrong)[0] < 8


def test_multi_valued_plant_contains_its_clue_letters():
    rng = random.Random(182)
    pt, ct, bad = H.plant(S2, rng, draws=40)
    cribs = {i: pt[i] for i in CRIBS}
    hit, found = H.stats(ct, cribs, S2)
    assert hit == sum(1 for i in cribs if i not in bad) >= 16 and found >= 97 - len(bad)
    cands = H.candidates(ct, S2, cribs)
    assert all(pt[i] in cands[i] for i in range(97) if i not in bad)


def test_k4_does_not_pass():
    for s in (S1, S2):
        hit, found = H.stats(K4, CRIBS, s)
        assert hit <= 3 and found < 70


if __name__ == "__main__":
    _runner.run(globals())
