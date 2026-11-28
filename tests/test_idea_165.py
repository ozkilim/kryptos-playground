"""Planted test for idea 165: a message written as a pyramid, key letter per upright column."""
import importlib.util
import random
import _runner  # noqa: F401
from pathlib import Path

from kryptos import CRIBS, K4
from kryptos import idea165_pyramid as P
from kryptos.round9 import keyword_alphabet
from kryptos.round11 import streams

ROOT = Path(__file__).resolve().parent.parent


def attack(name):
    spec = importlib.util.spec_from_file_location("__main__x", ROOT / "attacks" / name)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_layout_shapes():
    cells = P.cells_of(2, 1)
    assert [c[2] for c in cells[:4]] == [1, 3, 3, 3] and cells[96][0] == 9 and cells[96][1] == 15
    assert P.cells_of(2, 1, fill="end")[0] == (1, 2, 3) and P.cells_of(2, 1, fill="end")[96] == (9, 18, 19)
    lay = P.Layout(2, 1, True, "start", False, "centre")
    assert lay.col[0] == lay.col[2] == lay.col[6] == 0          # the apex column runs straight down
    assert len(P.all_layouts()) == 705


def test_planted_pyramids_are_found_and_read():
    m = attack("165_pyramid_columns.py")
    layouts = P.all_layouts()
    decoys = [(w, keyword_alphabet(w)) for w in ("PALIMPSEST", "ABSCISSA", "BERLIN", "EGYPT", "LODESTONE")]
    ok, tot, rows = m.planted(random.Random(5), layouts, decoys)
    assert ok == tot == 3, rows
    assert rows[0]["forced_base_letters"].replace(".", "") in "TUTANKHAMUNSTOMBKEY" or \
        all(a in (".", b) for a, b in zip(rows[0]["forced_base_letters"], "TUTANKHAMUNSTOMBKEY"))


def test_k4_fails_the_headline_pyramid_on_kryptos():
    lay = P.Layout(2, 1, True, "start", False, "centre")
    assert lay.checks_a() == 10
    ix = P.Index([lay])
    pl, cl = [CRIBS[i] for i in P.POS], [K4[i] for i in P.POS]
    for _, _, k, _, _ in streams(P.KR, pl, cl):
        assert not ix.test(k)[0]


if __name__ == "__main__":
    _runner.run(globals())
