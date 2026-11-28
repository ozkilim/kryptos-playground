"""Planted tests for idea 174: a few unrelated alphabets, the alphabet of each cell chosen by a drawing."""
import random
import _runner  # noqa: F401

from kryptos import K4
from kryptos import idea174_drawings as D
from kryptos.data import DATA_DIR
from kryptos.round9 import keyword_alphabet
from kryptos.score import Quadgrams

LAY = {x[0]: x for x in D.layouts()}


def _drawing(layout, desc):
    return next(D.canon(lab) for _, d, lab in D.drawings(LAY[layout]) if d == desc)


def test_k4_needs_three_alphabets():
    k, classes = D.min_classes(K4)
    assert k == 3                                   # plain T goes to V, R and S
    pm = D.pair_masks(K4)
    assert all(not any(m & p == p for p in pm) for m in classes)
    assert sum(bin(m).count("1") for m in classes) == 24


def test_fit_is_exactly_one_to_one_inside_each_class():
    rng = random.Random(3)
    lab = _drawing("carved", "(1*row+2*col)//1 mod 3")
    pt = D.planted_text(rng)
    ct = D.encrypt(pt, lab, [(keyword_alphabet(w), 0, 0) for w in ("LODESTONE", "SHADOW", "MAGNETIC")])
    part = D.clue_part(lab)
    assert D.fitting([part], ct) == [0]
    assert D.min_classes(ct)[0] <= 3
    two = D.clue_part(_drawing("grid31", "(0*row+1*col)//1 mod 2"))
    assert D.fitting([two], K4) == []               # K4 cannot have two alphabets, whatever the drawing


def test_planted_stripes_are_filled_and_read_back():
    rng = random.Random(1)
    lab = _drawing("grid31", "(1*row+1*col)//1 mod 3")   # the pre-registered planted drawing
    words = ("LODESTONE", "SHADOW", "MAGNETIC")
    truth = [(keyword_alphabet(w), f, d) for w, f, d in zip(words, (0, 3, 1), (0, 7, 19))]
    pt = D.planted_text(rng)
    ct = D.encrypt(pt, lab, truth)
    decoys = ["PALIMPSEST", "ABSCISSA", "BERLIN", "CLOCK", "KRYPTOS", "ILLUSION", "IQLUSION", "NORTHEAST"]
    alphabets = [(w, keyword_alphabet(w)) for w in list(words) + decoys]
    need = set(D.clue_part(lab))
    D.scan_init([("x", [ct[i] for i in D.POS], need)])
    _, hits = D.scan_work(alphabets)
    exact = {}
    for _, m, nm, S, form, d in hits:
        exact.setdefault(m, []).append((nm, S, form, d))
    masks = [0, 0, 0]
    for a, i in enumerate(D.POS):
        masks[lab[i]] |= 1 << a
    cands = [exact.get(m, []) for m in masks]
    assert all(cands)
    big = Quadgrams(DATA_DIR / "english" / "quadgrams.txt")
    score, text, chosen, how = D.read(ct, lab, cands, big, rng)
    assert text == pt
    assert [c[0] for c in chosen] == list(words)


def test_class_without_clue_cells_is_filled_from_theme_words():
    rng = random.Random(2)
    lab = _drawing("grid31", "split row 1 col 15")
    words = ("SHADOW", "LODESTONE", "MAGNETIC", "PALIMPSEST")
    pt = D.planted_text(rng)
    ct = D.encrypt(pt, lab, [(keyword_alphabet(w), 0, 0) for w in words])
    theme = [(w, keyword_alphabet(w)) for w in words + ("BERLIN", "CLOCK", "KRYPTOS", "ABSCISSA")]
    table = D.theme_table(theme, [ct[i] for i in D.POS])
    masks = [0] * 4
    for a, i in enumerate(D.POS):
        masks[lab[i]] |= 1 << a
    assert 0 in masks                               # a class no clue letter touches
    cands = [D.loose_candidates(m, table) for m in masks]
    big = Quadgrams(DATA_DIR / "english" / "quadgrams.txt")
    score, text, chosen, how = D.read(ct, lab, cands, big, rng)
    assert sum(a == b for a, b in zip(text, pt)) >= 90


if __name__ == "__main__":
    _runner.run(globals())
