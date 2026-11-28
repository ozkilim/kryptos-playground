"""Planted tests for idea 157: unrelated keyword strips, one per place of the line."""
import random
import _runner  # noqa: F401

from kryptos import CRIBS, K4
from kryptos import idea157_strips as S
from kryptos.data import DATA_DIR
from kryptos.round9 import keyword_alphabet
from kryptos.round11 import english97
from kryptos.score import Quadgrams

WORDS = ["PALIMPSEST", "ABSCISSA", "SHADOW", "BERLIN", "CLOCK", "LANGLEY", "MATRIX", "SANBORN", "SCHEIDT",
         "QUARTZ", "LODESTONE", "COMPASS", "ILLUSION", "IQLUSION", "DIGETAL", "NORTHWEST", "EGYPT", "CARTER",
         "INVISIBLE", "MAGNETIC", "UNDERGROUND", "PASSAGE", "CHAMBER", "CANDLE", "FLICKER", "MESSAGE"]
ALPHAS = [(w, keyword_alphabet(w)) for w in WORDS]
BIG = Quadgrams(DATA_DIR / "english" / "quadgrams_big.txt")


def _plant(rng, n, rule, form):
    pt = english97(rng)
    picks = [rng.randrange(len(ALPHAS)) for _ in range(97)]
    ct = S.encrypt(pt, [ALPHAS[a][1] for a in picks], form, n, rule, rng.randrange(1, 26), [rng.randrange(26) for _ in range(97)])
    return pt, ct, picks, {i: pt[i] for i in CRIBS}


def test_planted_theme_strips_are_found_and_read_back():
    rng = random.Random(157)
    for n, rule, form in ((8, "d0", ("enc", "AZ")), (8, "one-d", ("dec", "KR")), (11, "block-d", ("enc", "KR")),
                          (9, "block-d", ("dec", "AZ"))):
        pt, ct, picks, cribs = _plant(rng, n, rule, form)
        rows, _ = S.theme_part(ct, cribs, ALPHAS, BIG, rng, ns=[n], forms=[form], rules=[rule])
        r = [x for x in rows if x[1] == n][0]
        assert r[3] >= 1 and r[7] == pt, (n, rule, form, r[7], pt)


def test_w_restart_true_strips_are_among_the_exact_fits():
    rng = random.Random(1570)
    pt, ct, picks, cribs = _plant(rng, None, "block-d", ("enc", "AZ"))
    so, bo = S.layout(None, ct)
    assert all(so[i + 1] == 0 for i in range(96) if ct[i] == "W")
    F = S.fit_index([m for _, m in ALPHAS], ("enc", "AZ"), ct, cribs)
    sols, _ = S.exact(F, sorted(cribs), so, bo, "block-d")
    assert any(all(picks[j] in s for j, s in cur.items()) for _, cur in sols)


def test_wrong_offset_rule_does_not_fit():
    rng = random.Random(1571)
    pt, ct, picks, cribs = _plant(rng, 8, "block-d", ("enc", "AZ"))
    rows, _ = S.theme_part(ct, cribs, ALPHAS, BIG, rng, ns=[8], forms=[("enc", "AZ")], rules=["d0", "one-d"])
    assert all(r[3] == 0 for r in rows if r[1] == 8)


def test_consecutive_words_as_strips():
    rng = random.Random(1572)
    seqs = [("list", WORDS)]
    pt = english97(rng)
    ct = S.encrypt(pt, [keyword_alphabet(w) for w in WORDS[5:18]], ("dec", "AZ"), 13, "one-d", 9)
    cribs = {i: pt[i] for i in CRIBS}
    tests, g, passes = S.ordered_strips(ct, cribs, seqs, [12, 13], w_form=False)
    assert g[1] == 24 and any(h[0] == 13 and h[2] == 5 for h in passes)
    assert any(S.read_ordered(BIG, ct, cribs, h, rng)[1] == pt for h in passes)


def test_textbook_strip_is_dead_on_k4_by_the_letter_that_stands_for_itself():
    assert K4[32] == CRIBS[32] == "S"
    for n in list(range(2, 27)) + [None]:
        so, bo = S.layout(n, K4)
        assert S.true_strip_dead(K4, CRIBS, so, bo, "one-d") and S.true_strip_dead(K4, CRIBS, so, bo, "block-d")


if __name__ == "__main__":
    _runner.run(globals())
