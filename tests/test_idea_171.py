"""Planted tests for idea 171: the message keyed by its own translation."""
import random
import _runner  # noqa: F401

from kryptos import CRIBS
from kryptos import idea171_translation as T
from kryptos.round9 import keyword_alphabet
from kryptos.round11 import english97

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _text(rng):
    t = list(english97(rng))
    for i, ch in CRIBS.items():
        t[i] = ch
    return "".join(t)


def test_longest_piece():
    assert T.longest("XXOSTNORDOSTX", "german", 0) == (10, "OSTNORDOST")
    assert T.longest("ORDOSTABCDEFG", "german", 0)[0] == 6          # phrase hanging over the left edge
    assert T.longest("ABCDEFGHIJKLM", "german", 0) == (0, "")
    hits, single = T.judge("XXOSTNORDOSTX", "BERLINERUHR")
    assert single == 11 and any(h[0] == "german" and h[1:3] == (10, 11) for h in hits)


def test_planted_german_key_on_keyword_tableau():
    rng = random.Random(3)
    for lay, form, kal, word in (("M/M", "vig", None, "LODESTONE"), ("AZ/M", "beau", AZ, "SHADOW"),
                                 ("M/KR", "variant", T.KR, "QUARTZ")):
        m = keyword_alphabet(word)
        pt = _text(rng)
        key, d1, d2 = T.german_key(rng)
        ct = T.encrypt_known(pt, key, m, lay, form, kal)
        out = [[0, {}, []]]
        for name in ("PALIMPSEST", "ABSCISSA", word, "KRYPTOS", "BERLIN"):
            T.scan_alphabet(name, keyword_alphabet(name), [[ct[i] for i in T.POS]], out)
        both = [h for h in out[0][2] if h[2] >= 5 and h[3] >= 5]
        assert both, (lay, form)
        best = max(both)
        assert best[6] == word and best[1] == "german" and best[8] == lay and best[9] == form
        assert best[0] >= 16


def test_random_text_gives_no_double_hit():
    rng = random.Random(4)
    ct = [rng.choice(AZ) for _ in T.POS]
    out = [[0, {}, []]]
    for name in ("PALIMPSEST", "ABSCISSA", "KRYPTOS"):
        T.scan_alphabet(name, keyword_alphabet(name), [ct], out)
    assert out[0][0] == 45 + 45 + 30                 # KRYPTOS has two key readings, the others three
    assert not out[0][2]


def test_hidden_alphabet_keeps_true_placement_and_rejects_wrong_key():
    rng = random.Random(5)
    for mi in (0, 2, 6, 8):
        model = T.MODELS[mi]
        al = list(AZ)
        rng.shuffle(al)
        pt = _text(rng)
        key, d1, d2 = T.german_key(rng, d1=0, d2=0)
        ct = T.encrypt_hidden(pt, key, "".join(al), model, e=rng.randrange(26))
        free = model[1] == "a" and model[2] != "beau"
        cover = list(range(21, 31)) + list(range(63, 74))
        eqs = [T.equation(model, pt[j], ct[j], key[j]) for j in cover]
        st, sol = T.solve(eqs, free, cap=20000)
        assert st == "sat", model[0]
        for co, rhs in eqs:                              # the solution really solves the equations
            assert sum(x * sol[v] for v, x in co.items()) % 26 == rhs
        assert len({sol[v] for v in sol if v != T.EX}) == len([v for v in sol if v != T.EX])
        # a wrong key over all 24 letters is rejected
        bad = "".join(rng.choice(AZ) for _ in range(97))
        eqs = [T.equation(model, pt[j], ct[j], bad[j]) for j in T.POS]
        assert T.decide(eqs, free) == "unsat", model[0]


def test_solver_small_cases():
    L = T.LI
    assert T.solve([({L["A"]: 1, L["B"]: 25}, 0)])[0] == "unsat"          # A and B in the same place
    assert T.solve([({L["A"]: 1, L["B"]: 25}, 3)])[0] == "sat"
    assert T.solve([({L["A"]: 2}, 1)])[0] == "unsat"                      # 2x = 1 has no root mod 26
    assert T.solve([({L["A"]: 1, L["B"]: 25}, 3), ({L["B"]: 1, L["C"]: 25}, 4), ({L["A"]: 1, L["C"]: 25}, 8)])[0] \
        == "unsat"


if __name__ == "__main__":
    _runner.run(globals())
