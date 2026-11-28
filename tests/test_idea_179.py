"""Planted tests for idea 179: window smear (moving total with free coefficients)."""
import random
import _runner  # noqa: F401

from kryptos import CRIBS
from kryptos import idea179_smear as S
from kryptos.round9 import keyword_alphabet
from kryptos.round11 import english97

AZ = S.AZ
POS = sorted(CRIBS)


def known(pt):
    return {i: pt[i] for i in POS}


def test_smear_w3_recovered():
    rng = random.Random(1)
    alpha = keyword_alphabet("PALIMPSEST")
    for _ in range(3):
        pt = english97(rng)
        coef, e = [rng.choice([1, 3, 5, 7]), rng.randrange(26), rng.randrange(26), rng.choice([9, 11, 15])], 4
        ct = S.encrypt_cp(pt, (0, 1, 2, 3), coef, e, alpha, alpha)
        kp = known(pt)
        lags = tuple(range(6))
        sols = S.complete(ct, kp, "CP", lags, alpha, alpha)
        assert any(s["text"] == pt and s["coef"][:4] == coef and s["e"] == e for s in sols)
        # the fast filters agree, and a wrong alphabet is rejected
        x = S.numbering(alpha)
        xp = [v & 1 for v in x]
        eqs = S.equations(ct, kp, "CP", lags)
        assert len(eqs) == 14 and S.ok_mod2(eqs, xp, xp, 6) and S.ok_mod13(eqs, x, x)
        assert S.complete(ct, kp, "CP", lags, AZ, AZ) == []


def test_two_d_and_decrypt_side():
    rng = random.Random(2)
    alpha = keyword_alphabet("KRYPTOS")
    pt = english97(rng)
    ct = S.encrypt_cp(pt, (0, 1, 6, 7, 8), [5, 2, 13, 4, 7], 3, alpha, AZ)
    assert any(s["text"] == pt for s in S.complete(ct, known(pt), "CP", (0, 1, 6, 7, 8), alpha, AZ))
    ct = S.encrypt_pc(pt, (0, 1, 2, 3, 4), [3, 1, 4, 1, 5], 9, alpha, alpha)
    sols = S.complete(ct, known(pt), "PC", (0, 1, 2, 3, 4, 5), alpha, alpha)
    assert any(sum(a == b for a, b in zip(s["text"], pt)) >= 92 for s in sols)


def test_hidden_numbering():
    rng = random.Random(3)
    alpha = keyword_alphabet("SHADOW")
    pt, xp = english97(rng), list(range(26))
    rng.shuffle(xp)
    ct = S.encrypt_hidden(pt, 3, xp, alpha)
    kp = known(pt)
    assert S.hidden_fit(ct, S.hidden_edges(ct, kp, 3), S.numbering(alpha)) == 2
    assert S.hidden_fit(ct, S.hidden_edges(ct, kp, 2), S.numbering(alpha)) == 0
    assert S.hidden_fit(ct, S.hidden_edges(ct, kp, 3), S.numbering(keyword_alphabet("MEDUSA"))) == 0


if __name__ == "__main__":
    _runner.run(globals())
