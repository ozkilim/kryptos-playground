"""Planted tests for idea 163: the folded strip (facing letters share a key letter, or are each other's key)."""
import random
import _runner  # noqa: F401

from kryptos import CRIBS, K4
from kryptos import idea163_fold as F
from kryptos import idea143_chains as H
from kryptos.ciphers.substitution import AZ, KRYPTOS_ALPHABET as KR
from kryptos.round9 import keyword_alphabet
from kryptos.round11 import english97

HALF = ("fold", 96)          # s = 98: letters 24-34 lie on letters 74-64


def _message(rng):
    pt = list(english97(rng))
    for i, ch in CRIBS.items():
        pt[i] = ch
    return "".join(pt)


def test_geometry():
    assert [F.facing(HALF, i, "both") for i in (23, 33, 48)] == [73, 63, None]
    assert F.groups_mask(F.a_groups(HALF, "VV"))[2] == 11
    assert len(F.b_constraints(HALF, "both", "vig", "P")) == 22
    assert len(F.b_constraints(HALF, "both", "vig", "C")) == 24
    st = ("acc", 20, 7)      # creases after letters 3, 23, 43, ...: 3|4 face, 0|7 face, 4 and 44 coincide
    assert F.cls_side(st, 3)[0] == F.cls_side(st, 4)[0] == F.cls_side(st, 44)[0] == F.cls_side(st, 43)[0]
    assert F.cls_side(st, 0)[0] == F.cls_side(st, 7)[0] != F.cls_side(st, 8)[0]
    assert F.facing(st, 4, "next") == 43 and F.facing(st, 4, "prev") == 3


def test_form_a_planted_and_k4():
    rng = random.Random(1)
    m = keyword_alphabet("PALIMPSEST")
    for st, mode, A, B in ((HALF, "VV", m, m), (HALF, "VB", KR, KR), (("acc", 21, 11), "BV", m, AZ),
                           (("acc", 30, 5), "VN", KR, AZ)):
        pt = _message(rng)
        ct = F.a_encrypt(pt, st, mode, A, B, F.random_classkey(st, rng))
        assert F.a_pass(ct, st, mode, A, B)
        txt = F.a_forced(ct, st, mode, A, B)
        assert all(c == "." or c == p for c, p in zip(txt, pt)) and txt.count(".") <= 97 - 24
        assert not F.a_pass(ct, st, mode, AZ, KR)
    assert not any(F.a_pass(K4, HALF, mode, A, B) for mode in F.MODES for A in (AZ, KR) for B in (AZ, KR))


def test_form_b_planted_and_k4():
    rng = random.Random(2)
    m = keyword_alphabet("BERLIN")
    pt = _message(rng)
    ct = F.b_encrypt_plain(pt, HALF, "both", "beau", m, m, AZ, rng)
    assert F.b_pass(ct, HALF, "both", "beau", "P", m, m, AZ)
    for st, way, form in ((("fold", 97), "lo", "vig"), (HALF, "hi", "beau"), (("acc", 24, 9), "next", "var"),
                          (("acc", 24, 9), "prev", "vig")):
        pt = _message(rng)
        ct = F.b_encrypt_cipher(pt, st, way, form, m, m, KR, rng)
        assert F.b_pass(ct, st, way, form, "C", m, m, KR)
        txt = F.b_decrypt(ct, st, way, form, m, m, KR)
        assert all(c == "." or c == p for c, p in zip(txt, pt)) and txt.count(".") < 60
    assert not any(F.b_pass(K4, HALF, way, form, kind, ka, A, B) for way in ("both", "lo", "hi") for form in F.FORMS
                   for kind in "PC" for A in (AZ, KR) for B in (AZ, KR) for ka in (A, B))


def test_hidden_alphabet_planted():
    rng = random.Random(3)
    al = "".join(rng.sample(AZ, 26))
    ct = F.a_encrypt(_message(rng), HALF, "VV", al, al, F.random_classkey(HALF, rng))
    rows = F.hidden_rows_a(ct, HALF, "VV")
    assert len(rows) == 11 and H.satisfies(rows, al)
    status, wit = H.decide(rows)
    assert status == "ok" and F.hidden_a_ok(ct, HALF, "VV", wit)
    ct = F.b_encrypt_cipher(_message(rng), HALF, "hi", "vig", al, al, al[5:] + al[:5], rng)
    status, wit = H.decide(F.hidden_rows_b(ct, HALF, "hi", "vig", "C"))
    assert status == "ok" and F.hidden_shift_ok(ct, HALF, "hi", "vig", "C", wit)
    # K4 at s = 98, same form on both layers: no hidden alphabet with distinct places
    assert H.decide(F.hidden_rows_a(K4, HALF, "VV"))[0] == "none"


if __name__ == "__main__":
    _runner.run(globals())
